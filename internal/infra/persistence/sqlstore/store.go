package sqlstore

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/audit"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/MoeForge/moego/json"
	_ "github.com/lib/pq"
	_ "modernc.org/sqlite"
)

const (
	storeEventQueueSize   = 4096
	storeEventBatchSize   = 50
	storeFlushInterval    = 1 * time.Second
	storeStatsInterval    = 5 * time.Second
	storeCleanupInterval  = 6 * time.Hour
	storeOpTimeout        = 8 * time.Second
	storeMaxExportRecords = 5000
)

// PersistentStore implements audit.Store backed by SQLite (single-node), PostgreSQL, or MySQL (multi-CPA).
type PersistentStore struct {
	driver        string
	nodeID        string
	tablePrefix   string
	targetDisplay string
	retentionDays int
	syncInterval  time.Duration
	syncPolicy    bool
	cfgKey        string

	db *sql.DB

	onRemoteBans   func([]audit.CallerBanRecord)
	onRemotePolicy func(audit.SharedPolicyRecord)
	statsProvider  func() audit.NodeStats

	eventCh       chan audit.Event
	stopCh        chan struct{}
	closeOnce     sync.Once
	wg            sync.WaitGroup
	droppedEvents atomic.Int64

	mu              sync.RWMutex
	connected       bool
	degraded        bool
	lastError       string
	lastSyncAt      time.Time
	lastBanMS       int64
	lastPolicyRev   int64
	policyUpdatedBy string
	policyUpdatedAt time.Time
}

func resolveNodeID(configured string) string {
	id := strings.TrimSpace(configured)
	if id != "" {
		return id
	}
	if host, errHost := os.Hostname(); errHost == nil && strings.TrimSpace(host) != "" {
		return strings.TrimSpace(host)
	}
	return "cpa-node"
}

func storageConfigFingerprint(cfg config.StorageConfig) string {
	raw, _ := json.Marshal(cfg)
	return string(raw)
}

func storageTablePrefix(cfg config.StorageConfig) string {
	switch cfg.Driver {
	case config.StorageDriverPostgres:
		if strings.TrimSpace(cfg.Postgres.TablePrefix) != "" {
			return strings.TrimSpace(cfg.Postgres.TablePrefix)
		}
		return "cg_"
	case config.StorageDriverMySQL:
		if strings.TrimSpace(cfg.MySQL.TablePrefix) != "" {
			return strings.TrimSpace(cfg.MySQL.TablePrefix)
		}
		return "cg_"
	default:
		return "cg_"
	}
}

// Open connects to SQLite, PostgreSQL, or MySQL, ensures schema exists, and starts background sync workers.
func Open(
	cfg config.StorageConfig,
	onRemoteBans func([]audit.CallerBanRecord),
	onRemotePolicy func(audit.SharedPolicyRecord),
	statsProvider func() audit.NodeStats,
) (audit.Store, error) {
	if errVal := config.NormalizeAndValidateStorageConfig(&cfg); errVal != nil {
		return nil, errVal
	}
	if cfg.Driver == config.StorageDriverMemory {
		return nil, nil
	}

	db, target, errOpen := openSQLDatabase(cfg)
	if errOpen != nil {
		return nil, errOpen
	}

	s := &PersistentStore{
		driver:         cfg.Driver,
		nodeID:         resolveNodeID(cfg.NodeID),
		tablePrefix:    storageTablePrefix(cfg),
		targetDisplay:  target,
		retentionDays:  cfg.RetentionDays,
		syncInterval:   time.Duration(cfg.SyncIntervalSec) * time.Second,
		syncPolicy:     cfg.SyncPolicy,
		cfgKey:         storageConfigFingerprint(cfg),
		db:             db,
		onRemoteBans:   onRemoteBans,
		onRemotePolicy: onRemotePolicy,
		statsProvider:  statsProvider,
		eventCh:        make(chan audit.Event, storeEventQueueSize),
		stopCh:         make(chan struct{}),
		connected:      true,
	}

	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()
	if errInit := s.initSchema(ctx); errInit != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init %s schema: %w", cfg.Driver, errInit)
	}

	s.wg.Add(1)
	go s.runWorker()
	return s, nil
}

func (s *PersistentStore) ConfigKey() string { return s.cfgKey }
func (s *PersistentStore) NodeID() string    { return s.nodeID }

func (s *PersistentStore) tableEvents() string { return s.tablePrefix + "audit_events" }
func (s *PersistentStore) tableBans() string   { return s.tablePrefix + "caller_bans" }
func (s *PersistentStore) tableStats() string  { return s.tablePrefix + "node_stats" }
func (s *PersistentStore) tablePolicy() string { return s.tablePrefix + "shared_policy" }

func (s *PersistentStore) Rebind(query string) string {
	if s == nil || s.driver != config.StorageDriverPostgres {
		return query
	}
	var b strings.Builder
	b.Grow(len(query) + 16)
	idx := 1
	for i := 0; i < len(query); i++ {
		if query[i] == '?' {
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(idx))
			idx++
		} else {
			b.WriteByte(query[i])
		}
	}
	return b.String()
}

func (s *PersistentStore) recordError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		s.connected = true
		s.degraded = false
		s.lastError = ""
		return
	}
	s.degraded = true
	s.lastError = err.Error()
}

func (s *PersistentStore) Close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		close(s.stopCh)
		s.wg.Wait()
		if s.db != nil {
			_ = s.db.Close()
		}
	})
}

func (s *PersistentStore) StatusSnapshot(configuredDriver string) audit.StorageStatusSnapshot {
	if s == nil {
		return audit.StorageStatusSnapshot{
			ConfiguredDriver: configuredDriver,
			ActiveDriver:     config.StorageDriverMemory,
			Connected:        false,
			NodeID:           resolveNodeID(""),
		}
	}
	s.mu.RLock()
	snap := audit.StorageStatusSnapshot{
		ConfiguredDriver:  configuredDriver,
		ActiveDriver:      s.driver,
		Connected:         s.connected,
		Degraded:          s.degraded,
		NodeID:            s.nodeID,
		Target:            s.targetDisplay,
		TablePrefix:       s.tablePrefix,
		RetentionDays:     s.retentionDays,
		DroppedEvents:     s.droppedEvents.Load(),
		SyncPolicyEnabled: s.syncPolicy,
		PolicyRevision:    s.lastPolicyRev,
		PolicyUpdatedBy:   s.policyUpdatedBy,
		LastError:         s.lastError,
	}
	if !s.policyUpdatedAt.IsZero() {
		pt := s.policyUpdatedAt
		snap.PolicyUpdatedAt = &pt
	}
	if !s.lastSyncAt.IsZero() {
		t := s.lastSyncAt
		snap.LastSyncAt = &t
	}
	s.mu.RUnlock()

	if s.db != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.db.QueryRowContext(ctx, fmt.Sprintf("SELECT COUNT(*) FROM %s", s.tableEvents())).Scan(&snap.PersistedEvents)
		_ = s.db.QueryRowContext(ctx, s.Rebind(fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE banned = 1 AND banned_until > ?", s.tableBans())), time.Now().UTC().UnixMilli()).Scan(&snap.ActiveBans)
		snap.ClusterNodes, _ = s.listDistinctNodes(ctx)
	}
	return snap
}

// TestConnection opens a short-lived connection to validate a draft StorageConfig.
func TestConnection(cfg config.StorageConfig) audit.StorageTestResult {
	start := time.Now()
	if errVal := config.NormalizeAndValidateStorageConfig(&cfg); errVal != nil {
		return audit.StorageTestResult{OK: false, Driver: cfg.Driver, Error: errVal.Error()}
	}
	if cfg.Driver == config.StorageDriverMemory {
		return audit.StorageTestResult{OK: true, Driver: config.StorageDriverMemory, Target: "in-memory", LatencyMS: 0}
	}

	db, target, errOpen := openSQLDatabase(cfg)
	if errOpen != nil {
		return audit.StorageTestResult{
			OK:        false,
			Driver:    cfg.Driver,
			Target:    target,
			LatencyMS: time.Since(start).Milliseconds(),
			Error:     errOpen.Error(),
		}
	}
	defer func() { _ = db.Close() }()

	tmp := &PersistentStore{driver: cfg.Driver, tablePrefix: storageTablePrefix(cfg), db: db}
	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()
	if errInit := tmp.initSchema(ctx); errInit != nil {
		return audit.StorageTestResult{
			OK:        false,
			Driver:    cfg.Driver,
			Target:    target,
			LatencyMS: time.Since(start).Milliseconds(),
			Error:     "schema check failed: " + errInit.Error(),
		}
	}
	var existing int64
	_ = db.QueryRowContext(ctx, fmt.Sprintf("SELECT COUNT(*) FROM %s", tmp.tableEvents())).Scan(&existing)

	return audit.StorageTestResult{
		OK:             true,
		Driver:         cfg.Driver,
		Target:         target,
		LatencyMS:      time.Since(start).Milliseconds(),
		ExistingEvents: existing,
	}
}
