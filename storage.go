package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/csv"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MoeForge/moego/json"
	mysqldrv "github.com/go-sql-driver/mysql"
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

// CallerBanRecord represents a cluster-replicated caller ban or unban marker.
type CallerBanRecord struct {
	CallerID      string
	CallerDisplay string
	KeyLabel      string
	Banned        bool
	BannedUntil   time.Time
	BanReason     string
	ManualBan     bool
	UpdatedByNode string
	UpdatedAt     time.Time
}

// PersistedNodeStats holds cumulative counters and client/provider maps for one CPA node.
type PersistedNodeStats struct {
	NodeID     string
	Counters   RuntimeCounters
	ByClient   map[string]int64
	ByProvider map[string]int64
	UpdatedAt  time.Time
}

// SharedPolicyRecord stores the cluster-synchronized policy document in SQL storage.
type SharedPolicyRecord struct {
	PolicyKey     string    `json:"policy_key"`
	Revision      int64     `json:"revision"`
	PolicyJSON    string    `json:"policy_json"`
	UpdatedByNode string    `json:"updated_by_node"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// StorageStatusSnapshot reports live persistence health and cluster metadata for the UI.
type StorageStatusSnapshot struct {
	ConfiguredDriver  string     `json:"configured_driver"`
	ActiveDriver      string     `json:"active_driver"`
	Connected         bool       `json:"connected"`
	Degraded          bool       `json:"degraded"`
	NodeID            string     `json:"node_id"`
	Target            string     `json:"target,omitempty"`
	TablePrefix       string     `json:"table_prefix,omitempty"`
	RetentionDays     int        `json:"retention_days"`
	PersistedEvents   int64      `json:"persisted_events"`
	ActiveBans        int        `json:"active_bans"`
	ClusterNodes      []string   `json:"cluster_nodes,omitempty"`
	DroppedEvents     int64      `json:"dropped_events"`
	SyncPolicyEnabled bool       `json:"sync_policy_enabled"`
	PolicyRevision    int64      `json:"policy_revision"`
	PolicyUpdatedBy   string     `json:"policy_updated_by,omitempty"`
	PolicyUpdatedAt   *time.Time `json:"policy_updated_at,omitempty"`
	LastSyncAt        *time.Time `json:"last_sync_at,omitempty"`
	LastError         string     `json:"last_error,omitempty"`
}

// StorageTestResult reports the result of testing a draft storage configuration.
type StorageTestResult struct {
	OK             bool   `json:"ok"`
	Driver         string `json:"driver"`
	Target         string `json:"target,omitempty"`
	LatencyMS      int64  `json:"latency_ms"`
	ExistingEvents int64  `json:"existing_events"`
	Error          string `json:"error,omitempty"`
}

// AuditQueryResult wraps paginated audit events returned from persistent or memory storage.
type AuditQueryResult struct {
	Events        []AuditEvent `json:"events"`
	Count         int          `json:"count"`
	Total         int64        `json:"total"`
	Offset        int          `json:"offset"`
	Limit         int          `json:"limit"`
	StorageDriver string       `json:"storage_driver"`
	Nodes         []string     `json:"nodes,omitempty"`
}

// persistentStore provides asynchronous batched audit logging, cluster ban sync,
// and restart-resilient counters backed by SQLite (single-node), PostgreSQL, or MySQL (multi-CPA).
type persistentStore struct {
	driver        string
	nodeID        string
	tablePrefix   string
	targetDisplay string
	retentionDays int
	syncInterval  time.Duration
	syncPolicy    bool
	cfgKey        string

	db *sql.DB

	onRemoteBans   func([]CallerBanRecord)
	onRemotePolicy func(SharedPolicyRecord)
	statsProvider  func() PersistedNodeStats

	eventCh       chan AuditEvent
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

func storageConfigFingerprint(cfg StorageConfig) string {
	raw, _ := json.Marshal(cfg)
	return string(raw)
}

func openPersistentStore(
	cfg StorageConfig,
	onRemoteBans func([]CallerBanRecord),
	onRemotePolicy func(SharedPolicyRecord),
	statsProvider func() PersistedNodeStats,
) (*persistentStore, error) {
	if errVal := normalizeAndValidateStorageConfig(&cfg); errVal != nil {
		return nil, errVal
	}
	if cfg.Driver == StorageDriverMemory {
		return nil, nil
	}

	db, target, errOpen := openSQLDatabase(cfg)
	if errOpen != nil {
		return nil, errOpen
	}

	prefix := storageTablePrefix(cfg)

	s := &persistentStore{
		driver:         cfg.Driver,
		nodeID:         resolveNodeID(cfg.NodeID),
		tablePrefix:    prefix,
		targetDisplay:  target,
		retentionDays:  cfg.RetentionDays,
		syncInterval:   time.Duration(cfg.SyncIntervalSec) * time.Second,
		syncPolicy:     cfg.SyncPolicy,
		cfgKey:         storageConfigFingerprint(cfg),
		db:             db,
		onRemoteBans:   onRemoteBans,
		onRemotePolicy: onRemotePolicy,
		statsProvider:  statsProvider,
		eventCh:        make(chan AuditEvent, storeEventQueueSize),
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

func openSQLDatabase(cfg StorageConfig) (*sql.DB, string, error) {
	switch cfg.Driver {
	case StorageDriverSQLite:
		path := strings.TrimSpace(cfg.SQLitePath)
		if path == "" {
			path = "./logs/client-guard.db"
		}
		if dir := filepath.Dir(path); dir != "" && dir != "." {
			if errMk := os.MkdirAll(dir, 0o750); errMk != nil {
				return nil, path, fmt.Errorf("create sqlite directory %s: %w", dir, errMk)
			}
		}
		db, errOpen := sql.Open("sqlite", path)
		if errOpen != nil {
			return nil, path, fmt.Errorf("open sqlite %s: %w", path, errOpen)
		}
		// Single open connection avoids SQLITE_BUSY under concurrent goroutine writes.
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
		ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
		defer cancel()
		for _, pragma := range []string{
			"PRAGMA journal_mode=WAL;",
			"PRAGMA synchronous=NORMAL;",
			"PRAGMA busy_timeout=5000;",
		} {
			if _, errPr := db.ExecContext(ctx, pragma); errPr != nil {
				_ = db.Close()
				return nil, path, fmt.Errorf("sqlite %s: %w", pragma, errPr)
			}
		}
		if errPing := db.PingContext(ctx); errPing != nil {
			_ = db.Close()
			return nil, path, fmt.Errorf("ping sqlite %s: %w", path, errPing)
		}
		return db, path, nil

	case StorageDriverPostgres:
		dsn, target, errDSN := buildPostgresDSN(cfg.Postgres)
		if errDSN != nil {
			return nil, target, errDSN
		}
		db, errOpen := sql.Open("postgres", dsn)
		if errOpen != nil {
			return nil, target, fmt.Errorf("open postgres: %w", errOpen)
		}
		db.SetMaxOpenConns(cfg.Postgres.MaxOpenConns)
		db.SetMaxIdleConns(cfg.Postgres.MaxIdleConns)
		db.SetConnMaxLifetime(time.Duration(cfg.Postgres.ConnMaxLifeSecs) * time.Second)
		ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
		defer cancel()
		if errPing := db.PingContext(ctx); errPing != nil {
			_ = db.Close()
			return nil, target, fmt.Errorf("ping postgres (%s): %w", target, errPing)
		}
		return db, target, nil

	case StorageDriverMySQL:
		dsn, target, errDSN := buildMySQLDSN(cfg.MySQL)
		if errDSN != nil {
			return nil, target, errDSN
		}
		db, errOpen := sql.Open("mysql", dsn)
		if errOpen != nil {
			return nil, target, fmt.Errorf("open mysql: %w", errOpen)
		}
		db.SetMaxOpenConns(cfg.MySQL.MaxOpenConns)
		db.SetMaxIdleConns(cfg.MySQL.MaxIdleConns)
		db.SetConnMaxLifetime(time.Duration(cfg.MySQL.ConnMaxLifeSecs) * time.Second)
		ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
		defer cancel()
		if errPing := db.PingContext(ctx); errPing != nil {
			_ = db.Close()
			return nil, target, fmt.Errorf("ping mysql (%s): %w", target, errPing)
		}
		return db, target, nil

	default:
		return nil, "", fmt.Errorf("unsupported sql driver %q", cfg.Driver)
	}
}

func buildMySQLDSN(m MySQLStoreConfig) (dsn string, maskedTarget string, err error) {
	if strings.TrimSpace(m.DSN) != "" {
		raw := expandEnvPlaceholders(strings.TrimSpace(m.DSN))
		parsed, errParse := mysqldrv.ParseDSN(raw)
		if errParse != nil {
			return "", "(custom dsn)", fmt.Errorf("invalid mysql dsn: %w", errParse)
		}
		if parsed.Timeout == 0 {
			parsed.Timeout = 5 * time.Second
		}
		if parsed.ReadTimeout == 0 {
			parsed.ReadTimeout = 10 * time.Second
		}
		if parsed.WriteTimeout == 0 {
			parsed.WriteTimeout = 10 * time.Second
		}
		if parsed.Params == nil {
			parsed.Params = map[string]string{}
		}
		if _, ok := parsed.Params["charset"]; !ok {
			parsed.Params["charset"] = "utf8mb4"
		}
		target := fmt.Sprintf("%s@%s/%s", parsed.User, parsed.Addr, parsed.DBName)
		return parsed.FormatDSN(), target, nil
	}

	if m.Host == "" || m.User == "" || m.Database == "" {
		return "", "", fmt.Errorf("mysql requires host, user, and database")
	}
	passwd := m.Password
	if passwd == "" && m.PasswordEnv != "" {
		passwd = os.Getenv(m.PasswordEnv)
	}
	port := m.Port
	if port <= 0 {
		port = 3306
	}
	params := map[string]string{"charset": "utf8mb4"}
	if m.Params != "" {
		if parsedQ, errQ := url.ParseQuery(strings.TrimPrefix(m.Params, "?")); errQ == nil {
			for k, vals := range parsedQ {
				if len(vals) > 0 && strings.TrimSpace(k) != "" {
					params[k] = vals[0]
				}
			}
		}
	}
	mc := mysqldrv.NewConfig()
	mc.User = m.User
	mc.Passwd = passwd
	mc.Net = "tcp"
	mc.Addr = fmt.Sprintf("%s:%d", m.Host, port)
	mc.DBName = m.Database
	mc.Timeout = 5 * time.Second
	mc.ReadTimeout = 10 * time.Second
	mc.WriteTimeout = 10 * time.Second
	mc.Params = params
	target := fmt.Sprintf("%s@%s:%d/%s", m.User, m.Host, port, m.Database)
	return mc.FormatDSN(), target, nil
}

func storageTablePrefix(cfg StorageConfig) string {
	switch cfg.Driver {
	case StorageDriverPostgres:
		if strings.TrimSpace(cfg.Postgres.TablePrefix) != "" {
			return strings.TrimSpace(cfg.Postgres.TablePrefix)
		}
		return "cg_"
	case StorageDriverMySQL:
		if strings.TrimSpace(cfg.MySQL.TablePrefix) != "" {
			return strings.TrimSpace(cfg.MySQL.TablePrefix)
		}
		return "cg_"
	default:
		return "cg_"
	}
}

func buildPostgresDSN(p PostgresStoreConfig) (dsn string, maskedTarget string, err error) {
	if strings.TrimSpace(p.DSN) != "" {
		raw := expandEnvPlaceholders(strings.TrimSpace(p.DSN))
		if strings.HasPrefix(raw, "postgres://") || strings.HasPrefix(raw, "postgresql://") {
			u, errParse := url.Parse(raw)
			if errParse != nil {
				return "", "(custom dsn)", fmt.Errorf("invalid postgres dsn: %w", errParse)
			}
			q := u.Query()
			if q.Get("connect_timeout") == "" {
				q.Set("connect_timeout", "5")
			}
			if q.Get("sslmode") == "" && p.SSLMode != "" {
				q.Set("sslmode", p.SSLMode)
			}
			if q.Get("search_path") == "" && p.Schema != "" {
				q.Set("search_path", p.Schema)
			}
			u.RawQuery = q.Encode()
			user := ""
			if u.User != nil {
				user = u.User.Username()
			}
			dbName := strings.TrimPrefix(u.Path, "/")
			target := fmt.Sprintf("%s@%s/%s", user, u.Host, dbName)
			if user == "" {
				target = fmt.Sprintf("%s/%s", u.Host, dbName)
			}
			return u.String(), target, nil
		}
		// Keyword/value libpq DSN format; mask password if present.
		return raw, maskLibpqDSN(raw), nil
	}

	if p.Host == "" || p.User == "" || p.Database == "" {
		return "", "", fmt.Errorf("postgres requires host, user, and database")
	}
	passwd := p.Password
	if passwd == "" && p.PasswordEnv != "" {
		passwd = os.Getenv(p.PasswordEnv)
	}
	port := p.Port
	if port <= 0 {
		port = 5432
	}
	sslMode := p.SSLMode
	if sslMode == "" {
		sslMode = "disable"
	}

	q := url.Values{}
	q.Set("sslmode", sslMode)
	q.Set("connect_timeout", "5")
	if p.Schema != "" {
		q.Set("search_path", p.Schema)
	}
	if p.Params != "" {
		if parsedQ, errQ := url.ParseQuery(strings.TrimPrefix(p.Params, "?")); errQ == nil {
			for k, vals := range parsedQ {
				if len(vals) > 0 && strings.TrimSpace(k) != "" {
					q.Set(k, vals[0])
				}
			}
		}
	}

	u := &url.URL{
		Scheme:   "postgres",
		Host:     fmt.Sprintf("%s:%d", p.Host, port),
		Path:     "/" + p.Database,
		RawQuery: q.Encode(),
	}
	if passwd != "" {
		u.User = url.UserPassword(p.User, passwd)
	} else {
		u.User = url.User(p.User)
	}
	target := fmt.Sprintf("%s@%s:%d/%s", p.User, p.Host, port, p.Database)
	if p.Schema != "" {
		target += " (" + p.Schema + ")"
	}
	return u.String(), target, nil
}

func maskLibpqDSN(raw string) string {
	var host, port, user, dbname string
	for _, tok := range strings.Fields(raw) {
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, "'\"")
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "host":
			host = v
		case "port":
			port = v
		case "user":
			user = v
		case "dbname":
			dbname = v
		}
	}
	if host == "" {
		return "(custom postgres dsn)"
	}
	if port == "" {
		port = "5432"
	}
	if user != "" {
		return fmt.Sprintf("%s@%s:%s/%s", user, host, port, dbname)
	}
	return fmt.Sprintf("%s:%s/%s", host, port, dbname)
}

func (s *persistentStore) rebind(query string) string {
	if s == nil || s.driver != StorageDriverPostgres {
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

func expandEnvPlaceholders(s string) string {
	return os.Expand(s, func(name string) string {
		return os.Getenv(name)
	})
}

func (s *persistentStore) tableEvents() string { return s.tablePrefix + "audit_events" }
func (s *persistentStore) tableBans() string   { return s.tablePrefix + "caller_bans" }
func (s *persistentStore) tableStats() string  { return s.tablePrefix + "node_stats" }
func (s *persistentStore) tablePolicy() string { return s.tablePrefix + "shared_policy" }

func (s *persistentStore) initSchema(ctx context.Context) error {
	if s.driver == StorageDriverPostgres {
		stmts := []string{
			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
				id BIGSERIAL PRIMARY KEY,
				node_id TEXT NOT NULL DEFAULT '',
				created_at BIGINT NOT NULL,
				request_id TEXT NOT NULL DEFAULT '',
				trace_id TEXT NOT NULL DEFAULT '',
				phase TEXT NOT NULL DEFAULT '',
				global_mode TEXT NOT NULL DEFAULT '',
				key_mask TEXT NOT NULL DEFAULT '',
				key_fingerprint TEXT NOT NULL DEFAULT '',
				key_label TEXT NOT NULL DEFAULT '',
				entry_protocol TEXT NOT NULL DEFAULT '',
				requested_model TEXT NOT NULL DEFAULT '',
				upstream_model TEXT NOT NULL DEFAULT '',
				detected_client TEXT NOT NULL DEFAULT '',
				claimed_client TEXT NOT NULL DEFAULT '',
				subclient TEXT NOT NULL DEFAULT '',
				confidence TEXT NOT NULL DEFAULT '',
				matched_signals_json TEXT,
				conflict_signals_json TEXT,
				target_provider TEXT NOT NULL DEFAULT '',
				target_auth_id TEXT NOT NULL DEFAULT '',
				target_auth_type TEXT NOT NULL DEFAULT '',
				matched_rule TEXT NOT NULL DEFAULT '',
				rule_action TEXT NOT NULL DEFAULT '',
				effective_action TEXT NOT NULL DEFAULT '',
				reason TEXT,
				caller_id TEXT NOT NULL DEFAULT '',
				client_ip TEXT NOT NULL DEFAULT '',
				device_id TEXT NOT NULL DEFAULT '',
				risk_score INTEGER NOT NULL DEFAULT 0,
				risk_level TEXT NOT NULL DEFAULT '',
				risk_tags_json TEXT
			)`, s.tableEvents()),
			fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_created ON %s(created_at DESC)`, s.tableEvents(), s.tableEvents()),
			fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_action ON %s(effective_action, created_at DESC)`, s.tableEvents(), s.tableEvents()),
			fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_client ON %s(detected_client, created_at DESC)`, s.tableEvents(), s.tableEvents()),
			fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_node ON %s(node_id, created_at DESC)`, s.tableEvents(), s.tableEvents()),
			fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_caller ON %s(caller_id, created_at DESC)`, s.tableEvents(), s.tableEvents()),
			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
				caller_id TEXT PRIMARY KEY,
				caller_display TEXT NOT NULL DEFAULT '',
				key_label TEXT NOT NULL DEFAULT '',
				banned SMALLINT NOT NULL DEFAULT 1,
				banned_until BIGINT NOT NULL DEFAULT 0,
				ban_reason TEXT,
				manual_ban SMALLINT NOT NULL DEFAULT 0,
				updated_by_node TEXT NOT NULL DEFAULT '',
				updated_at BIGINT NOT NULL
			)`, s.tableBans()),
			fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_updated ON %s(updated_at)`, s.tableBans(), s.tableBans()),
			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
				node_id TEXT PRIMARY KEY,
				counters_json TEXT NOT NULL,
				by_client_json TEXT NOT NULL,
				by_provider_json TEXT NOT NULL,
				updated_at BIGINT NOT NULL
			)`, s.tableStats()),
			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
				policy_key TEXT PRIMARY KEY,
				revision BIGINT NOT NULL DEFAULT 1,
				policy_json TEXT NOT NULL,
				updated_by_node TEXT NOT NULL DEFAULT '',
				updated_at BIGINT NOT NULL
			)`, s.tablePolicy()),
		}
		for _, stmt := range stmts {
			if _, errExec := s.db.ExecContext(ctx, stmt); errExec != nil {
				return errExec
			}
		}
		return nil
	}

	if s.driver == StorageDriverMySQL {
		stmts := []string{
			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
				id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
				node_id VARCHAR(128) NOT NULL DEFAULT '',
				created_at BIGINT NOT NULL,
				request_id VARCHAR(128) NOT NULL DEFAULT '',
				trace_id VARCHAR(128) NOT NULL DEFAULT '',
				phase VARCHAR(32) NOT NULL DEFAULT '',
				global_mode VARCHAR(32) NOT NULL DEFAULT '',
				key_mask VARCHAR(64) NOT NULL DEFAULT '',
				key_fingerprint VARCHAR(64) NOT NULL DEFAULT '',
				key_label VARCHAR(191) NOT NULL DEFAULT '',
				entry_protocol VARCHAR(64) NOT NULL DEFAULT '',
				requested_model VARCHAR(191) NOT NULL DEFAULT '',
				upstream_model VARCHAR(191) NOT NULL DEFAULT '',
				detected_client VARCHAR(64) NOT NULL DEFAULT '',
				claimed_client VARCHAR(64) NOT NULL DEFAULT '',
				subclient VARCHAR(64) NOT NULL DEFAULT '',
				confidence VARCHAR(32) NOT NULL DEFAULT '',
				matched_signals_json TEXT,
				conflict_signals_json TEXT,
				target_provider VARCHAR(64) NOT NULL DEFAULT '',
				target_auth_id VARCHAR(191) NOT NULL DEFAULT '',
				target_auth_type VARCHAR(32) NOT NULL DEFAULT '',
				matched_rule VARCHAR(191) NOT NULL DEFAULT '',
				rule_action VARCHAR(32) NOT NULL DEFAULT '',
				effective_action VARCHAR(32) NOT NULL DEFAULT '',
				reason TEXT,
				caller_id VARCHAR(191) NOT NULL DEFAULT '',
				client_ip VARCHAR(64) NOT NULL DEFAULT '',
				device_id VARCHAR(128) NOT NULL DEFAULT '',
				risk_score INT NOT NULL DEFAULT 0,
				risk_level VARCHAR(32) NOT NULL DEFAULT '',
				risk_tags_json TEXT,
				INDEX idx_created (created_at),
				INDEX idx_action_created (effective_action, created_at),
				INDEX idx_client_created (detected_client, created_at),
				INDEX idx_node_created (node_id, created_at),
				INDEX idx_caller_created (caller_id, created_at)
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`, s.tableEvents()),
			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
				caller_id VARCHAR(191) NOT NULL PRIMARY KEY,
				caller_display VARCHAR(191) NOT NULL DEFAULT '',
				key_label VARCHAR(191) NOT NULL DEFAULT '',
				banned TINYINT NOT NULL DEFAULT 1,
				banned_until BIGINT NOT NULL DEFAULT 0,
				ban_reason TEXT,
				manual_ban TINYINT NOT NULL DEFAULT 0,
				updated_by_node VARCHAR(128) NOT NULL DEFAULT '',
				updated_at BIGINT NOT NULL,
				INDEX idx_updated (updated_at)
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`, s.tableBans()),
			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
				node_id VARCHAR(128) NOT NULL PRIMARY KEY,
				counters_json TEXT NOT NULL,
				by_client_json TEXT NOT NULL,
				by_provider_json TEXT NOT NULL,
				updated_at BIGINT NOT NULL
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`, s.tableStats()),
			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
				policy_key VARCHAR(64) NOT NULL PRIMARY KEY,
				revision BIGINT NOT NULL DEFAULT 1,
				policy_json MEDIUMTEXT NOT NULL,
				updated_by_node VARCHAR(128) NOT NULL DEFAULT '',
				updated_at BIGINT NOT NULL
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`, s.tablePolicy()),
		}
		for _, stmt := range stmts {
			if _, errExec := s.db.ExecContext(ctx, stmt); errExec != nil {
				return errExec
			}
		}
		return nil
	}

	// SQLite schema.
	stmts := []string{
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			node_id TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			request_id TEXT NOT NULL DEFAULT '',
			trace_id TEXT NOT NULL DEFAULT '',
			phase TEXT NOT NULL DEFAULT '',
			global_mode TEXT NOT NULL DEFAULT '',
			key_mask TEXT NOT NULL DEFAULT '',
			key_fingerprint TEXT NOT NULL DEFAULT '',
			key_label TEXT NOT NULL DEFAULT '',
			entry_protocol TEXT NOT NULL DEFAULT '',
			requested_model TEXT NOT NULL DEFAULT '',
			upstream_model TEXT NOT NULL DEFAULT '',
			detected_client TEXT NOT NULL DEFAULT '',
			claimed_client TEXT NOT NULL DEFAULT '',
			subclient TEXT NOT NULL DEFAULT '',
			confidence TEXT NOT NULL DEFAULT '',
			matched_signals_json TEXT,
			conflict_signals_json TEXT,
			target_provider TEXT NOT NULL DEFAULT '',
			target_auth_id TEXT NOT NULL DEFAULT '',
			target_auth_type TEXT NOT NULL DEFAULT '',
			matched_rule TEXT NOT NULL DEFAULT '',
			rule_action TEXT NOT NULL DEFAULT '',
			effective_action TEXT NOT NULL DEFAULT '',
			reason TEXT,
			caller_id TEXT NOT NULL DEFAULT '',
			client_ip TEXT NOT NULL DEFAULT '',
			device_id TEXT NOT NULL DEFAULT '',
			risk_score INTEGER NOT NULL DEFAULT 0,
			risk_level TEXT NOT NULL DEFAULT '',
			risk_tags_json TEXT
		)`, s.tableEvents()),
		fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_created ON %s(created_at DESC)`, s.tableEvents(), s.tableEvents()),
		fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_action ON %s(effective_action, created_at DESC)`, s.tableEvents(), s.tableEvents()),
		fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_client ON %s(detected_client, created_at DESC)`, s.tableEvents(), s.tableEvents()),
		fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_caller ON %s(caller_id, created_at DESC)`, s.tableEvents(), s.tableEvents()),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			caller_id TEXT PRIMARY KEY,
			caller_display TEXT NOT NULL DEFAULT '',
			key_label TEXT NOT NULL DEFAULT '',
			banned INTEGER NOT NULL DEFAULT 1,
			banned_until INTEGER NOT NULL DEFAULT 0,
			ban_reason TEXT,
			manual_ban INTEGER NOT NULL DEFAULT 0,
			updated_by_node TEXT NOT NULL DEFAULT '',
			updated_at INTEGER NOT NULL
		)`, s.tableBans()),
		fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_updated ON %s(updated_at)`, s.tableBans(), s.tableBans()),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			node_id TEXT PRIMARY KEY,
			counters_json TEXT NOT NULL,
			by_client_json TEXT NOT NULL,
			by_provider_json TEXT NOT NULL,
			updated_at INTEGER NOT NULL
		)`, s.tableStats()),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			policy_key TEXT PRIMARY KEY,
			revision INTEGER NOT NULL DEFAULT 1,
			policy_json TEXT NOT NULL,
			updated_by_node TEXT NOT NULL DEFAULT '',
			updated_at INTEGER NOT NULL
		)`, s.tablePolicy()),
	}
	for _, stmt := range stmts {
		if _, errExec := s.db.ExecContext(ctx, stmt); errExec != nil {
			return errExec
		}
	}
	return nil
}

func (s *persistentStore) recordError(err error) {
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

// EnqueueEvent queues one audit event for non-blocking batched database persistence.
func (s *persistentStore) EnqueueEvent(evt AuditEvent) {
	if s == nil {
		return
	}
	if evt.NodeID == "" {
		evt.NodeID = s.nodeID
	}
	if evt.Timestamp.IsZero() {
		evt.Timestamp = time.Now().UTC()
	}
	select {
	case s.eventCh <- evt:
	default:
		s.droppedEvents.Add(1)
	}
}

func (s *persistentStore) runWorker() {
	defer s.wg.Done()

	flushTicker := time.NewTicker(storeFlushInterval)
	defer flushTicker.Stop()

	syncTicker := time.NewTicker(s.syncInterval)
	defer syncTicker.Stop()

	statsTicker := time.NewTicker(storeStatsInterval)
	defer statsTicker.Stop()

	cleanupTicker := time.NewTicker(storeCleanupInterval)
	defer cleanupTicker.Stop()

	// Perform initial retention cleanup right after startup.
	s.cleanupExpiredEvents()

	batch := make([]AuditEvent, 0, storeEventBatchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if errIns := s.insertEventsBatch(batch); errIns != nil {
			s.recordError(errIns)
		} else {
			s.recordError(nil)
		}
		batch = batch[:0]
	}

	for {
		select {
		case evt := <-s.eventCh:
			batch = append(batch, evt)
			if len(batch) >= storeEventBatchSize {
				flush()
			}
		case <-flushTicker.C:
			flush()
		case <-syncTicker.C:
			s.syncRemoteBans()
			if s.syncPolicy {
				s.syncRemotePolicy()
			}
		case <-statsTicker.C:
			s.flushStats()
		case <-cleanupTicker.C:
			s.cleanupExpiredEvents()
		case <-s.stopCh:
			// Drain all buffered events before shutting down.
			for {
				select {
				case evt := <-s.eventCh:
					batch = append(batch, evt)
					if len(batch) >= storeEventBatchSize {
						flush()
					}
				default:
					flush()
					s.flushStats()
					return
				}
			}
		}
	}
}

func (s *persistentStore) Close() {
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

func (s *persistentStore) insertEventsBatch(batch []AuditEvent) error {
	if len(batch) == 0 || s.db == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()

	tx, errTx := s.db.BeginTx(ctx, nil)
	if errTx != nil {
		return errTx
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback()
		}
	}()

	query := fmt.Sprintf(`INSERT INTO %s (
		node_id, created_at, request_id, trace_id, phase, global_mode,
		key_mask, key_fingerprint, key_label, entry_protocol, requested_model, upstream_model,
		detected_client, claimed_client, subclient, confidence, matched_signals_json, conflict_signals_json,
		target_provider, target_auth_id, target_auth_type, matched_rule, rule_action, effective_action,
		reason, caller_id, client_ip, device_id, risk_score, risk_level, risk_tags_json
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, s.tableEvents())

	stmt, errPrep := tx.PrepareContext(ctx, s.rebind(query))
	if errPrep != nil {
		return errPrep
	}
	defer func() { _ = stmt.Close() }()

	for _, ev := range batch {
		nodeID := ev.NodeID
		if nodeID == "" {
			nodeID = s.nodeID
		}
		tsMS := ev.Timestamp.UTC().UnixMilli()
		if tsMS <= 0 {
			tsMS = time.Now().UTC().UnixMilli()
		}
		if _, errExec := stmt.ExecContext(ctx,
			nodeID, tsMS, ev.RequestID, ev.TraceID, ev.Phase, ev.GlobalMode,
			ev.KeyMask, ev.KeyFingerprint, ev.KeyLabel, ev.EntryProtocol, ev.RequestedModel, ev.UpstreamModel,
			string(ev.DetectedClient), string(ev.ClaimedClient), ev.Subclient, ev.Confidence,
			marshalStringSliceJSON(ev.MatchedSignals), marshalStringSliceJSON(ev.ConflictSignals),
			ev.TargetProvider, ev.TargetAuthID, ev.TargetAuthType, ev.MatchedRule, ev.RuleAction, ev.EffectiveAction,
			ev.Reason, ev.CallerID, ev.ClientIP, ev.DeviceID, ev.RiskScore, ev.RiskLevel, marshalStringSliceJSON(ev.RiskTags),
		); errExec != nil {
			return errExec
		}
	}

	if errCommit := tx.Commit(); errCommit != nil {
		return errCommit
	}
	tx = nil
	return nil
}

// UpsertCallerBan persists a ban or unban state for cluster-wide propagation.
func (s *persistentStore) UpsertCallerBan(rec CallerBanRecord) error {
	if s == nil || s.db == nil || strings.TrimSpace(rec.CallerID) == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()

	node := rec.UpdatedByNode
	if node == "" {
		node = s.nodeID
	}
	updatedMS := rec.UpdatedAt.UTC().UnixMilli()
	if updatedMS <= 0 {
		updatedMS = time.Now().UTC().UnixMilli()
	}
	untilMS := int64(0)
	if !rec.BannedUntil.IsZero() {
		untilMS = rec.BannedUntil.UTC().UnixMilli()
	}
	bannedInt := 0
	if rec.Banned {
		bannedInt = 1
	}
	manualInt := 0
	if rec.ManualBan {
		manualInt = 1
	}

	var q string
	if s.driver == StorageDriverMySQL {
		q = fmt.Sprintf(`INSERT INTO %s (
			caller_id, caller_display, key_label, banned, banned_until, ban_reason, manual_ban, updated_by_node, updated_at
		) VALUES (?,?,?,?,?,?,?,?,?)
		ON DUPLICATE KEY UPDATE
			caller_display = VALUES(caller_display),
			key_label = VALUES(key_label),
			banned = VALUES(banned),
			banned_until = VALUES(banned_until),
			ban_reason = VALUES(ban_reason),
			manual_ban = VALUES(manual_ban),
			updated_by_node = VALUES(updated_by_node),
			updated_at = VALUES(updated_at)`, s.tableBans())
	} else {
		q = fmt.Sprintf(`INSERT INTO %s (
			caller_id, caller_display, key_label, banned, banned_until, ban_reason, manual_ban, updated_by_node, updated_at
		) VALUES (?,?,?,?,?,?,?,?,?)
		ON CONFLICT(caller_id) DO UPDATE SET
			caller_display = excluded.caller_display,
			key_label = excluded.key_label,
			banned = excluded.banned,
			banned_until = excluded.banned_until,
			ban_reason = excluded.ban_reason,
			manual_ban = excluded.manual_ban,
			updated_by_node = excluded.updated_by_node,
			updated_at = excluded.updated_at`, s.tableBans())
	}

	_, errExec := s.db.ExecContext(ctx, s.rebind(q),
		rec.CallerID, rec.CallerDisplay, rec.KeyLabel, bannedInt, untilMS, rec.BanReason, manualInt, node, updatedMS,
	)
	s.recordError(errExec)
	return errExec
}

// LoadActiveBans returns all non-expired bans at startup or driver switch.
func (s *persistentStore) LoadActiveBans(now time.Time) ([]CallerBanRecord, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()

	q := fmt.Sprintf(`SELECT caller_id, caller_display, key_label, banned, banned_until, ban_reason, manual_ban, updated_by_node, updated_at
		FROM %s WHERE banned = 1 AND banned_until > ?`, s.tableBans())
	rows, errQ := s.db.QueryContext(ctx, s.rebind(q), now.UTC().UnixMilli())
	if errQ != nil {
		s.recordError(errQ)
		return nil, errQ
	}
	defer func() { _ = rows.Close() }()

	var out []CallerBanRecord
	var maxUpdated int64
	for rows.Next() {
		rec, errScan := scanBanRow(rows)
		if errScan != nil {
			return nil, errScan
		}
		if rec.UpdatedAt.UnixMilli() > maxUpdated {
			maxUpdated = rec.UpdatedAt.UnixMilli()
		}
		out = append(out, rec)
	}
	if errErr := rows.Err(); errErr != nil {
		return nil, errErr
	}

	s.mu.Lock()
	s.lastSyncAt = time.Now().UTC()
	if maxUpdated > s.lastBanMS {
		s.lastBanMS = maxUpdated
	}
	s.mu.Unlock()
	s.recordError(nil)
	return out, nil
}

func (s *persistentStore) syncRemoteBans() {
	if s == nil || s.db == nil || s.onRemoteBans == nil {
		return
	}
	s.mu.RLock()
	sinceMS := s.lastBanMS
	s.mu.RUnlock()

	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()

	q := fmt.Sprintf(`SELECT caller_id, caller_display, key_label, banned, banned_until, ban_reason, manual_ban, updated_by_node, updated_at
		FROM %s WHERE updated_at > ? ORDER BY updated_at ASC LIMIT 500`, s.tableBans())
	rows, errQ := s.db.QueryContext(ctx, s.rebind(q), sinceMS)
	if errQ != nil {
		s.recordError(errQ)
		return
	}
	defer func() { _ = rows.Close() }()

	var changed []CallerBanRecord
	maxMS := sinceMS
	for rows.Next() {
		rec, errScan := scanBanRow(rows)
		if errScan != nil {
			s.recordError(errScan)
			return
		}
		if ts := rec.UpdatedAt.UnixMilli(); ts > maxMS {
			maxMS = ts
		}
		changed = append(changed, rec)
	}
	if errErr := rows.Err(); errErr != nil {
		s.recordError(errErr)
		return
	}

	s.mu.Lock()
	s.lastSyncAt = time.Now().UTC()
	s.lastBanMS = maxMS
	s.mu.Unlock()
	s.recordError(nil)

	if len(changed) > 0 {
		s.onRemoteBans(changed)
	}
}

func scanBanRow(rows *sql.Rows) (CallerBanRecord, error) {
	var rec CallerBanRecord
	var bannedInt, manualInt int
	var untilMS, updatedMS int64
	var reason sql.NullString
	if errScan := rows.Scan(
		&rec.CallerID, &rec.CallerDisplay, &rec.KeyLabel,
		&bannedInt, &untilMS, &reason, &manualInt, &rec.UpdatedByNode, &updatedMS,
	); errScan != nil {
		return CallerBanRecord{}, errScan
	}
	rec.Banned = bannedInt != 0
	rec.ManualBan = manualInt != 0
	rec.BanReason = reason.String
	if untilMS > 0 {
		rec.BannedUntil = time.UnixMilli(untilMS).UTC()
	}
	if updatedMS > 0 {
		rec.UpdatedAt = time.UnixMilli(updatedMS).UTC()
	}
	return rec, nil
}

func (s *persistentStore) flushStats() {
	if s == nil || s.db == nil || s.statsProvider == nil {
		return
	}
	snap := s.statsProvider()
	if snap.NodeID == "" {
		snap.NodeID = s.nodeID
	}
	if errSave := s.SaveNodeStats(snap); errSave != nil {
		s.recordError(errSave)
	}
}

func (s *persistentStore) SaveNodeStats(snap PersistedNodeStats) error {
	if s == nil || s.db == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()

	cBytes, _ := json.Marshal(snap.Counters)
	clBytes, _ := json.Marshal(snap.ByClient)
	prBytes, _ := json.Marshal(snap.ByProvider)
	updatedMS := time.Now().UTC().UnixMilli()

	var q string
	if s.driver == StorageDriverMySQL {
		q = fmt.Sprintf(`INSERT INTO %s (node_id, counters_json, by_client_json, by_provider_json, updated_at)
			VALUES (?,?,?,?,?)
			ON DUPLICATE KEY UPDATE
				counters_json = VALUES(counters_json),
				by_client_json = VALUES(by_client_json),
				by_provider_json = VALUES(by_provider_json),
				updated_at = VALUES(updated_at)`, s.tableStats())
	} else {
		q = fmt.Sprintf(`INSERT INTO %s (node_id, counters_json, by_client_json, by_provider_json, updated_at)
			VALUES (?,?,?,?,?)
			ON CONFLICT(node_id) DO UPDATE SET
				counters_json = excluded.counters_json,
				by_client_json = excluded.by_client_json,
				by_provider_json = excluded.by_provider_json,
				updated_at = excluded.updated_at`, s.tableStats())
	}
	_, errExec := s.db.ExecContext(ctx, s.rebind(q), snap.NodeID, string(cBytes), string(clBytes), string(prBytes), updatedMS)
	return errExec
}

// LoadNodeStats restores cumulative counters for this node after a restart.
func (s *persistentStore) LoadNodeStats() (*PersistedNodeStats, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()

	q := fmt.Sprintf(`SELECT counters_json, by_client_json, by_provider_json, updated_at FROM %s WHERE node_id = ?`, s.tableStats())
	var cJSON, clJSON, prJSON string
	var updatedMS int64
	errRow := s.db.QueryRowContext(ctx, s.rebind(q), s.nodeID).Scan(&cJSON, &clJSON, &prJSON, &updatedMS)
	if errRow == sql.ErrNoRows {
		return nil, nil
	}
	if errRow != nil {
		return nil, errRow
	}
	out := &PersistedNodeStats{
		NodeID:     s.nodeID,
		ByClient:   make(map[string]int64),
		ByProvider: make(map[string]int64),
		UpdatedAt:  time.UnixMilli(updatedMS).UTC(),
	}
	_ = json.Unmarshal([]byte(cJSON), &out.Counters)
	_ = json.Unmarshal([]byte(clJSON), &out.ByClient)
	_ = json.Unmarshal([]byte(prJSON), &out.ByProvider)
	return out, nil
}

// LoadAllNodeStats returns persisted counter snapshots for every CPA node in the cluster.
func (s *persistentStore) LoadAllNodeStats() ([]PersistedNodeStats, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()

	q := fmt.Sprintf(`SELECT node_id, counters_json, by_client_json, by_provider_json, updated_at FROM %s ORDER BY node_id ASC`, s.tableStats())
	rows, errQ := s.db.QueryContext(ctx, q)
	if errQ != nil {
		return nil, errQ
	}
	defer func() { _ = rows.Close() }()

	var out []PersistedNodeStats
	for rows.Next() {
		var nodeID, cJSON, clJSON, prJSON string
		var updatedMS int64
		if errScan := rows.Scan(&nodeID, &cJSON, &clJSON, &prJSON, &updatedMS); errScan != nil {
			return nil, errScan
		}
		item := PersistedNodeStats{
			NodeID:     nodeID,
			ByClient:   make(map[string]int64),
			ByProvider: make(map[string]int64),
			UpdatedAt:  time.UnixMilli(updatedMS).UTC(),
		}
		_ = json.Unmarshal([]byte(cJSON), &item.Counters)
		_ = json.Unmarshal([]byte(clJSON), &item.ByClient)
		_ = json.Unmarshal([]byte(prJSON), &item.ByProvider)
		out = append(out, item)
	}
	return out, rows.Err()
}

// PushSharedPolicy publishes the node's policy subset into the cluster shared table
// with a monotonically increasing revision so all sibling CPA nodes hot-reload it.
func (s *persistentStore) PushSharedPolicy(policy SharedPolicyPayload) (SharedPolicyRecord, error) {
	if s == nil || s.db == nil {
		return SharedPolicyRecord{}, fmt.Errorf("persistent store not active")
	}
	raw, errM := json.Marshal(policy)
	if errM != nil {
		return SharedPolicyRecord{}, fmt.Errorf("marshal shared policy: %w", errM)
	}
	now := time.Now().UTC()
	nowMS := now.UnixMilli()
	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()

	var q string
	if s.driver == StorageDriverMySQL {
		q = fmt.Sprintf(`INSERT INTO %s (policy_key, revision, policy_json, updated_by_node, updated_at)
			VALUES ('default', 1, ?, ?, ?)
			ON DUPLICATE KEY UPDATE
				revision = revision + 1,
				policy_json = VALUES(policy_json),
				updated_by_node = VALUES(updated_by_node),
				updated_at = VALUES(updated_at)`, s.tablePolicy())
	} else {
		q = fmt.Sprintf(`INSERT INTO %s (policy_key, revision, policy_json, updated_by_node, updated_at)
			VALUES ('default', 1, ?, ?, ?)
			ON CONFLICT(policy_key) DO UPDATE SET
				revision = %s.revision + 1,
				policy_json = excluded.policy_json,
				updated_by_node = excluded.updated_by_node,
				updated_at = excluded.updated_at`, s.tablePolicy(), s.tablePolicy())
	}
	if _, errExec := s.db.ExecContext(ctx, s.rebind(q), string(raw), s.nodeID, nowMS); errExec != nil {
		s.recordError(errExec)
		return SharedPolicyRecord{}, errExec
	}

	rec, errLoad := s.LoadSharedPolicy()
	if errLoad != nil || rec == nil {
		return SharedPolicyRecord{
			PolicyKey:     "default",
			Revision:      1,
			PolicyJSON:    string(raw),
			UpdatedByNode: s.nodeID,
			UpdatedAt:     now,
		}, errLoad
	}
	s.mu.Lock()
	s.lastPolicyRev = rec.Revision
	s.policyUpdatedBy = rec.UpdatedByNode
	s.policyUpdatedAt = rec.UpdatedAt
	s.lastSyncAt = time.Now().UTC()
	s.mu.Unlock()
	s.recordError(nil)
	return *rec, nil
}

// LoadSharedPolicy reads the current cluster shared policy row if one exists.
func (s *persistentStore) LoadSharedPolicy() (*SharedPolicyRecord, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()

	q := fmt.Sprintf(`SELECT policy_key, revision, policy_json, updated_by_node, updated_at FROM %s WHERE policy_key = 'default'`, s.tablePolicy())
	var rec SharedPolicyRecord
	var updatedMS int64
	errRow := s.db.QueryRowContext(ctx, q).Scan(&rec.PolicyKey, &rec.Revision, &rec.PolicyJSON, &rec.UpdatedByNode, &updatedMS)
	if errRow == sql.ErrNoRows {
		return nil, nil
	}
	if errRow != nil {
		return nil, errRow
	}
	rec.UpdatedAt = time.UnixMilli(updatedMS).UTC()
	return &rec, nil
}

func (s *persistentStore) syncRemotePolicy() {
	if s == nil || s.db == nil || s.onRemotePolicy == nil {
		return
	}
	rec, errLoad := s.LoadSharedPolicy()
	if errLoad != nil {
		s.recordError(errLoad)
		return
	}
	if rec == nil {
		return
	}
	s.mu.Lock()
	changed := rec.Revision > s.lastPolicyRev
	if changed {
		s.lastPolicyRev = rec.Revision
		s.policyUpdatedBy = rec.UpdatedByNode
		s.policyUpdatedAt = rec.UpdatedAt
	}
	s.lastSyncAt = time.Now().UTC()
	s.mu.Unlock()
	s.recordError(nil)

	if changed {
		s.onRemotePolicy(*rec)
	}
}

// QueryEvents queries persisted audit events with flexible filters and pagination.
func (s *persistentStore) QueryEvents(filter auditQueryFilter) (AuditQueryResult, error) {
	if s == nil || s.db == nil {
		return AuditQueryResult{}, fmt.Errorf("store not initialized")
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > storeMaxExportRecords {
		limit = storeMaxExportRecords
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	var conds []string
	var args []any

	if v := strings.ToLower(strings.TrimSpace(filter.Action)); v != "" {
		conds = append(conds, "LOWER(effective_action) = ?")
		args = append(args, v)
	}
	if v := strings.ToLower(strings.TrimSpace(filter.Client)); v != "" {
		conds = append(conds, "LOWER(detected_client) = ?")
		args = append(args, v)
	}
	if v := strings.ToLower(strings.TrimSpace(filter.Provider)); v != "" {
		conds = append(conds, "LOWER(target_provider) = ?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(filter.NodeID); v != "" {
		conds = append(conds, "node_id = ?")
		args = append(args, v)
	}
	if v := strings.ToLower(strings.TrimSpace(filter.KeyFingerprint)); v != "" {
		like := "%" + v + "%"
		conds = append(conds, "(LOWER(key_fingerprint) LIKE ? OR LOWER(key_label) LIKE ? OR LOWER(key_mask) LIKE ? OR LOWER(caller_id) LIKE ? OR LOWER(reason) LIKE ?)")
		args = append(args, like, like, like, like, like)
	}
	if filter.SinceMS > 0 {
		conds = append(conds, "created_at >= ?")
		args = append(args, filter.SinceMS)
	}
	if filter.UntilMS > 0 {
		conds = append(conds, "created_at <= ?")
		args = append(args, filter.UntilMS)
	}

	whereSQL := ""
	if len(conds) > 0 {
		whereSQL = " WHERE " + strings.Join(conds, " AND ")
	}

	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()

	var total int64
	countQ := fmt.Sprintf("SELECT COUNT(*) FROM %s%s", s.tableEvents(), whereSQL)
	if errCount := s.db.QueryRowContext(ctx, s.rebind(countQ), args...).Scan(&total); errCount != nil {
		s.recordError(errCount)
		return AuditQueryResult{}, errCount
	}

	listQ := fmt.Sprintf(`SELECT
		id, node_id, created_at, request_id, trace_id, phase, global_mode,
		key_mask, key_fingerprint, key_label, entry_protocol, requested_model, upstream_model,
		detected_client, claimed_client, subclient, confidence, matched_signals_json, conflict_signals_json,
		target_provider, target_auth_id, target_auth_type, matched_rule, rule_action, effective_action,
		reason, caller_id, client_ip, device_id, risk_score, risk_level, risk_tags_json
	FROM %s%s ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`, s.tableEvents(), whereSQL)

	listArgs := append(append([]any{}, args...), limit, offset)
	rows, errList := s.db.QueryContext(ctx, s.rebind(listQ), listArgs...)
	if errList != nil {
		s.recordError(errList)
		return AuditQueryResult{}, errList
	}
	defer func() { _ = rows.Close() }()

	events := make([]AuditEvent, 0, min(limit, 200))
	for rows.Next() {
		var ev AuditEvent
		var tsMS int64
		var detClient, claimClient string
		var sigJSON, confJSON, reason, riskTagsJSON sql.NullString
		if errScan := rows.Scan(
			&ev.ID, &ev.NodeID, &tsMS, &ev.RequestID, &ev.TraceID, &ev.Phase, &ev.GlobalMode,
			&ev.KeyMask, &ev.KeyFingerprint, &ev.KeyLabel, &ev.EntryProtocol, &ev.RequestedModel, &ev.UpstreamModel,
			&detClient, &claimClient, &ev.Subclient, &ev.Confidence, &sigJSON, &confJSON,
			&ev.TargetProvider, &ev.TargetAuthID, &ev.TargetAuthType, &ev.MatchedRule, &ev.RuleAction, &ev.EffectiveAction,
			&reason, &ev.CallerID, &ev.ClientIP, &ev.DeviceID, &ev.RiskScore, &ev.RiskLevel, &riskTagsJSON,
		); errScan != nil {
			return AuditQueryResult{}, errScan
		}
		ev.Timestamp = time.UnixMilli(tsMS).UTC()
		ev.DetectedClient = ClientType(detClient)
		ev.ClaimedClient = ClientType(claimClient)
		ev.Reason = reason.String
		ev.MatchedSignals = unmarshalStringSliceJSON(sigJSON.String)
		ev.ConflictSignals = unmarshalStringSliceJSON(confJSON.String)
		ev.RiskTags = unmarshalStringSliceJSON(riskTagsJSON.String)
		events = append(events, ev)
	}
	if errErr := rows.Err(); errErr != nil {
		return AuditQueryResult{}, errErr
	}

	nodes, _ := s.listDistinctNodes(ctx)
	s.recordError(nil)

	return AuditQueryResult{
		Events:        events,
		Count:         len(events),
		Total:         total,
		Offset:        offset,
		Limit:         limit,
		StorageDriver: s.driver,
		Nodes:         nodes,
	}, nil
}

func (s *persistentStore) listDistinctNodes(ctx context.Context) ([]string, error) {
	nodeSet := map[string]struct{}{s.nodeID: {}}
	for _, tbl := range []string{s.tableStats(), s.tableEvents()} {
		rows, errQ := s.db.QueryContext(ctx, fmt.Sprintf("SELECT DISTINCT node_id FROM %s WHERE node_id <> '' LIMIT 50", tbl))
		if errQ != nil {
			continue
		}
		for rows.Next() {
			var n string
			if rows.Scan(&n) == nil && strings.TrimSpace(n) != "" {
				nodeSet[strings.TrimSpace(n)] = struct{}{}
			}
		}
		_ = rows.Close()
	}
	nodes := make([]string, 0, len(nodeSet))
	for n := range nodeSet {
		nodes = append(nodes, n)
	}
	sort.Strings(nodes)
	return nodes, nil
}

// ClearEvents removes persisted audit events and node stats when the operator explicitly clears logs.
func (s *persistentStore) ClearEvents() error {
	if s == nil || s.db == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()
	if _, errDel := s.db.ExecContext(ctx, fmt.Sprintf("DELETE FROM %s", s.tableEvents())); errDel != nil {
		s.recordError(errDel)
		return errDel
	}
	_, _ = s.db.ExecContext(ctx, s.rebind(fmt.Sprintf("DELETE FROM %s WHERE node_id = ?", s.tableStats())), s.nodeID)
	s.recordError(nil)
	return nil
}

func (s *persistentStore) cleanupExpiredEvents() {
	if s == nil || s.db == nil || s.retentionDays <= 0 {
		return
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -s.retentionDays).UnixMilli()
	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()
	_, errDel := s.db.ExecContext(ctx, s.rebind(fmt.Sprintf("DELETE FROM %s WHERE created_at < ?", s.tableEvents())), cutoff)
	if errDel != nil {
		s.recordError(errDel)
	}
}

// StatusSnapshot gathers live persistence counts and health for the Storage console page.
func (s *persistentStore) StatusSnapshot(configuredDriver string) StorageStatusSnapshot {
	if s == nil {
		return StorageStatusSnapshot{
			ConfiguredDriver: configuredDriver,
			ActiveDriver:     StorageDriverMemory,
			Connected:        false,
			NodeID:           resolveNodeID(""),
		}
	}
	s.mu.RLock()
	snap := StorageStatusSnapshot{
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
		_ = s.db.QueryRowContext(ctx, s.rebind(fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE banned = 1 AND banned_until > ?", s.tableBans())), time.Now().UTC().UnixMilli()).Scan(&snap.ActiveBans)
		snap.ClusterNodes, _ = s.listDistinctNodes(ctx)
	}
	return snap
}

// testStorageConnection opens a short-lived connection to validate a draft StorageConfig.
func testStorageConnection(cfg StorageConfig) StorageTestResult {
	start := time.Now()
	if errVal := normalizeAndValidateStorageConfig(&cfg); errVal != nil {
		return StorageTestResult{OK: false, Driver: cfg.Driver, Error: errVal.Error()}
	}
	if cfg.Driver == StorageDriverMemory {
		return StorageTestResult{OK: true, Driver: StorageDriverMemory, Target: "in-memory", LatencyMS: 0}
	}

	db, target, errOpen := openSQLDatabase(cfg)
	if errOpen != nil {
		return StorageTestResult{
			OK:        false,
			Driver:    cfg.Driver,
			Target:    target,
			LatencyMS: time.Since(start).Milliseconds(),
			Error:     errOpen.Error(),
		}
	}
	defer func() { _ = db.Close() }()

	prefix := storageTablePrefix(cfg)
	tmp := &persistentStore{driver: cfg.Driver, tablePrefix: prefix, db: db}
	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()
	if errInit := tmp.initSchema(ctx); errInit != nil {
		return StorageTestResult{
			OK:        false,
			Driver:    cfg.Driver,
			Target:    target,
			LatencyMS: time.Since(start).Milliseconds(),
			Error:     "schema check failed: " + errInit.Error(),
		}
	}
	var existing int64
	_ = db.QueryRowContext(ctx, fmt.Sprintf("SELECT COUNT(*) FROM %s", tmp.tableEvents())).Scan(&existing)

	return StorageTestResult{
		OK:             true,
		Driver:         cfg.Driver,
		Target:         target,
		LatencyMS:      time.Since(start).Milliseconds(),
		ExistingEvents: existing,
	}
}

func marshalStringSliceJSON(items []string) string {
	if len(items) == 0 {
		return ""
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return ""
	}
	return string(raw)
}

func unmarshalStringSliceJSON(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}

func formatEventsCSV(events []AuditEvent) []byte {
	var buf bytes.Buffer
	// Write UTF-8 BOM so Excel opens Chinese characters cleanly.
	buf.Write([]byte{0xEF, 0xBB, 0xBF})
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{
		"ID", "时间(UTC)", "节点", "阶段", "动作", "密钥", "密钥备注",
		"调用方", "来源IP", "识别客户端", "可信度", "伪造声明",
		"目标渠道", "凭证类型", "命中规则", "风险分", "风险标签", "原因",
	})
	for _, ev := range events {
		_ = w.Write([]string{
			strconv.FormatInt(ev.ID, 10),
			ev.Timestamp.UTC().Format(time.RFC3339),
			ev.NodeID,
			ev.Phase,
			ev.EffectiveAction,
			ev.KeyMask,
			ev.KeyLabel,
			ev.CallerID,
			ev.ClientIP,
			string(ev.DetectedClient),
			ev.Confidence,
			string(ev.ClaimedClient),
			ev.TargetProvider,
			ev.TargetAuthType,
			ev.MatchedRule,
			strconv.Itoa(ev.RiskScore),
			strings.Join(ev.RiskTags, ","),
			ev.Reason,
		})
	}
	w.Flush()
	return buf.Bytes()
}

func formatEventsJSONL(events []AuditEvent) []byte {
	var buf bytes.Buffer
	for _, ev := range events {
		raw, err := json.Marshal(ev)
		if err != nil {
			continue
		}
		buf.Write(raw)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}
