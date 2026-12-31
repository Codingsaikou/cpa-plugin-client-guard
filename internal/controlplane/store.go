package controlplane

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/upstream"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/protocol"
	"github.com/MoeForge/moego/json"
	_ "github.com/lib/pq"
	_ "modernc.org/sqlite"
)

// Store manages the 5 v3 control-plane tables in PostgreSQL (production) or SQLite (dev/test).
type Store struct {
	driver        string
	db            *sql.DB
	nodesMu       sync.RWMutex
	cachedNodes   []string
	cachedNodesAt time.Time
}

// AuditEventFilter filters paginated queries against cg_audit_events.
type AuditEventFilter struct {
	NodeID   string
	Action   string
	Client   string
	Provider string
	Query    string
	SinceMs  int64
	Limit    int
	Offset   int
}

// AuditEventPage wraps paginated audit event results.
type AuditEventPage struct {
	Events []protocol.TelemetryEvent `json:"events"`
	Total  int64                     `json:"total"`
	Limit  int                       `json:"limit"`
	Offset int                       `json:"offset"`
	Nodes  []string                  `json:"nodes"`
}

// OpenStore connects to PostgreSQL when pgDSN is set, or falls back to SQLite.
func OpenStore(pgDSN, sqlitePath string) (*Store, error) {
	var driver, dsn string
	if strings.TrimSpace(pgDSN) != "" {
		driver = "postgres"
		dsn = strings.TrimSpace(pgDSN)
	} else {
		driver = "sqlite"
		if strings.TrimSpace(sqlitePath) == "" {
			sqlitePath = "./data/control-plane.db"
		}
		if dir := filepath.Dir(sqlitePath); dir != "" && dir != "." {
			if errMk := os.MkdirAll(dir, 0o755); errMk != nil {
				return nil, fmt.Errorf("create sqlite dir: %w", errMk)
			}
		}
		dsn = sqlitePath
	}

	db, errOpen := sql.Open(driver, dsn)
	if errOpen != nil {
		return nil, fmt.Errorf("open %s store: %w", driver, errOpen)
	}
	if driver == "sqlite" {
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
		_, _ = db.Exec("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;")
	} else {
		db.SetMaxOpenConns(12)
		db.SetMaxIdleConns(4)
		db.SetConnMaxLifetime(5 * time.Minute)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if errPing := db.PingContext(ctx); errPing != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping %s store: %w", driver, errPing)
	}

	st := &Store{driver: driver, db: db}
	if errInit := st.initSchema(ctx); errInit != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init %s schema: %w", driver, errInit)
	}
	return st, nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) Driver() string {
	if s == nil {
		return "none"
	}
	return s.driver
}

func (s *Store) rebind(q string) string {
	if s.driver != "postgres" {
		return q
	}
	var b strings.Builder
	b.Grow(len(q) + 16)
	idx := 1
	for i := 0; i < len(q); i++ {
		if q[i] == '?' {
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(idx))
			idx++
		} else {
			b.WriteByte(q[i])
		}
	}
	return b.String()
}

func (s *Store) initSchema(ctx context.Context) error {
	var stmts []string
	if s.driver == "postgres" {
		stmts = []string{
			`CREATE TABLE IF NOT EXISTS cg_policy_versions (
				revision BIGSERIAL PRIMARY KEY,
				policy_json TEXT NOT NULL,
				updated_by VARCHAR(128) NOT NULL DEFAULT '',
				updated_at BIGINT NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS cg_decisions (
				caller_id VARCHAR(128) PRIMARY KEY,
				user_id BIGINT NOT NULL DEFAULT 0,
				username VARCHAR(128) NOT NULL DEFAULT '',
				action VARCHAR(32) NOT NULL,
				source VARCHAR(32) NOT NULL DEFAULT 'manual',
				reason TEXT NOT NULL DEFAULT '',
				created_by VARCHAR(128) NOT NULL DEFAULT '',
				created_at BIGINT NOT NULL,
				expires_at BIGINT NOT NULL DEFAULT 0,
				newapi_banned BOOLEAN NOT NULL DEFAULT FALSE,
				active BOOLEAN NOT NULL DEFAULT TRUE
			)`,
			`CREATE INDEX IF NOT EXISTS idx_cg_decisions_active ON cg_decisions (active, expires_at)`,
			`CREATE TABLE IF NOT EXISTS cg_caller_profiles (
				caller_id VARCHAR(128) PRIMARY KEY,
				user_id BIGINT NOT NULL DEFAULT 0,
				username VARCHAR(128) NOT NULL DEFAULT '',
				profile_json TEXT NOT NULL,
				risk_score INT NOT NULL DEFAULT 0,
				risk_level VARCHAR(32) NOT NULL DEFAULT 'normal',
				updated_at BIGINT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_cg_profiles_risk ON cg_caller_profiles (risk_score DESC, updated_at DESC)`,
			`CREATE TABLE IF NOT EXISTS cg_upstream_incidents (
				id BIGSERIAL PRIMARY KEY,
				node_id VARCHAR(64) NOT NULL DEFAULT '',
				ts BIGINT NOT NULL,
				category VARCHAR(32) NOT NULL DEFAULT '',
				status_code INT NOT NULL DEFAULT 0,
				provider VARCHAR(64) NOT NULL DEFAULT '',
				auth_id VARCHAR(128) NOT NULL DEFAULT '',
				auth_type VARCHAR(32) NOT NULL DEFAULT '',
				caller_id VARCHAR(128) NOT NULL DEFAULT '',
				client_ip VARCHAR(64) NOT NULL DEFAULT '',
				detected_client VARCHAR(64) NOT NULL DEFAULT '',
				model VARCHAR(128) NOT NULL DEFAULT '',
				trace_id VARCHAR(64) NOT NULL DEFAULT '',
				error_summary TEXT NOT NULL DEFAULT '',
				auto_isolated BOOLEAN NOT NULL DEFAULT FALSE,
				raw_json TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_cg_inc_ts ON cg_upstream_incidents (ts DESC)`,
			`CREATE TABLE IF NOT EXISTS cg_v3_audit_events (
				id BIGSERIAL PRIMARY KEY,
				node_id VARCHAR(64) NOT NULL DEFAULT '',
				ts BIGINT NOT NULL,
				kind VARCHAR(32) NOT NULL DEFAULT '',
				phase VARCHAR(32) NOT NULL DEFAULT '',
				action VARCHAR(32) NOT NULL DEFAULT '',
				caller_id VARCHAR(128) NOT NULL DEFAULT '',
				client_ip VARCHAR(64) NOT NULL DEFAULT '',
				detected_client VARCHAR(64) NOT NULL DEFAULT '',
				provider VARCHAR(64) NOT NULL DEFAULT '',
				rule VARCHAR(128) NOT NULL DEFAULT '',
				raw_json TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_cg_v3_ev_ts ON cg_v3_audit_events (ts DESC)`,
			`CREATE INDEX IF NOT EXISTS idx_cg_v3_ev_ts_id ON cg_v3_audit_events (ts DESC, id DESC)`,
			`CREATE INDEX IF NOT EXISTS idx_cg_v3_ev_node_ts ON cg_v3_audit_events (node_id, ts DESC, id DESC)`,
			`CREATE INDEX IF NOT EXISTS idx_cg_v3_ev_action ON cg_v3_audit_events (action, ts DESC)`,
			`CREATE INDEX IF NOT EXISTS idx_cg_v3_ev_caller ON cg_v3_audit_events (caller_id, ts DESC)`,
			`CREATE TABLE IF NOT EXISTS cg_channel_pauses (
				channel_id BIGINT PRIMARY KEY,
				channel_name VARCHAR(128) NOT NULL DEFAULT '',
				node_id VARCHAR(64) NOT NULL DEFAULT '',
				provider VARCHAR(64) NOT NULL DEFAULT '',
				auth_id VARCHAR(128) NOT NULL DEFAULT '',
				reason TEXT NOT NULL DEFAULT '',
				paused_at BIGINT NOT NULL,
				resume_at BIGINT NOT NULL,
				active BOOLEAN NOT NULL DEFAULT TRUE
			)`,
			`CREATE TABLE IF NOT EXISTS cg_auth_daily_usage (
				day_cst VARCHAR(10) NOT NULL,
				node_id VARCHAR(64) NOT NULL,
				auth_id VARCHAR(128) NOT NULL,
				provider VARCHAR(64) NOT NULL DEFAULT '',
				cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0,
				input_tokens BIGINT NOT NULL DEFAULT 0,
				output_tokens BIGINT NOT NULL DEFAULT 0,
				cache_read_tokens BIGINT NOT NULL DEFAULT 0,
				cache_create_tokens BIGINT NOT NULL DEFAULT 0,
				req_count BIGINT NOT NULL DEFAULT 0,
				first_seen_ms BIGINT NOT NULL DEFAULT 0,
				updated_at BIGINT NOT NULL DEFAULT 0,
				PRIMARY KEY (day_cst, node_id, auth_id)
			)`,
			`CREATE INDEX IF NOT EXISTS idx_cg_auth_daily_day ON cg_auth_daily_usage (day_cst DESC)`,
		}
	} else {
		stmts = []string{
			`CREATE TABLE IF NOT EXISTS cg_policy_versions (
				revision INTEGER PRIMARY KEY AUTOINCREMENT,
				policy_json TEXT NOT NULL,
				updated_by TEXT NOT NULL DEFAULT '',
				updated_at INTEGER NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS cg_decisions (
				caller_id TEXT PRIMARY KEY,
				user_id INTEGER NOT NULL DEFAULT 0,
				username TEXT NOT NULL DEFAULT '',
				action TEXT NOT NULL,
				source TEXT NOT NULL DEFAULT 'manual',
				reason TEXT NOT NULL DEFAULT '',
				created_by TEXT NOT NULL DEFAULT '',
				created_at INTEGER NOT NULL,
				expires_at INTEGER NOT NULL DEFAULT 0,
				newapi_banned INTEGER NOT NULL DEFAULT 0,
				active INTEGER NOT NULL DEFAULT 1
			)`,
			`CREATE TABLE IF NOT EXISTS cg_caller_profiles (
				caller_id TEXT PRIMARY KEY,
				user_id INTEGER NOT NULL DEFAULT 0,
				username TEXT NOT NULL DEFAULT '',
				profile_json TEXT NOT NULL,
				risk_score INTEGER NOT NULL DEFAULT 0,
				risk_level TEXT NOT NULL DEFAULT 'normal',
				updated_at INTEGER NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS cg_upstream_incidents (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				node_id TEXT NOT NULL DEFAULT '',
				ts INTEGER NOT NULL,
				category TEXT NOT NULL DEFAULT '',
				status_code INTEGER NOT NULL DEFAULT 0,
				provider TEXT NOT NULL DEFAULT '',
				auth_id TEXT NOT NULL DEFAULT '',
				auth_type TEXT NOT NULL DEFAULT '',
				caller_id TEXT NOT NULL DEFAULT '',
				client_ip TEXT NOT NULL DEFAULT '',
				detected_client TEXT NOT NULL DEFAULT '',
				model TEXT NOT NULL DEFAULT '',
				trace_id TEXT NOT NULL DEFAULT '',
				error_summary TEXT NOT NULL DEFAULT '',
				auto_isolated INTEGER NOT NULL DEFAULT 0,
				raw_json TEXT NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS cg_v3_audit_events (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				node_id TEXT NOT NULL DEFAULT '',
				ts INTEGER NOT NULL,
				kind TEXT NOT NULL DEFAULT '',
				phase TEXT NOT NULL DEFAULT '',
				action TEXT NOT NULL DEFAULT '',
				caller_id TEXT NOT NULL DEFAULT '',
				client_ip TEXT NOT NULL DEFAULT '',
				detected_client TEXT NOT NULL DEFAULT '',
				provider TEXT NOT NULL DEFAULT '',
				rule TEXT NOT NULL DEFAULT '',
				raw_json TEXT NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS cg_channel_pauses (
				channel_id INTEGER PRIMARY KEY,
				channel_name TEXT NOT NULL DEFAULT '',
				node_id TEXT NOT NULL DEFAULT '',
				provider TEXT NOT NULL DEFAULT '',
				auth_id TEXT NOT NULL DEFAULT '',
				reason TEXT NOT NULL DEFAULT '',
				paused_at INTEGER NOT NULL,
				resume_at INTEGER NOT NULL,
				active INTEGER NOT NULL DEFAULT 1
			)`,
			`CREATE TABLE IF NOT EXISTS cg_auth_daily_usage (
				day_cst TEXT NOT NULL,
				node_id TEXT NOT NULL,
				auth_id TEXT NOT NULL,
				provider TEXT NOT NULL DEFAULT '',
				cost_usd REAL NOT NULL DEFAULT 0,
				input_tokens INTEGER NOT NULL DEFAULT 0,
				output_tokens INTEGER NOT NULL DEFAULT 0,
				cache_read_tokens INTEGER NOT NULL DEFAULT 0,
				cache_create_tokens INTEGER NOT NULL DEFAULT 0,
				req_count INTEGER NOT NULL DEFAULT 0,
				first_seen_ms INTEGER NOT NULL DEFAULT 0,
				updated_at INTEGER NOT NULL DEFAULT 0,
				PRIMARY KEY (day_cst, node_id, auth_id)
			)`,
			`CREATE INDEX IF NOT EXISTS idx_cg_auth_daily_day ON cg_auth_daily_usage (day_cst DESC)`,
		}
	}
	for _, stmt := range stmts {
		if _, errExec := s.db.ExecContext(ctx, stmt); errExec != nil {
			return fmt.Errorf("exec ddl: %w", errExec)
		}
	}
	if s.driver == "postgres" {
		// Best-effort pg_trgm GIN index for fast substring search on cg_v3_audit_events.
		// Non-fatal if the database role lacks CREATE EXTENSION privileges.
		_, _ = s.db.ExecContext(ctx, `CREATE EXTENSION IF NOT EXISTS pg_trgm`)
		_, _ = s.db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_cg_v3_ev_raw_trgm ON cg_v3_audit_events USING gin (LOWER(raw_json) gin_trgm_ops)`)
	}
	return nil
}

// LoadLatestPolicy loads the highest revision PolicyConfig, or returns found=false if empty.
func (s *Store) LoadLatestPolicy(ctx context.Context) (rev int64, cfg protocol.PolicyConfig, updatedBy string, updatedAt time.Time, found bool, err error) {
	var raw string
	var tsMs int64
	errQuery := s.db.QueryRowContext(ctx,
		`SELECT revision, policy_json, updated_by, updated_at FROM cg_policy_versions ORDER BY revision DESC LIMIT 1`,
	).Scan(&rev, &raw, &updatedBy, &tsMs)
	if errQuery == sql.ErrNoRows {
		return 0, protocol.DefaultPolicyConfig(), "", time.Time{}, false, nil
	}
	if errQuery != nil {
		return 0, protocol.DefaultPolicyConfig(), "", time.Time{}, false, errQuery
	}
	cfg = protocol.DefaultPolicyConfig()
	if errDec := json.Unmarshal([]byte(raw), &cfg); errDec != nil {
		return 0, protocol.DefaultPolicyConfig(), "", time.Time{}, false, errDec
	}
	return rev, cfg, updatedBy, time.UnixMilli(tsMs), true, nil
}

// SavePolicy inserts a new policy version and returns the new monotonic revision.
func (s *Store) SavePolicy(ctx context.Context, cfg protocol.PolicyConfig, updatedBy string) (int64, error) {
	raw, errEnc := json.Marshal(cfg)
	if errEnc != nil {
		return 0, errEnc
	}
	nowMs := time.Now().UnixMilli()
	if s.driver == "postgres" {
		var rev int64
		errIns := s.db.QueryRowContext(ctx,
			s.rebind(`INSERT INTO cg_policy_versions (policy_json, updated_by, updated_at) VALUES (?, ?, ?) RETURNING revision`),
			string(raw), updatedBy, nowMs,
		).Scan(&rev)
		return rev, errIns
	}
	res, errExec := s.db.ExecContext(ctx,
		`INSERT INTO cg_policy_versions (policy_json, updated_by, updated_at) VALUES (?, ?, ?)`,
		string(raw), updatedBy, nowMs,
	)
	if errExec != nil {
		return 0, errExec
	}
	return res.LastInsertId()
}

// UpsertDecision persists an active or deactivated enforcement decision.
func (s *Store) UpsertDecision(ctx context.Context, d protocol.DecisionEntry) error {
	var expMs int64
	if d.ExpiresAt != nil && !d.ExpiresAt.IsZero() {
		expMs = d.ExpiresAt.UnixMilli()
	}
	createdMs := d.CreatedAt.UnixMilli()
	if createdMs == 0 {
		createdMs = time.Now().UnixMilli()
	}
	q := s.rebind(`INSERT INTO cg_decisions (caller_id, user_id, username, action, source, reason, created_by, created_at, expires_at, newapi_banned, active)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (caller_id) DO UPDATE SET
			user_id = EXCLUDED.user_id,
			username = EXCLUDED.username,
			action = EXCLUDED.action,
			source = EXCLUDED.source,
			reason = EXCLUDED.reason,
			created_by = EXCLUDED.created_by,
			created_at = EXCLUDED.created_at,
			expires_at = EXCLUDED.expires_at,
			newapi_banned = EXCLUDED.newapi_banned,
			active = EXCLUDED.active`)
	_, err := s.db.ExecContext(ctx, q,
		d.CallerID, d.UserID, d.Username, d.Action, d.Source, d.Reason,
		d.CreatedBy, createdMs, expMs, d.NewAPIBanned, d.Active,
	)
	return err
}

// ListDecisions loads all active (or all recent if includeInactive) decisions.
func (s *Store) ListDecisions(ctx context.Context, includeInactive bool) ([]protocol.DecisionEntry, error) {
	q := `SELECT caller_id, user_id, username, action, source, reason, created_by, created_at, expires_at, newapi_banned, active FROM cg_decisions`
	if !includeInactive {
		if s.driver == "postgres" {
			q += ` WHERE active = TRUE`
		} else {
			q += ` WHERE active = 1`
		}
	}
	q += ` ORDER BY created_at DESC LIMIT 500`

	rows, errQuery := s.db.QueryContext(ctx, q)
	if errQuery != nil {
		return nil, errQuery
	}
	defer func() { _ = rows.Close() }()

	out := make([]protocol.DecisionEntry, 0, 32)
	for rows.Next() {
		var d protocol.DecisionEntry
		var createdMs, expMs int64
		if errScan := rows.Scan(
			&d.CallerID, &d.UserID, &d.Username, &d.Action, &d.Source, &d.Reason,
			&d.CreatedBy, &createdMs, &expMs, &d.NewAPIBanned, &d.Active,
		); errScan != nil {
			continue
		}
		d.CreatedAt = time.UnixMilli(createdMs)
		if expMs > 0 {
			t := time.UnixMilli(expMs)
			d.ExpiresAt = &t
		}
		out = append(out, d)
	}
	return out, nil
}

// SaveAuditEvents batch-inserts high-value audit events.
func (s *Store) SaveAuditEvents(ctx context.Context, events []protocol.TelemetryEvent) error {
	if len(events) == 0 {
		return nil
	}
	tx, errTx := s.db.BeginTx(ctx, nil)
	if errTx != nil {
		return errTx
	}
	stmt, errPrep := tx.PrepareContext(ctx, s.rebind(
		`INSERT INTO cg_v3_audit_events (node_id, ts, kind, phase, action, caller_id, client_ip, detected_client, provider, rule, raw_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
	))
	if errPrep != nil {
		_ = tx.Rollback()
		return errPrep
	}
	defer func() { _ = stmt.Close() }()

	for _, ev := range events {
		raw, errEnc := json.Marshal(ev)
		if errEnc != nil {
			continue
		}
		ts := ev.Timestamp.UnixMilli()
		if ts == 0 {
			ts = time.Now().UnixMilli()
		}
		if _, errExec := stmt.ExecContext(ctx,
			ev.NodeID, ts, ev.Kind, ev.Phase, ev.EffectiveAction,
			ev.CallerID, ev.ClientIP, string(ev.DetectedClient), ev.TargetProvider, ev.MatchedRule, string(raw),
		); errExec != nil {
			_ = tx.Rollback()
			return errExec
		}
	}
	if errCommit := tx.Commit(); errCommit != nil {
		return errCommit
	}
	s.invalidateDistinctNodesIfNew(events)
	return nil
}

func (s *Store) invalidateDistinctNodesIfNew(events []protocol.TelemetryEvent) {
	if s == nil || len(events) == 0 {
		return
	}
	s.nodesMu.RLock()
	if s.cachedNodesAt.IsZero() {
		s.nodesMu.RUnlock()
		return
	}
	known := make(map[string]struct{}, len(s.cachedNodes))
	for _, n := range s.cachedNodes {
		known[n] = struct{}{}
	}
	s.nodesMu.RUnlock()

	for _, ev := range events {
		if nid := strings.TrimSpace(ev.NodeID); nid != "" {
			if _, ok := known[nid]; !ok {
				s.nodesMu.Lock()
				s.cachedNodesAt = time.Time{}
				s.nodesMu.Unlock()
				return
			}
		}
	}
}

func (s *Store) listDistinctEventNodes(ctx context.Context) []string {
	const cacheTTL = 60 * time.Second
	now := time.Now()
	s.nodesMu.RLock()
	if !s.cachedNodesAt.IsZero() && now.Sub(s.cachedNodesAt) < cacheTTL {
		out := append([]string(nil), s.cachedNodes...)
		s.nodesMu.RUnlock()
		return out
	}
	s.nodesMu.RUnlock()

	nodes := make([]string, 0, 16)
	nRows, errNodes := s.db.QueryContext(ctx, `SELECT DISTINCT node_id FROM cg_v3_audit_events WHERE node_id != '' ORDER BY node_id`)
	if errNodes == nil {
		defer func() { _ = nRows.Close() }()
		for nRows.Next() {
			var nid string
			if nRows.Scan(&nid) == nil && nid != "" {
				nodes = append(nodes, nid)
			}
		}
		s.nodesMu.Lock()
		s.cachedNodes = append([]string(nil), nodes...)
		s.cachedNodesAt = now
		s.nodesMu.Unlock()
	}
	return nodes
}

// QueryAuditEvents returns filtered, paginated audit events from cg_v3_audit_events.
func (s *Store) QueryAuditEvents(ctx context.Context, f AuditEventFilter) (AuditEventPage, error) {
	if f.Limit <= 0 || f.Limit > 5000 {
		f.Limit = 50
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	var conds []string
	var args []any
	if f.NodeID != "" {
		conds = append(conds, "node_id = ?")
		args = append(args, f.NodeID)
	}
	if f.Action != "" {
		conds = append(conds, "action = ?")
		args = append(args, f.Action)
	}
	if f.Client != "" {
		conds = append(conds, "detected_client = ?")
		args = append(args, f.Client)
	}
	if f.Provider != "" {
		conds = append(conds, "provider = ?")
		args = append(args, f.Provider)
	}
	if f.SinceMs > 0 {
		conds = append(conds, "ts >= ?")
		args = append(args, f.SinceMs)
	}
	if f.Query != "" {
		like := "%" + strings.ToLower(f.Query) + "%"
		// raw_json contains all serialized fields (caller_id, caller_display, client_ip, rule, reason, auth_id, model),
		// allowing PostgreSQL to satisfy substring queries with a single GIN trigram index on LOWER(raw_json).
		conds = append(conds, "LOWER(raw_json) LIKE ?")
		args = append(args, like)
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}

	var total int64
	if errCnt := s.db.QueryRowContext(ctx, s.rebind("SELECT COUNT(*) FROM cg_v3_audit_events"+where), args...).Scan(&total); errCnt != nil {
		return AuditEventPage{}, errCnt
	}

	qArgs := append(append([]any{}, args...), f.Limit, f.Offset)
	rows, errQuery := s.db.QueryContext(ctx, s.rebind("SELECT raw_json FROM cg_v3_audit_events"+where+" ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?"), qArgs...)
	if errQuery != nil {
		return AuditEventPage{}, errQuery
	}
	defer func() { _ = rows.Close() }()

	events := make([]protocol.TelemetryEvent, 0, min(f.Limit, 128))
	for rows.Next() {
		var raw string
		if errScan := rows.Scan(&raw); errScan != nil {
			continue
		}
		var ev protocol.TelemetryEvent
		if json.Unmarshal([]byte(raw), &ev) == nil {
			events = append(events, ev)
		}
	}

	nodes := s.listDistinctEventNodes(ctx)
	return AuditEventPage{Events: events, Total: total, Limit: f.Limit, Offset: f.Offset, Nodes: nodes}, nil
}

// SaveIncident persists one upstream OAuth incident.
func (s *Store) SaveIncident(ctx context.Context, inc upstream.Incident) error {
	raw, errEnc := json.Marshal(inc)
	if errEnc != nil {
		return errEnc
	}
	ts := inc.Timestamp.UnixMilli()
	if ts == 0 {
		ts = time.Now().UnixMilli()
	}
	model := inc.UpstreamModel
	if model == "" {
		model = inc.RequestedModel
	}
	q := s.rebind(`INSERT INTO cg_upstream_incidents
		(node_id, ts, category, status_code, provider, auth_id, auth_type, caller_id, client_ip, detected_client, model, trace_id, error_summary, auto_isolated, raw_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	_, err := s.db.ExecContext(ctx, q,
		inc.NodeID, ts, inc.Category, inc.StatusCode, inc.TargetProvider, inc.TargetAuthID,
		inc.TargetAuthType, inc.CallerID, inc.ClientIP, string(inc.DetectedClient), model,
		inc.TraceID, inc.ErrorSummary, inc.AutoIsolated, string(raw),
	)
	return err
}

// ListIncidents returns recent upstream OAuth incidents.
func (s *Store) ListIncidents(ctx context.Context, category string, limit int) ([]upstream.Incident, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var q string
	var args []any
	if category != "" {
		q = s.rebind(`SELECT raw_json FROM cg_upstream_incidents WHERE category = ? ORDER BY ts DESC, id DESC LIMIT ?`)
		args = []any{category, limit}
	} else {
		q = s.rebind(`SELECT raw_json FROM cg_upstream_incidents ORDER BY ts DESC, id DESC LIMIT ?`)
		args = []any{limit}
	}
	rows, errQuery := s.db.QueryContext(ctx, q, args...)
	if errQuery != nil {
		return nil, errQuery
	}
	defer func() { _ = rows.Close() }()

	out := make([]upstream.Incident, 0, min(limit, 100))
	for rows.Next() {
		var raw string
		if rows.Scan(&raw) != nil {
			continue
		}
		var inc upstream.Incident
		if json.Unmarshal([]byte(raw), &inc) == nil && !isLocalPluginTermination(inc.ErrorSummary) {
			out = append(out, inc)
		}
	}
	return out, nil
}

// DeleteIncidentsForAuth removes cached upstream incidents for a retired/replaced OAuth credential.
func (s *Store) DeleteIncidentsForAuth(ctx context.Context, nodeID, authID string) error {
	q := s.rebind(`DELETE FROM cg_upstream_incidents WHERE node_id = ? AND auth_id = ?`)
	_, err := s.db.ExecContext(ctx, q, strings.TrimSpace(nodeID), strings.TrimSpace(authID))
	return err
}

// PersistedCallerState stores lightweight caller telemetry history in cg_caller_profiles
// so control-plane restarts preserve active hours, request counts, and 24h content-safety hits.
type PersistedCallerState struct {
	CallerID            string           `json:"caller_id"`
	CallerDisplay       string           `json:"caller_display,omitempty"`
	UserID              int64            `json:"user_id,omitempty"`
	Username            string           `json:"username,omitempty"`
	UserGroup           string           `json:"user_group,omitempty"`
	TokenNames          []string         `json:"token_names,omitempty"`
	ActiveNodes         []string         `json:"active_nodes,omitempty"`
	LastClient          string           `json:"last_client,omitempty"`
	LastIP              string           `json:"last_ip,omitempty"`
	LastSeenMs          int64            `json:"last_seen_ms"`
	TotalRequests       int64            `json:"total_requests"`
	BlockedCount        int64            `json:"blocked_count"`
	ActiveHours         []int64          `json:"active_hours,omitempty"`
	DeviceIDs24h        map[string]int64 `json:"device_ids_24h,omitempty"`
	ContentFilterHitsMs []int64          `json:"content_filter_hits_ms,omitempty"`
	ContentFilterBanMs  []int64          `json:"content_filter_ban_ms,omitempty"`
	RiskScore           int              `json:"risk_score,omitempty"`
	RiskLevel           string           `json:"risk_level,omitempty"`
	RiskTags            []string         `json:"risk_tags,omitempty"`
}

// SaveCallerProfileState upserts a caller's restart-durable state into cg_caller_profiles.
func (s *Store) SaveCallerProfileState(ctx context.Context, st PersistedCallerState) error {
	if s == nil || s.db == nil || strings.TrimSpace(st.CallerID) == "" {
		return nil
	}
	raw, errEnc := json.Marshal(st)
	if errEnc != nil {
		return errEnc
	}
	updatedAt := st.LastSeenMs
	if updatedAt <= 0 {
		updatedAt = time.Now().UnixMilli()
	}
	q := s.rebind(`INSERT INTO cg_caller_profiles (caller_id, user_id, username, profile_json, risk_score, risk_level, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (caller_id) DO UPDATE SET
			user_id = EXCLUDED.user_id,
			username = EXCLUDED.username,
			profile_json = EXCLUDED.profile_json,
			risk_score = EXCLUDED.risk_score,
			risk_level = EXCLUDED.risk_level,
			updated_at = EXCLUDED.updated_at`)
	_, err := s.db.ExecContext(ctx, q,
		st.CallerID, st.UserID, st.Username, string(raw), st.RiskScore, st.RiskLevel, updatedAt,
	)
	return err
}

// ListCallerProfileStates loads recent caller states from cg_caller_profiles on startup.
func (s *Store) ListCallerProfileStates(ctx context.Context, sinceMs int64, limit int) ([]PersistedCallerState, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	if limit <= 0 || limit > 5000 {
		limit = 2000
	}
	q := s.rebind(`SELECT profile_json FROM cg_caller_profiles WHERE updated_at >= ? ORDER BY updated_at DESC LIMIT ?`)
	rows, errQuery := s.db.QueryContext(ctx, q, sinceMs, limit)
	if errQuery != nil {
		return nil, errQuery
	}
	defer func() { _ = rows.Close() }()

	out := make([]PersistedCallerState, 0, 64)
	for rows.Next() {
		var raw string
		if rows.Scan(&raw) != nil {
			continue
		}
		var st PersistedCallerState
		if json.Unmarshal([]byte(raw), &st) == nil && st.CallerID != "" {
			out = append(out, st)
		}
	}
	return out, nil
}

// DeleteCallerProfileState deletes a caller's persisted profile row (used by admin reset).
func (s *Store) DeleteCallerProfileState(ctx context.Context, callerID string) error {
	if s == nil || s.db == nil || strings.TrimSpace(callerID) == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx, s.rebind(`DELETE FROM cg_caller_profiles WHERE caller_id = ?`), strings.TrimSpace(callerID))
	return err
}

// SaveCallerProfileSnapshot upserts a caller profile snapshot for restart durability.
func (s *Store) SaveCallerProfileSnapshot(ctx context.Context, snap CallerProfileView) error {
	raw, errEnc := json.Marshal(snap)
	if errEnc != nil {
		return errEnc
	}
	q := s.rebind(`INSERT INTO cg_caller_profiles (caller_id, user_id, username, profile_json, risk_score, risk_level, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (caller_id) DO UPDATE SET
			user_id = EXCLUDED.user_id,
			username = EXCLUDED.username,
			profile_json = EXCLUDED.profile_json,
			risk_score = EXCLUDED.risk_score,
			risk_level = EXCLUDED.risk_level,
			updated_at = EXCLUDED.updated_at`)
	_, err := s.db.ExecContext(ctx, q,
		snap.CallerID, snap.UserID, snap.Username, string(raw), snap.RiskScore, snap.RiskLevel, snap.LastSeen.UnixMilli(),
	)
	return err
}

// ChannelPauseEntry tracks an automated New API channel pause initiated by Client Guard
// on quota protection so the channel is reliably resumed after the official reset timestamp
// even across control-plane restarts.
type ChannelPauseEntry struct {
	ChannelID   int64     `json:"channel_id"`
	ChannelName string    `json:"channel_name,omitempty"`
	NodeID      string    `json:"node_id"`
	Provider    string    `json:"provider"`
	AuthID      string    `json:"auth_id,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	PausedAt    time.Time `json:"paused_at"`
	ResumeAt    time.Time `json:"resume_at"`
	Active      bool      `json:"active"`
}

// UpsertChannelPause persists an active or completed automated channel pause record.
func (s *Store) UpsertChannelPause(ctx context.Context, p ChannelPauseEntry) error {
	if s == nil || s.db == nil || p.ChannelID <= 0 {
		return nil
	}
	pausedMs := p.PausedAt.UnixMilli()
	if pausedMs <= 0 {
		pausedMs = time.Now().UnixMilli()
	}
	resumeMs := p.ResumeAt.UnixMilli()
	q := s.rebind(`INSERT INTO cg_channel_pauses (channel_id, channel_name, node_id, provider, auth_id, reason, paused_at, resume_at, active)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (channel_id) DO UPDATE SET
			channel_name = EXCLUDED.channel_name,
			node_id = EXCLUDED.node_id,
			provider = EXCLUDED.provider,
			auth_id = EXCLUDED.auth_id,
			reason = EXCLUDED.reason,
			paused_at = EXCLUDED.paused_at,
			resume_at = EXCLUDED.resume_at,
			active = EXCLUDED.active`)
	_, err := s.db.ExecContext(ctx, q,
		p.ChannelID, p.ChannelName, p.NodeID, p.Provider, p.AuthID, p.Reason, pausedMs, resumeMs, p.Active,
	)
	return err
}

// ListChannelPauses loads active (or all) automated channel pause records.
func (s *Store) ListChannelPauses(ctx context.Context, activeOnly bool) ([]ChannelPauseEntry, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	q := `SELECT channel_id, channel_name, node_id, provider, auth_id, reason, paused_at, resume_at, active FROM cg_channel_pauses`
	if activeOnly {
		if s.driver == "postgres" {
			q += ` WHERE active = TRUE`
		} else {
			q += ` WHERE active = 1`
		}
	}
	q += ` ORDER BY resume_at ASC`
	rows, errQuery := s.db.QueryContext(ctx, q)
	if errQuery != nil {
		return nil, errQuery
	}
	defer func() { _ = rows.Close() }()

	out := make([]ChannelPauseEntry, 0, 16)
	for rows.Next() {
		var p ChannelPauseEntry
		var pausedMs, resumeMs int64
		if errScan := rows.Scan(
			&p.ChannelID, &p.ChannelName, &p.NodeID, &p.Provider, &p.AuthID, &p.Reason,
			&pausedMs, &resumeMs, &p.Active,
		); errScan != nil {
			continue
		}
		p.PausedAt = time.UnixMilli(pausedMs).UTC()
		if resumeMs > 0 {
			p.ResumeAt = time.UnixMilli(resumeMs).UTC()
		}
		out = append(out, p)
	}
	return out, nil
}

// AuthDailyUsageRow persists one CST natural day's accumulated official API-equivalent spend
// and token counters per (node_id, auth_id) so control-plane restarts preserve daily caps and ramp-up history.
type AuthDailyUsageRow struct {
	DayCST            string  `json:"day_cst"`
	NodeID            string  `json:"node_id"`
	AuthID            string  `json:"auth_id"`
	Provider          string  `json:"provider"`
	CostUSD           float64 `json:"cost_usd"`
	InputTokens       int64   `json:"input_tokens"`
	OutputTokens      int64   `json:"output_tokens"`
	CacheReadTokens   int64   `json:"cache_read_tokens"`
	CacheCreateTokens int64   `json:"cache_create_tokens"`
	ReqCount          int64   `json:"req_count"`
	FirstSeenMs       int64   `json:"first_seen_ms"`
	UpdatedAtMs       int64   `json:"updated_at"`
}

// UpsertAuthDailyUsage persists one daily spend rollup row into cg_auth_daily_usage.
func (s *Store) UpsertAuthDailyUsage(ctx context.Context, r AuthDailyUsageRow) error {
	if s == nil || s.db == nil || strings.TrimSpace(r.DayCST) == "" || strings.TrimSpace(r.NodeID) == "" || strings.TrimSpace(r.AuthID) == "" {
		return nil
	}
	updatedAt := r.UpdatedAtMs
	if updatedAt <= 0 {
		updatedAt = time.Now().UnixMilli()
	}
	q := s.rebind(`INSERT INTO cg_auth_daily_usage
		(day_cst, node_id, auth_id, provider, cost_usd, input_tokens, output_tokens, cache_read_tokens, cache_create_tokens, req_count, first_seen_ms, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (day_cst, node_id, auth_id) DO UPDATE SET
			provider = EXCLUDED.provider,
			cost_usd = EXCLUDED.cost_usd,
			input_tokens = EXCLUDED.input_tokens,
			output_tokens = EXCLUDED.output_tokens,
			cache_read_tokens = EXCLUDED.cache_read_tokens,
			cache_create_tokens = EXCLUDED.cache_create_tokens,
			req_count = EXCLUDED.req_count,
			first_seen_ms = CASE
				WHEN cg_auth_daily_usage.first_seen_ms > 0 AND EXCLUDED.first_seen_ms > 0 THEN
					CASE WHEN cg_auth_daily_usage.first_seen_ms < EXCLUDED.first_seen_ms THEN cg_auth_daily_usage.first_seen_ms ELSE EXCLUDED.first_seen_ms END
				WHEN cg_auth_daily_usage.first_seen_ms > 0 THEN cg_auth_daily_usage.first_seen_ms
				ELSE EXCLUDED.first_seen_ms
			END,
			updated_at = EXCLUDED.updated_at`)
	_, err := s.db.ExecContext(ctx, q,
		r.DayCST, r.NodeID, r.AuthID, r.Provider, r.CostUSD,
		r.InputTokens, r.OutputTokens, r.CacheReadTokens, r.CacheCreateTokens,
		r.ReqCount, r.FirstSeenMs, updatedAt,
	)
	return err
}

// ListAuthDailyUsageSince loads persisted daily spend rollups from sinceDayCST (YYYY-MM-DD) onward.
func (s *Store) ListAuthDailyUsageSince(ctx context.Context, sinceDayCST string) ([]AuthDailyUsageRow, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	q := s.rebind(`SELECT day_cst, node_id, auth_id, provider, cost_usd, input_tokens, output_tokens, cache_read_tokens, cache_create_tokens, req_count, first_seen_ms, updated_at
		FROM cg_auth_daily_usage WHERE day_cst >= ? ORDER BY day_cst ASC`)
	rows, errQuery := s.db.QueryContext(ctx, q, strings.TrimSpace(sinceDayCST))
	if errQuery != nil {
		return nil, errQuery
	}
	defer func() { _ = rows.Close() }()

	out := make([]AuthDailyUsageRow, 0, 64)
	for rows.Next() {
		var r AuthDailyUsageRow
		if errScan := rows.Scan(
			&r.DayCST, &r.NodeID, &r.AuthID, &r.Provider, &r.CostUSD,
			&r.InputTokens, &r.OutputTokens, &r.CacheReadTokens, &r.CacheCreateTokens,
			&r.ReqCount, &r.FirstSeenMs, &r.UpdatedAtMs,
		); errScan != nil {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

// DeleteAuthDailyUsage removes daily spend rows for a retired OAuth credential.
func (s *Store) DeleteAuthDailyUsage(ctx context.Context, nodeID, authID string) error {
	if s == nil || s.db == nil || strings.TrimSpace(nodeID) == "" || strings.TrimSpace(authID) == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx, s.rebind(`DELETE FROM cg_auth_daily_usage WHERE node_id = ? AND auth_id = ?`),
		strings.TrimSpace(nodeID), strings.TrimSpace(authID))
	return err
}

// PruneOldData deletes expired audit events, incidents, and aged daily usage rollups.
func (s *Store) PruneOldData(ctx context.Context, retentionDays int) error {
	if retentionDays <= 0 {
		return nil
	}
	cutoff := time.Now().AddDate(0, 0, -retentionDays).UnixMilli()
	if _, err := s.db.ExecContext(ctx, s.rebind(`DELETE FROM cg_v3_audit_events WHERE ts < ?`), cutoff); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, s.rebind(`DELETE FROM cg_upstream_incidents WHERE ts < ?`), cutoff); err != nil {
		return err
	}
	dailyRetention := retentionDays
	if dailyRetention < 30 {
		dailyRetention = 30
	}
	cutoffDay := protocol.DayKeyCST(time.Now().AddDate(0, 0, -dailyRetention))
	if _, err := s.db.ExecContext(ctx, s.rebind(`DELETE FROM cg_auth_daily_usage WHERE day_cst < ?`), cutoffDay); err != nil {
		return err
	}
	return nil
}

// ExportAuditEvents renders filtered audit events as CSV or JSONL.
func ExportAuditEvents(events []protocol.TelemetryEvent, format string) ([]byte, string) {
	if strings.EqualFold(format, "jsonl") {
		var buf bytes.Buffer
		for _, ev := range events {
			if raw, err := json.Marshal(ev); err == nil {
				buf.Write(raw)
				buf.WriteByte('\n')
			}
		}
		return buf.Bytes(), "application/x-ndjson; charset=utf-8"
	}

	var buf bytes.Buffer
	buf.WriteString("\xef\xbb\xbf") // UTF-8 BOM for Excel compatibility
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"timestamp", "node_id", "phase", "action", "caller_id", "client_ip", "detected_client", "provider", "auth_type", "model", "rule", "reason"})
	for _, ev := range events {
		_ = w.Write([]string{
			ev.Timestamp.Format(time.RFC3339),
			ev.NodeID,
			ev.Phase,
			ev.EffectiveAction,
			ev.CallerID,
			ev.ClientIP,
			string(ev.DetectedClient),
			ev.TargetProvider,
			ev.TargetAuthType,
			ev.RequestedModel,
			ev.MatchedRule,
			ev.Reason,
		})
	}
	w.Flush()
	return buf.Bytes(), "text/csv; charset=utf-8"
}
