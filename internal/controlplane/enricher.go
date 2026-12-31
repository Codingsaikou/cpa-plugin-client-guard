package controlplane

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	_ "github.com/lib/pq"
)

// UserMeta holds non-sensitive user and token attribution loaded read-only from NewAPI's app database.
type UserMeta struct {
	TokenFP     string `json:"token_fp"`
	TokenID     int64  `json:"token_id"`
	TokenName   string `json:"token_name,omitempty"`
	TokenGroup  string `json:"token_group,omitempty"`
	UserID      int64  `json:"user_id"`
	Username    string `json:"username,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
	UserGroup   string `json:"user_group,omitempty"`
	UserStatus  int    `json:"user_status,omitempty"`
}

// AppUserEnricher periodically refreshes a hashed token_fp -> UserMeta map from NewAPI's
// PostgreSQL database (read-only). Raw API keys are hashed immediately and never retained.
type AppUserEnricher struct {
	dsn string
	db  *sql.DB

	mu          sync.RWMutex
	byTokenFP   map[string]UserMeta
	fpsByUserID map[int64][]string
	byUserID    map[int64]UserMeta
	version     uint64
	lastSyncAt  time.Time
	lastError   string
}

// TokenFingerprint computes the exact same tk_<sha256_16> identifier as Nginx guard-caller.js.
func TokenFingerprint(rawKey string) string {
	s := strings.TrimSpace(rawKey)
	s = strings.TrimPrefix(s, "sk-")
	if s == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s))
	return "tk_" + hex.EncodeToString(sum[:8])
}

// NewAppUserEnricher opens a read-only pool to NewAPI's app database if appPGDSN is provided.
func NewAppUserEnricher(appPGDSN string) *AppUserEnricher {
	e := &AppUserEnricher{
		dsn:         strings.TrimSpace(appPGDSN),
		byTokenFP:   make(map[string]UserMeta),
		fpsByUserID: make(map[int64][]string),
		byUserID:    make(map[int64]UserMeta),
	}
	if e.dsn == "" {
		return e
	}
	db, errOpen := sql.Open("postgres", e.dsn)
	if errOpen != nil {
		e.lastError = errOpen.Error()
		return e
	}
	db.SetMaxOpenConns(3)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(5 * time.Minute)
	e.db = db
	return e
}

func (e *AppUserEnricher) Enabled() bool {
	return e != nil && e.db != nil
}

func (e *AppUserEnricher) Close() error {
	if e == nil || e.db == nil {
		return nil
	}
	return e.db.Close()
}

// Refresh reloads token->user attribution from app.tokens joined with app.users.
func (e *AppUserEnricher) Refresh(ctx context.Context) error {
	if e == nil || e.db == nil {
		return nil
	}
	qCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	rows, errQuery := e.db.QueryContext(qCtx, `
		SELECT t.id, t.user_id, t.key, COALESCE(t.name, ''), COALESCE(t."group", ''),
		       COALESCE(u.username, ''), COALESCE(u.display_name, ''), COALESCE(u."group", ''), COALESCE(u.status, 1)
		FROM tokens t
		LEFT JOIN users u ON u.id = t.user_id
		WHERE t.key IS NOT NULL AND t.key != ''
	`)
	if errQuery != nil {
		e.mu.Lock()
		e.lastError = errQuery.Error()
		e.mu.Unlock()
		return errQuery
	}
	defer func() { _ = rows.Close() }()

	nextByFP := make(map[string]UserMeta)
	nextFPsByUser := make(map[int64][]string)
	nextByUser := make(map[int64]UserMeta)

	for rows.Next() {
		var (
			tokenID, userID int64
			rawKey          string
			tName, tGroup   string
			uName, uDisp    string
			uGroup          string
			uStatus         int
		)
		if errScan := rows.Scan(&tokenID, &userID, &rawKey, &tName, &tGroup, &uName, &uDisp, &uGroup, &uStatus); errScan != nil {
			continue
		}
		fp := TokenFingerprint(rawKey)
		if fp == "" {
			continue
		}
		meta := UserMeta{
			TokenFP:     fp,
			TokenID:     tokenID,
			TokenName:   tName,
			TokenGroup:  tGroup,
			UserID:      userID,
			Username:    uName,
			DisplayName: uDisp,
			UserGroup:   uGroup,
			UserStatus:  uStatus,
		}
		nextByFP[fp] = meta
		if userID > 0 {
			nextFPsByUser[userID] = append(nextFPsByUser[userID], fp)
			if _, exists := nextByUser[userID]; !exists {
				nextByUser[userID] = meta
			}
		}
	}

	e.mu.Lock()
	if tokenUserMappingsChanged(e.byTokenFP, nextByFP) {
		e.version++
	}
	e.byTokenFP = nextByFP
	e.fpsByUserID = nextFPsByUser
	e.byUserID = nextByUser
	e.lastSyncAt = time.Now()
	e.lastError = ""
	e.mu.Unlock()
	return nil
}

// MappingVersion returns a monotonic counter incremented whenever token->user mappings change.
func (e *AppUserEnricher) MappingVersion() uint64 {
	if e == nil {
		return 0
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.version
}

func tokenUserMappingsChanged(prev, next map[string]UserMeta) bool {
	if len(prev) != len(next) {
		return true
	}
	for fp, m := range next {
		old, ok := prev[fp]
		if !ok || old.UserID != m.UserID {
			return true
		}
	}
	return false
}

// SeedForTest injects synthetic user mappings in unit tests without requiring PostgreSQL.
func (e *AppUserEnricher) SeedForTest(metas []UserMeta) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, m := range metas {
		if m.TokenFP != "" {
			e.byTokenFP[m.TokenFP] = m
		}
		if m.UserID > 0 {
			e.byUserID[m.UserID] = m
			if m.TokenFP != "" {
				e.fpsByUserID[m.UserID] = append(e.fpsByUserID[m.UserID], m.TokenFP)
			}
		}
	}
	e.version++
	e.lastSyncAt = time.Now()
}

// ResolveCaller maps a raw callerID (e.g. "hdr:tk_abc..." or "tk_abc...") to its UserMeta and canonical key.
// When a NewAPI user_id is found, the canonical key becomes "user:<id>" so multiple tokens owned by
// the same person are scored together as one identity.
func (e *AppUserEnricher) ResolveCaller(rawCallerID string) (canonicalID string, meta UserMeta, enriched bool) {
	raw := strings.TrimSpace(rawCallerID)
	if raw == "" {
		return "anonymous", UserMeta{}, false
	}
	fp := strings.TrimPrefix(raw, "hdr:")
	e.mu.RLock()
	defer e.mu.RUnlock()
	if m, ok := e.byTokenFP[fp]; ok && m.UserID > 0 {
		return fmt.Sprintf("user:%d", m.UserID), m, true
	}
	if strings.HasPrefix(raw, "user:") {
		var uid int64
		if _, err := fmt.Sscanf(raw, "user:%d", &uid); err == nil && uid > 0 {
			if m, ok := e.byUserID[uid]; ok {
				return raw, m, true
			}
		}
	}
	return raw, UserMeta{}, false
}

// ExpandDecisionKeys returns every wire caller_id key (both raw tk_<fp> and hdr:tk_<fp>) that
// thin CPA agents may observe for a canonical caller_id (e.g. "user:42").
func (e *AppUserEnricher) ExpandDecisionKeys(canonicalCallerID string) []string {
	keys := []string{canonicalCallerID}
	trimmed := strings.TrimPrefix(canonicalCallerID, "hdr:")
	if trimmed != canonicalCallerID {
		keys = append(keys, trimmed)
	} else if strings.HasPrefix(canonicalCallerID, "tk_") {
		keys = append(keys, "hdr:"+canonicalCallerID)
	}

	if !strings.HasPrefix(canonicalCallerID, "user:") {
		return keys
	}
	var uid int64
	if _, err := fmt.Sscanf(canonicalCallerID, "user:%d", &uid); err != nil || uid <= 0 {
		return keys
	}
	e.mu.RLock()
	fps := append([]string(nil), e.fpsByUserID[uid]...)
	e.mu.RUnlock()
	for _, fp := range fps {
		keys = append(keys, fp, "hdr:"+fp)
	}
	return keys
}

// ExportMultiKeyAliases returns wire caller_id -> canonical user:<id> mappings for users
// who own 2 or more API tokens, so thin CPA agents merge per-caller rate limits per person.
func (e *AppUserEnricher) ExportMultiKeyAliases() map[string]string {
	if e == nil {
		return nil
	}
	e.mu.RLock()
	defer e.mu.RUnlock()

	var out map[string]string
	for uid, fps := range e.fpsByUserID {
		if uid <= 0 || len(fps) < 2 {
			continue
		}
		canonical := fmt.Sprintf("user:%d", uid)
		if out == nil {
			out = make(map[string]string, len(fps)*2)
		}
		for _, fp := range fps {
			if fp == "" {
				continue
			}
			out[fp] = canonical
			out["hdr:"+fp] = canonical
		}
	}
	return out
}

// Status returns diagnostics for the System Integration settings page.
func (e *AppUserEnricher) Status() (enabled bool, mappedTokens int, mappedUsers int, lastSync time.Time, lastErr string) {
	if e == nil {
		return false, 0, 0, time.Time{}, ""
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.db != nil || len(e.byTokenFP) > 0, len(e.byTokenFP), len(e.byUserID), e.lastSyncAt, e.lastError
}
