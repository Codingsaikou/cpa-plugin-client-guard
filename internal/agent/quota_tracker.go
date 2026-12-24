package agent

import (
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/protocol"
)

const (
	quotaTrackerMaxEntries  = 4096
	quotaResetGraceDuration = 5 * time.Second
	quota5hStaleTTL         = 5 * time.Hour
	quota7dStaleTTL         = 24 * time.Hour
	defaultRetryAfter5hSec  = 300
	defaultRetryAfter7dSec  = 600
	minQuotaRetryAfterSec   = 30
	maxQuotaRetryAfter5hSec = 18000
	maxQuotaRetryAfter7dSec = 86400
)

// QuotaProtectDecision describes whether an OAuth credential has crossed the local protection line.
type QuotaProtectDecision struct {
	Protected         bool
	Window            string // "5h" | "7d"
	UsedPct           float64
	Threshold         int
	ResetAt           *time.Time
	RetryAfterSeconds int
	Reason            string
}

type trackedAuthQuota struct {
	source      string
	has5h       bool
	used5hPct   float64
	reset5hAt   *time.Time
	status5h    string
	updated5hAt time.Time

	has7d       bool
	used7dPct   float64
	reset7dAt   *time.Time
	status7d    string
	updated7dAt time.Time

	lastSeen time.Time
}

// OAuthQuotaTracker caches the latest passively observed official 5h/7d quota headers per OAuth credential
// so the hot path can evaluate protection thresholds in O(1) with zero extra upstream requests.
type OAuthQuotaTracker struct {
	mu     sync.RWMutex
	byAuth map[string]*trackedAuthQuota
}

func NewOAuthQuotaTracker() *OAuthQuotaTracker {
	return &OAuthQuotaTracker{
		byAuth: make(map[string]*trackedAuthQuota),
	}
}

// Record merges a new passive QuotaObservation for authID.
func (t *OAuthQuotaTracker) Record(authID string, obs protocol.QuotaObservation, now time.Time) {
	if t == nil {
		return
	}
	id := strings.TrimSpace(authID)
	if id == "" || (!obs.Has5h && !obs.Has7d) {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if len(t.byAuth) >= quotaTrackerMaxEntries {
		cutoff := now.Add(-quota7dStaleTTL)
		for k, v := range t.byAuth {
			if v.lastSeen.Before(cutoff) {
				delete(t.byAuth, k)
			}
		}
		if len(t.byAuth) >= quotaTrackerMaxEntries {
			t.byAuth = make(map[string]*trackedAuthQuota, 256)
		}
	}

	st, ok := t.byAuth[id]
	if !ok {
		st = &trackedAuthQuota{}
		t.byAuth[id] = st
	}
	if obs.Source != "" {
		st.source = obs.Source
	}
	if obs.Has5h {
		st.has5h = true
		st.used5hPct = obs.Used5hPct
		st.status5h = obs.Status5h
		if obs.Reset5hAt != nil {
			cp := obs.Reset5hAt.UTC()
			st.reset5hAt = &cp
		}
		st.updated5hAt = now
	}
	if obs.Has7d {
		st.has7d = true
		st.used7dPct = obs.Used7dPct
		st.status7d = obs.Status7d
		if obs.Reset7dAt != nil {
			cp := obs.Reset7dAt.UTC()
			st.reset7dAt = &cp
		}
		st.updated7dAt = now
	}
	st.lastSeen = now
}

// CheckProtection reports whether authID currently exceeds configured 5h or 7d protection thresholds.
// Automatically recovers once the official window reset timestamp has passed.
func (t *OAuthQuotaTracker) CheckProtection(authID string, cfg protocol.OAuthQuotaGuardConfig, now time.Time) QuotaProtectDecision {
	if t == nil || !cfg.Enabled {
		return QuotaProtectDecision{}
	}
	id := strings.TrimSpace(authID)
	if id == "" || (cfg.Protect5hPercent <= 0 && cfg.Protect7dPercent <= 0) {
		return QuotaProtectDecision{}
	}
	if now.IsZero() {
		now = time.Now()
	}

	t.mu.RLock()
	st, ok := t.byAuth[id]
	if !ok || st == nil {
		t.mu.RUnlock()
		return QuotaProtectDecision{}
	}
	snap := *st
	if st.reset5hAt != nil {
		cp := *st.reset5hAt
		snap.reset5hAt = &cp
	}
	if st.reset7dAt != nil {
		cp := *st.reset7dAt
		snap.reset7dAt = &cp
	}
	t.mu.RUnlock()

	// 1. Check 5h quota window first.
	if cfg.Protect5hPercent > 0 && snap.has5h && isQuotaWindowActive(snap.updated5hAt, snap.reset5hAt, quota5hStaleTTL, now) {
		if snap.used5hPct >= float64(cfg.Protect5hPercent) {
			retrySec := computeRetryAfter(snap.reset5hAt, now, defaultRetryAfter5hSec, maxQuotaRetryAfter5hSec)
			return QuotaProtectDecision{
				Protected:         true,
				Window:            "5h",
				UsedPct:           snap.used5hPct,
				Threshold:         cfg.Protect5hPercent,
				ResetAt:           snap.reset5hAt,
				RetryAfterSeconds: retrySec,
				Reason:            fmt.Sprintf("OAuth account %s 5h quota %.1f%% reached protection line (%d%%)", id, snap.used5hPct, cfg.Protect5hPercent),
			}
		}
	}

	// 2. Check 7d quota window.
	if cfg.Protect7dPercent > 0 && snap.has7d && isQuotaWindowActive(snap.updated7dAt, snap.reset7dAt, quota7dStaleTTL, now) {
		if snap.used7dPct >= float64(cfg.Protect7dPercent) {
			retrySec := computeRetryAfter(snap.reset7dAt, now, defaultRetryAfter7dSec, maxQuotaRetryAfter7dSec)
			return QuotaProtectDecision{
				Protected:         true,
				Window:            "7d",
				UsedPct:           snap.used7dPct,
				Threshold:         cfg.Protect7dPercent,
				ResetAt:           snap.reset7dAt,
				RetryAfterSeconds: retrySec,
				Reason:            fmt.Sprintf("OAuth account %s 7d quota %.1f%% reached protection line (%d%%)", id, snap.used7dPct, cfg.Protect7dPercent),
			}
		}
	}

	return QuotaProtectDecision{}
}

// IsProtected reports whether authID is currently above the protection line.
func (t *OAuthQuotaTracker) IsProtected(authID string, cfg protocol.OAuthQuotaGuardConfig, now time.Time) bool {
	return t.CheckProtection(authID, cfg, now).Protected
}

func isQuotaWindowActive(updatedAt time.Time, resetAt *time.Time, staleTTL time.Duration, now time.Time) bool {
	if updatedAt.IsZero() {
		return false
	}
	if resetAt != nil && !resetAt.IsZero() {
		// Automatically recover once the official reset time passes (with small clock-skew grace).
		return now.Before(resetAt.Add(quotaResetGraceDuration))
	}
	return now.Sub(updatedAt) <= staleTTL
}

func computeRetryAfter(resetAt *time.Time, now time.Time, fallbackSec, maxSec int) int {
	if resetAt == nil || resetAt.IsZero() {
		return fallbackSec
	}
	sec := int(math.Ceil(resetAt.Sub(now).Seconds()))
	if sec < minQuotaRetryAfterSec {
		return minQuotaRetryAfterSec
	}
	if sec > maxSec {
		return maxSec
	}
	return sec
}
