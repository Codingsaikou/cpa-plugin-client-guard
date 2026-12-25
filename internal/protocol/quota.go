package protocol

import (
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	QuotaLevelNormal  = "normal"
	QuotaLevelWarn    = "warn"
	QuotaLevelProtect = "protect"
)

// OAuthQuotaGuardConfig configures passive 5h/7d official OAuth quota monitoring and protection.
// Warnings are strictly alert-only (dashboard highlight + Feishu alert, never throttling).
// Protection triggers automatic backup credential fallback on multi-account nodes, and obeys
// BlockSingleOnProtect explicitly when no healthy backup credential exists on the node.
type OAuthQuotaGuardConfig struct {
	Enabled              bool `json:"enabled"`
	Warn5hPercent        int  `json:"warn_5h_percent"`         // 0 = disabled, default 70
	Warn7dPercent        int  `json:"warn_7d_percent"`         // 0 = disabled, default 80
	Warn1hBurnPercent    int  `json:"warn_1h_burn_percent"`    // 0 = disabled, default 35 (+35% in 1h)
	Protect5hPercent     int  `json:"protect_5h_percent"`      // 0 = disabled, default 85
	Protect7dPercent     int  `json:"protect_7d_percent"`      // 0 = disabled, default 90
	BlockSingleOnProtect bool `json:"block_single_on_protect"` // false = alert-only on single-account nodes; true = return 429 until reset
}

// NewAPIChannelBinding maps one (CPA node, provider) pair to a New API channel ID.
type NewAPIChannelBinding struct {
	ChannelID   int64  `json:"channel_id"`
	ChannelName string `json:"channel_name,omitempty"`
	NodeID      string `json:"node_id"`
	Provider    string `json:"provider"` // claude | codex | gemini
	Enabled     bool   `json:"enabled"`
}

// NewAPIChannelSyncConfig controls automatic New API channel pause on quota protection
// and automatic resume after the official quota reset window passes.
type NewAPIChannelSyncConfig struct {
	Enabled  bool                   `json:"enabled"`
	Bindings []NewAPIChannelBinding `json:"bindings,omitempty"`
}

// NormalizeNewAPIChannelSync cleans and deduplicates channel bindings.
func NormalizeNewAPIChannelSync(cfg NewAPIChannelSyncConfig) NewAPIChannelSyncConfig {
	if len(cfg.Bindings) == 0 {
		cfg.Bindings = nil
		return cfg
	}
	seen := make(map[int64]struct{}, len(cfg.Bindings))
	clean := make([]NewAPIChannelBinding, 0, len(cfg.Bindings))
	for _, b := range cfg.Bindings {
		b.NodeID = strings.TrimSpace(b.NodeID)
		b.Provider = strings.ToLower(strings.TrimSpace(b.Provider))
		b.ChannelName = strings.TrimSpace(b.ChannelName)
		if b.ChannelID <= 0 || b.NodeID == "" || b.Provider == "" {
			continue
		}
		if _, dup := seen[b.ChannelID]; dup {
			continue
		}
		seen[b.ChannelID] = struct{}{}
		clean = append(clean, b)
	}
	cfg.Bindings = clean
	return cfg
}

// DefaultOAuthQuotaGuardConfig returns safe defaults: alert-only on single-account nodes,
// automatic backup credential switching on multi-account nodes.
func DefaultOAuthQuotaGuardConfig() OAuthQuotaGuardConfig {
	return OAuthQuotaGuardConfig{
		Enabled:              true,
		Warn5hPercent:        70,
		Warn7dPercent:        80,
		Warn1hBurnPercent:    35,
		Protect5hPercent:     85,
		Protect7dPercent:     90,
		BlockSingleOnProtect: false,
	}
}

// NormalizeOAuthQuotaGuard clamps percentage thresholds into [0, 100].
func NormalizeOAuthQuotaGuard(cfg OAuthQuotaGuardConfig) OAuthQuotaGuardConfig {
	cfg.Warn5hPercent = clampPercent(cfg.Warn5hPercent)
	cfg.Warn7dPercent = clampPercent(cfg.Warn7dPercent)
	cfg.Warn1hBurnPercent = clampPercent(cfg.Warn1hBurnPercent)
	cfg.Protect5hPercent = clampPercent(cfg.Protect5hPercent)
	cfg.Protect7dPercent = clampPercent(cfg.Protect7dPercent)
	return cfg
}

func clampPercent(v int) int {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

// QuotaObservation carries normalized 5h/7d official subscription quota percentages
// passively extracted from upstream HTTP response headers (zero extra upstream calls).
type QuotaObservation struct {
	Source    string     `json:"source,omitempty"` // claude | codex
	Has5h     bool       `json:"has_5h,omitempty"`
	Used5hPct float64    `json:"used_5h_pct,omitempty"` // 0..100
	Reset5hAt *time.Time `json:"reset_5h_at,omitempty"`
	Status5h  string     `json:"status_5h,omitempty"` // allowed | allowed_warning | rejected
	Has7d     bool       `json:"has_7d,omitempty"`
	Used7dPct float64    `json:"used_7d_pct,omitempty"` // 0..100
	Reset7dAt *time.Time `json:"reset_7d_at,omitempty"`
	Status7d  string     `json:"status_7d,omitempty"` // allowed | allowed_warning | rejected
}

// ParseQuotaHeaders passively parses official Anthropic (Claude) or OpenAI (Codex)
// quota response headers into a unified percentage-based QuotaObservation.
// Returns nil when no supported quota headers are present.
func ParseQuotaHeaders(headers http.Header, now time.Time) *QuotaObservation {
	if len(headers) == 0 {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	if obs := parseClaudeQuotaHeaders(headers); obs != nil {
		return obs
	}
	return parseCodexQuotaHeaders(headers, now)
}

func parseClaudeQuotaHeaders(headers http.Header) *QuotaObservation {
	raw5h := getHeaderFold(headers, "Anthropic-Ratelimit-Unified-5h-Utilization")
	raw7d := getHeaderFold(headers, "Anthropic-Ratelimit-Unified-7d-Utilization")
	status5h := strings.ToLower(strings.TrimSpace(getHeaderFold(headers, "Anthropic-Ratelimit-Unified-5h-Status")))
	status7d := strings.ToLower(strings.TrimSpace(getHeaderFold(headers, "Anthropic-Ratelimit-Unified-7d-Status")))
	reset5hRaw := getHeaderFold(headers, "Anthropic-Ratelimit-Unified-5h-Reset")
	reset7dRaw := getHeaderFold(headers, "Anthropic-Ratelimit-Unified-7d-Reset")

	obs := &QuotaObservation{
		Source:   "claude",
		Status5h: status5h,
		Status7d: status7d,
	}

	if u, ok := parseUtilizationRatioToPct(raw5h); ok {
		obs.Has5h = true
		obs.Used5hPct = u
	} else if status5h == "rejected" {
		obs.Has5h = true
		obs.Used5hPct = 100
	}
	if t, ok := parseQuotaTimestamp(reset5hRaw); ok {
		utc := t.UTC()
		obs.Reset5hAt = &utc
	}

	if u, ok := parseUtilizationRatioToPct(raw7d); ok {
		obs.Has7d = true
		obs.Used7dPct = u
	} else if status7d == "rejected" {
		obs.Has7d = true
		obs.Used7dPct = 100
	}
	if t, ok := parseQuotaTimestamp(reset7dRaw); ok {
		utc := t.UTC()
		obs.Reset7dAt = &utc
	}

	if !obs.Has5h && !obs.Has7d {
		return nil
	}
	return obs
}

func parseCodexQuotaHeaders(headers http.Header, now time.Time) *QuotaObservation {
	rawPri := getHeaderFold(headers, "X-Codex-Primary-Used-Percent")
	rawSec := getHeaderFold(headers, "X-Codex-Secondary-Used-Percent")
	priVal, hasPri := parsePercentNumber(rawPri)
	secVal, hasSec := parsePercentNumber(rawSec)
	if !hasPri && !hasSec {
		return nil
	}

	priReset := parseCodexWindowReset(
		getHeaderFold(headers, "X-Codex-Primary-Reset-At"),
		getHeaderFold(headers, "X-Codex-Primary-Reset-After-Seconds"),
		now,
	)
	secReset := parseCodexWindowReset(
		getHeaderFold(headers, "X-Codex-Secondary-Reset-At"),
		getHeaderFold(headers, "X-Codex-Secondary-Reset-After-Seconds"),
		now,
	)
	limitReached := strings.EqualFold(strings.TrimSpace(getHeaderFold(headers, "X-Codex-Limit-Reached")), "true") ||
		strings.EqualFold(strings.TrimSpace(getHeaderFold(headers, "X-Codex-Allowed")), "false")

	obs := &QuotaObservation{Source: "codex"}

	// When only the primary window exists and its duration is >= 24h (1440m), treat it as the 7d window.
	priWinMin, _ := strconv.Atoi(strings.TrimSpace(getHeaderFold(headers, "X-Codex-Primary-Window-Minutes")))
	if hasPri && !hasSec && priWinMin >= 1440 {
		obs.Has7d = true
		obs.Used7dPct = priVal
		obs.Reset7dAt = priReset
		obs.Status7d = codexWindowStatus(priVal, limitReached)
		return obs
	}

	if hasPri {
		obs.Has5h = true
		obs.Used5hPct = priVal
		obs.Reset5hAt = priReset
		obs.Status5h = codexWindowStatus(priVal, limitReached && (!hasSec || priVal >= secVal))
	}
	if hasSec {
		obs.Has7d = true
		obs.Used7dPct = secVal
		obs.Reset7dAt = secReset
		obs.Status7d = codexWindowStatus(secVal, limitReached && (!hasPri || secVal >= priVal))
	}
	return obs
}

func codexWindowStatus(pct float64, limitReached bool) string {
	if limitReached || pct >= 100 {
		return "rejected"
	}
	return "allowed"
}

func parseCodexWindowReset(resetAtRaw, resetAfterRaw string, now time.Time) *time.Time {
	if t, ok := parseQuotaTimestamp(resetAtRaw); ok {
		utc := t.UTC()
		return &utc
	}
	raw := strings.TrimSpace(resetAfterRaw)
	if raw == "" {
		return nil
	}
	sec, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(sec) || math.IsInf(sec, 0) || sec < 0 {
		return nil
	}
	t := now.Add(time.Duration(sec * float64(time.Second))).UTC()
	return &t
}

func parseUtilizationRatioToPct(raw string) (float64, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, false
	}
	pct := math.Round(v*1000) / 10
	if pct > 100 {
		pct = 100
	}
	return pct, true
}

func parsePercentNumber(raw string) (float64, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, false
	}
	pct := math.Round(v*10) / 10
	if pct > 100 {
		pct = 100
	}
	return pct, true
}

func parseQuotaTimestamp(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, false
	}
	if sec, err := strconv.ParseFloat(raw, 64); err == nil && !math.IsNaN(sec) && !math.IsInf(sec, 0) && sec > 0 {
		secInt := int64(sec)
		nsec := int64((sec - float64(secInt)) * 1e9)
		return time.Unix(secInt, nsec), true
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t, true
	}
	if t, err := http.ParseTime(raw); err == nil {
		return t, true
	}
	return time.Time{}, false
}

func getHeaderFold(h http.Header, target string) string {
	if val := h.Get(target); val != "" {
		return val
	}
	for k, vals := range h {
		if strings.EqualFold(k, target) && len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}
