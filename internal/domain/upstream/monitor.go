package upstream

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
)

const (
	CategoryPoison        = "poison"
	CategoryContentFilter = "content_filter"
	CategoryClient400     = "client_400"
	CategoryRateLimit     = "rate_limit"
	CategoryServer5xx     = "server_5xx"
	CategoryOther         = "other"

	maxIncidents           = 200
	maxErrorSummaryRunes   = 1200
	maxTrackedErrorCallers = 4096
)

// CompletionInput carries request completion context for upstream failure classification.
type CompletionInput struct {
	RequestID      string
	TraceID        string
	StatusCode     int
	Outcome        string
	Error          string
	TargetProvider string
	TargetAuthID   string
	TargetAuthType string
	UpstreamModel  string
	RequestedModel string
	CallerID       string
	KeyMask        string
	KeyLabel       string
	ClientIP       string
	DetectedClient config.ClientType
	TriggerQuery   string
}

// Incident captures one upstream failure attributed to its downstream caller and selected credential.
type Incident struct {
	ID             int64             `json:"id"`
	NodeID         string            `json:"node_id"`
	Timestamp      time.Time         `json:"timestamp"`
	RequestID      string            `json:"request_id,omitempty"`
	TraceID        string            `json:"trace_id,omitempty"`
	Category       string            `json:"category"`
	StatusCode     int               `json:"status_code"`
	Outcome        string            `json:"outcome,omitempty"`
	TargetProvider string            `json:"target_provider,omitempty"`
	TargetAuthID   string            `json:"target_auth_id,omitempty"`
	TargetAuthType string            `json:"target_auth_type,omitempty"`
	UpstreamModel  string            `json:"upstream_model,omitempty"`
	RequestedModel string            `json:"requested_model,omitempty"`
	CallerID       string            `json:"caller_id,omitempty"`
	KeyMask        string            `json:"key_mask,omitempty"`
	KeyLabel       string            `json:"key_label,omitempty"`
	ClientIP       string            `json:"client_ip,omitempty"`
	DetectedClient config.ClientType `json:"detected_client,omitempty"`
	ErrorSummary   string            `json:"error_summary"`
	TriggerQuery   string            `json:"trigger_query,omitempty"`
	AutoIsolated   bool              `json:"auto_isolated,omitempty"`
}

// MetricsSnapshot summarizes upstream failure counters for status APIs and Prometheus /metrics.
type MetricsSnapshot struct {
	TotalErrors        int64
	TotalPoisons       int64
	IncidentCount      int
	ByCategory         map[string]int64
	ByProviderCategory map[string]int64 // key format: "provider\x00category"
}

// Monitor tracks upstream OAuth failures, poison patterns, and sliding-window auto-isolation triggers.
type Monitor struct {
	mu                 sync.RWMutex
	nowFunc            func() time.Time
	nextID             int64
	incidents          []Incident
	totalErrors        int64
	totalPoisons       int64
	byCategory         map[string]int64
	byProviderCategory map[string]int64
	callerErrors       map[string][]time.Time
}

func NewMonitor(nowFunc func() time.Time) *Monitor {
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &Monitor{
		nowFunc:            nowFunc,
		incidents:          make([]Incident, 0, maxIncidents),
		byCategory:         make(map[string]int64),
		byProviderCategory: make(map[string]int64),
		callerErrors:       make(map[string][]time.Time),
	}
}

func (m *Monitor) now() time.Time {
	if m != nil && m.nowFunc != nil {
		return m.nowFunc()
	}
	return time.Now()
}

func ClassifyFailure(cfg *config.CompiledConfig, statusCode int, authType, errMsg string) string {
	errLower := strings.ToLower(strings.TrimSpace(errMsg))
	if cfg != nil && errLower != "" {
		for _, kw := range cfg.Raw.UpstreamMonitor.PoisonKeywords {
			if kw != "" && strings.Contains(errLower, strings.ToLower(kw)) {
				return CategoryPoison
			}
		}
	}
	if strings.EqualFold(strings.TrimSpace(authType), "oauth") && (statusCode == 401 || statusCode == 403) {
		return CategoryPoison
	}
	if cfg != nil && errLower != "" {
		for _, kw := range cfg.Raw.UpstreamMonitor.ContentFilterAutoBanKeywords {
			if kw = strings.TrimSpace(kw); kw != "" && strings.Contains(errLower, strings.ToLower(kw)) {
				return CategoryContentFilter
			}
		}
	}
	if errLower != "" && isContentFilterError(errLower) {
		return CategoryContentFilter
	}
	if errLower != "" && IsModelCooldownEcho(errLower) {
		return CategoryRateLimit
	}
	if errLower != "" && IsModelUnsupportedError(errLower) {
		return CategoryClient400
	}
	if statusCode == 429 {
		return CategoryRateLimit
	}
	if statusCode >= 400 && statusCode < 500 {
		return CategoryClient400
	}
	if statusCode >= 500 {
		return CategoryServer5xx
	}
	return CategoryOther
}

// IsModelUnsupportedError reports whether errMsg indicates a client-requested model that is unsupported
// or missing on the target account/provider (including when wrapped in CPA's 503 auth_unavailable).
func IsModelUnsupportedError(errMsg string) bool {
	s := strings.ToLower(strings.TrimSpace(errMsg))
	if s == "" {
		return false
	}
	for _, kw := range []string{
		"model_not_found",
		"model is not supported",
		"is not supported when using codex",
		"does not exist or you do not have access",
		"unsupported model",
		"unknown model",
	} {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
}

// IsModelCooldownEcho reports whether errMsg is a local CPA model_cooldown rejection emitted after
// the underlying credential already entered 429 cooldown.
func IsModelCooldownEcho(errMsg string) bool {
	s := strings.ToLower(strings.TrimSpace(errMsg))
	return s != "" && strings.Contains(s, "model_cooldown")
}

// IsContentFilterError reports whether errMsg matches built-in upstream content-safety refusal patterns.
func IsContentFilterError(errMsg string) bool {
	errLower := strings.ToLower(strings.TrimSpace(errMsg))
	if errLower == "" {
		return false
	}
	return isContentFilterError(errLower)
}

func isContentFilterError(errLower string) bool {
	for _, kw := range []string{
		"claude refusal",
		"cyber safeguards",
		"safeguards flagged",
		"reasoning_extraction",
		"violate anthropic",
		"terms of service restrictions",
		"cyber verification program",
		"blocked by content filtering",
		"content filtering policy",
		"output blocked by content",
		"content_policy_violation",
		"violates our usage policy",
		"usage policy",
		"safety filter",
		"blocked by safety",
		"harmful content",
	} {
		if strings.Contains(errLower, kw) {
			return true
		}
	}
	return false
}

func truncateErrorSummary(raw string, statusCode int, outcome string) string {
	s := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(raw, "\r", " "), "\n", " "))
	if s == "" {
		if statusCode > 0 {
			s = fmt.Sprintf("upstream returned HTTP %d", statusCode)
		} else if strings.TrimSpace(outcome) != "" {
			s = "upstream outcome: " + strings.TrimSpace(outcome)
		} else {
			s = "upstream request error"
		}
	}
	runes := []rune(s)
	if len(runes) > maxErrorSummaryRunes {
		return string(runes[:maxErrorSummaryRunes]) + "..."
	}
	return s
}

// Record stores an upstream failure incident and reports whether the caller crossed the auto-isolation threshold.
func (m *Monitor) Record(cfg *config.CompiledConfig, nodeID string, in CompletionInput) (Incident, bool) {
	now := m.now().UTC()
	category := ClassifyFailure(cfg, in.StatusCode, in.TargetAuthType, in.Error)
	provider := strings.TrimSpace(in.TargetProvider)
	if provider == "" {
		provider = "unknown"
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	triggerQuery := ""
	if category == CategoryContentFilter {
		triggerQuery = truncateTriggerQuery(in.TriggerQuery)
	}

	m.nextID++
	inc := Incident{
		ID:             m.nextID,
		NodeID:         nodeID,
		Timestamp:      now,
		RequestID:      in.RequestID,
		TraceID:        in.TraceID,
		Category:       category,
		StatusCode:     in.StatusCode,
		Outcome:        in.Outcome,
		TargetProvider: provider,
		TargetAuthID:   in.TargetAuthID,
		TargetAuthType: in.TargetAuthType,
		UpstreamModel:  in.UpstreamModel,
		RequestedModel: in.RequestedModel,
		CallerID:       in.CallerID,
		KeyMask:        in.KeyMask,
		KeyLabel:       in.KeyLabel,
		ClientIP:       in.ClientIP,
		DetectedClient: in.DetectedClient,
		ErrorSummary:   truncateErrorSummary(SanitizeErrorSummary(in.Error), in.StatusCode, in.Outcome),
		TriggerQuery:   triggerQuery,
	}

	m.totalErrors++
	if category == CategoryPoison {
		m.totalPoisons++
	}
	m.byCategory[category]++
	m.byProviderCategory[provider+"\x00"+category]++

	shouldIsolate := false
	if cfg != nil && in.CallerID != "" && (category == CategoryPoison || category == CategoryClient400) {
		win := time.Duration(cfg.Raw.UpstreamMonitor.IsolateWindowMinutes) * time.Minute
		if win <= 0 {
			win = 5 * time.Minute
		}
		cutoff := now.Add(-win)
		prev := m.callerErrors[in.CallerID]
		pruned := prev[:0]
		for _, ts := range prev {
			if ts.After(cutoff) {
				pruned = append(pruned, ts)
			}
		}
		pruned = append(pruned, now)
		if len(m.callerErrors) >= maxTrackedErrorCallers {
			for k, times := range m.callerErrors {
				if len(times) == 0 || !times[len(times)-1].After(cutoff) {
					delete(m.callerErrors, k)
				}
			}
		}
		m.callerErrors[in.CallerID] = pruned

		threshold := cfg.Raw.UpstreamMonitor.IsolateThreshold400
		if threshold <= 0 {
			threshold = 3
		}
		if len(pruned) >= threshold {
			shouldIsolate = true
			delete(m.callerErrors, in.CallerID)
		}
	}

	if len(m.incidents) >= maxIncidents {
		copy(m.incidents, m.incidents[1:])
		m.incidents[len(m.incidents)-1] = inc
	} else {
		m.incidents = append(m.incidents, inc)
	}

	return inc, shouldIsolate
}

func (m *Monitor) MarkAutoIsolated(id int64) {
	if m == nil || id <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.incidents) - 1; i >= 0; i-- {
		if m.incidents[i].ID == id {
			m.incidents[i].AutoIsolated = true
			return
		}
	}
}

func (m *Monitor) List(category, provider string, limit int) []Incident {
	if m == nil {
		return []Incident{}
	}
	if limit <= 0 || limit > maxIncidents {
		limit = 100
	}
	catFilter := strings.ToLower(strings.TrimSpace(category))
	provFilter := strings.ToLower(strings.TrimSpace(provider))

	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]Incident, 0, min(limit, len(m.incidents)))
	for i := len(m.incidents) - 1; i >= 0; i-- {
		inc := m.incidents[i]
		if catFilter != "" && strings.ToLower(inc.Category) != catFilter {
			continue
		}
		if provFilter != "" && strings.ToLower(inc.TargetProvider) != provFilter {
			continue
		}
		out = append(out, inc)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func (m *Monitor) Snapshot() MetricsSnapshot {
	if m == nil {
		return MetricsSnapshot{
			ByCategory:         map[string]int64{},
			ByProviderCategory: map[string]int64{},
		}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	byCat := make(map[string]int64, len(m.byCategory))
	for k, v := range m.byCategory {
		byCat[k] = v
	}
	byPC := make(map[string]int64, len(m.byProviderCategory))
	for k, v := range m.byProviderCategory {
		byPC[k] = v
	}
	return MetricsSnapshot{
		TotalErrors:        m.totalErrors,
		TotalPoisons:       m.totalPoisons,
		IncidentCount:      len(m.incidents),
		ByCategory:         byCat,
		ByProviderCategory: byPC,
	}
}

func (m *Monitor) Clear() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.incidents = m.incidents[:0]
	m.totalErrors = 0
	m.totalPoisons = 0
	m.byCategory = make(map[string]int64)
	m.byProviderCategory = make(map[string]int64)
	m.callerErrors = make(map[string][]time.Time)
}

func SortedMapKeys(m map[string]int64) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
