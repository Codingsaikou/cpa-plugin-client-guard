package main

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	UpstreamCategoryPoison    = "poison"
	UpstreamCategoryClient400 = "client_400"
	UpstreamCategoryRateLimit = "rate_limit"
	UpstreamCategoryServer5xx = "server_5xx"
	UpstreamCategoryOther     = "other"

	maxUpstreamIncidents   = 200
	maxErrorSummaryRunes   = 360
	maxTrackedErrorCallers = 4096
)

// UpstreamIncident captures one upstream failure attributed to its downstream caller and selected credential.
type UpstreamIncident struct {
	ID             int64      `json:"id"`
	NodeID         string     `json:"node_id"`
	Timestamp      time.Time  `json:"timestamp"`
	RequestID      string     `json:"request_id,omitempty"`
	TraceID        string     `json:"trace_id,omitempty"`
	Category       string     `json:"category"`
	StatusCode     int        `json:"status_code"`
	Outcome        string     `json:"outcome,omitempty"`
	TargetProvider string     `json:"target_provider,omitempty"`
	TargetAuthID   string     `json:"target_auth_id,omitempty"`
	TargetAuthType string     `json:"target_auth_type,omitempty"`
	UpstreamModel  string     `json:"upstream_model,omitempty"`
	RequestedModel string     `json:"requested_model,omitempty"`
	CallerID       string     `json:"caller_id,omitempty"`
	KeyMask        string     `json:"key_mask,omitempty"`
	KeyLabel       string     `json:"key_label,omitempty"`
	ClientIP       string     `json:"client_ip,omitempty"`
	DetectedClient ClientType `json:"detected_client,omitempty"`
	ErrorSummary   string     `json:"error_summary"`
	AutoIsolated   bool       `json:"auto_isolated,omitempty"`
}

// UpstreamMonitorMetrics summarizes upstream failure counters for status APIs and Prometheus /metrics.
type UpstreamMonitorMetrics struct {
	TotalErrors        int64
	TotalPoisons       int64
	IncidentCount      int
	ByCategory         map[string]int64
	ByProviderCategory map[string]int64 // key format: "provider\x00category"
}

type upstreamMonitor struct {
	mu                 sync.RWMutex
	nowFunc            func() time.Time
	nextID             int64
	incidents          []UpstreamIncident
	totalErrors        int64
	totalPoisons       int64
	byCategory         map[string]int64
	byProviderCategory map[string]int64
	callerErrors       map[string][]time.Time
}

func newUpstreamMonitor(nowFunc func() time.Time) *upstreamMonitor {
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &upstreamMonitor{
		nowFunc:            nowFunc,
		incidents:          make([]UpstreamIncident, 0, maxUpstreamIncidents),
		byCategory:         make(map[string]int64),
		byProviderCategory: make(map[string]int64),
		callerErrors:       make(map[string][]time.Time),
	}
}

func (m *upstreamMonitor) now() time.Time {
	if m != nil && m.nowFunc != nil {
		return m.nowFunc()
	}
	return time.Now()
}

func classifyUpstreamFailure(cfg *compiledConfig, statusCode int, authType, errMsg string) string {
	errLower := strings.ToLower(strings.TrimSpace(errMsg))
	if cfg != nil && errLower != "" {
		for _, kw := range cfg.raw.UpstreamMonitor.PoisonKeywords {
			if kw != "" && strings.Contains(errLower, strings.ToLower(kw)) {
				return UpstreamCategoryPoison
			}
		}
	}
	if strings.EqualFold(strings.TrimSpace(authType), "oauth") && (statusCode == 401 || statusCode == 403) {
		return UpstreamCategoryPoison
	}
	if statusCode == 429 {
		return UpstreamCategoryRateLimit
	}
	if statusCode >= 400 && statusCode < 500 {
		return UpstreamCategoryClient400
	}
	if statusCode >= 500 {
		return UpstreamCategoryServer5xx
	}
	return UpstreamCategoryOther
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
func (m *upstreamMonitor) Record(
	cfg *compiledConfig,
	nodeID string,
	req rpcCompletionRequest,
	cached cachedRequestState,
) (UpstreamIncident, bool) {
	now := m.now().UTC()
	category := classifyUpstreamFailure(cfg, req.StatusCode, cached.targetAuthType, req.Error)
	provider := strings.TrimSpace(cached.targetProvider)
	if provider == "" {
		provider = "unknown"
	}
	upstreamModel := strings.TrimSpace(req.Model)
	if upstreamModel == "" {
		upstreamModel = strings.TrimSpace(cached.upstreamModel)
	}
	requestedModel := strings.TrimSpace(req.RequestedModel)
	if requestedModel == "" {
		requestedModel = strings.TrimSpace(cached.requestedModel)
	}
	callerID := strings.TrimSpace(cached.callerID)
	if callerID == "" && cached.keyFingerprint != "" {
		callerID = "key:" + cached.keyFingerprint
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.nextID++
	inc := UpstreamIncident{
		ID:             m.nextID,
		NodeID:         nodeID,
		Timestamp:      now,
		RequestID:      req.RequestID,
		TraceID:        req.TraceID,
		Category:       category,
		StatusCode:     req.StatusCode,
		Outcome:        string(req.Outcome),
		TargetProvider: provider,
		TargetAuthID:   cached.targetAuthID,
		TargetAuthType: cached.targetAuthType,
		UpstreamModel:  upstreamModel,
		RequestedModel: requestedModel,
		CallerID:       callerID,
		KeyMask:        cached.keyMask,
		KeyLabel:       cached.keyLabel,
		ClientIP:       cached.clientIP,
		DetectedClient: cached.profile.ClientType,
		ErrorSummary:   truncateErrorSummary(req.Error, req.StatusCode, string(req.Outcome)),
	}

	m.totalErrors++
	if category == UpstreamCategoryPoison {
		m.totalPoisons++
	}
	m.byCategory[category]++
	m.byProviderCategory[provider+"\x00"+category]++

	shouldIsolate := false
	if cfg != nil && callerID != "" && (category == UpstreamCategoryPoison || category == UpstreamCategoryClient400) {
		win := time.Duration(cfg.raw.UpstreamMonitor.IsolateWindowMinutes) * time.Minute
		if win <= 0 {
			win = 5 * time.Minute
		}
		cutoff := now.Add(-win)
		prev := m.callerErrors[callerID]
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
		m.callerErrors[callerID] = pruned

		threshold := cfg.raw.UpstreamMonitor.IsolateThreshold400
		if threshold <= 0 {
			threshold = 3
		}
		if len(pruned) >= threshold {
			shouldIsolate = true
			// Reset window after triggering so the same caller does not re-trigger on every subsequent failure.
			delete(m.callerErrors, callerID)
		}
	}

	if len(m.incidents) >= maxUpstreamIncidents {
		copy(m.incidents, m.incidents[1:])
		m.incidents[len(m.incidents)-1] = inc
	} else {
		m.incidents = append(m.incidents, inc)
	}

	return inc, shouldIsolate
}

func (m *upstreamMonitor) MarkAutoIsolated(id int64) {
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

// List returns matching upstream incidents sorted newest-first.
func (m *upstreamMonitor) List(category, provider string, limit int) []UpstreamIncident {
	if m == nil {
		return []UpstreamIncident{}
	}
	if limit <= 0 || limit > maxUpstreamIncidents {
		limit = 100
	}
	catFilter := strings.ToLower(strings.TrimSpace(category))
	provFilter := strings.ToLower(strings.TrimSpace(provider))

	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]UpstreamIncident, 0, min(limit, len(m.incidents)))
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

func (m *upstreamMonitor) Snapshot() UpstreamMonitorMetrics {
	if m == nil {
		return UpstreamMonitorMetrics{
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
	return UpstreamMonitorMetrics{
		TotalErrors:        m.totalErrors,
		TotalPoisons:       m.totalPoisons,
		IncidentCount:      len(m.incidents),
		ByCategory:         byCat,
		ByProviderCategory: byPC,
	}
}

func (m *upstreamMonitor) Clear() {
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

func sortedMapKeys(m map[string]int64) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
