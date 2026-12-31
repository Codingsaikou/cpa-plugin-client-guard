package protocol

import (
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
)

const (
	EventKindRequest    = "request"
	EventKindCompletion = "completion"
	EventKindUsage      = "usage"
	EventKindBlock      = "block"
)

// TelemetryEvent is the compact, PII-minimized event emitted asynchronously by
// thin CPA agents and aggregated cluster-wide by guard-control-plane.
type TelemetryEvent struct {
	Kind      string    `json:"kind"` // request | completion | usage | block
	NodeID    string    `json:"node_id"`
	Timestamp time.Time `json:"ts"`
	RequestID string    `json:"req_id,omitempty"`
	TraceID   string    `json:"trace_id,omitempty"`

	// Caller & network signals (caller_id is normally tk_<sha256_16> from Nginx njs).
	CallerID      string `json:"caller_id,omitempty"`
	CallerDisplay string `json:"caller_display,omitempty"`
	KeyMask       string `json:"key_mask,omitempty"`
	ClientIP      string `json:"client_ip,omitempty"`
	Subnet        string `json:"subnet,omitempty"`

	// Client fingerprint & spoof conflict signals.
	DetectedClient  config.ClientType `json:"detected_client,omitempty"`
	ClaimedClient   config.ClientType `json:"claimed_client,omitempty"`
	Confidence      string            `json:"confidence,omitempty"`
	MatchedSignals  []string          `json:"matched_signals,omitempty"`
	ConflictSignals []string          `json:"conflict_signals,omitempty"`
	Spoofed         bool              `json:"spoofed,omitempty"`

	// Anti-proxy & anti-distillation lightweight signals.
	DeviceIDHash  string   `json:"device_id_hash,omitempty"`
	SessionID     string   `json:"session_id,omitempty"`
	UAVariant     string   `json:"ua_variant,omitempty"`
	ProxyHeaders  []string `json:"proxy_headers,omitempty"`
	MessageCount  int      `json:"msg_count,omitempty"`
	SingleTurn    bool     `json:"single_turn,omitempty"`
	HasTools      bool     `json:"has_tools,omitempty"`
	HasToolResult bool     `json:"has_tool_result,omitempty"`

	// Request & upstream routing context.
	SourceFormat   string `json:"source_format,omitempty"`
	RequestPath    string `json:"path,omitempty"`
	RequestedModel string `json:"model,omitempty"`
	UpstreamModel  string `json:"upstream_model,omitempty"`
	TargetProvider string `json:"provider,omitempty"`
	TargetAuthID   string `json:"auth_id,omitempty"`
	TargetAuthType string `json:"auth_type,omitempty"`

	// Enforcement & completion status.
	Phase           string `json:"phase,omitempty"`
	EffectiveAction string `json:"action,omitempty"`
	MatchedRule     string `json:"rule,omitempty"`
	Reason          string `json:"reason,omitempty"`
	StatusCode      int    `json:"status_code,omitempty"`
	Outcome         string `json:"outcome,omitempty"`
	ErrorSummary    string `json:"error_summary,omitempty"`
	TriggerQuery    string `json:"trigger_query,omitempty"` // populated ONLY on upstream content-safety refusal completions (truncated <=500 runes)
	LocalRejected   bool   `json:"local_rejected,omitempty"`

	// Passive token billing signals from CPA UsagePlugin.
	InputTokens     int64             `json:"input_tokens,omitempty"`
	OutputTokens    int64             `json:"output_tokens,omitempty"`
	CacheRead       int64             `json:"cache_read,omitempty"`
	CacheCreation   int64             `json:"cache_creation,omitempty"`
	CacheCreation5m int64             `json:"cache_creation_5m,omitempty"`
	CacheCreation1h int64             `json:"cache_creation_1h,omitempty"`
	CacheInclusive  bool              `json:"cache_inclusive,omitempty"`    // true when InputTokens already includes CacheRead (e.g. OpenAI/Codex cached_tokens)
	AuthCreatedAtMs int64             `json:"auth_created_at_ms,omitempty"` // optional backing auth file creation time from CPA host
	Quota           *QuotaObservation `json:"quota,omitempty"`              // passive 5h/7d official OAuth quota parsed from upstream response headers
}

// IngestResponse acknowledges a batch of telemetry events from an agent.
type IngestResponse struct {
	Accepted int   `json:"accepted"`
	Revision int64 `json:"revision"`
}
