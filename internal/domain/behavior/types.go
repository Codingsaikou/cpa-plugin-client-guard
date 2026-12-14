package behavior

import (
	"net/http"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/alert"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
)

const (
	callerProfileIdleTTL     = 24 * time.Hour
	requestCallerRefTTL      = 30 * time.Minute
	maxRequestCallerRefs     = 100000
	maxBehaviorBodyScanBytes = 128 * 1024
)

// RequestInput carries the minimal inbound request attributes required by behavior evaluation.
type RequestInput struct {
	RequestID    string
	TraceID      string
	CallerScope  string
	SourceFormat string
	Headers      http.Header
	Body         []byte
}

// RiskSignalScore explains one individual risk contributor in the 0-100 risk score.
type RiskSignalScore struct {
	Tag    string `json:"tag"`
	Points int    `json:"points"`
	Detail string `json:"detail"`
}

// CallerRiskSnapshot is the sanitized view returned by the Risk Leaderboard API.
type CallerRiskSnapshot struct {
	CallerID          string            `json:"caller_id"`
	CallerDisplay     string            `json:"caller_display"`
	KeyLabel          string            `json:"key_label,omitempty"`
	ClientType        string            `json:"last_client_type,omitempty"`
	LastIP            string            `json:"last_ip,omitempty"`
	InFlight          int               `json:"in_flight"`
	RPM               int               `json:"rpm"`
	Burst10s          int               `json:"burst_10s"`
	ActiveSubnets10m  int               `json:"active_subnets_10m"`
	OverlapSubnets10m int               `json:"overlap_subnets_10m"`
	DeviceIDs24h      int               `json:"device_ids_24h"`
	UAVariants10m     int               `json:"ua_variants_10m"`
	SampleCount       int               `json:"sample_count"`
	UsageSampleCount  int               `json:"usage_sample_count"`
	CacheHitRatio     float64           `json:"cache_hit_ratio"`
	SingleTurnRatio   float64           `json:"single_turn_ratio"`
	ToolUsageRatio    float64           `json:"tool_usage_ratio"`
	OutputInputRatio  float64           `json:"output_input_ratio"`
	ActiveHours24h    int               `json:"active_hours_24h"`
	RiskScore         int               `json:"risk_score"`
	RiskLevel         string            `json:"risk_level"`
	RiskTags          []string          `json:"risk_tags,omitempty"`
	Breakdown         []RiskSignalScore `json:"breakdown,omitempty"`
	Banned            bool              `json:"banned"`
	ManualBan         bool              `json:"manual_ban,omitempty"`
	BannedUntil       *time.Time        `json:"banned_until,omitempty"`
	BanReason         string            `json:"ban_reason,omitempty"`
	Whitelisted       bool              `json:"whitelisted,omitempty"`
	TotalRequests     int64             `json:"total_requests"`
	RateLimitedCount  int64             `json:"rate_limited_count"`
	LastSeen          time.Time         `json:"last_seen"`
}

// EvalResult captures the real-time behavioral evaluation outcome during BeforeAuth.
type EvalResult struct {
	Evaluated         bool              `json:"evaluated"`
	CallerID          string            `json:"caller_id,omitempty"`
	CallerDisplay     string            `json:"caller_display,omitempty"`
	ClientIP          string            `json:"client_ip,omitempty"`
	Subnet            string            `json:"subnet,omitempty"`
	DeviceID          string            `json:"device_id,omitempty"`
	SessionID         string            `json:"session_id,omitempty"`
	SingleTurn        bool              `json:"single_turn"`
	HasTools          bool              `json:"has_tools"`
	HasToolResult     bool              `json:"has_tool_result"`
	ProxyHeaders      []string          `json:"proxy_headers,omitempty"`
	DatacenterIP      bool              `json:"datacenter_ip,omitempty"`
	InFlight          int               `json:"in_flight"`
	RPM               int               `json:"rpm"`
	RiskScore         int               `json:"risk_score"`
	RiskLevel         string            `json:"risk_level"`
	RiskTags          []string          `json:"risk_tags,omitempty"`
	Breakdown         []RiskSignalScore `json:"breakdown,omitempty"`
	RuleName          string            `json:"rule_name,omitempty"`
	RuleAction        string            `json:"rule_action,omitempty"`
	EffectiveAction   string            `json:"effective_action,omitempty"`
	Terminate         bool              `json:"terminate,omitempty"`
	StatusCode        int               `json:"status_code,omitempty"`
	RetryAfterSeconds int               `json:"retry_after_seconds,omitempty"`
	DegradeOAuth      bool              `json:"degrade_oauth,omitempty"`
	Reason            string            `json:"reason,omitempty"`
	Whitelisted       bool              `json:"whitelisted,omitempty"`
	AlertEvent        *alert.Event      `json:"-"`
}

type bodySignals struct {
	deviceID      string
	sessionID     string
	messageCount  int
	singleTurn    bool
	hasTools      bool
	hasToolResult bool
	uaVariant     string
	proxyHeaders  []string
}

type subnetWindow struct {
	firstSeen time.Time
	lastSeen  time.Time
}

type behaviorSample struct {
	ts            time.Time
	singleTurn    bool
	hasTools      bool
	hasToolResult bool
	spoofed       bool
}

type usageSample struct {
	ts            time.Time
	inputTokens   int64
	outputTokens  int64
	cacheRead     int64
	cacheCreation int64
}

type callerProfile struct {
	callerID      string
	callerDisplay string
	keyLabel      string
	lastClient    config.ClientType
	lastIP        string
	lastSeen      time.Time

	totalRequests    int64
	rateLimitedCount int64

	reqTimestamps   []time.Time
	subnetActivity  map[string]*subnetWindow
	deviceActivity  map[string]time.Time
	uaActivity      map[string]time.Time
	clientTypes     map[config.ClientType]time.Time
	activeHours     map[int64]struct{}
	proxyHeaderHits []time.Time
	datacenterHits  []time.Time

	samples      []behaviorSample
	usageSamples []usageSample

	lastRiskScore int
	lastRiskLevel string
	lastRiskTags  []string
	lastBreakdown []RiskSignalScore
	lastAnomalyAt time.Time

	bannedUntil time.Time
	banReason   string
	manualBan   bool
}

type requestCallerRef struct {
	callerID string
	authID   string
	ts       time.Time
}
