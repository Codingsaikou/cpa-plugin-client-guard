package audit

import (
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
)

// Event captures one policy evaluation or upstream completion outcome for operator visibility.
// It never stores raw API keys or user message bodies.
type Event struct {
	ID              int64             `json:"id"`
	NodeID          string            `json:"node_id,omitempty"`
	Timestamp       time.Time         `json:"timestamp"`
	RequestID       string            `json:"request_id,omitempty"`
	TraceID         string            `json:"trace_id,omitempty"`
	Phase           string            `json:"phase"`
	GlobalMode      string            `json:"global_mode"`
	KeyMask         string            `json:"key_mask"`
	KeyFingerprint  string            `json:"key_fingerprint"`
	KeyLabel        string            `json:"key_label,omitempty"`
	EntryProtocol   string            `json:"entry_protocol"`
	RequestedModel  string            `json:"requested_model,omitempty"`
	UpstreamModel   string            `json:"upstream_model,omitempty"`
	DetectedClient  config.ClientType `json:"detected_client"`
	ClaimedClient   config.ClientType `json:"claimed_client,omitempty"`
	Subclient       string            `json:"subclient,omitempty"`
	Confidence      string            `json:"confidence"`
	MatchedSignals  []string          `json:"matched_signals,omitempty"`
	ConflictSignals []string          `json:"conflict_signals,omitempty"`
	TargetProvider  string            `json:"target_provider,omitempty"`
	TargetAuthID    string            `json:"target_auth_id,omitempty"`
	TargetAuthType  string            `json:"target_auth_type,omitempty"`
	MatchedRule     string            `json:"matched_rule"`
	RuleAction      string            `json:"rule_action"`
	EffectiveAction string            `json:"effective_action"`
	Reason          string            `json:"reason,omitempty"`
	CallerID        string            `json:"caller_id,omitempty"`
	ClientIP        string            `json:"client_ip,omitempty"`
	DeviceID        string            `json:"device_id,omitempty"`
	RiskScore       int               `json:"risk_score,omitempty"`
	RiskLevel       string            `json:"risk_level,omitempty"`
	RiskTags        []string          `json:"risk_tags,omitempty"`
	Simulated       bool              `json:"simulated,omitempty"`
}

// Counters tracks aggregate policy decisions.
type Counters struct {
	Total       int64 `json:"total"`
	Allowed     int64 `json:"allowed"`
	Audited     int64 `json:"audited"`
	Rejected    int64 `json:"rejected"`
	Fallback    int64 `json:"fallback"`
	Bypassed    int64 `json:"bypassed"`
	RateLimited int64 `json:"rate_limited"`
	Degraded    int64 `json:"degraded"`
	RiskBlocked int64 `json:"risk_blocked"`
}

// ClusterNodeSummary describes one node's cumulative counters inside the shared cluster store.
type ClusterNodeSummary struct {
	NodeID    string    `json:"node_id"`
	Counters  Counters  `json:"counters"`
	UpdatedAt time.Time `json:"updated_at"`
	IsSelf    bool      `json:"is_self"`
}

// ClusterStatusSummary aggregates counters across all CPA nodes sharing a persistent SQL database.
type ClusterStatusSummary struct {
	TotalNodes int                  `json:"total_nodes"`
	Nodes      []ClusterNodeSummary `json:"nodes"`
	Counters   Counters             `json:"counters"`
	ByClient   map[string]int64     `json:"by_client"`
	ByProvider map[string]int64     `json:"by_provider"`
}

// RuntimeStatus summarizes live counters and active configuration metadata.
type RuntimeStatus struct {
	PluginID               string                `json:"plugin_id"`
	PluginName             string                `json:"plugin_name"`
	Version                string                `json:"version"`
	GlobalMode             string                `json:"global_mode"`
	BehaviorGuardEnabled   bool                  `json:"behavior_guard_enabled"`
	BehaviorGuardMode      string                `json:"behavior_guard_mode"`
	UpstreamMonitorEnabled bool                  `json:"upstream_monitor_enabled"`
	DetectionLevel         string                `json:"detection_level"`
	ErrorDetailMode        string                `json:"error_detail_mode"`
	RejectStatus           int                   `json:"reject_status_code"`
	AuditBufferSize        int                   `json:"audit_buffer_size"`
	KeyRuleCount           int                   `json:"key_rule_count"`
	KeyGroupCount          int                   `json:"key_group_count"`
	UpstreamCount          int                   `json:"upstream_rule_count"`
	ActiveRequests         int                   `json:"active_requests"`
	InFlightCalls          int                   `json:"in_flight_calls"`
	TrackedCallers         int                   `json:"tracked_callers"`
	HighRiskCallers        int                   `json:"high_risk_callers"`
	BannedCallers          int                   `json:"banned_callers"`
	UpstreamErrors         int64                 `json:"upstream_errors"`
	UpstreamPoisons        int64                 `json:"upstream_poisons"`
	UpstreamIncidentsCount int                   `json:"upstream_incidents_count"`
	Counters               Counters              `json:"counters"`
	ByClient               map[string]int64      `json:"by_client"`
	ByProvider             map[string]int64      `json:"by_provider"`
	Storage                StorageStatusSnapshot `json:"storage"`
	Cluster                *ClusterStatusSummary `json:"cluster,omitempty"`
}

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

// NodeStats holds cumulative counters and client/provider maps for one CPA node.
type NodeStats struct {
	NodeID     string
	Counters   Counters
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

// QueryFilter specifies audit event query criteria.
type QueryFilter struct {
	Action         string
	Client         string
	Provider       string
	NodeID         string
	KeyFingerprint string
	SinceMS        int64
	UntilMS        int64
	Offset         int
	Limit          int
}

// QueryResult wraps paginated audit events returned from persistent or memory storage.
type QueryResult struct {
	Events        []Event  `json:"events"`
	Count         int      `json:"count"`
	Total         int64    `json:"total"`
	Offset        int      `json:"offset"`
	Limit         int      `json:"limit"`
	StorageDriver string   `json:"storage_driver"`
	Nodes         []string `json:"nodes,omitempty"`
}

// Store defines the persistence repository port implemented by SQL adapters.
type Store interface {
	ConfigKey() string
	NodeID() string
	EnqueueEvent(evt Event)
	QueryEvents(filter QueryFilter) (QueryResult, error)
	ClearEvents() error
	UpsertCallerBan(rec CallerBanRecord) error
	LoadActiveBans(now time.Time) ([]CallerBanRecord, error)
	SyncRemoteBans()
	SaveNodeStats(snap NodeStats) error
	LoadNodeStats() (*NodeStats, error)
	LoadAllNodeStats() ([]NodeStats, error)
	FlushStats()
	PushSharedPolicy(policy config.SharedPolicyPayload) (SharedPolicyRecord, error)
	LoadSharedPolicy() (*SharedPolicyRecord, error)
	SyncRemotePolicy()
	MarkPolicySynced(rec SharedPolicyRecord)
	StatusSnapshot(configuredDriver string) StorageStatusSnapshot
	Close()
}
