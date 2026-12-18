package config

import (
	"net"

	"github.com/MoeForge/moego/regexp"
)

// PluginConfig represents the user-editable YAML/JSON configuration stored under
// plugins.configs.<pluginID> in CPA's config.yaml.
type PluginConfig struct {
	Enabled         bool                    `yaml:"enabled" json:"enabled"`
	Priority        int                     `yaml:"priority" json:"priority"`
	GlobalMode      string                  `yaml:"global_mode" json:"global_mode"`
	DetectionLevel  string                  `yaml:"detection_level" json:"detection_level"`
	ErrorDetailMode string                  `yaml:"error_detail_mode" json:"error_detail_mode"`
	RejectStatus    int                     `yaml:"reject_status_code" json:"reject_status_code"`
	AuditBufferSize int                     `yaml:"audit_buffer_size" json:"audit_buffer_size"`
	Defaults        DefaultPolicyConfig     `yaml:"defaults" json:"defaults"`
	KeyGroups       []KeyGroupRule          `yaml:"key_groups" json:"key_groups"`
	APIKeyRules     []APIKeyRule            `yaml:"api_key_rules" json:"api_key_rules"`
	UpstreamRules   map[string]UpstreamRule `yaml:"upstream_rules" json:"upstream_rules"`
	CustomClients   []CustomClientRule      `yaml:"custom_clients,omitempty" json:"custom_clients,omitempty"`
	CustomConflicts []CustomConflictRule    `yaml:"custom_conflicts,omitempty" json:"custom_conflicts,omitempty"`
	BehaviorGuard   BehaviorGuardConfig     `yaml:"behavior_guard" json:"behavior_guard"`
	UpstreamMonitor UpstreamMonitorConfig   `yaml:"upstream_monitor" json:"upstream_monitor"`
	Alerting        AlertingConfig          `yaml:"alerting" json:"alerting"`
	Storage         StorageConfig           `yaml:"storage" json:"storage"`
}

// SharedPolicyPayload holds the cluster-synced policy subset of PluginConfig
// (excluding local node-specific enabled/priority/storage settings).
type SharedPolicyPayload struct {
	GlobalMode      string                  `yaml:"global_mode" json:"global_mode"`
	DetectionLevel  string                  `yaml:"detection_level" json:"detection_level"`
	ErrorDetailMode string                  `yaml:"error_detail_mode" json:"error_detail_mode"`
	RejectStatus    int                     `yaml:"reject_status_code" json:"reject_status_code"`
	AuditBufferSize int                     `yaml:"audit_buffer_size" json:"audit_buffer_size"`
	Defaults        DefaultPolicyConfig     `yaml:"defaults" json:"defaults"`
	KeyGroups       []KeyGroupRule          `yaml:"key_groups" json:"key_groups"`
	APIKeyRules     []APIKeyRule            `yaml:"api_key_rules" json:"api_key_rules"`
	UpstreamRules   map[string]UpstreamRule `yaml:"upstream_rules" json:"upstream_rules"`
	CustomClients   []CustomClientRule      `yaml:"custom_clients,omitempty" json:"custom_clients,omitempty"`
	CustomConflicts []CustomConflictRule    `yaml:"custom_conflicts,omitempty" json:"custom_conflicts,omitempty"`
	BehaviorGuard   BehaviorGuardConfig     `yaml:"behavior_guard" json:"behavior_guard"`
	UpstreamMonitor UpstreamMonitorConfig   `yaml:"upstream_monitor" json:"upstream_monitor"`
	Alerting        AlertingConfig          `yaml:"alerting" json:"alerting"`
}

// UpstreamMonitorConfig controls real-time OAuth poison/error attribution and optional auto-isolation.
type UpstreamMonitorConfig struct {
	Enabled                bool     `yaml:"enabled" json:"enabled"`
	AlertOnPoison          bool     `yaml:"alert_on_poison" json:"alert_on_poison"`
	AutoIsolateEnabled     bool     `yaml:"auto_isolate_enabled" json:"auto_isolate_enabled"`
	IsolateThreshold400    int      `yaml:"isolate_threshold_400" json:"isolate_threshold_400"`
	IsolateWindowMinutes   int      `yaml:"isolate_window_minutes" json:"isolate_window_minutes"`
	IsolateDurationMinutes int      `yaml:"isolate_duration_minutes" json:"isolate_duration_minutes"`
	PoisonKeywords         []string `yaml:"poison_keywords,omitempty" json:"poison_keywords,omitempty"`

	// Generic high-risk content safety / policy refusal auto-ban rule (e.g. cyber / reasoning_extraction).
	ContentFilterAutoBanEnabled    bool     `yaml:"content_filter_auto_ban_enabled,omitempty" json:"content_filter_auto_ban_enabled,omitempty"`
	ContentFilterAutoBanKeywords   []string `yaml:"content_filter_auto_ban_keywords,omitempty" json:"content_filter_auto_ban_keywords,omitempty"`
	ContentFilterAutoBanThreshold  int      `yaml:"content_filter_auto_ban_threshold,omitempty" json:"content_filter_auto_ban_threshold,omitempty"`
	ContentFilterAutoBanMinutes    int      `yaml:"content_filter_auto_ban_minutes,omitempty" json:"content_filter_auto_ban_minutes,omitempty"`
	ContentFilterAutoDisableNewAPI bool     `yaml:"content_filter_auto_disable_newapi,omitempty" json:"content_filter_auto_disable_newapi,omitempty"`
}

// StorageConfig configures audit event, ban, policy, and node-stats persistence.
type StorageConfig struct {
	Driver          string              `yaml:"driver" json:"driver"`
	NodeID          string              `yaml:"node_id,omitempty" json:"node_id,omitempty"`
	SQLitePath      string              `yaml:"sqlite_path,omitempty" json:"sqlite_path,omitempty"`
	Postgres        PostgresStoreConfig `yaml:"postgres,omitempty" json:"postgres,omitempty"`
	MySQL           MySQLStoreConfig    `yaml:"mysql,omitempty" json:"mysql,omitempty"`
	RetentionDays   int                 `yaml:"retention_days" json:"retention_days"`
	SyncIntervalSec int                 `yaml:"sync_interval_seconds" json:"sync_interval_seconds"`
	SyncPolicy      bool                `yaml:"sync_policy" json:"sync_policy"`
}

// PostgresStoreConfig defines PostgreSQL connection settings for multi-CPA clusters.
type PostgresStoreConfig struct {
	DSN             string `yaml:"dsn,omitempty" json:"dsn,omitempty"`
	Host            string `yaml:"host,omitempty" json:"host,omitempty"`
	Port            int    `yaml:"port,omitempty" json:"port,omitempty"`
	User            string `yaml:"user,omitempty" json:"user,omitempty"`
	Password        string `yaml:"password,omitempty" json:"password,omitempty"`
	PasswordEnv     string `yaml:"password_env,omitempty" json:"password_env,omitempty"`
	Database        string `yaml:"database,omitempty" json:"database,omitempty"`
	Schema          string `yaml:"schema,omitempty" json:"schema,omitempty"`
	SSLMode         string `yaml:"ssl_mode,omitempty" json:"ssl_mode,omitempty"`
	TablePrefix     string `yaml:"table_prefix,omitempty" json:"table_prefix,omitempty"`
	MaxOpenConns    int    `yaml:"max_open_conns,omitempty" json:"max_open_conns,omitempty"`
	MaxIdleConns    int    `yaml:"max_idle_conns,omitempty" json:"max_idle_conns,omitempty"`
	ConnMaxLifeSecs int    `yaml:"conn_max_life_seconds,omitempty" json:"conn_max_life_seconds,omitempty"`
	Params          string `yaml:"params,omitempty" json:"params,omitempty"`
}

// MySQLStoreConfig defines MySQL connection settings for multi-CPA clusters.
type MySQLStoreConfig struct {
	DSN             string `yaml:"dsn,omitempty" json:"dsn,omitempty"`
	Host            string `yaml:"host,omitempty" json:"host,omitempty"`
	Port            int    `yaml:"port,omitempty" json:"port,omitempty"`
	User            string `yaml:"user,omitempty" json:"user,omitempty"`
	Password        string `yaml:"password,omitempty" json:"password,omitempty"`
	PasswordEnv     string `yaml:"password_env,omitempty" json:"password_env,omitempty"`
	Database        string `yaml:"database,omitempty" json:"database,omitempty"`
	TablePrefix     string `yaml:"table_prefix,omitempty" json:"table_prefix,omitempty"`
	MaxOpenConns    int    `yaml:"max_open_conns,omitempty" json:"max_open_conns,omitempty"`
	MaxIdleConns    int    `yaml:"max_idle_conns,omitempty" json:"max_idle_conns,omitempty"`
	ConnMaxLifeSecs int    `yaml:"conn_max_life_seconds,omitempty" json:"conn_max_life_seconds,omitempty"`
	Params          string `yaml:"params,omitempty" json:"params,omitempty"`
}

// BehaviorGuardConfig configures behavioral risk control.
type BehaviorGuardConfig struct {
	Enabled           bool                `yaml:"enabled" json:"enabled"`
	Mode              string              `yaml:"mode" json:"mode"`
	CallerIDHeaders   []string            `yaml:"caller_id_headers,omitempty" json:"caller_id_headers,omitempty"`
	TrustedIPHeaders  []string            `yaml:"trusted_ip_headers,omitempty" json:"trusted_ip_headers,omitempty"`
	WhitelistCallers  []string            `yaml:"whitelist_callers,omitempty" json:"whitelist_callers,omitempty"`
	MaxTrackedCallers int                 `yaml:"max_tracked_callers" json:"max_tracked_callers"`
	Concurrency       ConcurrencyConfig   `yaml:"concurrency" json:"concurrency"`
	MultiIP           MultiIPConfig       `yaml:"multi_ip" json:"multi_ip"`
	AntiProxy         AntiProxyConfig     `yaml:"anti_proxy" json:"anti_proxy"`
	AntiDistill       AntiDistillConfig   `yaml:"anti_distill" json:"anti_distill"`
	Thresholds        RiskThresholdConfig `yaml:"thresholds" json:"thresholds"`
}

type ConcurrencyConfig struct {
	Enabled                 bool `yaml:"enabled" json:"enabled"`
	CallerMaxConcurrency    int  `yaml:"caller_max_concurrency" json:"caller_max_concurrency"`
	DegradedMaxConcurrency  int  `yaml:"degraded_max_concurrency" json:"degraded_max_concurrency"`
	CallerMaxRPM            int  `yaml:"caller_max_rpm" json:"caller_max_rpm"`
	CallerMaxBurst10s       int  `yaml:"caller_max_burst_10s" json:"caller_max_burst_10s"`
	OAuthAuthMaxConcurrency int  `yaml:"oauth_auth_max_concurrency" json:"oauth_auth_max_concurrency"`
	LeaseTTLSeconds         int  `yaml:"lease_ttl_seconds" json:"lease_ttl_seconds"`
	RetryAfterSeconds       int  `yaml:"retry_after_seconds" json:"retry_after_seconds"`
}

type MultiIPConfig struct {
	Enabled                bool `yaml:"enabled" json:"enabled"`
	WindowMinutes          int  `yaml:"window_minutes" json:"window_minutes"`
	OverlapSeconds         int  `yaml:"overlap_seconds" json:"overlap_seconds"`
	WarnConcurrentSubnets  int  `yaml:"warn_concurrent_subnets" json:"warn_concurrent_subnets"`
	AbuseConcurrentSubnets int  `yaml:"abuse_concurrent_subnets" json:"abuse_concurrent_subnets"`
}

type AntiProxyConfig struct {
	Enabled            bool     `yaml:"enabled" json:"enabled"`
	MaxDeviceIDs24h    int      `yaml:"max_device_ids_24h" json:"max_device_ids_24h"`
	MaxUAVariants10m   int      `yaml:"max_ua_variants_10m" json:"max_ua_variants_10m"`
	DetectProxyHeaders bool     `yaml:"detect_proxy_headers" json:"detect_proxy_headers"`
	DatacenterCIDRs    []string `yaml:"datacenter_cidrs,omitempty" json:"datacenter_cidrs,omitempty"`
}

type AntiDistillConfig struct {
	Enabled              bool    `yaml:"enabled" json:"enabled"`
	MinSamples           int     `yaml:"min_samples" json:"min_samples"`
	WindowSize           int     `yaml:"window_size" json:"window_size"`
	LowCacheHitRatio     float64 `yaml:"low_cache_hit_ratio" json:"low_cache_hit_ratio"`
	HighSingleTurnRatio  float64 `yaml:"high_single_turn_ratio" json:"high_single_turn_ratio"`
	LowToolUsageRatio    float64 `yaml:"low_tool_usage_ratio" json:"low_tool_usage_ratio"`
	LowIntervalCV        float64 `yaml:"low_interval_cv" json:"low_interval_cv"`
	MaxActiveHours24h    int     `yaml:"max_active_hours_24h" json:"max_active_hours_24h"`
	HighOutputInputRatio float64 `yaml:"high_output_input_ratio" json:"high_output_input_ratio"`
}

type RiskThresholdConfig struct {
	WarnScore         int `yaml:"warn_score" json:"warn_score"`
	DegradeScore      int `yaml:"degrade_score" json:"degrade_score"`
	BlockScore        int `yaml:"block_score" json:"block_score"`
	AutoBanMinutes    int `yaml:"auto_ban_minutes" json:"auto_ban_minutes"`
	ScoreDecayMinutes int `yaml:"score_decay_minutes" json:"score_decay_minutes"`
}

type AlertingConfig struct {
	Enabled         bool   `yaml:"enabled" json:"enabled"`
	WebhookURL      string `yaml:"webhook_url,omitempty" json:"webhook_url,omitempty"`
	MinLevel        string `yaml:"min_level" json:"min_level"`
	CooldownSeconds int    `yaml:"cooldown_seconds" json:"cooldown_seconds"`
}

type DefaultPolicyConfig struct {
	KeyPolicy      DefaultKeyPolicy      `yaml:"key_policy" json:"key_policy"`
	UpstreamPolicy DefaultUpstreamPolicy `yaml:"upstream_policy" json:"upstream_policy"`
}

type DefaultKeyPolicy struct {
	AllowedClients []string `yaml:"allowed_clients" json:"allowed_clients"`
	Action         string   `yaml:"action" json:"action"`
}

type DefaultUpstreamPolicy struct {
	CredentialScope string   `yaml:"credential_scope" json:"credential_scope"`
	AllowedClients  []string `yaml:"allowed_clients,omitempty" json:"allowed_clients,omitempty"`
	Action          string   `yaml:"action" json:"action"`
}

type KeyGroupRule struct {
	Name                   string   `yaml:"name" json:"name"`
	Prefixes               []string `yaml:"prefixes,omitempty" json:"prefixes,omitempty"`
	Keys                   []string `yaml:"keys,omitempty" json:"keys,omitempty"`
	AllowedClients         []string `yaml:"allowed_clients" json:"allowed_clients"`
	DetectionLevel         string   `yaml:"detection_level,omitempty" json:"detection_level,omitempty"`
	Action                 string   `yaml:"action" json:"action"`
	UpstreamActionOverride string   `yaml:"upstream_action_override,omitempty" json:"upstream_action_override,omitempty"`
	BypassUpstreamCheck    bool     `yaml:"bypass_upstream_check" json:"bypass_upstream_check"`
}

type APIKeyRule struct {
	APIKey                 string   `yaml:"api_key" json:"api_key"`
	Label                  string   `yaml:"label,omitempty" json:"label,omitempty"`
	AllowedClients         []string `yaml:"allowed_clients" json:"allowed_clients"`
	DetectionLevel         string   `yaml:"detection_level,omitempty" json:"detection_level,omitempty"`
	Action                 string   `yaml:"action" json:"action"`
	UpstreamActionOverride string   `yaml:"upstream_action_override,omitempty" json:"upstream_action_override,omitempty"`
	BypassUpstreamCheck    bool     `yaml:"bypass_upstream_check" json:"bypass_upstream_check"`
}

type UpstreamRule struct {
	CredentialScope string   `yaml:"credential_scope" json:"credential_scope"`
	AllowedClients  []string `yaml:"allowed_clients" json:"allowed_clients"`
	DetectionLevel  string   `yaml:"detection_level,omitempty" json:"detection_level,omitempty"`
	Action          string   `yaml:"action" json:"action"`
}

type CustomClientRule struct {
	ClientType       string            `yaml:"client_type" json:"client_type"`
	UserAgentPattern string            `yaml:"user_agent_pattern,omitempty" json:"user_agent_pattern,omitempty"`
	RequiredHeaders  map[string]string `yaml:"required_headers,omitempty" json:"required_headers,omitempty"`
	EntryProtocols   []string          `yaml:"entry_protocols,omitempty" json:"entry_protocols,omitempty"`
}

type CustomConflictRule struct {
	ClaimedClient string   `yaml:"claimed_client" json:"claimed_client"`
	ContainsAny   []string `yaml:"contains_any" json:"contains_any"`
	Reason        string   `yaml:"reason,omitempty" json:"reason,omitempty"`
}

// CompiledCustomClient holds a precompiled custom client fingerprint rule.
type CompiledCustomClient struct {
	ClientType      ClientType
	UserAgentRegex  *regexp.Regexp
	RequiredHeaders map[string]string
	EntryProtocols  map[string]struct{}
}

// CompiledKeyRule holds a precompiled API key or key-group rule.
type CompiledKeyRule struct {
	Name                   string
	Label                  string
	AllowedClients         map[ClientType]struct{}
	AllowedList            []string
	DetectionLevel         string
	Action                 string
	UpstreamActionOverride string
	BypassUpstreamCheck    bool
	Prefixes               []string
}

// CompiledUpstreamRule holds a precompiled upstream provider protection rule.
type CompiledUpstreamRule struct {
	Provider        string
	CredentialScope string
	AllowedClients  map[ClientType]struct{}
	AllowedList     []string
	DetectionLevel  string
	Action          string
}

// CompiledBehaviorGuard holds validated behavior guard settings and pre-parsed CIDRs/whitelists.
type CompiledBehaviorGuard struct {
	Cfg            BehaviorGuardConfig
	WhitelistSet   map[string]struct{}
	DatacenterNets []*net.IPNet
}

// CompiledConfig holds an immutable, pre-indexed view of PluginConfig for lock-free reads.
type CompiledConfig struct {
	Raw             PluginConfig
	ExactKeyRules   map[string]*CompiledKeyRule
	GroupRules      []*CompiledKeyRule
	DefaultKeyRule  *CompiledKeyRule
	UpstreamRules   map[string]*CompiledUpstreamRule
	DefaultUpstream *CompiledUpstreamRule
	CustomClients   []CompiledCustomClient
	Behavior        CompiledBehaviorGuard
}

func ExtractSharedPolicy(cfg PluginConfig) SharedPolicyPayload {
	return SharedPolicyPayload{
		GlobalMode:      cfg.GlobalMode,
		DetectionLevel:  cfg.DetectionLevel,
		ErrorDetailMode: cfg.ErrorDetailMode,
		RejectStatus:    cfg.RejectStatus,
		AuditBufferSize: cfg.AuditBufferSize,
		Defaults:        cfg.Defaults,
		KeyGroups:       cfg.KeyGroups,
		APIKeyRules:     cfg.APIKeyRules,
		UpstreamRules:   cfg.UpstreamRules,
		CustomClients:   cfg.CustomClients,
		CustomConflicts: cfg.CustomConflicts,
		BehaviorGuard:   cfg.BehaviorGuard,
		UpstreamMonitor: cfg.UpstreamMonitor,
		Alerting:        cfg.Alerting,
	}
}

func MergeSharedPolicy(local PluginConfig, shared SharedPolicyPayload) PluginConfig {
	out := local
	out.GlobalMode = shared.GlobalMode
	out.DetectionLevel = shared.DetectionLevel
	out.ErrorDetailMode = shared.ErrorDetailMode
	out.RejectStatus = shared.RejectStatus
	out.AuditBufferSize = shared.AuditBufferSize
	out.Defaults = shared.Defaults
	out.KeyGroups = shared.KeyGroups
	out.APIKeyRules = shared.APIKeyRules
	out.UpstreamRules = shared.UpstreamRules
	out.CustomClients = shared.CustomClients
	out.CustomConflicts = shared.CustomConflicts
	out.BehaviorGuard = shared.BehaviorGuard
	out.UpstreamMonitor = shared.UpstreamMonitor
	out.Alerting = shared.Alerting
	return out
}
