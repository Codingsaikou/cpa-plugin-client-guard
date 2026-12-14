package main

import (
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/MoeForge/moego/regexp"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
	"gopkg.in/yaml.v3"
)

const (
	pluginDisplayName = "client-guard"
	pluginVersion     = "2.4.0"

	StorageDriverMemory   = "memory"
	StorageDriverSQLite   = "sqlite"
	StorageDriverPostgres = "postgres"
	StorageDriverMySQL    = "mysql"

	GlobalModeAudit   = "audit"
	GlobalModeEnforce = "enforce"
	GlobalModeBypass  = "bypass"

	BehaviorModeAudit   = "audit"
	BehaviorModeEnforce = "enforce"
	BehaviorModeOff     = "off"

	RiskLevelNormal  = "normal"
	RiskLevelWarn    = "warn"
	RiskLevelDegrade = "degrade"
	RiskLevelBlock   = "block"

	DetectionLoose    = "loose"
	DetectionStandard = "standard"
	DetectionStrict   = "strict"

	ActionAllow     = "allow"
	ActionAudit     = "audit"
	ActionReject    = "reject"
	ActionFallback  = "fallback"
	ActionRateLimit = "rate_limit"
	ActionDegrade   = "degrade"

	ScopeAll       = "all"
	ScopeOAuthOnly = "oauth_only"
	ScopeOff       = "off"

	ErrorDetailDetailed = "detailed"
	ErrorDetailGeneric  = "generic"

	defaultAuditBufferSize = 500
	minAuditBufferSize     = 10
	maxAuditBufferSize     = 5000
	defaultRejectStatus    = 403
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
}

// StorageConfig configures audit event, ban, and node-stats persistence.
// Supports zero-config single-node SQLite, multi-CPA shared PostgreSQL or MySQL, or memory-only mode.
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

// BehaviorGuardConfig configures v2 behavioral risk control: concurrency limits,
// multi-IP sharing detection, sub-proxy detection, and passive anti-distillation scoring.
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

// ConcurrencyConfig controls per-caller in-flight concurrency, sliding RPM/burst, and per-OAuth caps.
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

// MultiIPConfig detects concurrent overlapping multi-subnet sharing while allowing serial roaming.
type MultiIPConfig struct {
	Enabled                bool `yaml:"enabled" json:"enabled"`
	WindowMinutes          int  `yaml:"window_minutes" json:"window_minutes"`
	OverlapSeconds         int  `yaml:"overlap_seconds" json:"overlap_seconds"`
	WarnConcurrentSubnets  int  `yaml:"warn_concurrent_subnets" json:"warn_concurrent_subnets"`
	AbuseConcurrentSubnets int  `yaml:"abuse_concurrent_subnets" json:"abuse_concurrent_subnets"`
}

// AntiProxyConfig detects sub-proxying/reselling via device_id explosion, UA drift, headers, and IDC CIDRs.
type AntiProxyConfig struct {
	Enabled            bool     `yaml:"enabled" json:"enabled"`
	MaxDeviceIDs24h    int      `yaml:"max_device_ids_24h" json:"max_device_ids_24h"`
	MaxUAVariants10m   int      `yaml:"max_ua_variants_10m" json:"max_ua_variants_10m"`
	DetectProxyHeaders bool     `yaml:"detect_proxy_headers" json:"detect_proxy_headers"`
	DatacenterCIDRs    []string `yaml:"datacenter_cidrs,omitempty" json:"datacenter_cidrs,omitempty"`
}

// AntiDistillConfig scores suspected model distillation / bulk scraping passively without altering responses.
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

// RiskThresholdConfig maps aggregate 0-100 risk scores to tiered actions and auto-ban durations.
type RiskThresholdConfig struct {
	WarnScore         int `yaml:"warn_score" json:"warn_score"`
	DegradeScore      int `yaml:"degrade_score" json:"degrade_score"`
	BlockScore        int `yaml:"block_score" json:"block_score"`
	AutoBanMinutes    int `yaml:"auto_ban_minutes" json:"auto_ban_minutes"`
	ScoreDecayMinutes int `yaml:"score_decay_minutes" json:"score_decay_minutes"`
}

// AlertingConfig configures asynchronous webhook alerting (Feishu/Lark cards or generic JSON).
type AlertingConfig struct {
	Enabled         bool   `yaml:"enabled" json:"enabled"`
	WebhookURL      string `yaml:"webhook_url,omitempty" json:"webhook_url,omitempty"`
	MinLevel        string `yaml:"min_level" json:"min_level"`
	CooldownSeconds int    `yaml:"cooldown_seconds" json:"cooldown_seconds"`
}

// DefaultPolicyConfig defines fallback policies when no explicit key or provider rule matches.
type DefaultPolicyConfig struct {
	KeyPolicy      DefaultKeyPolicy      `yaml:"key_policy" json:"key_policy"`
	UpstreamPolicy DefaultUpstreamPolicy `yaml:"upstream_policy" json:"upstream_policy"`
}

// DefaultKeyPolicy controls inbound API-key-to-client enforcement for unmatched keys.
type DefaultKeyPolicy struct {
	AllowedClients []string `yaml:"allowed_clients" json:"allowed_clients"`
	Action         string   `yaml:"action" json:"action"`
}

// DefaultUpstreamPolicy controls outbound client-to-upstream enforcement for unconfigured providers.
type DefaultUpstreamPolicy struct {
	CredentialScope string   `yaml:"credential_scope" json:"credential_scope"`
	AllowedClients  []string `yaml:"allowed_clients,omitempty" json:"allowed_clients,omitempty"`
	Action          string   `yaml:"action" json:"action"`
}

// KeyGroupRule applies a shared client-binding policy to keys matching prefixes or explicit key lists.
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

// APIKeyRule applies a client-binding policy to one specific client API key.
type APIKeyRule struct {
	APIKey                 string   `yaml:"api_key" json:"api_key"`
	Label                  string   `yaml:"label,omitempty" json:"label,omitempty"`
	AllowedClients         []string `yaml:"allowed_clients" json:"allowed_clients"`
	DetectionLevel         string   `yaml:"detection_level,omitempty" json:"detection_level,omitempty"`
	Action                 string   `yaml:"action" json:"action"`
	UpstreamActionOverride string   `yaml:"upstream_action_override,omitempty" json:"upstream_action_override,omitempty"`
	BypassUpstreamCheck    bool     `yaml:"bypass_upstream_check" json:"bypass_upstream_check"`
}

// UpstreamRule configures consistency requirements for one upstream provider key.
type UpstreamRule struct {
	CredentialScope string   `yaml:"credential_scope" json:"credential_scope"`
	AllowedClients  []string `yaml:"allowed_clients" json:"allowed_clients"`
	DetectionLevel  string   `yaml:"detection_level,omitempty" json:"detection_level,omitempty"`
	Action          string   `yaml:"action" json:"action"`
}

// CustomClientRule allows operators to recognize additional client types via header/UA regexes.
type CustomClientRule struct {
	ClientType       string            `yaml:"client_type" json:"client_type"`
	UserAgentPattern string            `yaml:"user_agent_pattern,omitempty" json:"user_agent_pattern,omitempty"`
	RequiredHeaders  map[string]string `yaml:"required_headers,omitempty" json:"required_headers,omitempty"`
	EntryProtocols   []string          `yaml:"entry_protocols,omitempty" json:"entry_protocols,omitempty"`
}

// CustomConflictRule lets operators add extra cross-client conflict markers for strict detection.
type CustomConflictRule struct {
	ClaimedClient string   `yaml:"claimed_client" json:"claimed_client"`
	ContainsAny   []string `yaml:"contains_any" json:"contains_any"`
	Reason        string   `yaml:"reason,omitempty" json:"reason,omitempty"`
}

type compiledCustomClient struct {
	clientType      ClientType
	userAgentRegex  *regexp.Regexp
	requiredHeaders map[string]string
	entryProtocols  map[string]struct{}
}

type compiledKeyRule struct {
	name                   string
	label                  string
	allowedClients         map[ClientType]struct{}
	allowedList            []string
	detectionLevel         string
	action                 string
	upstreamActionOverride string
	bypassUpstreamCheck    bool
	prefixes               []string
}

type compiledUpstreamRule struct {
	provider        string
	credentialScope string
	allowedClients  map[ClientType]struct{}
	allowedList     []string
	detectionLevel  string
	action          string
}

type compiledBehaviorGuard struct {
	cfg            BehaviorGuardConfig
	whitelistSet   map[string]struct{}
	datacenterNets []*net.IPNet
}

// compiledConfig holds an immutable, pre-indexed view of PluginConfig for lock-free reads.
type compiledConfig struct {
	raw             PluginConfig
	exactKeyRules   map[string]*compiledKeyRule
	groupRules      []*compiledKeyRule
	defaultKeyRule  *compiledKeyRule
	upstreamRules   map[string]*compiledUpstreamRule
	defaultUpstream *compiledUpstreamRule
	customClients   []compiledCustomClient
	behavior        compiledBehaviorGuard
}

func defaultBehaviorGuardConfig() BehaviorGuardConfig {
	return BehaviorGuardConfig{
		Enabled:           true,
		Mode:              BehaviorModeAudit,
		CallerIDHeaders:   []string{"X-Guard-Caller-Id"},
		TrustedIPHeaders:  []string{"X-Guard-Real-IP", "CF-Connecting-IP", "X-Real-IP", "X-Forwarded-For"},
		WhitelistCallers:  []string{},
		MaxTrackedCallers: 5000,
		Concurrency: ConcurrencyConfig{
			Enabled:                 true,
			CallerMaxConcurrency:    8,
			DegradedMaxConcurrency:  2,
			CallerMaxRPM:            60,
			CallerMaxBurst10s:       20,
			OAuthAuthMaxConcurrency: 4,
			LeaseTTLSeconds:         900,
			RetryAfterSeconds:       5,
		},
		MultiIP: MultiIPConfig{
			Enabled:                true,
			WindowMinutes:          10,
			OverlapSeconds:         60,
			WarnConcurrentSubnets:  2,
			AbuseConcurrentSubnets: 3,
		},
		AntiProxy: AntiProxyConfig{
			Enabled:            true,
			MaxDeviceIDs24h:    3,
			MaxUAVariants10m:   3,
			DetectProxyHeaders: true,
			DatacenterCIDRs:    []string{},
		},
		AntiDistill: AntiDistillConfig{
			Enabled:              true,
			MinSamples:           20,
			WindowSize:           50,
			LowCacheHitRatio:     0.10,
			HighSingleTurnRatio:  0.75,
			LowToolUsageRatio:    0.15,
			LowIntervalCV:        0.25,
			MaxActiveHours24h:    18,
			HighOutputInputRatio: 0.60,
		},
		Thresholds: RiskThresholdConfig{
			WarnScore:         40,
			DegradeScore:      65,
			BlockScore:        85,
			AutoBanMinutes:    30,
			ScoreDecayMinutes: 60,
		},
	}
}

func defaultAlertingConfig() AlertingConfig {
	return AlertingConfig{
		Enabled:         false,
		WebhookURL:      "",
		MinLevel:        RiskLevelDegrade,
		CooldownSeconds: 300,
	}
}

// defaultPluginConfig returns the safe default configuration (global_mode: audit).
func defaultPluginConfig() PluginConfig {
	return PluginConfig{
		Enabled:         true,
		Priority:        100,
		GlobalMode:      GlobalModeAudit,
		DetectionLevel:  DetectionStandard,
		ErrorDetailMode: ErrorDetailDetailed,
		RejectStatus:    defaultRejectStatus,
		AuditBufferSize: defaultAuditBufferSize,
		Defaults: DefaultPolicyConfig{
			KeyPolicy: DefaultKeyPolicy{
				AllowedClients: []string{},
				Action:         ActionAllow,
			},
			UpstreamPolicy: DefaultUpstreamPolicy{
				CredentialScope: ScopeOAuthOnly,
				AllowedClients:  []string{},
				Action:          ActionAudit,
			},
		},
		KeyGroups:   []KeyGroupRule{},
		APIKeyRules: []APIKeyRule{},
		UpstreamRules: map[string]UpstreamRule{
			"claude": {
				CredentialScope: ScopeAll,
				AllowedClients:  []string{string(ClientClaudeCode)},
				Action:          ActionReject,
			},
			"codex": {
				CredentialScope: ScopeAll,
				AllowedClients:  []string{string(ClientCodex)},
				Action:          ActionReject,
			},
			"gemini": {
				CredentialScope: ScopeOAuthOnly,
				AllowedClients:  []string{string(ClientGeminiCLI)},
				Action:          ActionAudit,
			},
			"openai-compatibility": {
				CredentialScope: ScopeOff,
				AllowedClients:  []string{},
				Action:          ActionAllow,
			},
		},
		BehaviorGuard:   defaultBehaviorGuardConfig(),
		UpstreamMonitor: defaultUpstreamMonitorConfig(),
		Alerting:        defaultAlertingConfig(),
		Storage:         defaultStorageConfig(),
	}
}

func defaultUpstreamMonitorConfig() UpstreamMonitorConfig {
	return UpstreamMonitorConfig{
		Enabled:                true,
		AlertOnPoison:          true,
		AutoIsolateEnabled:     false,
		IsolateThreshold400:    3,
		IsolateWindowMinutes:   5,
		IsolateDurationMinutes: 10,
		PoisonKeywords: []string{
			"thinking blocks cannot be modified",
			"invalid signature",
			"thinking signature",
			"revoked",
			"on_hold",
			"account_disabled",
			"organization_disabled",
			"invalid_grant",
			"unauthorized_client",
			"banned",
		},
	}
}

func extractSharedPolicy(cfg PluginConfig) SharedPolicyPayload {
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

func mergeSharedPolicy(local PluginConfig, shared SharedPolicyPayload) PluginConfig {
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

func defaultStorageConfig() StorageConfig {
	return StorageConfig{
		Driver:          StorageDriverSQLite,
		SQLitePath:      "./logs/client-guard.db",
		RetentionDays:   30,
		SyncIntervalSec: 3,
		Postgres: PostgresStoreConfig{
			Port:            5432,
			SSLMode:         "disable",
			TablePrefix:     "cg_",
			MaxOpenConns:    10,
			MaxIdleConns:    4,
			ConnMaxLifeSecs: 300,
		},
		MySQL: MySQLStoreConfig{
			Port:            3306,
			TablePrefix:     "cg_",
			MaxOpenConns:    10,
			MaxIdleConns:    4,
			ConnMaxLifeSecs: 300,
		},
	}
}

// parseAndCompileConfig parses YAML bytes, applies defaults, validates every field, and compiles lookup indexes.
func parseAndCompileConfig(rawYAML []byte) (*compiledConfig, error) {
	cfg := defaultPluginConfig()
	if len(rawYAML) > 0 {
		// Unmarshal into a fresh map presence detector first so explicitly supplied empty
		// upstream_rules do not get silently merged with defaults unless omitted.
		var rawMap map[string]any
		if errMap := yaml.Unmarshal(rawYAML, &rawMap); errMap != nil {
			return nil, fmt.Errorf("parse config yaml: %w", errMap)
		}
		if _, hasUpstream := rawMap["upstream_rules"]; hasUpstream {
			cfg.UpstreamRules = nil
		}
		if errUnmarshal := yaml.Unmarshal(rawYAML, &cfg); errUnmarshal != nil {
			return nil, fmt.Errorf("decode config yaml: %w", errUnmarshal)
		}
	}
	return compileConfig(cfg)
}

func compileConfig(cfg PluginConfig) (*compiledConfig, error) {
	cfg.GlobalMode = normalizeEnum(cfg.GlobalMode, GlobalModeAudit)
	if !isValidGlobalMode(cfg.GlobalMode) {
		return nil, fmt.Errorf("invalid global_mode %q (expected audit, enforce, or bypass)", cfg.GlobalMode)
	}

	cfg.DetectionLevel = normalizeEnum(cfg.DetectionLevel, DetectionStandard)
	if !isValidDetectionLevel(cfg.DetectionLevel) {
		return nil, fmt.Errorf("invalid detection_level %q (expected loose, standard, or strict)", cfg.DetectionLevel)
	}

	cfg.ErrorDetailMode = normalizeEnum(cfg.ErrorDetailMode, ErrorDetailDetailed)
	if cfg.ErrorDetailMode != ErrorDetailDetailed && cfg.ErrorDetailMode != ErrorDetailGeneric {
		return nil, fmt.Errorf("invalid error_detail_mode %q (expected detailed or generic)", cfg.ErrorDetailMode)
	}

	if cfg.RejectStatus == 0 {
		cfg.RejectStatus = defaultRejectStatus
	}
	if cfg.RejectStatus < 400 || cfg.RejectStatus > 599 {
		return nil, fmt.Errorf("invalid reject_status_code %d (expected 400-599)", cfg.RejectStatus)
	}

	if cfg.AuditBufferSize == 0 {
		cfg.AuditBufferSize = defaultAuditBufferSize
	}
	if cfg.AuditBufferSize < minAuditBufferSize || cfg.AuditBufferSize > maxAuditBufferSize {
		return nil, fmt.Errorf("invalid audit_buffer_size %d (expected %d-%d)", cfg.AuditBufferSize, minAuditBufferSize, maxAuditBufferSize)
	}

	cfg.Defaults.KeyPolicy.Action = normalizeEnum(cfg.Defaults.KeyPolicy.Action, ActionAllow)
	if !isValidKeyAction(cfg.Defaults.KeyPolicy.Action) {
		return nil, fmt.Errorf("invalid defaults.key_policy.action %q", cfg.Defaults.KeyPolicy.Action)
	}
	cfg.Defaults.KeyPolicy.AllowedClients = normalizeClientList(cfg.Defaults.KeyPolicy.AllowedClients)

	cfg.Defaults.UpstreamPolicy.CredentialScope = normalizeEnum(cfg.Defaults.UpstreamPolicy.CredentialScope, ScopeOAuthOnly)
	if !isValidScope(cfg.Defaults.UpstreamPolicy.CredentialScope) {
		return nil, fmt.Errorf("invalid defaults.upstream_policy.credential_scope %q", cfg.Defaults.UpstreamPolicy.CredentialScope)
	}
	cfg.Defaults.UpstreamPolicy.Action = normalizeEnum(cfg.Defaults.UpstreamPolicy.Action, ActionAudit)
	if !isValidUpstreamAction(cfg.Defaults.UpstreamPolicy.Action) {
		return nil, fmt.Errorf("invalid defaults.upstream_policy.action %q", cfg.Defaults.UpstreamPolicy.Action)
	}
	cfg.Defaults.UpstreamPolicy.AllowedClients = normalizeClientList(cfg.Defaults.UpstreamPolicy.AllowedClients)

	out := &compiledConfig{
		exactKeyRules: make(map[string]*compiledKeyRule, len(cfg.APIKeyRules)),
		groupRules:    make([]*compiledKeyRule, 0, len(cfg.KeyGroups)),
		upstreamRules: make(map[string]*compiledUpstreamRule, len(cfg.UpstreamRules)),
		customClients: make([]compiledCustomClient, 0, len(cfg.CustomClients)),
	}

	out.defaultKeyRule = &compiledKeyRule{
		name:           "defaults.key_policy",
		allowedClients: clientSet(cfg.Defaults.KeyPolicy.AllowedClients),
		allowedList:    cfg.Defaults.KeyPolicy.AllowedClients,
		detectionLevel: cfg.DetectionLevel,
		action:         cfg.Defaults.KeyPolicy.Action,
	}

	out.defaultUpstream = &compiledUpstreamRule{
		provider:        "default",
		credentialScope: cfg.Defaults.UpstreamPolicy.CredentialScope,
		allowedClients:  clientSet(cfg.Defaults.UpstreamPolicy.AllowedClients),
		allowedList:     cfg.Defaults.UpstreamPolicy.AllowedClients,
		detectionLevel:  cfg.DetectionLevel,
		action:          cfg.Defaults.UpstreamPolicy.Action,
	}

	// Compile exact API key rules.
	normalizedAPIKeyRules := make([]APIKeyRule, 0, len(cfg.APIKeyRules))
	for i, rule := range cfg.APIKeyRules {
		key := strings.TrimSpace(rule.APIKey)
		if key == "" {
			continue
		}
		rule.APIKey = key
		rule.Label = strings.TrimSpace(rule.Label)
		rule.AllowedClients = normalizeClientList(rule.AllowedClients)
		rule.DetectionLevel = normalizeEnum(rule.DetectionLevel, cfg.DetectionLevel)
		if !isValidDetectionLevel(rule.DetectionLevel) {
			return nil, fmt.Errorf("api_key_rules[%d]: invalid detection_level %q", i, rule.DetectionLevel)
		}
		rule.Action = normalizeEnum(rule.Action, ActionReject)
		if !isValidKeyAction(rule.Action) {
			return nil, fmt.Errorf("api_key_rules[%d]: invalid action %q", i, rule.Action)
		}
		rule.UpstreamActionOverride = strings.ToLower(strings.TrimSpace(rule.UpstreamActionOverride))
		if rule.UpstreamActionOverride != "" && !isValidUpstreamAction(rule.UpstreamActionOverride) {
			return nil, fmt.Errorf("api_key_rules[%d]: invalid upstream_action_override %q", i, rule.UpstreamActionOverride)
		}
		normalizedAPIKeyRules = append(normalizedAPIKeyRules, rule)
		ruleName := "api_key:" + maskAPIKey(key)
		if rule.Label != "" {
			ruleName = "api_key:" + rule.Label
		}
		out.exactKeyRules[key] = &compiledKeyRule{
			name:                   ruleName,
			label:                  rule.Label,
			allowedClients:         clientSet(rule.AllowedClients),
			allowedList:            rule.AllowedClients,
			detectionLevel:         rule.DetectionLevel,
			action:                 rule.Action,
			upstreamActionOverride: rule.UpstreamActionOverride,
			bypassUpstreamCheck:    rule.BypassUpstreamCheck,
		}
	}
	cfg.APIKeyRules = normalizedAPIKeyRules

	// Compile key group rules.
	normalizedGroups := make([]KeyGroupRule, 0, len(cfg.KeyGroups))
	for i, grp := range cfg.KeyGroups {
		grp.Name = strings.TrimSpace(grp.Name)
		if grp.Name == "" {
			grp.Name = fmt.Sprintf("group-%d", i+1)
		}
		grp.Prefixes = normalizeStringSlice(grp.Prefixes)
		grp.Keys = normalizeStringSlice(grp.Keys)
		grp.AllowedClients = normalizeClientList(grp.AllowedClients)
		grp.DetectionLevel = normalizeEnum(grp.DetectionLevel, cfg.DetectionLevel)
		if !isValidDetectionLevel(grp.DetectionLevel) {
			return nil, fmt.Errorf("key_groups[%d] (%s): invalid detection_level %q", i, grp.Name, grp.DetectionLevel)
		}
		grp.Action = normalizeEnum(grp.Action, ActionReject)
		if !isValidKeyAction(grp.Action) {
			return nil, fmt.Errorf("key_groups[%d] (%s): invalid action %q", i, grp.Name, grp.Action)
		}
		grp.UpstreamActionOverride = strings.ToLower(strings.TrimSpace(grp.UpstreamActionOverride))
		if grp.UpstreamActionOverride != "" && !isValidUpstreamAction(grp.UpstreamActionOverride) {
			return nil, fmt.Errorf("key_groups[%d] (%s): invalid upstream_action_override %q", i, grp.Name, grp.UpstreamActionOverride)
		}
		normalizedGroups = append(normalizedGroups, grp)

		compiled := &compiledKeyRule{
			name:                   "key_group:" + grp.Name,
			label:                  grp.Name,
			allowedClients:         clientSet(grp.AllowedClients),
			allowedList:            grp.AllowedClients,
			detectionLevel:         grp.DetectionLevel,
			action:                 grp.Action,
			upstreamActionOverride: grp.UpstreamActionOverride,
			bypassUpstreamCheck:    grp.BypassUpstreamCheck,
			prefixes:               grp.Prefixes,
		}
		for _, explicitKey := range grp.Keys {
			if _, exists := out.exactKeyRules[explicitKey]; !exists {
				out.exactKeyRules[explicitKey] = compiled
			}
		}
		if len(compiled.prefixes) > 0 {
			out.groupRules = append(out.groupRules, compiled)
		}
	}
	cfg.KeyGroups = normalizedGroups

	// Compile upstream provider rules.
	normalizedUpstreams := make(map[string]UpstreamRule, len(cfg.UpstreamRules))
	for providerRaw, rule := range cfg.UpstreamRules {
		provider := strings.ToLower(strings.TrimSpace(providerRaw))
		if provider == "" {
			continue
		}
		rule.CredentialScope = normalizeEnum(rule.CredentialScope, ScopeOAuthOnly)
		if !isValidScope(rule.CredentialScope) {
			return nil, fmt.Errorf("upstream_rules.%s: invalid credential_scope %q", provider, rule.CredentialScope)
		}
		rule.AllowedClients = normalizeClientList(rule.AllowedClients)
		rule.DetectionLevel = normalizeEnum(rule.DetectionLevel, cfg.DetectionLevel)
		if !isValidDetectionLevel(rule.DetectionLevel) {
			return nil, fmt.Errorf("upstream_rules.%s: invalid detection_level %q", provider, rule.DetectionLevel)
		}
		rule.Action = normalizeEnum(rule.Action, ActionReject)
		if !isValidUpstreamAction(rule.Action) {
			return nil, fmt.Errorf("upstream_rules.%s: invalid action %q", provider, rule.Action)
		}
		normalizedUpstreams[provider] = rule
		out.upstreamRules[provider] = &compiledUpstreamRule{
			provider:        provider,
			credentialScope: rule.CredentialScope,
			allowedClients:  clientSet(rule.AllowedClients),
			allowedList:     rule.AllowedClients,
			detectionLevel:  rule.DetectionLevel,
			action:          rule.Action,
		}
	}
	cfg.UpstreamRules = normalizedUpstreams

	// Compile custom client definitions.
	for i, custom := range cfg.CustomClients {
		ct := strings.ToLower(strings.TrimSpace(custom.ClientType))
		if ct == "" {
			continue
		}
		entry := compiledCustomClient{
			clientType:      ClientType(ct),
			requiredHeaders: make(map[string]string, len(custom.RequiredHeaders)),
			entryProtocols:  make(map[string]struct{}, len(custom.EntryProtocols)),
		}
		if pattern := strings.TrimSpace(custom.UserAgentPattern); pattern != "" {
			compiledRegex, errCompile := regexp.Compile(pattern)
			if errCompile != nil {
				return nil, fmt.Errorf("custom_clients[%d] (%s): invalid user_agent_pattern: %w", i, ct, errCompile)
			}
			entry.userAgentRegex = compiledRegex
		}
		for hk, hv := range custom.RequiredHeaders {
			hk = strings.TrimSpace(hk)
			if hk != "" {
				entry.requiredHeaders[hk] = strings.TrimSpace(hv)
			}
		}
		for _, proto := range custom.EntryProtocols {
			proto = strings.ToLower(strings.TrimSpace(proto))
			if proto != "" {
				entry.entryProtocols[proto] = struct{}{}
			}
		}
		if entry.userAgentRegex == nil && len(entry.requiredHeaders) == 0 {
			return nil, fmt.Errorf("custom_clients[%d] (%s): at least one of user_agent_pattern or required_headers is required", i, ct)
		}
		out.customClients = append(out.customClients, entry)
	}

	compiledBehavior, errBehavior := compileBehaviorGuardConfig(&cfg.BehaviorGuard)
	if errBehavior != nil {
		return nil, errBehavior
	}
	out.behavior = compiledBehavior

	normalizeUpstreamMonitorConfig(&cfg.UpstreamMonitor)

	if errAlert := normalizeAndValidateAlertingConfig(&cfg.Alerting); errAlert != nil {
		return nil, errAlert
	}

	if errStore := normalizeAndValidateStorageConfig(&cfg.Storage); errStore != nil {
		return nil, errStore
	}

	out.raw = cfg
	return out, nil
}

func compileBehaviorGuardConfig(bg *BehaviorGuardConfig) (compiledBehaviorGuard, error) {
	defaults := defaultBehaviorGuardConfig()
	bg.Mode = normalizeEnum(bg.Mode, defaults.Mode)
	if !isValidBehaviorMode(bg.Mode) {
		return compiledBehaviorGuard{}, fmt.Errorf("invalid behavior_guard.mode %q (expected audit, enforce, or off)", bg.Mode)
	}
	if bg.CallerIDHeaders = normalizeStringSlice(bg.CallerIDHeaders); len(bg.CallerIDHeaders) == 0 {
		bg.CallerIDHeaders = append([]string(nil), defaults.CallerIDHeaders...)
	}
	if bg.TrustedIPHeaders = normalizeStringSlice(bg.TrustedIPHeaders); len(bg.TrustedIPHeaders) == 0 {
		bg.TrustedIPHeaders = append([]string(nil), defaults.TrustedIPHeaders...)
	}
	bg.WhitelistCallers = normalizeStringSlice(bg.WhitelistCallers)
	if bg.WhitelistCallers == nil {
		bg.WhitelistCallers = []string{}
	}
	if bg.MaxTrackedCallers <= 0 {
		bg.MaxTrackedCallers = defaults.MaxTrackedCallers
	}
	if bg.MaxTrackedCallers > 100000 {
		bg.MaxTrackedCallers = 100000
	}

	// Concurrency defaults & bounds.
	c := &bg.Concurrency
	if c.CallerMaxConcurrency < 0 {
		return compiledBehaviorGuard{}, fmt.Errorf("behavior_guard.concurrency.caller_max_concurrency must be >= 0")
	}
	if c.DegradedMaxConcurrency <= 0 {
		c.DegradedMaxConcurrency = defaults.Concurrency.DegradedMaxConcurrency
	}
	if c.CallerMaxRPM < 0 || c.CallerMaxBurst10s < 0 || c.OAuthAuthMaxConcurrency < 0 {
		return compiledBehaviorGuard{}, fmt.Errorf("behavior_guard.concurrency limits must be >= 0")
	}
	if c.LeaseTTLSeconds <= 0 {
		c.LeaseTTLSeconds = defaults.Concurrency.LeaseTTLSeconds
	}
	if c.RetryAfterSeconds <= 0 {
		c.RetryAfterSeconds = defaults.Concurrency.RetryAfterSeconds
	}

	// Multi-IP defaults & bounds.
	m := &bg.MultiIP
	if m.WindowMinutes <= 0 {
		m.WindowMinutes = defaults.MultiIP.WindowMinutes
	}
	if m.OverlapSeconds <= 0 {
		m.OverlapSeconds = defaults.MultiIP.OverlapSeconds
	}
	if m.WarnConcurrentSubnets <= 0 {
		m.WarnConcurrentSubnets = defaults.MultiIP.WarnConcurrentSubnets
	}
	if m.AbuseConcurrentSubnets <= 0 {
		m.AbuseConcurrentSubnets = defaults.MultiIP.AbuseConcurrentSubnets
	}
	if m.AbuseConcurrentSubnets < m.WarnConcurrentSubnets {
		m.AbuseConcurrentSubnets = m.WarnConcurrentSubnets
	}

	// Anti-proxy defaults & CIDR parsing.
	p := &bg.AntiProxy
	if p.MaxDeviceIDs24h <= 0 {
		p.MaxDeviceIDs24h = defaults.AntiProxy.MaxDeviceIDs24h
	}
	if p.MaxUAVariants10m <= 0 {
		p.MaxUAVariants10m = defaults.AntiProxy.MaxUAVariants10m
	}
	p.DatacenterCIDRs = normalizeStringSlice(p.DatacenterCIDRs)
	if p.DatacenterCIDRs == nil {
		p.DatacenterCIDRs = []string{}
	}
	parsedNets := make([]*net.IPNet, 0, len(p.DatacenterCIDRs))
	for i, rawCIDR := range p.DatacenterCIDRs {
		if !strings.Contains(rawCIDR, "/") {
			if ip := net.ParseIP(rawCIDR); ip != nil {
				if ip.To4() != nil {
					rawCIDR += "/32"
				} else {
					rawCIDR += "/128"
				}
			}
		}
		_, ipNet, errCIDR := net.ParseCIDR(rawCIDR)
		if errCIDR != nil {
			return compiledBehaviorGuard{}, fmt.Errorf("behavior_guard.anti_proxy.datacenter_cidrs[%d] (%q): %w", i, rawCIDR, errCIDR)
		}
		parsedNets = append(parsedNets, ipNet)
	}

	// Anti-distillation defaults & bounds.
	d := &bg.AntiDistill
	if d.MinSamples <= 0 {
		d.MinSamples = defaults.AntiDistill.MinSamples
	}
	if d.WindowSize <= 0 {
		d.WindowSize = defaults.AntiDistill.WindowSize
	}
	if d.WindowSize < d.MinSamples {
		d.WindowSize = d.MinSamples
	}
	if d.WindowSize > 500 {
		d.WindowSize = 500
	}
	if d.LowCacheHitRatio <= 0 || d.LowCacheHitRatio > 1 {
		d.LowCacheHitRatio = defaults.AntiDistill.LowCacheHitRatio
	}
	if d.HighSingleTurnRatio <= 0 || d.HighSingleTurnRatio > 1 {
		d.HighSingleTurnRatio = defaults.AntiDistill.HighSingleTurnRatio
	}
	if d.LowToolUsageRatio <= 0 || d.LowToolUsageRatio > 1 {
		d.LowToolUsageRatio = defaults.AntiDistill.LowToolUsageRatio
	}
	if d.LowIntervalCV <= 0 || d.LowIntervalCV > 2 {
		d.LowIntervalCV = defaults.AntiDistill.LowIntervalCV
	}
	if d.MaxActiveHours24h <= 0 || d.MaxActiveHours24h > 24 {
		d.MaxActiveHours24h = defaults.AntiDistill.MaxActiveHours24h
	}
	if d.HighOutputInputRatio <= 0 {
		d.HighOutputInputRatio = defaults.AntiDistill.HighOutputInputRatio
	}

	// Risk thresholds.
	t := &bg.Thresholds
	if t.WarnScore <= 0 {
		t.WarnScore = defaults.Thresholds.WarnScore
	}
	if t.DegradeScore <= 0 {
		t.DegradeScore = defaults.Thresholds.DegradeScore
	}
	if t.BlockScore <= 0 {
		t.BlockScore = defaults.Thresholds.BlockScore
	}
	if t.WarnScore >= t.DegradeScore || t.DegradeScore >= t.BlockScore || t.BlockScore > 100 {
		return compiledBehaviorGuard{}, fmt.Errorf("behavior_guard.thresholds must satisfy 0 < warn_score (%d) < degrade_score (%d) < block_score (%d) <= 100", t.WarnScore, t.DegradeScore, t.BlockScore)
	}
	if t.AutoBanMinutes < 0 {
		t.AutoBanMinutes = defaults.Thresholds.AutoBanMinutes
	}
	if t.ScoreDecayMinutes <= 0 {
		t.ScoreDecayMinutes = defaults.Thresholds.ScoreDecayMinutes
	}

	whitelist := make(map[string]struct{}, len(bg.WhitelistCallers))
	for _, item := range bg.WhitelistCallers {
		whitelist[strings.TrimSpace(item)] = struct{}{}
	}

	return compiledBehaviorGuard{
		cfg:            *bg,
		whitelistSet:   whitelist,
		datacenterNets: parsedNets,
	}, nil
}

func normalizeUpstreamMonitorConfig(um *UpstreamMonitorConfig) {
	defaults := defaultUpstreamMonitorConfig()
	if um.IsolateThreshold400 <= 0 {
		um.IsolateThreshold400 = defaults.IsolateThreshold400
	}
	if um.IsolateWindowMinutes <= 0 {
		um.IsolateWindowMinutes = defaults.IsolateWindowMinutes
	}
	if um.IsolateDurationMinutes <= 0 {
		um.IsolateDurationMinutes = defaults.IsolateDurationMinutes
	}
	cleaned := make([]string, 0, len(um.PoisonKeywords))
	for _, kw := range um.PoisonKeywords {
		kw = strings.ToLower(strings.TrimSpace(kw))
		if kw != "" {
			cleaned = append(cleaned, kw)
		}
	}
	if len(cleaned) == 0 {
		cleaned = append([]string(nil), defaults.PoisonKeywords...)
	}
	um.PoisonKeywords = cleaned
}

func normalizeAndValidateAlertingConfig(ac *AlertingConfig) error {
	defaults := defaultAlertingConfig()
	ac.WebhookURL = strings.TrimSpace(ac.WebhookURL)
	ac.MinLevel = normalizeEnum(ac.MinLevel, defaults.MinLevel)
	if !isValidAlertLevel(ac.MinLevel) {
		return fmt.Errorf("invalid alerting.min_level %q (expected warn, degrade, or block)", ac.MinLevel)
	}
	if ac.CooldownSeconds <= 0 {
		ac.CooldownSeconds = defaults.CooldownSeconds
	}
	if ac.WebhookURL != "" {
		parsed, errParse := url.Parse(ac.WebhookURL)
		if errParse != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || strings.TrimSpace(parsed.Host) == "" {
			return fmt.Errorf("invalid alerting.webhook_url %q (must be a valid http/https URL)", ac.WebhookURL)
		}
	}
	return nil
}

var (
	tablePrefixRegex = regexp.MustCompile(`^[a-zA-Z0-9_]{0,24}$`)
	pgSchemaRegex    = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`)
)

func normalizeAndValidateStorageConfig(sc *StorageConfig) error {
	defaults := defaultStorageConfig()
	sc.Driver = normalizeEnum(sc.Driver, defaults.Driver)
	if sc.Driver == "postgresql" || sc.Driver == "pgsql" || sc.Driver == "pg" {
		sc.Driver = StorageDriverPostgres
	}
	switch sc.Driver {
	case StorageDriverMemory, StorageDriverSQLite, StorageDriverPostgres, StorageDriverMySQL:
	default:
		return fmt.Errorf("invalid storage.driver %q (expected sqlite, postgres, mysql, or memory)", sc.Driver)
	}
	sc.NodeID = strings.TrimSpace(sc.NodeID)
	sc.SQLitePath = strings.TrimSpace(sc.SQLitePath)
	if sc.SQLitePath == "" {
		sc.SQLitePath = defaults.SQLitePath
	}
	if sc.RetentionDays < 0 {
		sc.RetentionDays = defaults.RetentionDays
	}
	if sc.SyncIntervalSec <= 0 {
		sc.SyncIntervalSec = defaults.SyncIntervalSec
	}
	if sc.SyncIntervalSec > 300 {
		sc.SyncIntervalSec = 300
	}

	p := &sc.Postgres
	p.DSN = strings.TrimSpace(p.DSN)
	p.Host = strings.TrimSpace(p.Host)
	p.User = strings.TrimSpace(p.User)
	p.PasswordEnv = strings.TrimSpace(p.PasswordEnv)
	p.Database = strings.TrimSpace(p.Database)
	p.Schema = strings.TrimSpace(p.Schema)
	p.SSLMode = strings.ToLower(strings.TrimSpace(p.SSLMode))
	p.Params = strings.TrimSpace(p.Params)
	p.TablePrefix = strings.TrimSpace(p.TablePrefix)
	if p.TablePrefix == "" {
		p.TablePrefix = defaults.Postgres.TablePrefix
	}
	if !tablePrefixRegex.MatchString(p.TablePrefix) {
		return fmt.Errorf("invalid storage.postgres.table_prefix %q (only alphanumeric and underscore allowed, max 24 chars)", p.TablePrefix)
	}
	if p.Schema != "" && !pgSchemaRegex.MatchString(p.Schema) {
		return fmt.Errorf("invalid storage.postgres.schema %q (only valid SQL identifier allowed)", p.Schema)
	}
	if p.SSLMode == "" {
		p.SSLMode = defaults.Postgres.SSLMode
	}
	switch p.SSLMode {
	case "disable", "allow", "prefer", "require", "verify-ca", "verify-full":
	default:
		return fmt.Errorf("invalid storage.postgres.ssl_mode %q", p.SSLMode)
	}
	if p.Port <= 0 {
		p.Port = defaults.Postgres.Port
	}
	if p.MaxOpenConns <= 0 {
		p.MaxOpenConns = defaults.Postgres.MaxOpenConns
	}
	if p.MaxIdleConns <= 0 {
		p.MaxIdleConns = defaults.Postgres.MaxIdleConns
	}
	if p.ConnMaxLifeSecs <= 0 {
		p.ConnMaxLifeSecs = defaults.Postgres.ConnMaxLifeSecs
	}
	if sc.Driver == StorageDriverPostgres && p.DSN == "" {
		if p.Host == "" || p.User == "" || p.Database == "" {
			return fmt.Errorf("storage.postgres requires either dsn or host, user, and database")
		}
	}

	m := &sc.MySQL
	m.DSN = strings.TrimSpace(m.DSN)
	m.Host = strings.TrimSpace(m.Host)
	m.User = strings.TrimSpace(m.User)
	m.PasswordEnv = strings.TrimSpace(m.PasswordEnv)
	m.Database = strings.TrimSpace(m.Database)
	m.Params = strings.TrimSpace(m.Params)
	m.TablePrefix = strings.TrimSpace(m.TablePrefix)
	if m.TablePrefix == "" {
		m.TablePrefix = defaults.MySQL.TablePrefix
	}
	if !tablePrefixRegex.MatchString(m.TablePrefix) {
		return fmt.Errorf("invalid storage.mysql.table_prefix %q (only alphanumeric and underscore allowed, max 24 chars)", m.TablePrefix)
	}
	if m.Port <= 0 {
		m.Port = defaults.MySQL.Port
	}
	if m.MaxOpenConns <= 0 {
		m.MaxOpenConns = defaults.MySQL.MaxOpenConns
	}
	if m.MaxIdleConns <= 0 {
		m.MaxIdleConns = defaults.MySQL.MaxIdleConns
	}
	if m.ConnMaxLifeSecs <= 0 {
		m.ConnMaxLifeSecs = defaults.MySQL.ConnMaxLifeSecs
	}
	if sc.Driver == StorageDriverMySQL && m.DSN == "" {
		if m.Host == "" || m.User == "" || m.Database == "" {
			return fmt.Errorf("storage.mysql requires either dsn or host, user, and database")
		}
	}
	return nil
}

func (c *compiledConfig) matchKeyRule(apiKey string) *compiledKeyRule {
	if c == nil {
		return nil
	}
	if apiKey != "" {
		if exact, ok := c.exactKeyRules[apiKey]; ok {
			return exact
		}
		for _, grp := range c.groupRules {
			for _, prefix := range grp.prefixes {
				if strings.HasPrefix(apiKey, prefix) {
					return grp
				}
			}
		}
	}
	return c.defaultKeyRule
}

func (c *compiledConfig) matchUpstreamRule(provider string) *compiledUpstreamRule {
	if c == nil {
		return nil
	}
	key := canonicalProviderKey(provider)
	if rule, ok := c.upstreamRules[key]; ok {
		return rule
	}
	return c.defaultUpstream
}

func canonicalProviderKey(provider string) string {
	p := strings.ToLower(strings.TrimSpace(provider))
	switch {
	case p == "anthropic":
		return "claude"
	case p == "openai-response" || p == "codex-ws":
		return "codex"
	case p == "gemini-cli" || p == "gemini-interactions" || p == "interactions":
		return "gemini"
	case strings.HasPrefix(p, "openai-compat"):
		return "openai-compatibility"
	default:
		return p
	}
}

func pluginConfigFields() []pluginapi.ConfigField {
	return []pluginapi.ConfigField{
		{
			Name:        "global_mode",
			Type:        pluginapi.ConfigFieldTypeEnum,
			Default:     GlobalModeAudit,
			EnumValues:  []string{GlobalModeAudit, GlobalModeEnforce, GlobalModeBypass},
			Description: "Global mode: audit (observe only), enforce (apply actions), or bypass (allow all).",
		},
		{
			Name:        "detection_level",
			Type:        pluginapi.ConfigFieldTypeEnum,
			Default:     DetectionStandard,
			EnumValues:  []string{DetectionLoose, DetectionStandard, DetectionStrict},
			Description: "Default client fingerprint strictness: loose, standard, or strict.",
		},
		{
			Name:        "error_detail_mode",
			Type:        pluginapi.ConfigFieldTypeEnum,
			Default:     ErrorDetailDetailed,
			EnumValues:  []string{ErrorDetailDetailed, ErrorDetailGeneric},
			Description: "Whether 403 rejection responses return detailed reasons or a generic policy message.",
		},
		{
			Name:        "reject_status_code",
			Type:        pluginapi.ConfigFieldTypeInteger,
			Default:     defaultRejectStatus,
			Description: "HTTP status code returned when a request is rejected (default 403).",
		},
		{
			Name:        "audit_buffer_size",
			Type:        pluginapi.ConfigFieldTypeInteger,
			Default:     defaultAuditBufferSize,
			Description: "Maximum number of recent audit/rejection events retained in memory (10-5000).",
		},
		{
			Name:        "defaults",
			Type:        pluginapi.ConfigFieldTypeObject,
			Description: "Fallback key and upstream consistency policies.",
		},
		{
			Name:        "key_groups",
			Type:        pluginapi.ConfigFieldTypeArray,
			Description: "Prefix-based or grouped API key client-binding policies.",
		},
		{
			Name:        "api_key_rules",
			Type:        pluginapi.ConfigFieldTypeArray,
			Description: "Per-API-key client-binding policies.",
		},
		{
			Name:        "upstream_rules",
			Type:        pluginapi.ConfigFieldTypeObject,
			Description: "Per-provider upstream client consistency rules.",
		},
		{
			Name:        "custom_clients",
			Type:        pluginapi.ConfigFieldTypeArray,
			Description: "Optional custom client detection definitions (UA regex / headers).",
		},
		{
			Name:        "behavior_guard",
			Type:        pluginapi.ConfigFieldTypeObject,
			Description: "v2 behavioral risk control settings (concurrency, multi-IP, anti-proxy, anti-distillation).",
		},
		{
			Name:        "alerting",
			Type:        pluginapi.ConfigFieldTypeObject,
			Description: "Optional asynchronous webhook alerting (Feishu/Lark cards or generic JSON).",
		},
	}
}

func normalizeEnum(val, fallback string) string {
	trimmed := strings.ToLower(strings.TrimSpace(val))
	if trimmed == "" {
		return fallback
	}
	return trimmed
}

func normalizeClientList(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, item := range in {
		v := strings.ToLower(strings.TrimSpace(item))
		if v == "" {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func normalizeStringSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, item := range in {
		v := strings.TrimSpace(item)
		if v == "" {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func clientSet(list []string) map[ClientType]struct{} {
	set := make(map[ClientType]struct{}, len(list))
	for _, item := range list {
		set[ClientType(item)] = struct{}{}
	}
	return set
}

func isValidGlobalMode(v string) bool {
	return v == GlobalModeAudit || v == GlobalModeEnforce || v == GlobalModeBypass
}

func isValidDetectionLevel(v string) bool {
	return v == DetectionLoose || v == DetectionStandard || v == DetectionStrict
}

func isValidKeyAction(v string) bool {
	return v == ActionAllow || v == ActionAudit || v == ActionReject
}

func isValidUpstreamAction(v string) bool {
	return v == ActionAllow || v == ActionAudit || v == ActionReject || v == ActionFallback
}

func isValidScope(v string) bool {
	return v == ScopeAll || v == ScopeOAuthOnly || v == ScopeOff
}

func isValidBehaviorMode(v string) bool {
	return v == BehaviorModeAudit || v == BehaviorModeEnforce || v == BehaviorModeOff
}

func isValidAlertLevel(v string) bool {
	return v == RiskLevelWarn || v == RiskLevelDegrade || v == RiskLevelBlock
}

func riskLevelRank(level string) int {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case RiskLevelBlock:
		return 3
	case RiskLevelDegrade:
		return 2
	case RiskLevelWarn:
		return 1
	default:
		return 0
	}
}
