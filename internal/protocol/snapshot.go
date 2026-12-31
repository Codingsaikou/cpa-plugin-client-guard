package protocol

import (
	"strings"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
)

const (
	DecisionBlock   = "block"
	DecisionDegrade = "degrade"

	DecisionSourceAutoRisk          = "auto_risk"
	DecisionSourceAutoPoison        = "auto_poison"
	DecisionSourceAutoContentSafety = "auto_content_safety"
	DecisionSourceManual            = "manual"

	LimitScopePerOAuthAuth = "per_oauth_auth"
	LimitScopePerCaller    = "per_caller"
	LimitScopePerNode      = "per_node"
)

// ModelRateLimitRule defines a generic wildcard model concurrency & RPM/RPH gate.
// Evaluated per scope: a matching enabled node-specific rule overrides any global rule
// within the same scope (first match wins within each tier).
type ModelRateLimitRule struct {
	ID               string   `json:"id,omitempty"`
	Name             string   `json:"name,omitempty"`
	ModelPattern     string   `json:"model_pattern"`   // comma-separated glob patterns, e.g. "claude-fable-5*,claude-opus-*" or "*"
	Scope            string   `json:"scope"`           // per_oauth_auth | per_caller | per_node
	Nodes            []string `json:"nodes,omitempty"` // empty = all nodes (global default); non-empty = override only on listed CPA nodes
	Enabled          bool     `json:"enabled"`
	MaxConcurrency   int      `json:"max_concurrency"`    // 0 = unlimited
	MaxRPM           int      `json:"max_rpm"`            // 0 = unlimited (60s sliding window)
	MaxRPH           int      `json:"max_rph"`            // 0 = unlimited (60m sliding window)
	FallbackOnExceed bool     `json:"fallback_on_exceed"` // for per_oauth_auth: true -> credential fallback, false -> 429
}

// IsNodeSpecific reports whether this rule targets specific CPA nodes instead of all nodes.
func (r ModelRateLimitRule) IsNodeSpecific() bool {
	for _, n := range r.Nodes {
		if strings.TrimSpace(n) != "" {
			return true
		}
	}
	return false
}

// AppliesToNode reports whether this rule applies to nodeID.
// Global rules (empty Nodes) apply to all nodes; node-specific rules match case-insensitively.
func (r ModelRateLimitRule) AppliesToNode(nodeID string) bool {
	if !r.IsNodeSpecific() {
		return true
	}
	target := strings.TrimSpace(nodeID)
	if target == "" {
		return false
	}
	for _, n := range r.Nodes {
		if strings.EqualFold(strings.TrimSpace(n), target) {
			return true
		}
	}
	return false
}

// NormalizeModelRateLimitNodes trims and deduplicates node IDs while preserving order.
func NormalizeModelRateLimitNodes(nodes []string) []string {
	if len(nodes) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(nodes))
	out := make([]string, 0, len(nodes))
	for _, raw := range nodes {
		n := strings.TrimSpace(raw)
		if n == "" {
			continue
		}
		key := strings.ToLower(n)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// CloneModelRateLimitRules returns a deep copy of rules so snapshot readers cannot alias mutable slices.
func CloneModelRateLimitRules(rules []ModelRateLimitRule) []ModelRateLimitRule {
	if len(rules) == 0 {
		return nil
	}
	out := make([]ModelRateLimitRule, len(rules))
	for i, r := range rules {
		if len(r.Nodes) > 0 {
			r.Nodes = append([]string(nil), r.Nodes...)
		}
		out[i] = r
	}
	return out
}

// UpstreamGuardRule defines the simplified v3 upstream provider consistency rule.
type UpstreamGuardRule struct {
	CredentialScope string   `json:"credential_scope"` // oauth_only | all | off
	AllowedClients  []string `json:"allowed_clients"`
	DetectionLevel  string   `json:"detection_level"` // loose | standard | strict
	Action          string   `json:"action"`          // reject | fallback | audit | allow
}

// PolicyConfig is the streamlined v3 control-plane policy model:
// 1 global master valve + 3 crisp rule sets (upstream guard, behavior analytics, whitelist/custom).
type PolicyConfig struct {
	GlobalMode      string            `json:"global_mode"`          // audit | enforce | bypass
	NodeModes       map[string]string `json:"node_modes,omitempty"` // optional per-node mode override: node_id -> audit | enforce | bypass
	DetectionLevel  string            `json:"detection_level"`      // loose | standard | strict
	ErrorDetailMode string            `json:"error_detail_mode"`    // detailed | generic
	RejectStatus    int               `json:"reject_status_code"`

	// 1. Upstream provider OAuth consistency, per-OAuth concurrency, quota guard, and generic per-model gates.
	UpstreamRules            map[string]UpstreamGuardRule `json:"upstream_rules"`
	OAuthAuthMaxConcurrency  int                          `json:"oauth_auth_max_concurrency"`
	OAuthLeaseTTLSeconds     int                          `json:"oauth_lease_ttl_seconds"`
	OAuthConcurrencyFallback bool                         `json:"oauth_concurrency_fallback"`
	OAuthQuotaGuard          OAuthQuotaGuardConfig        `json:"oauth_quota_guard"`
	NewAPIChannelSync        NewAPIChannelSyncConfig      `json:"newapi_channel_sync,omitempty"`
	ModelRateLimits          []ModelRateLimitRule         `json:"model_rate_limits,omitempty"`

	// 2. Cluster-wide behavior analytics (evaluated centrally on control-plane).
	AntiProxy       config.AntiProxyConfig       `json:"anti_proxy"`
	MultiIP         config.MultiIPConfig         `json:"multi_ip"`
	AntiDistill     config.AntiDistillConfig     `json:"anti_distill"`
	Thresholds      config.RiskThresholdConfig   `json:"thresholds"`
	UpstreamMonitor config.UpstreamMonitorConfig `json:"upstream_monitor"`

	// 3. Whitelist, header mapping, custom clients & conflicts, and alerting.
	CallerIDHeaders  []string                    `json:"caller_id_headers"`
	TrustedIPHeaders []string                    `json:"trusted_ip_headers"`
	WhitelistCallers []string                    `json:"whitelist_callers"`
	CustomClients    []config.CustomClientRule   `json:"custom_clients"`
	CustomConflicts  []config.CustomConflictRule `json:"custom_conflicts"`
	Alerting         config.AlertingConfig       `json:"alerting"`
	RetentionDays    int                         `json:"retention_days"`
}

// DecisionEntry represents an active cluster-wide enforcement decision (block or degrade)
// applied across all CPA agents within 3 seconds.
type DecisionEntry struct {
	ID           int64      `json:"id,omitempty"`
	CallerID     string     `json:"caller_id"`
	UserID       int64      `json:"user_id,omitempty"`
	Username     string     `json:"username,omitempty"`
	Action       string     `json:"action"` // block | degrade
	Source       string     `json:"source"` // auto_risk | auto_poison | manual
	Reason       string     `json:"reason,omitempty"`
	CreatedBy    string     `json:"created_by,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	NewAPIBanned bool       `json:"newapi_banned,omitempty"`
	Active       bool       `json:"active"`
}

// ContentFilterAutoBanSnapshot syncs deterministic high-risk content-refusal rules
// to thin CPA agents for 0ms local pre-banning before the control-plane snapshot roundtrip completes.
type ContentFilterAutoBanSnapshot struct {
	Enabled   bool     `json:"enabled"`
	Keywords  []string `json:"keywords,omitempty"`
	Threshold int      `json:"threshold,omitempty"`
}

// RuntimeSnapshot is the tiny JSON bundle polled/pushed to thin CPA agents
// (with ETag / 304 Not Modified and optional long-poll support).
type RuntimeSnapshot struct {
	Revision                 int64                        `json:"revision"`
	GeneratedAt              time.Time                    `json:"generated_at"`
	GlobalMode               string                       `json:"global_mode"`
	NodeModes                map[string]string            `json:"node_modes,omitempty"`
	DetectionLevel           string                       `json:"detection_level"`
	ErrorDetailMode          string                       `json:"error_detail_mode"`
	RejectStatus             int                          `json:"reject_status_code"`
	UpstreamRules            map[string]UpstreamGuardRule `json:"upstream_rules"`
	OAuthAuthMaxConcurrency  int                          `json:"oauth_auth_max_concurrency"`
	OAuthLeaseTTLSeconds     int                          `json:"oauth_lease_ttl_seconds"`
	OAuthConcurrencyFallback bool                         `json:"oauth_concurrency_fallback"`
	OAuthQuotaGuard          OAuthQuotaGuardConfig        `json:"oauth_quota_guard"`
	ContentFilterAutoBan     ContentFilterAutoBanSnapshot `json:"content_filter_auto_ban"`
	ModelRateLimits          []ModelRateLimitRule         `json:"model_rate_limits,omitempty"`
	CallerIDHeaders          []string                     `json:"caller_id_headers"`
	TrustedIPHeaders         []string                     `json:"trusted_ip_headers"`
	WhitelistCallers         []string                     `json:"whitelist_callers"`
	CustomClients            []config.CustomClientRule    `json:"custom_clients,omitempty"`
	CustomConflicts          []config.CustomConflictRule  `json:"custom_conflicts,omitempty"`
	BannedCallers            map[string]DecisionEntry     `json:"banned_callers,omitempty"`
	DegradedCallers          map[string]DecisionEntry     `json:"degraded_callers,omitempty"`
	DailyBudgetPausedAuths   map[string]time.Time         `json:"daily_budget_paused_auths,omitempty"` // auth_id -> CST next-day resume time
	CallerAliases            map[string]string            `json:"caller_aliases,omitempty"`            // wire caller_id -> canonical user:<id> for multi-key rate limit merging
}

// EffectiveModeForNode resolves the effective enforcement mode for a given CPA node ID,
// preferring an explicit per-node override in NodeModes over GlobalMode.
func (p PolicyConfig) EffectiveModeForNode(nodeID string) string {
	return resolveNodeMode(p.GlobalMode, p.NodeModes, nodeID)
}

// EffectiveModeForNode resolves the effective enforcement mode for a given CPA node ID.
func (s RuntimeSnapshot) EffectiveModeForNode(nodeID string) string {
	return resolveNodeMode(s.GlobalMode, s.NodeModes, nodeID)
}

func resolveNodeMode(globalMode string, nodeModes map[string]string, nodeID string) string {
	id := strings.TrimSpace(nodeID)
	if id != "" && len(nodeModes) > 0 {
		if m, ok := nodeModes[id]; ok {
			m = config.NormalizeEnum(m, "")
			if m == config.GlobalModeAudit || m == config.GlobalModeEnforce || m == config.GlobalModeBypass {
				return m
			}
		}
	}
	gm := config.NormalizeEnum(globalMode, config.GlobalModeAudit)
	if gm != config.GlobalModeAudit && gm != config.GlobalModeEnforce && gm != config.GlobalModeBypass {
		return config.GlobalModeAudit
	}
	return gm
}

// DefaultPolicyConfig returns safe, production-ready v3 defaults (audit mode first).
func DefaultPolicyConfig() PolicyConfig {
	return PolicyConfig{
		GlobalMode:      config.GlobalModeAudit,
		DetectionLevel:  config.DetectionStrict,
		ErrorDetailMode: config.ErrorDetailDetailed,
		RejectStatus:    config.DefaultRejectStatus,
		UpstreamRules: map[string]UpstreamGuardRule{
			"claude": {
				CredentialScope: config.ScopeOAuthOnly,
				AllowedClients:  []string{string(config.ClientClaudeCode)},
				DetectionLevel:  config.DetectionStrict,
				Action:          config.ActionReject,
			},
			"codex": {
				CredentialScope: config.ScopeOAuthOnly,
				AllowedClients:  []string{string(config.ClientCodex)},
				DetectionLevel:  config.DetectionStrict,
				Action:          config.ActionReject,
			},
		},
		OAuthAuthMaxConcurrency:  4,
		OAuthLeaseTTLSeconds:     900,
		OAuthConcurrencyFallback: true,
		OAuthQuotaGuard:          DefaultOAuthQuotaGuardConfig(),
		AntiProxy: config.AntiProxyConfig{
			Enabled:            true,
			MaxDeviceIDs24h:    3,
			MaxUAVariants10m:   3,
			DetectProxyHeaders: true,
			DatacenterCIDRs:    []string{},
		},
		MultiIP: config.MultiIPConfig{
			Enabled:                true,
			WindowMinutes:          10,
			OverlapSeconds:         60,
			WarnConcurrentSubnets:  2,
			AbuseConcurrentSubnets: 3,
		},
		AntiDistill: config.AntiDistillConfig{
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
		Thresholds: config.RiskThresholdConfig{
			WarnScore:         40,
			DegradeScore:      65,
			BlockScore:        85,
			AutoBanMinutes:    30,
			ScoreDecayMinutes: 60,
		},
		UpstreamMonitor: config.UpstreamMonitorConfig{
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
			ContentFilterAutoBanEnabled: false,
			ContentFilterAutoBanKeywords: []string{
				"claude refusal (cyber)",
				"claude refusal (reasoning_extraction)",
			},
			ContentFilterAutoBanThreshold:  1,
			ContentFilterAutoBanMinutes:    0,
			ContentFilterAutoDisableNewAPI: false,
		},
		CallerIDHeaders:  []string{"X-Guard-Caller-Id"},
		TrustedIPHeaders: []string{"X-Guard-Real-IP", "CF-Connecting-IP", "X-Real-IP", "X-Forwarded-For"},
		WhitelistCallers: []string{},
		CustomClients:    []config.CustomClientRule{},
		CustomConflicts:  []config.CustomConflictRule{},
		Alerting: config.AlertingConfig{
			Enabled:         false,
			MinLevel:        config.RiskLevelDegrade,
			CooldownSeconds: 300,
		},
		RetentionDays: 30,
	}
}
