package config

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func CanonicalProviderKey(provider string) string {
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

func PluginConfigFields() []pluginapi.ConfigField {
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
			Default:     DefaultRejectStatus,
			Description: "HTTP status code returned when a request is rejected (default 403).",
		},
		{
			Name:        "audit_buffer_size",
			Type:        pluginapi.ConfigFieldTypeInteger,
			Default:     DefaultAuditBufferSize,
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
			Description: "Behavioral risk control settings (concurrency, multi-IP, anti-proxy, anti-distillation).",
		},
		{
			Name:        "upstream_monitor",
			Type:        pluginapi.ConfigFieldTypeObject,
			Description: "Upstream OAuth error/poison attribution and optional auto-isolation settings.",
		},
		{
			Name:        "alerting",
			Type:        pluginapi.ConfigFieldTypeObject,
			Description: "Optional asynchronous webhook alerting (Feishu/Lark cards or generic JSON).",
		},
		{
			Name:        "storage",
			Type:        pluginapi.ConfigFieldTypeObject,
			Description: "Persistent SQLite, PostgreSQL, MySQL, or in-memory storage and cluster sync settings.",
		},
	}
}

func NormalizeEnum(val, fallback string) string {
	trimmed := strings.ToLower(strings.TrimSpace(val))
	if trimmed == "" {
		return fallback
	}
	return trimmed
}

func FallbackText(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

func MaskAPIKey(key string) string {
	key = strings.TrimSpace(key)
	if key == "" {
		return "(anonymous)"
	}
	if len(key) <= 8 {
		return key[:1] + "****"
	}
	return key[:4] + "****" + key[len(key)-4:]
}

func KeyFingerprint(key, callerScope string) string {
	source := strings.TrimSpace(key)
	if source == "" {
		source = strings.TrimSpace(callerScope)
	}
	if source == "" {
		return "anonymous"
	}
	sum := sha256.Sum256([]byte(source))
	return hex.EncodeToString(sum[:6])
}

func RiskLevelRank(level string) int {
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
