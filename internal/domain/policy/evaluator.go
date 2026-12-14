package policy

import (
	"fmt"
	"strings"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/identity"
	"github.com/MoeForge/moego/json"
)

func ResolveEffectiveAction(globalMode, ruleAction string) string {
	switch globalMode {
	case config.GlobalModeBypass:
		return config.GlobalModeBypass
	case config.GlobalModeAudit:
		if ruleAction == config.ActionAllow {
			return config.ActionAllow
		}
		return config.ActionAudit
	default:
		return ruleAction
	}
}

func BuildMismatchReason(scope string, allowed []string, profile identity.ClientProfile) string {
	expected := strings.Join(allowed, ", ")
	if len(profile.ConflictSignals) > 0 {
		return fmt.Sprintf(
			"%s requires client [%s], detected %s (spoofed %s downgraded due to %s)",
			scope, expected, profile.ClientType, profile.ClaimedClient, strings.Join(profile.ConflictSignals, ","),
		)
	}
	return fmt.Sprintf("%s requires client [%s], detected %s", scope, expected, profile.ClientType)
}

func CollectNeededDetectionLevels(cfg *config.CompiledConfig, keyLevel string) map[string]struct{} {
	levels := map[string]struct{}{
		config.NormalizeEnum(keyLevel, config.DetectionStandard): {},
	}
	if cfg == nil {
		return levels
	}
	levels[config.NormalizeEnum(cfg.Raw.DetectionLevel, config.DetectionStandard)] = struct{}{}
	if cfg.DefaultUpstream != nil && cfg.DefaultUpstream.CredentialScope != config.ScopeOff {
		levels[config.NormalizeEnum(cfg.DefaultUpstream.DetectionLevel, config.DetectionStandard)] = struct{}{}
	}
	for _, rule := range cfg.UpstreamRules {
		if rule != nil && rule.CredentialScope != config.ScopeOff {
			levels[config.NormalizeEnum(rule.DetectionLevel, config.DetectionStandard)] = struct{}{}
		}
	}
	return levels
}

func BuildRejectResponseBody(sourceFormat, detailMode, reason string) []byte {
	msg := "Access denied by client consistency policy."
	if detailMode == config.ErrorDetailDetailed && strings.TrimSpace(reason) != "" {
		msg = "Client consistency violation: " + reason
	}

	proto := strings.ToLower(strings.TrimSpace(sourceFormat))
	var payload any
	switch proto {
	case "claude":
		payload = map[string]any{
			"type": "error",
			"error": map[string]any{
				"type":    "permission_error",
				"message": msg,
			},
		}
	case "gemini", "interactions":
		payload = map[string]any{
			"error": map[string]any{
				"code":    403,
				"message": msg,
				"status":  "PERMISSION_DENIED",
			},
		}
	default:
		payload = map[string]any{
			"error": map[string]any{
				"message": msg,
				"type":    "permission_error",
				"code":    "client_consistency_violation",
			},
		}
	}
	encoded, errMarshal := json.Marshal(payload)
	if errMarshal != nil {
		return []byte(`{"error":{"message":"Access denied by client consistency policy.","type":"permission_error"}}`)
	}
	return encoded
}

func BuildRateLimitResponseBody(sourceFormat, detailMode, reason string) []byte {
	msg := "Too many requests: rate or concurrency limit exceeded."
	if detailMode == config.ErrorDetailDetailed && strings.TrimSpace(reason) != "" {
		msg = "Client guard rate limit: " + reason
	}

	proto := strings.ToLower(strings.TrimSpace(sourceFormat))
	var payload any
	switch proto {
	case "claude":
		payload = map[string]any{
			"type": "error",
			"error": map[string]any{
				"type":    "rate_limit_error",
				"message": msg,
			},
		}
	case "gemini", "interactions":
		payload = map[string]any{
			"error": map[string]any{
				"code":    429,
				"message": msg,
				"status":  "RESOURCE_EXHAUSTED",
			},
		}
	default:
		payload = map[string]any{
			"error": map[string]any{
				"message": msg,
				"type":    "rate_limit_error",
				"code":    "rate_limit_exceeded",
			},
		}
	}
	encoded, errMarshal := json.Marshal(payload)
	if errMarshal != nil {
		return []byte(`{"error":{"message":"Too many requests: rate or concurrency limit exceeded.","type":"rate_limit_error"}}`)
	}
	return encoded
}
