package identity

import (
	"net/http"
	"strings"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
)

// Detect inspects protocol, headers, and zero-copy body fields to classify the inbound client.
func Detect(sourceFormat, requestPath string, headers http.Header, body []byte, level string, cfg *config.CompiledConfig) ClientProfile {
	proto := strings.ToLower(strings.TrimSpace(sourceFormat))
	level = config.NormalizeEnum(level, config.DetectionStandard)
	pathLower := strings.ToLower(strings.TrimSpace(requestPath))

	if proto == "" {
		proto = inferProtocolFromPath(pathLower)
	}

	if profile, ok := detectClaudeCode(proto, pathLower, headers, body, level, cfg); ok {
		return profile
	}
	if profile, ok := detectCodex(proto, pathLower, headers, body, level, cfg); ok {
		return profile
	}
	if profile, ok := detectGeminiCLI(proto, headers, body, level, cfg); ok {
		return profile
	}
	if cfg != nil && len(cfg.CustomClients) > 0 {
		if profile, ok := detectCustomClient(proto, headers, cfg.CustomClients); ok {
			return profile
		}
	}

	return ClientProfile{
		ClientType:     config.ClientGeneric,
		Confidence:     "low",
		EntryProtocol:  proto,
		MatchedSignals: []string{"fallback:generic"},
	}
}

func inferProtocolFromPath(pathLower string) string {
	switch {
	case strings.Contains(pathLower, "/v1/messages"):
		return "claude"
	case strings.Contains(pathLower, "/responses") || strings.Contains(pathLower, "/backend-api/codex"):
		return "openai-response"
	case strings.Contains(pathLower, "/v1beta/interactions"):
		return "interactions"
	case strings.Contains(pathLower, "/v1beta/"):
		return "gemini"
	case strings.Contains(pathLower, "/v1/chat/completions") || strings.Contains(pathLower, "/v1/completions"):
		return "openai"
	default:
		return ""
	}
}
