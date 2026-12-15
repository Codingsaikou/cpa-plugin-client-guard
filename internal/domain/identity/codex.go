package identity

import (
	"net/http"
	"strings"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/MoeForge/moego/ojson"
	"github.com/MoeForge/moego/regexp"
)

var (
	codexUAPattern         = regexp.MustCompile(`(?i)(^codex[-_/ ]|codex-tui/|codex_cli_rs/|codex_vscode/|codex-cli/|codex-acp/|chatgpt-codex/)`)
	codexOriginatorPattern = regexp.MustCompile(`(?i)^codex([-_].*)?$`)
)

func detectCodex(proto, pathLower string, headers http.Header, body []byte, level string, cfg *config.CompiledConfig) (ClientProfile, bool) {
	if proto != "" && proto != "openai-response" && proto != "codex" {
		return ClientProfile{}, false
	}

	ua := HeaderWithFallbackCI(headers, "X-Guard-Client-UA", "User-Agent")
	originator := HeaderWithFallbackCI(headers, "X-Guard-Client-Originator", "Originator")
	hasCodexUA := ua != "" && codexUAPattern.MatchString(ua)
	hasCodexOriginator := originator != "" && codexOriginatorPattern.MatchString(originator)

	var signals []string
	if proto != "" {
		signals = append(signals, "protocol:"+proto)
	}
	if hasCodexUA {
		signals = append(signals, "ua:codex")
	}
	if hasCodexOriginator {
		signals = append(signals, "header:originator="+strings.ToLower(originator))
	}

	secondarySignals := 0
	for _, hdr := range []string{
		"X-Codex-Beta-Features",
		"X-Codex-Turn-Metadata",
		"X-Codex-Turn-State",
		"X-Codex-Window-Id",
		"X-Openai-Internal-Codex-Responses-Lite",
		"Version",
		"Session-Id",
		"session_id",
		"X-Guard-Client-Session",
		"Thread-Id",
	} {
		if v := strings.TrimSpace(HeaderGetCI(headers, hdr)); v != "" && !isUnresolvedTemplate(v) {
			secondarySignals++
			signals = append(signals, "header:"+strings.ToLower(hdr))
		}
	}
	if strings.Contains(pathLower, "/backend-api/codex") {
		secondarySignals++
		signals = append(signals, "path:backend-api-codex")
	}

	hasResponsesBody := false
	if len(body) > 0 {
		if ojson.GetBytesNoCopy(body, "input").Exists() || ojson.GetBytesNoCopy(body, "previous_response_id").Exists() {
			hasResponsesBody = true
			signals = append(signals, "body:responses_input")
		}
		if ojson.GetBytesNoCopy(body, "instructions").Type == ojson.String {
			signals = append(signals, "body:instructions")
		}
	}

	subclient := strings.ToLower(originator)
	if subclient == "" && hasCodexUA {
		if idx := strings.IndexByte(ua, '/'); idx > 0 {
			subclient = strings.ToLower(ua[:idx])
		} else {
			subclient = "codex"
		}
	}

	matched := false
	confidence := "medium"
	switch level {
	case config.DetectionLoose:
		if hasCodexUA || hasCodexOriginator || secondarySignals >= 2 {
			matched = true
			if hasCodexUA && (hasCodexOriginator || secondarySignals > 0) {
				confidence = "high"
			}
		}
	default:
		if (hasCodexUA && hasCodexOriginator) ||
			((hasCodexUA || hasCodexOriginator) && (secondarySignals > 0 || hasResponsesBody)) {
			matched = true
			confidence = "high"
		}
	}

	if !matched {
		return ClientProfile{}, false
	}

	profile := ClientProfile{
		ClientType:     config.ClientCodex,
		ClaimedClient:  config.ClientCodex,
		Subclient:      subclient,
		Confidence:     confidence,
		EntryProtocol:  proto,
		MatchedSignals: signals,
	}

	if level == config.DetectionStrict && len(body) > 0 {
		conflicts := scanCodexBodyConflicts(body, cfg)
		if len(conflicts) > 0 {
			profile.ClientType = config.ClientGeneric
			profile.Confidence = "conflict"
			profile.ConflictSignals = conflicts
		}
	}
	return profile, true
}
