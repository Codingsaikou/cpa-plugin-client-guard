package identity

import (
	"net/http"
	"strings"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/MoeForge/moego/regexp"
	"github.com/google/uuid"
)

var (
	claudeUAPrefixRegex        = regexp.MustCompile(`(?i)^claude-cli/(\d+\.\d+\.\d+)`)
	claudeDesktopElectronRegex = regexp.MustCompile(`^Mozilla/5\.0 \([^)]+\) AppleWebKit/\S+ \(KHTML, like Gecko\) Claude/\d+(?:\.\d+)+(?:-[0-9A-Za-z.]+)? Chrome/\S+ Electron/\d+(?:\.\d+)+ Safari/\S+$`)
	claudeDeviceIDRegex        = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	claudeLegacyUserIDRegex    = regexp.MustCompile(`^user_[0-9a-fA-F]{64}_account_[0-9a-fA-F-]*_session_[0-9a-fA-F-]{36}$`)
	claudeNativeEntrypoints    = map[string]bool{
		"cli":               true,
		"sdk-cli":           true,
		"sdk-ts":            true,
		"sdk-py":            true,
		"claude-vscode":     true,
		"claude-desktop-3p": true,
		"local-agent":       true,
		"local_agent":       true,
		"t3-code":           true,
		"orca":              true,
	}
	claudeKnownEntrypoints = map[string]string{
		"cli":                       "claude-code-cli",
		"mcp":                       "claude-code-mcp",
		"bench":                     "claude-code-bench",
		"sdk-cli":                   "claude-code-cli-sdk",
		"sdk-ts":                    "claude-code-sdk-ts",
		"sdk-py":                    "claude-code-sdk-py",
		"claude-vscode":             "claude-code-vscode",
		"claude-code-github-action": "claude-code-gh-action",
		"claude-desktop":            "claude-desktop",
		"claude-desktop-3p":         "claude-desktop-3p",
		"local-agent":               "claude-local-agent",
		"local_agent":               "claude-local-agent",
		"t3-code":                   "t3-code",
		"orca":                      "claude-code-orca",
	}
)

type parsedClaudeUA struct {
	entrypoint string
	subclient  string
	native     bool
}

func detectClaudeCode(proto, pathLower string, headers http.Header, body []byte, level string, cfg *config.CompiledConfig) (ClientProfile, bool) {
	if proto != "" && proto != "claude" {
		return ClientProfile{}, false
	}

	ua := HeaderWithFallbackCI(headers, "X-Guard-Client-UA", "User-Agent")
	xApp := HeaderWithFallbackCI(headers, "X-Guard-Client-App", "X-App")
	betaHeader := JoinedHeaderWithFallbackCI(headers, "X-Guard-Client-Beta", "Anthropic-Beta")

	// Official Claude Desktop Electron wrapper (matches Nginx 01-ua-whitelist.conf).
	if claudeDesktopElectronRegex.MatchString(strings.TrimSpace(ua)) {
		sigs := []string{"ua:claude-desktop-electron"}
		if proto == "claude" {
			sigs = append(sigs, "protocol:claude")
		}
		profile := ClientProfile{
			ClientType:      config.ClientClaudeCode,
			ClaimedClient:   config.ClientClaudeCode,
			Subclient:       "claude-desktop-electron",
			Confidence:      "high",
			EntryProtocol:   proto,
			IsHelperRequest: true,
			MatchedSignals:  sigs,
		}
		if level == config.DetectionStrict && len(body) > 0 {
			if conflicts := scanClaudeBodyConflicts(body, cfg); len(conflicts) > 0 {
				profile.ClientType = config.ClientGeneric
				profile.Confidence = "conflict"
				profile.ConflictSignals = conflicts
			}
		}
		return profile, true
	}

	parsedUA, validFullUA := parseClaudeUA(ua)
	hasUAPrefix := claudeUAPrefixRegex.MatchString(strings.TrimSpace(ua))
	hasXApp := xApp == "cli" || xApp == "cli-bg"
	hasClaudeCodeBeta := HeaderTokensContain(betaHeader, "claude-code-20250219")
	isCountTokens := strings.Contains(pathLower, "count_tokens")
	isHelper := !isCountTokens && !hasClaudeCodeBeta && isClaudeHelperProfile(headers, body, betaHeader)

	var signals []string
	if proto == "claude" {
		signals = append(signals, "protocol:claude")
	}
	if validFullUA {
		signals = append(signals, "ua:claude-cli/"+parsedUA.entrypoint)
	} else if hasUAPrefix {
		signals = append(signals, "ua:claude-cli-prefix")
	}
	if hasXApp {
		signals = append(signals, "header:x-app="+xApp)
	}
	if hasClaudeCodeBeta {
		signals = append(signals, "header:beta=claude-code")
	}
	if isCountTokens {
		signals = append(signals, "helper:count_tokens")
	}
	if isHelper {
		signals = append(signals, "helper:haiku_profile")
	}

	hasValidUserID := false
	if len(body) > 0 {
		if uid := ojson.GetBytesNoCopy(body, "metadata.user_id"); uid.Type == ojson.String && isValidClaudeUserID(uid.String()) {
			hasValidUserID = true
			signals = append(signals, "body:metadata.user_id")
		}
	}

	subclient := parsedUA.subclient
	if subclient == "" && hasUAPrefix {
		subclient = "claude-code-cli"
	}

	matched := false
	confidence := "medium"
	switch level {
	case config.DetectionLoose:
		if hasUAPrefix || (hasXApp && hasClaudeCodeBeta) {
			matched = true
			if validFullUA && hasXApp && hasClaudeCodeBeta {
				confidence = "high"
			}
		}
	default:
		strongHeader := validFullUA && parsedUA.native && hasXApp && (hasClaudeCodeBeta || isHelper)
		strongBody := isCountTokens || hasValidUserID
		if strongHeader && strongBody {
			matched = true
			confidence = "high"
		}
	}

	if !matched {
		return ClientProfile{}, false
	}

	profile := ClientProfile{
		ClientType:      config.ClientClaudeCode,
		ClaimedClient:   config.ClientClaudeCode,
		Subclient:       subclient,
		Confidence:      confidence,
		EntryProtocol:   proto,
		IsHelperRequest: isCountTokens || isHelper,
		MatchedSignals:  signals,
	}

	if level == config.DetectionStrict && len(body) > 0 {
		conflicts := scanClaudeBodyConflicts(body, cfg)
		if len(conflicts) > 0 {
			profile.ClientType = config.ClientGeneric
			profile.Confidence = "conflict"
			profile.ConflictSignals = conflicts
		}
	}
	return profile, true
}

func parseClaudeUA(ua string) (parsedClaudeUA, bool) {
	ua = strings.TrimSpace(ua)
	if !claudeUAPrefixRegex.MatchString(ua) {
		return parsedClaudeUA{}, false
	}
	prefix, comment, ok := strings.Cut(ua, "(")
	if !ok || !strings.HasSuffix(comment, ")") || prefix == strings.TrimSpace(prefix) {
		return parsedClaudeUA{}, false
	}
	comment = strings.TrimSuffix(comment, ")")
	if strings.ContainsAny(comment, "()") {
		return parsedClaudeUA{}, false
	}
	fields := strings.Split(comment, ",")
	if len(fields) < 2 || !strings.EqualFold(strings.TrimSpace(fields[0]), "external") {
		return parsedClaudeUA{}, false
	}
	entrypoint := strings.ToLower(strings.TrimSpace(fields[1]))
	if entrypoint == "" {
		return parsedClaudeUA{}, false
	}
	subclient := claudeKnownEntrypoints[entrypoint]
	if subclient == "" {
		subclient = "claude-code-" + entrypoint
	}
	return parsedClaudeUA{
		entrypoint: entrypoint,
		subclient:  subclient,
		native:     claudeNativeEntrypoints[entrypoint],
	}, true
}

func isValidClaudeUserID(userID string) bool {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return false
	}
	if strings.HasPrefix(userID, "{") {
		var parsed ClaudeUserIDPayload
		if errUnmarshal := json.Unmarshal([]byte(userID), &parsed); errUnmarshal != nil {
			return false
		}
		if !claudeDeviceIDRegex.MatchString(parsed.DeviceID) {
			return false
		}
		if _, errSession := uuid.Parse(parsed.SessionID); errSession != nil {
			return false
		}
		if parsed.AccountUUID != "" {
			if _, errAcc := uuid.Parse(parsed.AccountUUID); errAcc != nil {
				return false
			}
		}
		return true
	}
	return claudeLegacyUserIDRegex.MatchString(userID)
}

func isClaudeHelperProfile(headers http.Header, body []byte, betaHeader string) bool {
	if len(body) == 0 {
		return false
	}
	model := strings.ToLower(strings.TrimSpace(ojson.GetBytesNoCopy(body, "model").String()))
	if !strings.Contains(model, "haiku") {
		return false
	}
	// Official Claude Code Haiku helper calls (title generation, subagent probes, summaries)
	// omit claude-code-20250219 and vary beta headers across versions (e.g. 2.1.346/2.1.347 +
	// claude-haiku-5-5). Caller still requires validFullUA, native entrypoint, X-App, and valid
	// metadata.user_id, plus strict body conflict scanning.
	ver := strings.TrimSpace(HeaderGetCI(headers, "Anthropic-Version"))
	if ver != "" && ver != "2023-06-01" {
		return false
	}
	_ = betaHeader
	return true
}
