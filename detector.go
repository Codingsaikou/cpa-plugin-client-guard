package main

import (
	"net/http"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/MoeForge/moego/regexp"
	"github.com/google/uuid"
)

// ClientType identifies a normalized downstream client category.
type ClientType string

const (
	ClientClaudeCode ClientType = "claude-code"
	ClientCodex      ClientType = "codex"
	ClientGeminiCLI  ClientType = "gemini-cli"
	ClientGeneric    ClientType = "generic"

	maxStrictScanBytes = 64 * 1024
)

// ClientProfile summarizes the multi-dimensional fingerprint extracted from an inbound request.
type ClientProfile struct {
	ClientType      ClientType `json:"client_type"`
	ClaimedClient   ClientType `json:"claimed_client,omitempty"`
	Subclient       string     `json:"subclient,omitempty"`
	Confidence      string     `json:"confidence"`
	EntryProtocol   string     `json:"entry_protocol"`
	IsHelperRequest bool       `json:"is_helper_request,omitempty"`
	MatchedSignals  []string   `json:"matched_signals,omitempty"`
	ConflictSignals []string   `json:"conflict_signals,omitempty"`
}

var (
	claudeUAPrefixRegex     = regexp.MustCompile(`(?i)^claude-cli/(\d+\.\d+\.\d+)`)
	claudeDeviceIDRegex     = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	claudeLegacyUserIDRegex = regexp.MustCompile(`^user_[0-9a-fA-F]{64}_account_[0-9a-fA-F-]*_session_[0-9a-fA-F-]{36}$`)
	codexUAPattern          = regexp.MustCompile(`(?i)(^codex[-_/ ]|codex-tui/|codex_cli_rs/|codex_vscode/|codex-cli/|chatgpt-codex/)`)
	codexOriginatorPattern  = regexp.MustCompile(`(?i)^codex([-_].*)?$`)
	geminiCLIUAPattern      = regexp.MustCompile(`(?i)(geminicli/|gemini-cli/)`)
	claudeNativeEntrypoints = map[string]bool{"cli": true, "sdk-cli": true, "sdk-ts": true, "claude-vscode": true}
	claudeKnownEntrypoints  = map[string]string{
		"cli":                       "claude-code-cli",
		"mcp":                       "claude-code-mcp",
		"bench":                     "claude-code-bench",
		"sdk-cli":                   "claude-code-cli-sdk",
		"sdk-ts":                    "claude-code-sdk-ts",
		"sdk-py":                    "claude-code-sdk-py",
		"claude-vscode":             "claude-code-vscode",
		"claude-code-github-action": "claude-code-gh-action",
		"claude-desktop":            "claude-desktop",
		"local-agent":               "claude-local-agent",
		"local_agent":               "claude-local-agent",
	}
	defaultCodexPromptConflictMarkers = []string{
		"you are codex",
		"codex, based on gpt",
		"*** begin patch",
		"apply_patch freeform",
		"you are a coding agent running in the codex cli",
	}
	defaultClaudePromptConflictMarkers = []string{
		"you are claude code, anthropic's official cli for claude",
		"x-anthropic-billing-header:",
		"running within the claude agent sdk",
	}
)

type claudeUserIDPayload struct {
	DeviceID    string `json:"device_id"`
	AccountUUID string `json:"account_uuid"`
	SessionID   string `json:"session_id"`
}

// detectClient inspects protocol, headers, and zero-copy body fields to classify the inbound client.
func detectClient(sourceFormat, requestPath string, headers http.Header, body []byte, level string, cfg *compiledConfig) ClientProfile {
	proto := strings.ToLower(strings.TrimSpace(sourceFormat))
	level = normalizeEnum(level, DetectionStandard)
	pathLower := strings.ToLower(strings.TrimSpace(requestPath))

	// Infer entry protocol if omitted (for example, in the dry-run simulator).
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
	if cfg != nil && len(cfg.customClients) > 0 {
		if profile, ok := detectCustomClient(proto, headers, cfg.customClients); ok {
			return profile
		}
	}

	return ClientProfile{
		ClientType:     ClientGeneric,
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

func detectClaudeCode(proto, pathLower string, headers http.Header, body []byte, level string, cfg *compiledConfig) (ClientProfile, bool) {
	if proto != "" && proto != "claude" {
		return ClientProfile{}, false
	}

	ua := headerGetCI(headers, "User-Agent")
	xApp := strings.TrimSpace(headerGetCI(headers, "X-App"))
	betaHeader := joinedHeaderValuesCI(headers, "Anthropic-Beta")

	parsedUA, validFullUA := parseClaudeUA(ua)
	hasUAPrefix := claudeUAPrefixRegex.MatchString(strings.TrimSpace(ua))
	hasXApp := xApp == "cli" || xApp == "cli-bg"
	hasClaudeCodeBeta := headerTokensContain(betaHeader, "claude-code-20250219")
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
	case DetectionLoose:
		if hasUAPrefix || (hasXApp && hasClaudeCodeBeta) {
			matched = true
			if validFullUA && hasXApp && hasClaudeCodeBeta {
				confidence = "high"
			}
		}
	default:
		// Standard and strict require strong multi-signal alignment matching CPA's native client detection.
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
		ClientType:      ClientClaudeCode,
		ClaimedClient:   ClientClaudeCode,
		Subclient:       subclient,
		Confidence:      confidence,
		EntryProtocol:   proto,
		IsHelperRequest: isCountTokens || isHelper,
		MatchedSignals:  signals,
	}

	if level == DetectionStrict && len(body) > 0 {
		conflicts := scanClaudeBodyConflicts(body, cfg)
		if len(conflicts) > 0 {
			profile.ClientType = ClientGeneric
			profile.Confidence = "conflict"
			profile.ConflictSignals = conflicts
		}
	}
	return profile, true
}

func detectCodex(proto, pathLower string, headers http.Header, body []byte, level string, cfg *compiledConfig) (ClientProfile, bool) {
	if proto != "" && proto != "openai-response" && proto != "codex" {
		return ClientProfile{}, false
	}

	ua := strings.TrimSpace(headerGetCI(headers, "User-Agent"))
	originator := strings.TrimSpace(headerGetCI(headers, "Originator"))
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
		"Thread-Id",
	} {
		if strings.TrimSpace(headerGetCI(headers, hdr)) != "" {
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
	case DetectionLoose:
		if hasCodexUA || hasCodexOriginator || secondarySignals >= 2 {
			matched = true
			if hasCodexUA && (hasCodexOriginator || secondarySignals > 0) {
				confidence = "high"
			}
		}
	default:
		// Standard and strict require explicit Codex client identity (UA or Originator)
		// corroborated by either the other identity header, Codex metadata headers, or Responses body shape.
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
		ClientType:     ClientCodex,
		ClaimedClient:  ClientCodex,
		Subclient:      subclient,
		Confidence:     confidence,
		EntryProtocol:  proto,
		MatchedSignals: signals,
	}

	if level == DetectionStrict && len(body) > 0 {
		conflicts := scanCodexBodyConflicts(body, cfg)
		if len(conflicts) > 0 {
			profile.ClientType = ClientGeneric
			profile.Confidence = "conflict"
			profile.ConflictSignals = conflicts
		}
	}
	return profile, true
}

func detectGeminiCLI(proto string, headers http.Header, body []byte, level string, cfg *compiledConfig) (ClientProfile, bool) {
	if proto != "" && proto != "gemini" && proto != "interactions" {
		return ClientProfile{}, false
	}

	ua := strings.TrimSpace(headerGetCI(headers, "User-Agent"))
	hasGeminiUA := ua != "" && geminiCLIUAPattern.MatchString(ua)
	if !hasGeminiUA {
		return ClientProfile{}, false
	}

	signals := []string{"ua:gemini-cli"}
	if proto != "" {
		signals = append(signals, "protocol:"+proto)
	}
	hasGoogClient := strings.TrimSpace(headerGetCI(headers, "X-Goog-Api-Client")) != ""
	if hasGoogClient {
		signals = append(signals, "header:x-goog-api-client")
	}
	hasGeminiBody := false
	if len(body) > 0 {
		if ojson.GetBytesNoCopy(body, "contents").Exists() || ojson.GetBytesNoCopy(body, "input").Exists() {
			hasGeminiBody = true
			signals = append(signals, "body:gemini_contents")
		}
	}

	if level != DetectionLoose && len(body) > 0 && !hasGeminiBody && !hasGoogClient {
		return ClientProfile{}, false
	}

	profile := ClientProfile{
		ClientType:     ClientGeminiCLI,
		ClaimedClient:  ClientGeminiCLI,
		Subclient:      "gemini-cli",
		Confidence:     "high",
		EntryProtocol:  proto,
		MatchedSignals: signals,
	}

	if level == DetectionStrict && len(body) > 0 {
		conflicts := scanGeminiBodyConflicts(body, cfg)
		if len(conflicts) > 0 {
			profile.ClientType = ClientGeneric
			profile.Confidence = "conflict"
			profile.ConflictSignals = conflicts
		}
	}
	return profile, true
}

func detectCustomClient(proto string, headers http.Header, rules []compiledCustomClient) (ClientProfile, bool) {
	ua := strings.TrimSpace(headerGetCI(headers, "User-Agent"))
	for _, rule := range rules {
		if len(rule.entryProtocols) > 0 {
			if _, ok := rule.entryProtocols[proto]; !ok {
				continue
			}
		}
		var signals []string
		if rule.userAgentRegex != nil {
			if !rule.userAgentRegex.MatchString(ua) {
				continue
			}
			signals = append(signals, "custom_ua:"+string(rule.clientType))
		}
		headersOK := true
		for hk, want := range rule.requiredHeaders {
			got := strings.TrimSpace(headerGetCI(headers, hk))
			if got == "" {
				headersOK = false
				break
			}
			if want != "" && !strings.EqualFold(got, want) && !strings.Contains(strings.ToLower(got), strings.ToLower(want)) {
				headersOK = false
				break
			}
			signals = append(signals, "custom_header:"+strings.ToLower(hk))
		}
		if !headersOK {
			continue
		}
		return ClientProfile{
			ClientType:     rule.clientType,
			ClaimedClient:  rule.clientType,
			Subclient:      string(rule.clientType),
			Confidence:     "high",
			EntryProtocol:  proto,
			MatchedSignals: signals,
		}, true
	}
	return ClientProfile{}, false
}

type parsedClaudeUA struct {
	entrypoint string
	subclient  string
	native     bool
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
	// Accept current JSON-encoded metadata.user_id format.
	if strings.HasPrefix(userID, "{") {
		var parsed claudeUserIDPayload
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
	// Also accept legacy Claude Code user_id format to avoid false positives on older clients.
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
	// Official Haiku helper/title/probe requests omit claude-code-20250219 but include the standard CLI beta triad.
	if !headerTokensContain(betaHeader, "interleaved-thinking-2025-05-14") ||
		!headerTokensContain(betaHeader, "context-management-2025-06-27") ||
		!headerTokensContain(betaHeader, "prompt-caching-scope-2026-01-05") {
		return false
	}
	if strings.TrimSpace(headerGetCI(headers, "Anthropic-Version")) != "2023-06-01" {
		return false
	}
	return true
}

func scanClaudeBodyConflicts(body []byte, cfg *compiledConfig) []string {
	var conflicts []string
	systemRaw := boundedLower(ojson.GetBytesNoCopy(body, "system").Raw, maxStrictScanBytes)
	toolsRaw := boundedLower(ojson.GetBytesNoCopy(body, "tools").Raw, maxStrictScanBytes)
	firstMsgRaw := boundedLower(ojson.GetBytesNoCopy(body, "messages.0").Raw, maxStrictScanBytes)
	combined := systemRaw + "\n" + firstMsgRaw

	for _, marker := range defaultCodexPromptConflictMarkers {
		if strings.Contains(combined, marker) {
			conflicts = append(conflicts, "conflict:codex_prompt_marker")
			break
		}
	}
	// Codex CLI exclusively registers apply_patch + shell_command/update_plan rather than Claude's Edit/Bash/Read tools.
	if toolsRaw != "" &&
		strings.Contains(toolsRaw, `"apply_patch"`) &&
		(strings.Contains(toolsRaw, `"shell_command"`) || strings.Contains(toolsRaw, `"update_plan"`) || strings.Contains(toolsRaw, `"exec_command"`)) &&
		!strings.Contains(toolsRaw, `"bash"`) {
		conflicts = append(conflicts, "conflict:codex_toolset")
	}

	conflicts = append(conflicts, scanCustomConflicts(ClientClaudeCode, combined+"\n"+toolsRaw, cfg)...)
	return conflicts
}

func scanCodexBodyConflicts(body []byte, cfg *compiledConfig) []string {
	var conflicts []string
	instRaw := boundedLower(ojson.GetBytesNoCopy(body, "instructions").Raw, maxStrictScanBytes)
	input0Raw := boundedLower(ojson.GetBytesNoCopy(body, "input.0").Raw, maxStrictScanBytes)
	toolsRaw := boundedLower(ojson.GetBytesNoCopy(body, "tools").Raw, maxStrictScanBytes)
	combined := instRaw + "\n" + input0Raw

	for _, marker := range defaultClaudePromptConflictMarkers {
		if strings.Contains(combined, marker) {
			conflicts = append(conflicts, "conflict:claude_prompt_marker")
			break
		}
	}

	conflicts = append(conflicts, scanCustomConflicts(ClientCodex, combined+"\n"+toolsRaw, cfg)...)
	return conflicts
}

func scanGeminiBodyConflicts(body []byte, cfg *compiledConfig) []string {
	var conflicts []string
	sysRaw := boundedLower(ojson.GetBytesNoCopy(body, "systemInstruction").Raw, maxStrictScanBytes)
	if sysRaw == "" {
		sysRaw = boundedLower(ojson.GetBytesNoCopy(body, "system_instruction").Raw, maxStrictScanBytes)
	}
	for _, marker := range defaultClaudePromptConflictMarkers {
		if strings.Contains(sysRaw, marker) {
			conflicts = append(conflicts, "conflict:claude_prompt_marker")
			break
		}
	}
	for _, marker := range defaultCodexPromptConflictMarkers {
		if strings.Contains(sysRaw, marker) {
			conflicts = append(conflicts, "conflict:codex_prompt_marker")
			break
		}
	}
	conflicts = append(conflicts, scanCustomConflicts(ClientGeminiCLI, sysRaw, cfg)...)
	return conflicts
}

func scanCustomConflicts(claimed ClientType, haystackLower string, cfg *compiledConfig) []string {
	if cfg == nil || len(cfg.raw.CustomConflicts) == 0 || haystackLower == "" {
		return nil
	}
	var out []string
	for _, rule := range cfg.raw.CustomConflicts {
		target := strings.ToLower(strings.TrimSpace(rule.ClaimedClient))
		if target != "" && target != string(claimed) {
			continue
		}
		for _, needle := range rule.ContainsAny {
			needleLower := strings.ToLower(strings.TrimSpace(needle))
			if needleLower != "" && strings.Contains(haystackLower, needleLower) {
				reason := strings.TrimSpace(rule.Reason)
				if reason == "" {
					reason = "custom_conflict:" + needleLower
				}
				out = append(out, reason)
				break
			}
		}
	}
	return out
}

func boundedLower(raw string, limit int) string {
	if len(raw) == 0 {
		return ""
	}
	if len(raw) > limit {
		raw = raw[:limit]
	}
	return strings.ToLower(raw)
}

func headerGetCI(headers http.Header, name string) string {
	if headers == nil {
		return ""
	}
	if val := headers.Get(name); val != "" {
		return val
	}
	for k, vals := range headers {
		if strings.EqualFold(k, name) && len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}

func joinedHeaderValuesCI(headers http.Header, name string) string {
	if headers == nil {
		return ""
	}
	var parts []string
	for k, vals := range headers {
		if strings.EqualFold(k, name) {
			parts = append(parts, vals...)
		}
	}
	return strings.Join(parts, ",")
}

func headerTokensContain(joined, target string) bool {
	if joined == "" {
		return false
	}
	for _, token := range strings.Split(joined, ",") {
		if strings.EqualFold(strings.TrimSpace(token), target) {
			return true
		}
	}
	return false
}
