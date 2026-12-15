package identity

import (
	"net/http"
	"strings"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/MoeForge/moego/ojson"
	"github.com/MoeForge/moego/regexp"
)

var geminiCLIUAPattern = regexp.MustCompile(`(?i)(geminicli/|gemini-cli/)`)

func detectGeminiCLI(proto string, headers http.Header, body []byte, level string, cfg *config.CompiledConfig) (ClientProfile, bool) {
	if proto != "" && proto != "gemini" && proto != "interactions" {
		return ClientProfile{}, false
	}

	ua := HeaderWithFallbackCI(headers, "X-Guard-Client-UA", "User-Agent")
	if ua == "" || !geminiCLIUAPattern.MatchString(ua) {
		return ClientProfile{}, false
	}

	signals := []string{"ua:gemini-cli"}
	if proto != "" {
		signals = append(signals, "protocol:"+proto)
	}
	hasGoogClient := strings.TrimSpace(HeaderGetCI(headers, "X-Goog-Api-Client")) != ""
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

	if level != config.DetectionLoose && len(body) > 0 && !hasGeminiBody && !hasGoogClient {
		return ClientProfile{}, false
	}

	profile := ClientProfile{
		ClientType:     config.ClientGeminiCLI,
		ClaimedClient:  config.ClientGeminiCLI,
		Subclient:      "gemini-cli",
		Confidence:     "high",
		EntryProtocol:  proto,
		MatchedSignals: signals,
	}

	if level == config.DetectionStrict && len(body) > 0 {
		conflicts := scanGeminiBodyConflicts(body, cfg)
		if len(conflicts) > 0 {
			profile.ClientType = config.ClientGeneric
			profile.Confidence = "conflict"
			profile.ConflictSignals = conflicts
		}
	}
	return profile, true
}

func detectCustomClient(proto string, headers http.Header, rules []config.CompiledCustomClient) (ClientProfile, bool) {
	ua := HeaderWithFallbackCI(headers, "X-Guard-Client-UA", "User-Agent")
	for _, rule := range rules {
		if len(rule.EntryProtocols) > 0 {
			if _, ok := rule.EntryProtocols[proto]; !ok {
				continue
			}
		}
		var signals []string
		if rule.UserAgentRegex != nil {
			if !rule.UserAgentRegex.MatchString(ua) {
				continue
			}
			signals = append(signals, "custom_ua:"+string(rule.ClientType))
		}
		headersOK := true
		for hk, want := range rule.RequiredHeaders {
			got := strings.TrimSpace(HeaderGetCI(headers, hk))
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
			ClientType:     rule.ClientType,
			ClaimedClient:  rule.ClientType,
			Subclient:      string(rule.ClientType),
			Confidence:     "high",
			EntryProtocol:  proto,
			MatchedSignals: signals,
		}, true
	}
	return ClientProfile{}, false
}
