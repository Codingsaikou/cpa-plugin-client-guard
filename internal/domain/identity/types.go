package identity

import (
	"net/http"
	"strings"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
)

const maxStrictScanBytes = 64 * 1024

// ClientProfile summarizes the multi-dimensional fingerprint extracted from an inbound request.
type ClientProfile struct {
	ClientType      config.ClientType `json:"client_type"`
	ClaimedClient   config.ClientType `json:"claimed_client,omitempty"`
	Subclient       string            `json:"subclient,omitempty"`
	Confidence      string            `json:"confidence"`
	EntryProtocol   string            `json:"entry_protocol"`
	IsHelperRequest bool              `json:"is_helper_request,omitempty"`
	MatchedSignals  []string          `json:"matched_signals,omitempty"`
	ConflictSignals []string          `json:"conflict_signals,omitempty"`
}

// ClaudeUserIDPayload decodes the JSON form of Claude Code's metadata.user_id field.
type ClaudeUserIDPayload struct {
	DeviceID    string `json:"device_id"`
	AccountUUID string `json:"account_uuid"`
	SessionID   string `json:"session_id"`
}

// ExtractClientAPIKey extracts the downstream client API key using the same header precedence as CPA.
func ExtractClientAPIKey(headers http.Header) string {
	if headers == nil {
		return ""
	}
	if auth := strings.TrimSpace(HeaderGetCI(headers, "Authorization")); auth != "" {
		if len(auth) >= 7 && strings.EqualFold(auth[:7], "Bearer ") {
			return strings.TrimSpace(auth[7:])
		}
		return auth
	}
	if key := strings.TrimSpace(HeaderGetCI(headers, "X-Api-Key")); key != "" {
		return key
	}
	if key := strings.TrimSpace(HeaderGetCI(headers, "X-Goog-Api-Key")); key != "" {
		return key
	}
	return ""
}

// InferAuthFromID derives provider and credential kind from CPA's deterministic auth ID conventions.
func InferAuthFromID(authID string) (provider, accountType string) {
	id := strings.ToLower(strings.TrimSpace(authID))
	if id == "" {
		return "", ""
	}
	for _, marker := range []string{":apikey:", ":api-key:", ":api_key:"} {
		if idx := strings.Index(id, marker); idx > 0 {
			return id[:idx], "api_key"
		}
	}
	if strings.HasPrefix(id, "openai-compatibility:") || strings.HasPrefix(id, "openai-compat:") {
		return "openai-compatibility", "api_key"
	}
	if strings.HasSuffix(id, ".json") {
		return "", "oauth"
	}
	return "", ""
}

func HeaderGetCI(headers http.Header, name string) string {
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

func JoinedHeaderValuesCI(headers http.Header, name string) string {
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

func HeaderTokensContain(joined, target string) bool {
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

// isUnresolvedTemplate guards against gateway header templates (e.g. NewAPI "{client_header:...}")
// when the original downstream client did not send that header.
func isUnresolvedTemplate(val string) bool {
	return strings.HasPrefix(val, "{client_header:") && strings.HasSuffix(val, "}")
}

// HeaderWithFallbackCI prefers a gateway side-channel header (e.g. X-Guard-Client-UA) when present
// and valid, falling back to the standard HTTP header for direct CPA connections.
func HeaderWithFallbackCI(headers http.Header, primary, fallback string) string {
	if v := strings.TrimSpace(HeaderGetCI(headers, primary)); v != "" && !isUnresolvedTemplate(v) {
		return v
	}
	return strings.TrimSpace(HeaderGetCI(headers, fallback))
}

// JoinedHeaderWithFallbackCI joins values from a gateway side-channel header when present and valid,
// falling back to the standard HTTP header.
func JoinedHeaderWithFallbackCI(headers http.Header, primary, fallback string) string {
	if v := strings.TrimSpace(JoinedHeaderValuesCI(headers, primary)); v != "" && !isUnresolvedTemplate(v) {
		return v
	}
	return strings.TrimSpace(JoinedHeaderValuesCI(headers, fallback))
}
