package behavior

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/identity"
	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
)

func resolveCallerIdentity(headers http.Header, apiKey, callerScope, keyMask, keyFP, keyLabel string, cfg *config.CompiledConfig) (callerID, display string, whitelisted bool) {
	wl := cfg.Behavior.WhitelistSet
	for _, hdr := range cfg.Behavior.Cfg.CallerIDHeaders {
		if val := strings.TrimSpace(identity.HeaderGetCI(headers, hdr)); val != "" {
			id := "hdr:" + val
			if len(val) > 48 {
				sum := sha256.Sum256([]byte(val))
				id = "hdr:" + hex.EncodeToString(sum[:8])
			}
			disp := val
			if len(disp) > 24 {
				disp = disp[:12] + "..." + disp[len(disp)-6:]
			}
			_, isWL1 := wl[val]
			_, isWL2 := wl[id]
			_, isWL3 := wl[apiKey]
			return id, disp, isWL1 || isWL2 || isWL3
		}
	}

	if strings.TrimSpace(apiKey) != "" {
		id := "key:" + keyFP
		disp := keyMask
		if keyLabel != "" {
			disp = keyMask + " (" + keyLabel + ")"
		}
		_, isWL1 := wl[apiKey]
		_, isWL2 := wl[keyFP]
		_, isWL3 := wl[id]
		return id, disp, isWL1 || isWL2 || isWL3
	}

	if strings.TrimSpace(callerScope) != "" {
		id := "scope:" + keyFP
		_, isWL1 := wl[callerScope]
		_, isWL2 := wl[id]
		return id, "scope:" + keyFP, isWL1 || isWL2
	}

	return "anonymous", "(anonymous)", false
}

func extractClientIP(headers http.Header, trustedHeaders []string) (clientIP string, xffPublicCount int) {
	if headers == nil {
		return "", 0
	}
	if xff := identity.JoinedHeaderValuesCI(headers, "X-Forwarded-For"); xff != "" {
		seenPub := make(map[string]struct{})
		for _, part := range strings.Split(xff, ",") {
			ip := parseCleanIP(part)
			if ip != nil && isPublicIP(ip) {
				seenPub[ip.String()] = struct{}{}
			}
		}
		xffPublicCount = len(seenPub)
	}

	for _, hdr := range trustedHeaders {
		raw := strings.TrimSpace(identity.HeaderGetCI(headers, hdr))
		if raw == "" {
			continue
		}
		for _, part := range strings.Split(raw, ",") {
			if ip := parseCleanIP(part); ip != nil {
				return ip.String(), xffPublicCount
			}
		}
	}
	return "", xffPublicCount
}

func parseCleanIP(raw string) net.IP {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	if host, _, errSplit := net.SplitHostPort(s); errSplit == nil {
		s = host
	}
	s = strings.Trim(s, "[]")
	return net.ParseIP(s)
}

func isPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return false
		}
	}
	return true
}

func subnetKey(ipStr string) string {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
	}
	masked := ip.Mask(net.CIDRMask(48, 128))
	return masked.String() + "/48"
}

func isDatacenterIP(ipStr string, cidrs []*net.IPNet) bool {
	if len(cidrs) == 0 || ipStr == "" {
		return false
	}
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil || !isPublicIP(ip) {
		return false
	}
	for _, netBlock := range cidrs {
		if netBlock.Contains(ip) {
			return true
		}
	}
	return false
}

func extractBodyBehaviorSignals(sourceFormat string, headers http.Header, body []byte, xffPublicCount int) bodySignals {
	var sig bodySignals

	if ua := identity.HeaderWithFallbackCI(headers, "X-Guard-Client-UA", "User-Agent"); ua != "" {
		if len(ua) > 64 {
			ua = ua[:64]
		}
		sig.uaVariant = strings.ToLower(ua)
	}

	for _, hdr := range []string{"Via", "Forwarded", "CF-Worker", "X-New-Api-Channel", "X-One-Api-Channel"} {
		if strings.TrimSpace(identity.HeaderGetCI(headers, hdr)) != "" {
			sig.proxyHeaders = append(sig.proxyHeaders, strings.ToLower(hdr))
		}
	}
	if xffPublicCount >= 2 {
		sig.proxyHeaders = append(sig.proxyHeaders, fmt.Sprintf("xff_multi_hop(%d)", xffPublicCount))
	}

	for _, hdr := range []string{"X-Claude-Code-Session-Id", "X-OpenCode-Session-Id", "X-Guard-Client-Session", "Session_id", "X-Session-Id"} {
		if v := strings.TrimSpace(identity.HeaderGetCI(headers, hdr)); v != "" && !strings.HasPrefix(v, "{client_header:") {
			sig.sessionID = v
			break
		}
	}
	if dev := strings.TrimSpace(identity.HeaderGetCI(headers, "X-Claude-Code-Device-Id")); dev != "" {
		sig.deviceID = dev
	}

	if len(body) == 0 {
		sig.singleTurn = true
		return sig
	}

	if uid := strings.TrimSpace(ojson.GetBytes(body, "metadata.user_id").String()); uid != "" {
		if strings.HasPrefix(uid, "{") {
			var parsed identity.ClaudeUserIDPayload
			if errUnmarshal := json.Unmarshal([]byte(uid), &parsed); errUnmarshal == nil {
				if parsed.DeviceID != "" {
					sig.deviceID = parsed.DeviceID
				} else if parsed.AccountUUID != "" {
					sig.deviceID = parsed.AccountUUID
				}
				if parsed.SessionID != "" && sig.sessionID == "" {
					sig.sessionID = parsed.SessionID
				}
			}
		} else if strings.HasPrefix(uid, "user_") {
			rest := strings.TrimPrefix(uid, "user_")
			if idx := strings.Index(rest, "_account_"); idx > 0 {
				sig.deviceID = rest[:idx]
			}
		}
	}

	msgCount := int(ojson.GetBytes(body, "messages.#").Int())
	if msgCount == 0 {
		msgCount = int(ojson.GetBytes(body, "input.#").Int())
	}
	if msgCount == 0 {
		msgCount = int(ojson.GetBytes(body, "contents.#").Int())
	}
	sig.messageCount = msgCount
	sig.singleTurn = msgCount <= 1

	toolsCount := int(ojson.GetBytes(body, "tools.#").Int())
	if toolsCount == 0 {
		toolsCount = int(ojson.GetBytes(body, "functions.#").Int())
	}
	sig.hasTools = toolsCount > 0

	scanLen := len(body)
	if scanLen > maxBehaviorBodyScanBytes {
		scanLen = maxBehaviorBodyScanBytes
	}
	lowerChunk := strings.ToLower(string(body[:scanLen]))
	if strings.Contains(lowerChunk, `"tool_result"`) ||
		strings.Contains(lowerChunk, `"function_call_output"`) ||
		strings.Contains(lowerChunk, `"role":"tool"`) ||
		strings.Contains(lowerChunk, `"role": "tool"`) ||
		strings.Contains(lowerChunk, `"functionresponse"`) {
		sig.hasToolResult = true
	}

	_ = sourceFormat
	return sig
}

func appendUnique(items []string, val string) []string {
	for _, existing := range items {
		if existing == val {
			return items
		}
	}
	return append(items, val)
}
