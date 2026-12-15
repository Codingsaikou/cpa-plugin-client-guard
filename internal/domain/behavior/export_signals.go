package behavior

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"strings"
)

// ExtractedSignals is the lightweight, PII-minimized summary produced on the
// data plane (CPA agent) and shipped asynchronously to the control plane.
type ExtractedSignals struct {
	ClientIP       string
	Subnet         string
	XFFPublicCount int
	DeviceIDHash   string
	SessionID      string
	MessageCount   int
	SingleTurn     bool
	HasTools       bool
	HasToolResult  bool
	UAVariant      string
	ProxyHeaders   []string
}

// ExtractRequestSignals extracts client IP, /24 or /48 subnet, hashed device_id,
// conversation turn count, tool usage flags, UA variant, and proxy leak headers
// without retaining raw prompts or secrets.
func ExtractRequestSignals(sourceFormat string, headers http.Header, body []byte, trustedIPHeaders []string) ExtractedSignals {
	if len(trustedIPHeaders) == 0 {
		trustedIPHeaders = []string{"X-Guard-Real-IP", "CF-Connecting-IP", "X-Real-IP", "X-Forwarded-For"}
	}
	clientIP, xffPub := extractClientIP(headers, trustedIPHeaders)
	sig := extractBodyBehaviorSignals(sourceFormat, headers, body, xffPub)

	devHash := ""
	if sig.deviceID != "" {
		sum := sha256.Sum256([]byte(sig.deviceID))
		devHash = hex.EncodeToString(sum[:8])
	}

	return ExtractedSignals{
		ClientIP:       clientIP,
		Subnet:         subnetKey(clientIP),
		XFFPublicCount: xffPub,
		DeviceIDHash:   devHash,
		SessionID:      sig.sessionID,
		MessageCount:   sig.messageCount,
		SingleTurn:     sig.singleTurn,
		HasTools:       sig.hasTools,
		HasToolResult:  sig.hasToolResult,
		UAVariant:      sig.uaVariant,
		ProxyHeaders:   sig.proxyHeaders,
	}
}

// NormalizeSubnet returns the IPv4 /24 or IPv6 /48 subnet key for an IP string.
func NormalizeSubnet(ipStr string) string {
	return subnetKey(ipStr)
}

// MatchDatacenterIP reports whether ipStr falls inside any compiled datacenter CIDR.
func MatchDatacenterIP(ipStr string, cidrs []*net.IPNet) bool {
	return isDatacenterIP(ipStr, cidrs)
}

// ParseCIDRList parses CIDR strings, skipping invalid entries gracefully.
func ParseCIDRList(raw []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(raw))
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			if ip := net.ParseIP(s); ip != nil {
				if ip.To4() != nil {
					s += "/32"
				} else {
					s += "/128"
				}
			}
		}
		if _, netBlock, err := net.ParseCIDR(s); err == nil && netBlock != nil {
			out = append(out, netBlock)
		}
	}
	return out
}
