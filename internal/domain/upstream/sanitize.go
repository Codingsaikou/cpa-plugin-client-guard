package upstream

import (
	"html"
	"strings"
	"unicode"
)

const (
	maxHTMLFallbackSummaryRunes = 200
	maxTriggerQueryRunes        = 500
)

// SanitizeErrorSummary cleans raw HTML error pages (e.g. Cloudflare 502/504 boilerplate with <style> tags)
// into a concise human-readable summary while preserving non-HTML error text and wrapper prefixes such as
// CPA's "auth_unavailable: ... (last upstream error: ...)".
func SanitizeErrorSummary(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	lower := strings.ToLower(trimmed)
	htmlStart := findHTMLDocStart(lower)
	if htmlStart < 0 {
		return trimmed
	}

	prefix := strings.TrimSpace(trimmed[:htmlStart])
	rest := trimmed[htmlStart:]
	restLower := lower[htmlStart:]

	htmlPart := rest
	suffix := ""
	if endIdx := strings.Index(restLower, "</html>"); endIdx >= 0 {
		htmlPart = rest[:endIdx+len("</html>")]
		suffix = strings.TrimSpace(rest[endIdx+len("</html>"):])
	}

	cleanHTML := summarizeHTMLDocument(htmlPart)

	if prefix == "" {
		if suffix != "" {
			return joinSuffix(cleanHTML, suffix)
		}
		return cleanHTML
	}

	combined := prefix + " " + cleanHTML
	if suffix != "" {
		return joinSuffix(combined, suffix)
	}
	// If CPA truncated the raw HTML mid-document inside a parenthesized wrapper
	// such as "(providers=codex, model=gpt-5.4; last upstream error: <!DOCTYPE html>...",
	// close the dangling parenthesis cleanly.
	if strings.Count(prefix, "(") > strings.Count(prefix, ")") && strings.Count(combined, "(") > strings.Count(combined, ")") {
		combined += ")"
	}
	return combined
}

func joinSuffix(base, suffix string) string {
	if suffix == "" {
		return base
	}
	switch suffix[0] {
	case ')', ']', '}', ',', ';', '.', ':':
		return base + suffix
	default:
		return base + " " + suffix
	}
}

func findHTMLDocStart(lower string) int {
	candidates := []string{"<!doctype html", "<html"}
	earliest := -1
	for _, marker := range candidates {
		if idx := strings.Index(lower, marker); idx >= 0 {
			if earliest < 0 || idx < earliest {
				earliest = idx
			}
		}
	}
	if earliest >= 0 {
		return earliest
	}
	if headIdx := strings.Index(lower, "<head"); headIdx >= 0 && strings.Contains(lower[headIdx:], "</head>") {
		return headIdx
	}
	if titleIdx := strings.Index(lower, "<title"); titleIdx >= 0 && strings.Contains(lower[titleIdx:], "</title>") {
		return titleIdx
	}
	return -1
}

func summarizeHTMLDocument(doc string) string {
	lower := strings.ToLower(doc)
	title := extractTagText(doc, lower, "title")
	h1 := extractTagText(doc, lower, "h1")
	plainText := stripHTMLToText(doc)
	rayID := extractCloudflareRayID(plainText)
	isCloudflare := strings.Contains(lower, "cloudflare") || rayID != ""

	summary := title
	if h1 != "" {
		if summary == "" {
			summary = h1
		} else if !strings.Contains(strings.ToLower(summary), strings.ToLower(h1)) {
			summary = summary + " - " + h1
		}
	}
	if summary == "" {
		summary = trimRunesEllipsis(plainText, maxHTMLFallbackSummaryRunes)
	}
	if summary == "" {
		summary = "HTML error response"
	}

	if rayID != "" {
		if !strings.Contains(strings.ToLower(summary), strings.ToLower(rayID)) {
			summary += " (Cloudflare Ray ID: " + rayID + ")"
		}
	} else if isCloudflare && !strings.Contains(strings.ToLower(summary), "cloudflare") {
		summary += " (Cloudflare)"
	}
	return summary
}

func extractTagText(doc, lower, tag string) string {
	openNeedle := "<" + tag
	closeNeedle := "</" + tag + ">"
	start := strings.Index(lower, openNeedle)
	if start < 0 {
		return ""
	}
	afterOpen := start + len(openNeedle)
	if afterOpen < len(lower) {
		next := lower[afterOpen]
		if next != '>' && next != ' ' && next != '\t' && next != '\r' && next != '\n' && next != '/' {
			return ""
		}
	}
	gt := strings.IndexByte(doc[afterOpen:], '>')
	if gt < 0 {
		return ""
	}
	contentStart := afterOpen + gt + 1
	endRel := strings.Index(lower[contentStart:], closeNeedle)
	if endRel < 0 {
		return ""
	}
	inner := doc[contentStart : contentStart+endRel]
	return collapseWhitespace(html.UnescapeString(stripTagsOnly(inner)))
}

func stripHTMLToText(doc string) string {
	cleaned := stripTagBlock(doc, "style")
	cleaned = stripTagBlock(cleaned, "script")
	cleaned = stripTagsOnly(cleaned)
	return collapseWhitespace(html.UnescapeString(cleaned))
}

func stripTagBlock(s, tag string) string {
	openNeedle := "<" + tag
	closeNeedle := "</" + tag + ">"
	var out strings.Builder
	out.Grow(len(s))
	lower := strings.ToLower(s)
	pos := 0
	for pos < len(s) {
		idx := strings.Index(lower[pos:], openNeedle)
		if idx < 0 {
			out.WriteString(s[pos:])
			break
		}
		absStart := pos + idx
		afterName := absStart + len(openNeedle)
		if afterName < len(lower) {
			ch := lower[afterName]
			if ch != '>' && ch != ' ' && ch != '\t' && ch != '\r' && ch != '\n' {
				out.WriteString(s[pos:afterName])
				pos = afterName
				continue
			}
		}
		out.WriteString(s[pos:absStart])
		endRel := strings.Index(lower[afterName:], closeNeedle)
		if endRel < 0 {
			// Unclosed <style>/<script> due to upstream truncation: discard the tail.
			break
		}
		pos = afterName + endRel + len(closeNeedle)
		out.WriteByte(' ')
	}
	return out.String()
}

func stripTagsOnly(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	inTag := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '<':
			if !inTag {
				inTag = true
				out.WriteByte(' ')
			}
		case '>':
			if inTag {
				inTag = false
			}
		default:
			if !inTag {
				out.WriteByte(s[i])
			}
		}
	}
	return out.String()
}

func extractCloudflareRayID(plainText string) string {
	lower := strings.ToLower(plainText)
	idx := strings.Index(lower, "ray id")
	if idx < 0 {
		return ""
	}
	rest := plainText[idx+len("ray id"):]
	// Skip separators like ":", whitespace, bullets, dashes.
	i := 0
	for i < len(rest) && (rest[i] == ':' || rest[i] == ' ' || rest[i] == '\t' || rest[i] == '-' || rest[i] == '#') {
		i++
	}
	start := i
	for i < len(rest) && isHexOrDash(rest[i]) {
		i++
	}
	token := strings.Trim(rest[start:i], "-")
	if len(token) < 8 || len(token) > 32 {
		return ""
	}
	return token
}

func isHexOrDash(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F') || b == '-'
}

func collapseWhitespace(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	prevSpace := true
	for _, r := range s {
		if unicode.IsSpace(r) {
			if !prevSpace {
				out.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		out.WriteRune(r)
		prevSpace = false
	}
	return strings.TrimSpace(out.String())
}

func trimRunesEllipsis(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if maxRunes <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return strings.TrimSpace(string(runes[:maxRunes])) + "..."
}

func truncateTriggerQuery(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	return trimRunesEllipsis(s, maxTriggerQueryRunes)
}
