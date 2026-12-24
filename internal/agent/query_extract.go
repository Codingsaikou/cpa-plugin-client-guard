package agent

import (
	"strings"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/upstream"
	"github.com/MoeForge/moego/ojson"
)

const (
	maxTriggerQueryRunes     = 500
	maxQueryExtractBodyBytes = 8 << 20 // 8 MiB safety guard on hot path
)

var harnessNoiseTags = []string{
	"system-reminder",
	"task-notification",
	"local-command-caveat",
	"local-command-stdout",
	"environment_context",
	"instructions",
	"user_instructions",
	"permissions instructions",
	"turn_aborted",
}

// ExtractLastUserQuery extracts the last genuine human prompt text from Claude (/v1/messages),
// OpenAI (/v1/chat/completions), Codex Responses (/v1/responses), or Gemini (/v1beta/models)
// request bodies. It skips tool_result-only turns and strips harness-injected XML blocks such as
// <system-reminder>, returning an independent cloned string truncated to maxRunes so the caller
// never pins the full request body buffer in memory.
func ExtractLastUserQuery(sourceFormat string, body []byte, maxRunes int) string {
	_ = sourceFormat
	if len(body) == 0 || len(body) > maxQueryExtractBodyBytes {
		return ""
	}
	if maxRunes <= 0 {
		maxRunes = maxTriggerQueryRunes
	}

	var found string
	if msgs := ojson.GetBytesNoCopy(body, "messages"); msgs.IsArray() {
		found = extractFromMessagesArray(msgs.Array())
	}
	if found == "" {
		if inp := ojson.GetBytesNoCopy(body, "input"); inp.Exists() {
			if inp.Type == ojson.String {
				found = cleanUserPromptText(inp.String())
			} else if inp.IsArray() {
				found = extractFromResponsesInput(inp.Array())
			}
		}
	}
	if found == "" {
		if contents := ojson.GetBytesNoCopy(body, "contents"); contents.IsArray() {
			found = extractFromGeminiContents(contents.Array())
		}
	}
	if found == "" {
		return ""
	}
	// Clone into a small independent string so pendingReq never retains a reference to body.
	return strings.Clone(truncateQueryRunes(found, maxRunes))
}

func extractFromMessagesArray(arr []ojson.Result) string {
	for i := len(arr) - 1; i >= 0; i-- {
		msg := arr[i]
		if !strings.EqualFold(strings.TrimSpace(msg.Get("role").String()), "user") {
			continue
		}
		if text := extractMessageContent(msg.Get("content")); text != "" {
			return text
		}
	}
	return ""
}

func extractFromResponsesInput(arr []ojson.Result) string {
	for i := len(arr) - 1; i >= 0; i-- {
		item := arr[i]
		itemType := strings.ToLower(strings.TrimSpace(item.Get("type").String()))
		switch itemType {
		case "function_call", "function_call_output", "custom_tool_call", "custom_tool_call_output",
			"local_shell_call", "local_shell_call_output", "shell_call", "shell_call_output",
			"apply_patch_call", "apply_patch_call_output", "computer_call", "computer_call_output",
			"reasoning", "item_reference":
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(item.Get("role").String()), "user") {
			continue
		}
		if text := extractMessageContent(item.Get("content")); text != "" {
			return text
		}
	}
	return ""
}

func extractFromGeminiContents(arr []ojson.Result) string {
	for i := len(arr) - 1; i >= 0; i-- {
		item := arr[i]
		role := strings.ToLower(strings.TrimSpace(item.Get("role").String()))
		if role != "" && role != "user" {
			continue
		}
		parts := item.Get("parts")
		if !parts.IsArray() {
			continue
		}
		var chunks []string
		for _, p := range parts.Array() {
			if p.Get("functionResponse").Exists() || p.Get("function_response").Exists() {
				continue
			}
			if t := p.Get("text"); t.Type == ojson.String {
				if cleaned := cleanUserPromptText(t.String()); cleaned != "" {
					chunks = append(chunks, cleaned)
				}
			}
		}
		if len(chunks) > 0 {
			return strings.Join(chunks, "\n")
		}
	}
	return ""
}

func extractMessageContent(content ojson.Result) string {
	if !content.Exists() {
		return ""
	}
	if content.Type == ojson.String {
		return cleanUserPromptText(content.String())
	}
	if !content.IsArray() {
		return ""
	}
	var chunks []string
	for _, blk := range content.Array() {
		bType := strings.ToLower(strings.TrimSpace(blk.Get("type").String()))
		switch bType {
		case "", "text", "input_text":
			if t := blk.Get("text"); t.Type == ojson.String {
				if cleaned := cleanUserPromptText(t.String()); cleaned != "" {
					chunks = append(chunks, cleaned)
				}
			}
		default:
			// Skip tool_result, image, document, thinking, audio, etc.
			continue
		}
	}
	return strings.Join(chunks, "\n")
}

func cleanUserPromptText(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	s := raw
	for _, tag := range harnessNoiseTags {
		s = stripBalancedXMLTag(s, tag)
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")

	lines := strings.Split(s, "\n")
	cleaned := make([]string, 0, len(lines))
	prevBlank := true
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			if !prevBlank {
				cleaned = append(cleaned, "")
				prevBlank = true
			}
			continue
		}
		cleaned = append(cleaned, trimmed)
		prevBlank = false
	}
	for len(cleaned) > 0 && cleaned[len(cleaned)-1] == "" {
		cleaned = cleaned[:len(cleaned)-1]
	}
	return strings.Join(cleaned, "\n")
}

func stripBalancedXMLTag(s, tag string) string {
	openNeedle := "<" + tag
	closeNeedle := "</" + tag + ">"
	lower := strings.ToLower(s)
	if !strings.Contains(lower, openNeedle) {
		return s
	}

	var out strings.Builder
	out.Grow(len(s))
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
		gtRel := strings.IndexByte(s[afterName:], '>')
		if gtRel < 0 {
			out.WriteString(s[pos:])
			break
		}
		contentStart := afterName + gtRel + 1
		endRel := strings.Index(lower[contentStart:], closeNeedle)
		if endRel < 0 {
			// Unclosed tag: keep remaining text rather than silently swallowing user prompt.
			out.WriteString(s[pos:contentStart])
			pos = contentStart
			continue
		}
		out.WriteString(s[pos:absStart])
		pos = contentStart + endRel + len(closeNeedle)
	}
	return out.String()
}

func truncateQueryRunes(s string, maxRunes int) string {
	runes := []rune(strings.TrimSpace(s))
	if len(runes) <= maxRunes {
		return string(runes)
	}
	return strings.TrimSpace(string(runes[:maxRunes])) + "..."
}

func isContentFilterRefusal(errMsg string, snap *CompiledSnapshot) bool {
	if upstream.IsContentFilterError(errMsg) {
		return true
	}
	if snap == nil || len(snap.ContentFilterKeywordsLower) == 0 {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(errMsg))
	if lower == "" {
		return false
	}
	for _, kw := range snap.ContentFilterKeywordsLower {
		if kw != "" && strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}
