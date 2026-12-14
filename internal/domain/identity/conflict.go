package identity

import (
	"strings"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/MoeForge/moego/ojson"
)

var (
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

func scanClaudeBodyConflicts(body []byte, cfg *config.CompiledConfig) []string {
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
	if toolsRaw != "" &&
		strings.Contains(toolsRaw, `"apply_patch"`) &&
		(strings.Contains(toolsRaw, `"shell_command"`) || strings.Contains(toolsRaw, `"update_plan"`) || strings.Contains(toolsRaw, `"exec_command"`)) &&
		!strings.Contains(toolsRaw, `"bash"`) {
		conflicts = append(conflicts, "conflict:codex_toolset")
	}

	conflicts = append(conflicts, scanCustomConflicts(config.ClientClaudeCode, combined+"\n"+toolsRaw, cfg)...)
	return conflicts
}

func scanCodexBodyConflicts(body []byte, cfg *config.CompiledConfig) []string {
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

	conflicts = append(conflicts, scanCustomConflicts(config.ClientCodex, combined+"\n"+toolsRaw, cfg)...)
	return conflicts
}

func scanGeminiBodyConflicts(body []byte, cfg *config.CompiledConfig) []string {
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
	conflicts = append(conflicts, scanCustomConflicts(config.ClientGeminiCLI, sysRaw, cfg)...)
	return conflicts
}

func scanCustomConflicts(claimed config.ClientType, haystackLower string, cfg *config.CompiledConfig) []string {
	if cfg == nil || len(cfg.Raw.CustomConflicts) == 0 || haystackLower == "" {
		return nil
	}
	var out []string
	for _, rule := range cfg.Raw.CustomConflicts {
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
