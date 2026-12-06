package main

import (
	"net/http"
	"strings"
	"testing"
)

func sampleValidClaudeUserID() string {
	return `{"device_id":"` + strings.Repeat("a", 64) + `","account_uuid":"11111111-2222-3333-4444-555555555555","session_id":"66666666-7777-8888-9999-aaaaaaaaaaaa"}`
}

func sampleClaudeHeaders() http.Header {
	return http.Header{
		"User-Agent":        []string{"claude-cli/2.1.321 (external, cli)"},
		"X-App":             []string{"cli"},
		"Anthropic-Version": []string{"2023-06-01"},
		"Anthropic-Beta":    []string{"claude-code-20250219,oauth-2025-04-20"},
	}
}

func sampleCodexHeaders() http.Header {
	return http.Header{
		"User-Agent": []string{"codex-tui/0.154.0 (Mac OS 26.5.2; arm64) iTerm.app/3.6.11"},
		"Originator": []string{"codex-tui"},
		"Session-Id": []string{"66666666-7777-8888-9999-aaaaaaaaaaaa"},
	}
}

func TestDetectClaudeCodeStandardAndVariants(t *testing.T) {
	cfg, err := compileConfig(defaultPluginConfig())
	if err != nil {
		t.Fatalf("compileConfig: %v", err)
	}

	body := []byte(`{"model":"claude-sonnet-5-5","metadata":{"user_id":` + quoteJSONString(sampleValidClaudeUserID()) + `},"messages":[{"role":"user","content":"hi"}]}`)
	profile := detectClient("claude", "/v1/messages", sampleClaudeHeaders(), body, DetectionStandard, cfg)
	if profile.ClientType != ClientClaudeCode || profile.Confidence != "high" {
		t.Fatalf("got %+v, want claude-code (high)", profile)
	}

	// Legacy user_id format must also be accepted to avoid false positives.
	legacyUID := "user_" + strings.Repeat("b", 64) + "_account_11111111-2222-3333-4444-555555555555_session_66666666-7777-8888-9999-aaaaaaaaaaaa"
	legacyBody := []byte(`{"model":"claude-sonnet-5-5","metadata":{"user_id":"` + legacyUID + `"},"messages":[{"role":"user","content":"hi"}]}`)
	legacyProfile := detectClient("claude", "/v1/messages", sampleClaudeHeaders(), legacyBody, DetectionStandard, cfg)
	if legacyProfile.ClientType != ClientClaudeCode {
		t.Fatalf("legacy user_id got %+v, want claude-code", legacyProfile)
	}

	// count_tokens omits metadata.user_id and must still be recognized as claude-code.
	countTokensBody := []byte(`{"model":"claude-sonnet-5-5","messages":[{"role":"user","content":"hi"}]}`)
	ctProfile := detectClient("claude", "/v1/messages/count_tokens", sampleClaudeHeaders(), countTokensBody, DetectionStandard, cfg)
	if ctProfile.ClientType != ClientClaudeCode || !ctProfile.IsHelperRequest {
		t.Fatalf("count_tokens got %+v, want claude-code helper", ctProfile)
	}

	// Official Haiku helper requests omit claude-code-20250219 beta.
	helperHeaders := http.Header{
		"User-Agent":        []string{"claude-cli/2.1.321 (external, cli)"},
		"X-App":             []string{"cli"},
		"Anthropic-Version": []string{"2023-06-01"},
		"Anthropic-Beta":    []string{"oauth-2025-04-20,interleaved-thinking-2025-05-14,context-management-2025-06-27,prompt-caching-scope-2026-01-05"},
	}
	helperBody := []byte(`{"model":"claude-haiku-4-5-20251001","metadata":{"user_id":` + quoteJSONString(sampleValidClaudeUserID()) + `},"messages":[{"role":"user","content":"title"}]}`)
	helperProfile := detectClient("claude", "/v1/messages", helperHeaders, helperBody, DetectionStandard, cfg)
	if helperProfile.ClientType != ClientClaudeCode || !helperProfile.IsHelperRequest {
		t.Fatalf("haiku helper got %+v, want claude-code helper", helperProfile)
	}
}

func TestDetectClaudeCodeSpoofedHeaderAndStrictConflicts(t *testing.T) {
	cfg, err := compileConfig(defaultPluginConfig())
	if err != nil {
		t.Fatalf("compileConfig: %v", err)
	}

	// UA-only spoof without X-App / beta / user_id: matches loose, fails standard.
	uaOnlyHeaders := http.Header{"User-Agent": []string{"claude-cli/2.1.321 (external, cli)"}}
	looseP := detectClient("claude", "/v1/messages", uaOnlyHeaders, []byte(`{"model":"claude-sonnet-5-5"}`), DetectionLoose, cfg)
	if looseP.ClientType != ClientClaudeCode {
		t.Fatalf("loose ua-only got %+v, want claude-code", looseP)
	}
	stdP := detectClient("claude", "/v1/messages", uaOnlyHeaders, []byte(`{"model":"claude-sonnet-5-5"}`), DetectionStandard, cfg)
	if stdP.ClientType != ClientGeneric {
		t.Fatalf("standard ua-only got %+v, want generic", stdP)
	}

	// Full Claude Code headers but body carries Codex system prompt & tools: caught in strict mode.
	spoofedBody := []byte(`{"model":"claude-sonnet-5-5","metadata":{"user_id":` + quoteJSONString(sampleValidClaudeUserID()) + `},"system":[{"type":"text","text":"You are Codex, based on GPT-6."}],"tools":[{"name":"apply_patch"},{"name":"shell_command"}],"messages":[{"role":"user","content":"fix"}]}`)
	stdSpoof := detectClient("claude", "/v1/messages", sampleClaudeHeaders(), spoofedBody, DetectionStandard, cfg)
	if stdSpoof.ClientType != ClientClaudeCode {
		t.Fatalf("standard spoof got %+v, want claude-code", stdSpoof)
	}
	strictSpoof := detectClient("claude", "/v1/messages", sampleClaudeHeaders(), spoofedBody, DetectionStrict, cfg)
	if strictSpoof.ClientType != ClientGeneric || strictSpoof.ClaimedClient != ClientClaudeCode || len(strictSpoof.ConflictSignals) == 0 {
		t.Fatalf("strict spoof got %+v, want downgraded generic with conflict signals", strictSpoof)
	}
}

func TestDetectCodexAndStrictConflict(t *testing.T) {
	cfg, err := compileConfig(defaultPluginConfig())
	if err != nil {
		t.Fatalf("compileConfig: %v", err)
	}

	codexBody := []byte(`{"model":"gpt-6-astra","instructions":"You are Codex.","input":[{"role":"user","content":"hi"}]}`)
	p := detectClient("openai-response", "/v1/responses", sampleCodexHeaders(), codexBody, DetectionStandard, cfg)
	if p.ClientType != ClientCodex || p.Confidence != "high" {
		t.Fatalf("codex got %+v, want codex (high)", p)
	}

	// Codex headers carrying Claude Code system instructions in strict mode.
	spoofedCodexBody := []byte(`{"model":"gpt-6-astra","instructions":"You are Claude Code, Anthropic's official CLI for Claude.","input":[{"role":"user","content":"hi"}]}`)
	strictP := detectClient("openai-response", "/v1/responses", sampleCodexHeaders(), spoofedCodexBody, DetectionStrict, cfg)
	if strictP.ClientType != ClientGeneric || strictP.ClaimedClient != ClientCodex || len(strictP.ConflictSignals) == 0 {
		t.Fatalf("strict codex spoof got %+v, want downgraded generic", strictP)
	}
}

func TestDetectGeminiCLIAndCustomClient(t *testing.T) {
	rawCfg := defaultPluginConfig()
	rawCfg.CustomClients = []CustomClientRule{
		{
			ClientType:       "cursor",
			UserAgentPattern: `(?i)cursor/`,
			EntryProtocols:   []string{"openai", "claude"},
		},
	}
	cfg, err := compileConfig(rawCfg)
	if err != nil {
		t.Fatalf("compileConfig: %v", err)
	}

	geminiHeaders := http.Header{
		"User-Agent":        []string{"GeminiCLI/0.5.0 (darwin; arm64)"},
		"X-Goog-Api-Client": []string{"gl-node/22.0.0"},
	}
	geminiBody := []byte(`{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`)
	gp := detectClient("gemini", "/v1beta/models/gemini-3-flash:generateContent", geminiHeaders, geminiBody, DetectionStandard, cfg)
	if gp.ClientType != ClientGeminiCLI {
		t.Fatalf("gemini got %+v, want gemini-cli", gp)
	}

	cursorHeaders := http.Header{"User-Agent": []string{"Cursor/0.49.1"}}
	cp := detectClient("openai", "/v1/chat/completions", cursorHeaders, []byte(`{"messages":[]}`), DetectionStandard, cfg)
	if cp.ClientType != ClientType("cursor") {
		t.Fatalf("cursor got %+v, want cursor", cp)
	}
}

func quoteJSONString(s string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}
