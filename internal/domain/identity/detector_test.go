package identity_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/identity"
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

func quoteJSONString(s string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}

func TestDetectClaudeCodeStandardAndVariants(t *testing.T) {
	cfg, err := config.Compile(config.DefaultPluginConfig())
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	body := []byte(`{"model":"claude-sonnet-5-5","metadata":{"user_id":` + quoteJSONString(sampleValidClaudeUserID()) + `},"messages":[{"role":"user","content":"hi"}]}`)
	profile := identity.Detect("claude", "/v1/messages", sampleClaudeHeaders(), body, config.DetectionStandard, cfg)
	if profile.ClientType != config.ClientClaudeCode || profile.Confidence != "high" {
		t.Fatalf("got %+v, want claude-code (high)", profile)
	}

	legacyUID := "user_" + strings.Repeat("b", 64) + "_account_11111111-2222-3333-4444-555555555555_session_66666666-7777-8888-9999-aaaaaaaaaaaa"
	legacyBody := []byte(`{"model":"claude-sonnet-5-5","metadata":{"user_id":"` + legacyUID + `"},"messages":[{"role":"user","content":"hi"}]}`)
	legacyProfile := identity.Detect("claude", "/v1/messages", sampleClaudeHeaders(), legacyBody, config.DetectionStandard, cfg)
	if legacyProfile.ClientType != config.ClientClaudeCode {
		t.Fatalf("legacy user_id got %+v, want claude-code", legacyProfile)
	}

	countTokensBody := []byte(`{"model":"claude-sonnet-5-5","messages":[{"role":"user","content":"hi"}]}`)
	ctProfile := identity.Detect("claude", "/v1/messages/count_tokens", sampleClaudeHeaders(), countTokensBody, config.DetectionStandard, cfg)
	if ctProfile.ClientType != config.ClientClaudeCode || !ctProfile.IsHelperRequest {
		t.Fatalf("count_tokens got %+v, want claude-code helper", ctProfile)
	}

	helperHeaders := http.Header{
		"User-Agent":        []string{"claude-cli/2.1.321 (external, cli)"},
		"X-App":             []string{"cli"},
		"Anthropic-Version": []string{"2023-06-01"},
		"Anthropic-Beta":    []string{"oauth-2025-04-20,interleaved-thinking-2025-05-14,context-management-2025-06-27,prompt-caching-scope-2026-01-05"},
	}
	helperBody := []byte(`{"model":"claude-haiku-4-5-20251001","metadata":{"user_id":` + quoteJSONString(sampleValidClaudeUserID()) + `},"messages":[{"role":"user","content":"title"}]}`)
	helperProfile := identity.Detect("claude", "/v1/messages", helperHeaders, helperBody, config.DetectionStandard, cfg)
	if helperProfile.ClientType != config.ClientClaudeCode || !helperProfile.IsHelperRequest {
		t.Fatalf("haiku helper got %+v, want claude-code helper", helperProfile)
	}
}

func TestDetectClaudeCodeSpoofedHeaderAndStrictConflicts(t *testing.T) {
	cfg, err := config.Compile(config.DefaultPluginConfig())
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	uaOnlyHeaders := http.Header{"User-Agent": []string{"claude-cli/2.1.321 (external, cli)"}}
	looseP := identity.Detect("claude", "/v1/messages", uaOnlyHeaders, []byte(`{"model":"claude-sonnet-5-5"}`), config.DetectionLoose, cfg)
	if looseP.ClientType != config.ClientClaudeCode {
		t.Fatalf("loose ua-only got %+v, want claude-code", looseP)
	}
	stdP := identity.Detect("claude", "/v1/messages", uaOnlyHeaders, []byte(`{"model":"claude-sonnet-5-5"}`), config.DetectionStandard, cfg)
	if stdP.ClientType != config.ClientGeneric {
		t.Fatalf("standard ua-only got %+v, want generic", stdP)
	}

	spoofedBody := []byte(`{"model":"claude-sonnet-5-5","metadata":{"user_id":` + quoteJSONString(sampleValidClaudeUserID()) + `},"system":[{"type":"text","text":"You are Codex, based on GPT-6."}],"tools":[{"name":"apply_patch"},{"name":"shell_command"}],"messages":[{"role":"user","content":"fix"}]}`)
	stdSpoof := identity.Detect("claude", "/v1/messages", sampleClaudeHeaders(), spoofedBody, config.DetectionStandard, cfg)
	if stdSpoof.ClientType != config.ClientClaudeCode {
		t.Fatalf("standard spoof got %+v, want claude-code", stdSpoof)
	}
	strictSpoof := identity.Detect("claude", "/v1/messages", sampleClaudeHeaders(), spoofedBody, config.DetectionStrict, cfg)
	if strictSpoof.ClientType != config.ClientGeneric || strictSpoof.ClaimedClient != config.ClientClaudeCode || len(strictSpoof.ConflictSignals) == 0 {
		t.Fatalf("strict spoof got %+v, want downgraded generic with conflict signals", strictSpoof)
	}
}

func TestDetectCodexAndStrictConflict(t *testing.T) {
	cfg, err := config.Compile(config.DefaultPluginConfig())
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	codexBody := []byte(`{"model":"gpt-6-astra","instructions":"You are Codex.","input":[{"role":"user","content":"hi"}]}`)
	p := identity.Detect("openai-response", "/v1/responses", sampleCodexHeaders(), codexBody, config.DetectionStandard, cfg)
	if p.ClientType != config.ClientCodex || p.Confidence != "high" {
		t.Fatalf("codex got %+v, want codex (high)", p)
	}

	spoofedCodexBody := []byte(`{"model":"gpt-6-astra","instructions":"You are Claude Code, Anthropic's official CLI for Claude.","input":[{"role":"user","content":"hi"}]}`)
	strictP := identity.Detect("openai-response", "/v1/responses", sampleCodexHeaders(), spoofedCodexBody, config.DetectionStrict, cfg)
	if strictP.ClientType != config.ClientGeneric || strictP.ClaimedClient != config.ClientCodex || len(strictP.ConflictSignals) == 0 {
		t.Fatalf("strict codex spoof got %+v, want downgraded generic", strictP)
	}
}

func TestDetectGeminiCLIAndCustomClient(t *testing.T) {
	rawCfg := config.DefaultPluginConfig()
	rawCfg.CustomClients = []config.CustomClientRule{
		{
			ClientType:       "cursor",
			UserAgentPattern: `(?i)cursor/`,
			EntryProtocols:   []string{"openai", "claude"},
		},
	}
	cfg, err := config.Compile(rawCfg)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	geminiHeaders := http.Header{
		"User-Agent":        []string{"GeminiCLI/0.5.0 (darwin; arm64)"},
		"X-Goog-Api-Client": []string{"gl-node/22.0.0"},
	}
	geminiBody := []byte(`{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`)
	gp := identity.Detect("gemini", "/v1beta/models/gemini-3-flash:generateContent", geminiHeaders, geminiBody, config.DetectionStandard, cfg)
	if gp.ClientType != config.ClientGeminiCLI {
		t.Fatalf("gemini got %+v, want gemini-cli", gp)
	}

	cursorHeaders := http.Header{"User-Agent": []string{"Cursor/0.49.1"}}
	cp := identity.Detect("openai", "/v1/chat/completions", cursorHeaders, []byte(`{"messages":[]}`), config.DetectionStandard, cfg)
	if cp.ClientType != config.ClientType("cursor") {
		t.Fatalf("cursor got %+v, want cursor", cp)
	}
}

func TestInferAuthFromIDConfigAPIKeyAndOAuthFile(t *testing.T) {
	p, kind := identity.InferAuthFromID("claude:apikey:e43228d99c97")
	if p != "claude" || kind != "api_key" {
		t.Fatalf("got (%q, %q), want (claude, api_key)", p, kind)
	}
	p2, kind2 := identity.InferAuthFromID("claude-user@example.com.json")
	if p2 != "" || kind2 != "oauth" {
		t.Fatalf("got (%q, %q), want ('', oauth)", p2, kind2)
	}
}

func TestSideChannelClientHeadersBehindNewAPI(t *testing.T) {
	cfg, err := config.Compile(config.DefaultPluginConfig())
	if err != nil {
		t.Fatalf("compile default config failed: %v", err)
	}
	validBody := []byte(`{"model":"claude-opus-5-5","metadata":{"user_id":"{\"device_id\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\",\"session_id\":\"a2069366-a9bf-4180-9e7b-93cf155f91f5\"}"},"messages":[{"role":"user","content":"hi"}]}`)

	// NewAPI replaces User-Agent with Go-http-client/1.1, while forwarding real headers in X-Guard-Client-*.
	claudeHdrs := http.Header{
		"User-Agent":          []string{"Go-http-client/1.1"},
		"X-Guard-Client-UA":   []string{"claude-cli/2.1.347 (external, cli)"},
		"X-Guard-Client-App":  []string{"cli"},
		"X-Guard-Client-Beta": []string{"claude-code-20250219,interleaved-thinking-2025-05-14"},
	}
	got := identity.Detect("claude", "/v1/messages", claudeHdrs, validBody, config.DetectionStrict, cfg)
	if got.ClientType != config.ClientClaudeCode || got.Subclient != "claude-code-cli" || got.Confidence != "high" {
		t.Fatalf("side-channel claude-code failed: got %+v", got)
	}

	// Approved Orca key behind NewAPI side-channel headers.
	orcaHdrs := http.Header{
		"User-Agent":          []string{"Go-http-client/1.1"},
		"X-Guard-Client-UA":   []string{"claude-cli/2.1.336 (external, orca, agent-sdk/0.3.330)"},
		"X-Guard-Client-App":  []string{"cli"},
		"X-Guard-Client-Beta": []string{"claude-code-20250219"},
	}
	gotOrca := identity.Detect("claude", "/v1/messages", orcaHdrs, validBody, config.DetectionStrict, cfg)
	if gotOrca.ClientType != config.ClientClaudeCode || gotOrca.Subclient != "claude-code-orca" {
		t.Fatalf("side-channel orca failed: got %+v", gotOrca)
	}

	// Codex ACP behind NewAPI with unresolved placeholder in optional header.
	codexHdrs := http.Header{
		"User-Agent":                []string{"Go-http-client/1.1"},
		"X-Guard-Client-UA":         []string{"@agentclientprotocol/codex-acp/0.4.2"},
		"X-Guard-Client-Originator": []string{"{client_header:originator}"},
		"X-Guard-Client-Session":    []string{"sess-123"},
	}
	gotCodex := identity.Detect("openai-response", "/v1/responses", codexHdrs, []byte(`{"input":"hello"}`), config.DetectionStrict, cfg)
	if gotCodex.ClientType != config.ClientCodex {
		t.Fatalf("side-channel codex-acp failed: got %+v", gotCodex)
	}

	// Claude Code Haiku helper (e.g. claude-haiku-5-5 title/probe) without claude-code-20250219 or legacy 2025 betas.
	haikuBody := []byte(`{"model":"claude-haiku-5-5","metadata":{"user_id":"{\"device_id\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\",\"session_id\":\"a2069366-a9bf-4180-9e7b-93cf155f91f5\"}"},"messages":[{"role":"user","content":"Generate title"}]}`)
	haikuHdrs := http.Header{
		"User-Agent":          []string{"Go-http-client/1.1"},
		"X-Guard-Client-UA":   []string{"claude-cli/2.1.346 (external, claude-vscode, agent-sdk/0.3.346)"},
		"X-Guard-Client-App":  []string{"cli"},
		"X-Guard-Client-Beta": []string{"{client_header:Anthropic-Beta}"},
		"Anthropic-Version":   []string{"2023-06-01"},
	}
	gotHaiku := identity.Detect("claude", "/v1/messages", haikuHdrs, haikuBody, config.DetectionStrict, cfg)
	if gotHaiku.ClientType != config.ClientClaudeCode || !gotHaiku.IsHelperRequest {
		t.Fatalf("side-channel haiku helper failed: got %+v", gotHaiku)
	}

	// Missing X-App on Haiku must still fail strict/standard detection.
	haikuNoXApp := http.Header{
		"X-Guard-Client-UA": []string{"claude-cli/2.1.347 (external, cli)"},
	}
	gotNoXApp := identity.Detect("claude", "/v1/messages", haikuNoXApp, haikuBody, config.DetectionStrict, cfg)
	if gotNoXApp.ClientType != config.ClientGeneric {
		t.Fatalf("haiku without X-App should be generic, got %+v", gotNoXApp)
	}

	// Official Claude Desktop Electron wrapper should classify as claude-code helper.
	electronHdrs := http.Header{
		"User-Agent":        []string{"Go-http-client/1.1"},
		"X-Guard-Client-UA": []string{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Claude/18.35363.2 Chrome/136.0.7103.49 Electron/36.2.0 Safari/537.36"},
	}
	gotElectron := identity.Detect("claude", "/v1/messages", electronHdrs, []byte(`{"model":"claude-haiku-5-5","messages":[{"role":"user","content":"hi"}]}`), config.DetectionStrict, cfg)
	if gotElectron.ClientType != config.ClientClaudeCode || gotElectron.Subclient != "claude-desktop-electron" {
		t.Fatalf("claude desktop electron failed: got %+v", gotElectron)
	}

	// Generic Chrome browser UA (no Claude/ + Electron/) must still be rejected as generic.
	chromeHdrs := http.Header{
		"X-Guard-Client-UA": []string{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"},
	}
	gotChrome := identity.Detect("claude", "/v1/messages", chromeHdrs, []byte(`{"model":"claude-haiku-5-5","messages":[{"role":"user","content":"hi"}]}`), config.DetectionStrict, cfg)
	if gotChrome.ClientType != config.ClientGeneric {
		t.Fatalf("plain chrome browser should be generic, got %+v", gotChrome)
	}
}
