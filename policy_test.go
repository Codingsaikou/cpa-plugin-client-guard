package main

import (
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type mockHostCaller struct {
	auths    map[string]pluginapi.HostAuthFileEntry
	getCalls int
	logs     []hostLogPayload
}

func (m *mockHostCaller) Call(method string, payload []byte) ([]byte, error) {
	switch method {
	case pluginabi.MethodHostAuthGetRuntime:
		m.getCalls++
		var req pluginapi.HostAuthGetRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			return nil, err
		}
		entry, ok := m.auths[req.AuthIndex]
		if !ok {
			return mustErrorEnvelope("not_found", "auth not found"), nil
		}
		return okEnvelope(pluginapi.HostAuthGetRuntimeResponse{Auth: entry})
	case pluginabi.MethodHostAuthList:
		files := make([]pluginapi.HostAuthFileEntry, 0, len(m.auths))
		for _, item := range m.auths {
			files = append(files, item)
		}
		return okEnvelope(hostAuthListResponse{Files: files})
	case pluginabi.MethodHostLog:
		var lp hostLogPayload
		_ = json.Unmarshal(payload, &lp)
		m.logs = append(m.logs, lp)
		return okEnvelope(map[string]any{})
	default:
		return mustErrorEnvelope("unknown", "unexpected host method: "+method), nil
	}
}

func TestConfigValidationErrors(t *testing.T) {
	badYAML := []string{
		"global_mode: invalid_mode\n",
		"detection_level: ultra\n",
		"reject_status_code: 200\n",
		"audit_buffer_size: 2\n",
		"upstream_rules:\n  claude:\n    credential_scope: bad\n",
		"custom_clients:\n  - client_type: foo\n    user_agent_pattern: '[unclosed'\n",
	}
	for _, sample := range badYAML {
		if _, err := parseAndCompileConfig([]byte(sample)); err == nil {
			t.Fatalf("expected error for invalid yaml:\n%s", sample)
		}
	}
}

func TestPolicyRuleAKeyBindingAndGlobalModes(t *testing.T) {
	mock := &mockHostCaller{}
	eng := newGuardEngine(newHostClient(mock))
	t.Cleanup(eng.closeStorage)

	cfgYAML := `
enabled: true
global_mode: enforce
detection_level: standard
error_detail_mode: detailed
reject_status_code: 403
storage:
  driver: memory
key_groups:
  - name: cc-group
    prefixes: ["sk-cc-"]
    allowed_clients: ["claude-code"]
    action: reject
api_key_rules:
  - api_key: "sk-cc-vip"
    label: "VIP-Whitelist"
    allowed_clients: []
    action: allow
    bypass_upstream_check: true
`
	if _, err := eng.handleConfigure(mustLifecycleReq(t, cfgYAML)); err != nil {
		t.Fatalf("handleConfigure: %v", err)
	}

	// 1. Codex client using sk-cc-user1 -> rejected in BeforeAuth with OpenAI error envelope.
	codexHeaders := sampleCodexHeaders()
	codexHeaders.Set("Authorization", "Bearer sk-cc-user1")
	out := eng.evaluateBeforeAuth(rpcInterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "req-1",
			SourceFormat: "openai-response",
			Headers:      codexHeaders,
			Body:         []byte(`{"model":"claude-sonnet-5-5","instructions":"You are Codex.","input":[{"role":"user","content":"hi"}]}`),
		},
	}, false)
	if !out.Terminate || out.StatusCode != 403 || out.Event.EffectiveAction != ActionReject {
		t.Fatalf("expected BeforeAuth reject 403, got %+v", out)
	}
	if !strings.Contains(string(out.ResponseBody), `"client_consistency_violation"`) {
		t.Fatalf("unexpected OpenAI reject body: %s", string(out.ResponseBody))
	}
	if strings.Contains(out.Event.KeyMask, "sk-cc-user1") {
		t.Fatalf("raw api key leaked into audit mask: %q", out.Event.KeyMask)
	}

	// 2. Exact API key rule (sk-cc-vip) overrides prefix group and bypasses upstream check.
	vipHeaders := sampleCodexHeaders()
	vipHeaders.Set("Authorization", "Bearer sk-cc-vip")
	vipBefore := eng.evaluateBeforeAuth(rpcInterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "req-vip",
			SourceFormat: "openai-response",
			Headers:      vipHeaders,
			Body:         []byte(`{"model":"claude-sonnet-5-5","input":[]}`),
		},
	}, false)
	if vipBefore.Terminate {
		t.Fatalf("vip key should not terminate in BeforeAuth: %+v", vipBefore)
	}
	vipAfter := eng.evaluateAfterAuth(rpcInterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "req-vip",
			SourceFormat: "openai-response",
			ToFormat:     "claude",
			Headers:      vipHeaders,
		},
	}, false)
	if vipAfter.Terminate {
		t.Fatalf("vip key should bypass upstream check: %+v", vipAfter)
	}

	// 3. Switch global_mode to audit -> same violation becomes audit (allowed through, logged).
	auditYAML := strings.Replace(cfgYAML, "global_mode: enforce", "global_mode: audit", 1)
	if _, err := eng.handleConfigure(mustLifecycleReq(t, auditYAML)); err != nil {
		t.Fatalf("reconfigure audit: %v", err)
	}
	auditOut := eng.evaluateBeforeAuth(rpcInterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "req-2",
			SourceFormat: "openai-response",
			Headers:      codexHeaders,
			Body:         []byte(`{"model":"claude-sonnet-5-5","input":[]}`),
		},
	}, false)
	if auditOut.Terminate || auditOut.Event.EffectiveAction != ActionAudit {
		t.Fatalf("expected audit pass-through, got %+v", auditOut)
	}
}

func TestPolicyRuleBUpstreamOAuthFallbackAndScope(t *testing.T) {
	mock := &mockHostCaller{
		auths: map[string]pluginapi.HostAuthFileEntry{
			"idx-claude-oauth": {
				ID:          "claude-oauth-1",
				AuthIndex:   "idx-claude-oauth",
				Provider:    "claude",
				AccountType: "oauth",
				Name:        "claude-user.json",
			},
			"idx-claude-apikey": {
				ID:          "claude-apikey-1",
				AuthIndex:   "idx-claude-apikey",
				Provider:    "claude",
				AccountType: "api_key",
				Name:        "claude-key",
			},
		},
	}
	eng := newGuardEngine(newHostClient(mock))
	t.Cleanup(eng.closeStorage)
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	eng.nowFunc = func() time.Time { return now }

	cfgYAML := `
enabled: true
global_mode: enforce
detection_level: standard
storage:
  driver: memory
upstream_rules:
  claude:
    credential_scope: oauth_only
    allowed_clients: ["claude-code"]
    action: fallback
`
	if _, err := eng.handleConfigure(mustLifecycleReq(t, cfgYAML)); err != nil {
		t.Fatalf("handleConfigure: %v", err)
	}

	codexHeaders := sampleCodexHeaders()
	codexHeaders.Set("Authorization", "Bearer sk-shared-user")
	codexBody := []byte(`{"model":"claude-sonnet-5-5","instructions":"You are Codex.","input":[{"role":"user","content":"hi"}]}`)

	// BeforeAuth caches profile; no key binding restriction so passes.
	beforeOut := eng.evaluateBeforeAuth(rpcInterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "req-fb-1",
			SourceFormat: "openai-response",
			Headers:      codexHeaders,
			Body:         codexBody,
		},
	}, false)
	if beforeOut.Terminate {
		t.Fatalf("unexpected BeforeAuth terminate: %+v", beforeOut)
	}

	// Attempt 1: CPA selects Claude OAuth -> plugin returns TerminateScope="credential" (fallback).
	afterOAuth := eng.evaluateAfterAuth(rpcInterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "req-fb-1",
			SourceFormat: "openai-response",
			ToFormat:     "claude",
			Headers:      codexHeaders,
			Body:         nil, // OmitBodyAfter=true in production
			Metadata: map[string]any{
				"selected_auth_id":    "claude-oauth-1",
				"selected_auth_index": "idx-claude-oauth",
			},
		},
	}, false)
	if !afterOAuth.Terminate || afterOAuth.TerminateScope != "credential" || afterOAuth.Event.EffectiveAction != ActionFallback {
		t.Fatalf("expected credential fallback on OAuth auth, got %+v", afterOAuth)
	}

	// Attempt 2: CPA falls back to Claude API key -> allowed because credential_scope is oauth_only!
	afterAPIKey := eng.evaluateAfterAuth(rpcInterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "req-fb-1",
			SourceFormat: "openai-response",
			ToFormat:     "claude",
			Headers:      codexHeaders,
			Body:         nil,
			Metadata: map[string]any{
				"selected_auth_id":    "claude-apikey-1",
				"selected_auth_index": "idx-claude-apikey",
			},
		},
	}, false)
	if afterAPIKey.Terminate || afterAPIKey.Event.EffectiveAction != ActionAllow {
		t.Fatalf("expected API key credential to pass under oauth_only, got %+v", afterAPIKey)
	}

	// Verify auth metadata TTL cache avoided redundant host callbacks within TTL and refreshes after TTL.
	callsBefore := mock.getCalls
	_, ok := eng.resolveAuthMeta("idx-claude-oauth")
	if !ok || mock.getCalls != callsBefore {
		t.Fatalf("expected auth meta cache hit, calls=%d -> %d", callsBefore, mock.getCalls)
	}
	now = now.Add(authMetaCacheTTL + time.Second)
	_, ok = eng.resolveAuthMeta("idx-claude-oauth")
	if !ok || mock.getCalls != callsBefore+1 {
		t.Fatalf("expected auth meta cache refresh after TTL, calls=%d -> %d", callsBefore, mock.getCalls)
	}

	// Verify request.complete clears request cache.
	if _, err := eng.handleRequestComplete(mustJSON(t, rpcCompletionRequest{
		RequestCompletion: pluginapi.RequestCompletion{RequestID: "req-fb-1"},
	})); err != nil {
		t.Fatalf("handleRequestComplete: %v", err)
	}
	if _, exists := eng.getRequestState("req-fb-1"); exists {
		t.Fatal("expected request state to be removed on request.complete")
	}
}

func TestInferAuthFromIDConfigAPIKeyAndOAuthFile(t *testing.T) {
	p, kind := inferAuthFromID("claude:apikey:e43228d99c97")
	if p != "claude" || kind != "api_key" {
		t.Fatalf("got (%q, %q), want (claude, api_key)", p, kind)
	}
	p2, kind2 := inferAuthFromID("claude-user@example.com.json")
	if p2 != "" || kind2 != "oauth" {
		t.Fatalf("got (%q, %q), want ('', oauth)", p2, kind2)
	}
}

func TestPerPhaseIndependentDetectionLevel(t *testing.T) {
	mock := &mockHostCaller{
		auths: map[string]pluginapi.HostAuthFileEntry{
			"idx-claude": {ID: "c1", AuthIndex: "idx-claude", Provider: "claude", AccountType: "oauth"},
		},
	}
	eng := newGuardEngine(newHostClient(mock))
	t.Cleanup(eng.closeStorage)

	// Key rule uses standard (passes spoofed body with valid headers); upstream rule uses strict (catches spoof!).
	cfgYAML := `
enabled: true
global_mode: enforce
detection_level: standard
storage:
  driver: memory
api_key_rules:
  - api_key: "sk-test"
    allowed_clients: ["claude-code"]
    detection_level: standard
    action: reject
upstream_rules:
  claude:
    credential_scope: all
    allowed_clients: ["claude-code"]
    detection_level: strict
    action: reject
`
	if _, err := eng.handleConfigure(mustLifecycleReq(t, cfgYAML)); err != nil {
		t.Fatalf("handleConfigure: %v", err)
	}

	headers := sampleClaudeHeaders()
	headers.Set("X-Api-Key", "sk-test")
	spoofBody := []byte(`{"model":"claude-sonnet-5-5","metadata":{"user_id":` + quoteJSONString(sampleValidClaudeUserID()) + `},"system":[{"type":"text","text":"You are Codex, based on GPT-6."}],"messages":[{"role":"user","content":"hi"}]}`)

	beforeOut := eng.evaluateBeforeAuth(rpcInterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "req-indep",
			SourceFormat: "claude",
			Headers:      headers,
			Body:         spoofBody,
		},
	}, false)
	if beforeOut.Terminate {
		t.Fatalf("BeforeAuth (standard) should have allowed spoofed headers, got %+v", beforeOut)
	}

	afterOut := eng.evaluateAfterAuth(rpcInterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "req-indep",
			SourceFormat: "claude",
			ToFormat:     "claude",
			Headers:      headers,
			Body:         nil, // Body omitted in AfterAuth!
			Metadata: map[string]any{
				"selected_auth_index": "idx-claude",
			},
		},
	}, false)
	if !afterOut.Terminate || afterOut.Event.EffectiveAction != ActionReject || len(afterOut.Event.ConflictSignals) == 0 {
		t.Fatalf("AfterAuth (strict) should reject downgraded spoof using cached strict profile, got %+v", afterOut)
	}
	if !strings.Contains(string(afterOut.ResponseBody), `"type":"error"`) {
		t.Fatalf("expected Claude error envelope, got %s", string(afterOut.ResponseBody))
	}
}

func TestRequestCacheTTLExpiration(t *testing.T) {
	eng := newGuardEngine(nil)
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	eng.nowFunc = func() time.Time { return now }

	eng.putRequestState("orphan-1", cachedRequestState{keyMask: "sk-1****"})
	if _, ok := eng.getRequestState("orphan-1"); !ok {
		t.Fatal("expected orphan-1 present before TTL")
	}

	now = now.Add(requestCacheTTL + time.Minute)
	if _, ok := eng.getRequestState("orphan-1"); ok {
		t.Fatal("expected orphan-1 expired after TTL")
	}
}

func mustLifecycleReq(t *testing.T, yamlCfg string) []byte {
	t.Helper()
	return mustJSON(t, lifecycleRequest{
		ConfigYAML:    []byte(yamlCfg),
		SchemaVersion: pluginabi.SchemaVersion,
	})
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal(%T): %v", v, err)
	}
	return raw
}

func TestDispatchMethodSafeUnknownMethod(t *testing.T) {
	eng := newGuardEngine(nil)
	raw, err := dispatchMethodSafe(eng, "does.not.exist", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var env pluginabi.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	if env.OK || env.Error == nil || env.Error.Code != "unknown_method" {
		t.Fatalf("unexpected envelope: %+v", env)
	}
}
