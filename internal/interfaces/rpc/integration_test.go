package rpc_test

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/app"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/audit"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/behavior"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/upstream"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/infra/alert/webhook"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/infra/cpa"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/infra/persistence/sqlstore"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/interfaces/management"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/interfaces/rpc"
	"github.com/Codingsaikou/cpa-plugin-client-guard/web"
	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type mockHostCaller struct {
	auths    map[string]pluginapi.HostAuthFileEntry
	getCalls int
	logs     []cpa.HostLogPayload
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
			return rpc.MustErrorEnvelope("not_found", "auth not found"), nil
		}
		return rpc.OkEnvelope(pluginapi.HostAuthGetRuntimeResponse{Auth: entry})
	case pluginabi.MethodHostAuthList:
		files := make([]pluginapi.HostAuthFileEntry, 0, len(m.auths))
		for _, item := range m.auths {
			files = append(files, item)
		}
		return rpc.OkEnvelope(cpa.HostAuthListResponse{Files: files})
	case pluginabi.MethodHostLog:
		var lp cpa.HostLogPayload
		_ = json.Unmarshal(payload, &lp)
		m.logs = append(m.logs, lp)
		return rpc.OkEnvelope(map[string]any{})
	default:
		return rpc.MustErrorEnvelope("unknown", "unexpected host method: "+method), nil
	}
}

func newTestStack(mock *mockHostCaller, nowFn func() time.Time) (*app.GuardEngine, *webhook.Dispatcher, *rpc.Dispatcher) {
	var hostGW app.HostGateway
	if mock != nil {
		hostGW = cpa.NewClient(mock)
	}
	alerts := webhook.NewDispatcher(nowFn)
	eng := app.NewGuardEngine(app.Options{
		Host:        hostGW,
		Alerts:      alerts,
		StoreOpener: sqlstore.Open,
		StoreTester: sqlstore.TestConnection,
		NowFunc:     nowFn,
	})
	mgmt := management.NewHandler(eng, web.ConsoleHTML)
	disp := rpc.NewDispatcher(eng, mgmt)
	return eng, alerts, disp
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal(%T): %v", v, err)
	}
	return raw
}

func mustLifecycleReq(t *testing.T, yamlCfg string) []byte {
	t.Helper()
	return mustJSON(t, rpc.LifecycleRequest{
		ConfigYAML:    []byte(yamlCfg),
		SchemaVersion: pluginabi.SchemaVersion,
	})
}

func decodeResult[T any](t *testing.T, raw []byte) T {
	t.Helper()
	var env pluginabi.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("unmarshal envelope: %v (raw=%s)", err, string(raw))
	}
	if !env.OK {
		t.Fatalf("envelope returned error: %+v", env.Error)
	}
	var out T
	if err := json.Unmarshal(env.Result, &out); err != nil {
		t.Fatalf("unmarshal result %T: %v", out, err)
	}
	return out
}

func quoteJSONString(s string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}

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

func claudeHeadersWithIP(apiKey, ip string) http.Header {
	h := make(http.Header)
	h.Set("Authorization", "Bearer "+apiKey)
	h.Set("User-Agent", "claude-cli/2.1.334 (external, cli)")
	h.Set("X-App", "cli")
	h.Set("Anthropic-Version", "2023-06-01")
	h.Set("Anthropic-Beta", "claude-code-20250219")
	if ip != "" {
		h.Set("X-Guard-Real-IP", ip)
	}
	return h
}

func claudeBodyWithDevice(deviceID string, singleTurn, withTools bool) []byte {
	uid := fmt.Sprintf(`{"device_id":%q,"account_uuid":"11111111-2222-3333-4444-555555555555","session_id":"66666666-7777-8888-9999-aaaaaaaaaaaa"}`, deviceID)
	msgs := `[{"role":"user","content":"hello"}]`
	if !singleTurn {
		msgs = `[{"role":"user","content":"read main.go"},{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Read","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"package main"}]}]`
	}
	tools := ""
	if withTools {
		tools = `,"tools":[{"name":"Read"},{"name":"Edit"},{"name":"Bash"}]`
	}
	return []byte(fmt.Sprintf(`{"model":"claude-sonnet-5-5","metadata":{"user_id":%q},"system":[{"type":"text","text":"You are Claude Code, Anthropic's official CLI for Claude."}],"messages":%s%s}`, uid, msgs, tools))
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
		if _, err := config.ParseAndCompile([]byte(sample)); err == nil {
			t.Fatalf("expected error for invalid yaml:\n%s", sample)
		}
	}
}

func TestPolicyRuleAKeyBindingAndGlobalModes(t *testing.T) {
	eng, _, disp := newTestStack(&mockHostCaller{}, nil)
	defer eng.Shutdown()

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
	if _, err := disp.HandleRPC(pluginabi.MethodPluginRegister, mustLifecycleReq(t, cfgYAML)); err != nil {
		t.Fatalf("register: %v", err)
	}

	codexHeaders := sampleCodexHeaders()
	codexHeaders.Set("Authorization", "Bearer sk-cc-user1")
	out := eng.EvaluateBeforeAuth(app.InterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "req-1",
			SourceFormat: "openai-response",
			Headers:      codexHeaders,
			Body:         []byte(`{"model":"claude-sonnet-5-5","instructions":"You are Codex.","input":[{"role":"user","content":"hi"}]}`),
		},
	}, false)
	if !out.Terminate || out.StatusCode != 403 || out.Event.EffectiveAction != config.ActionReject {
		t.Fatalf("expected BeforeAuth reject 403, got %+v", out)
	}
	if !strings.Contains(string(out.ResponseBody), `"client_consistency_violation"`) {
		t.Fatalf("unexpected OpenAI reject body: %s", string(out.ResponseBody))
	}
	if strings.Contains(out.Event.KeyMask, "sk-cc-user1") {
		t.Fatalf("raw api key leaked into audit mask: %q", out.Event.KeyMask)
	}

	vipHeaders := sampleCodexHeaders()
	vipHeaders.Set("Authorization", "Bearer sk-cc-vip")
	vipBefore := eng.EvaluateBeforeAuth(app.InterceptRequest{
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
	vipAfter := eng.EvaluateAfterAuth(app.InterceptRequest{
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

	auditYAML := strings.Replace(cfgYAML, "global_mode: enforce", "global_mode: audit", 1)
	if _, err := disp.HandleRPC(pluginabi.MethodPluginReconfigure, mustLifecycleReq(t, auditYAML)); err != nil {
		t.Fatalf("reconfigure audit: %v", err)
	}
	auditOut := eng.EvaluateBeforeAuth(app.InterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "req-2",
			SourceFormat: "openai-response",
			Headers:      codexHeaders,
			Body:         []byte(`{"model":"claude-sonnet-5-5","input":[]}`),
		},
	}, false)
	if auditOut.Terminate || auditOut.Event.EffectiveAction != config.ActionAudit {
		t.Fatalf("expected audit pass-through, got %+v", auditOut)
	}
}

func TestPolicyRuleBUpstreamOAuthFallbackAndScope(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	mock := &mockHostCaller{
		auths: map[string]pluginapi.HostAuthFileEntry{
			"idx-claude-oauth":  {ID: "claude-oauth-1", AuthIndex: "idx-claude-oauth", Provider: "claude", AccountType: "oauth", Name: "claude-user.json"},
			"idx-claude-apikey": {ID: "claude-apikey-1", AuthIndex: "idx-claude-apikey", Provider: "claude", AccountType: "api_key", Name: "claude-key"},
		},
	}
	eng, _, disp := newTestStack(mock, func() time.Time { return now })
	defer eng.Shutdown()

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
	if _, err := disp.HandleRPC(pluginabi.MethodPluginRegister, mustLifecycleReq(t, cfgYAML)); err != nil {
		t.Fatalf("register: %v", err)
	}

	codexHeaders := sampleCodexHeaders()
	codexHeaders.Set("Authorization", "Bearer sk-shared-user")
	codexBody := []byte(`{"model":"claude-sonnet-5-5","instructions":"You are Codex.","input":[{"role":"user","content":"hi"}]}`)

	if beforeOut := eng.EvaluateBeforeAuth(app.InterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID: "req-fb-1", SourceFormat: "openai-response", Headers: codexHeaders, Body: codexBody,
		},
	}, false); beforeOut.Terminate {
		t.Fatalf("unexpected BeforeAuth terminate: %+v", beforeOut)
	}

	afterOAuth := eng.EvaluateAfterAuth(app.InterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID: "req-fb-1", SourceFormat: "openai-response", ToFormat: "claude", Headers: codexHeaders,
			Metadata: map[string]any{"selected_auth_id": "claude-oauth-1", "selected_auth_index": "idx-claude-oauth"},
		},
	}, false)
	if !afterOAuth.Terminate || afterOAuth.TerminateScope != "credential" || afterOAuth.Event.EffectiveAction != config.ActionFallback {
		t.Fatalf("expected credential fallback on OAuth auth, got %+v", afterOAuth)
	}

	afterAPIKey := eng.EvaluateAfterAuth(app.InterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID: "req-fb-1", SourceFormat: "openai-response", ToFormat: "claude", Headers: codexHeaders,
			Metadata: map[string]any{"selected_auth_id": "claude-apikey-1", "selected_auth_index": "idx-claude-apikey"},
		},
	}, false)
	if afterAPIKey.Terminate || afterAPIKey.Event.EffectiveAction != config.ActionAllow {
		t.Fatalf("expected API key credential to pass under oauth_only, got %+v", afterAPIKey)
	}

	callsBefore := mock.getCalls
	_, ok := eng.ResolveAuthMeta("idx-claude-oauth")
	if !ok || mock.getCalls != callsBefore {
		t.Fatalf("expected auth meta cache hit, calls=%d -> %d", callsBefore, mock.getCalls)
	}
	now = now.Add(app.AuthMetaCacheTTL + time.Second)
	_, ok = eng.ResolveAuthMeta("idx-claude-oauth")
	if !ok || mock.getCalls != callsBefore+1 {
		t.Fatalf("expected auth meta cache refresh after TTL, calls=%d -> %d", callsBefore, mock.getCalls)
	}

	if _, err := disp.HandleRPC(pluginabi.MethodRequestComplete, mustJSON(t, app.CompletionRequest{
		RequestCompletion: pluginapi.RequestCompletion{RequestID: "req-fb-1"},
	})); err != nil {
		t.Fatalf("complete: %v", err)
	}
	if _, exists := eng.GetRequestState("req-fb-1"); exists {
		t.Fatal("expected request state to be removed on request.complete")
	}
}

func TestPerPhaseIndependentDetectionLevel(t *testing.T) {
	mock := &mockHostCaller{
		auths: map[string]pluginapi.HostAuthFileEntry{
			"idx-claude": {ID: "c1", AuthIndex: "idx-claude", Provider: "claude", AccountType: "oauth"},
		},
	}
	eng, _, disp := newTestStack(mock, nil)
	defer eng.Shutdown()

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
	if _, err := disp.HandleRPC(pluginabi.MethodPluginRegister, mustLifecycleReq(t, cfgYAML)); err != nil {
		t.Fatalf("register: %v", err)
	}

	headers := sampleClaudeHeaders()
	headers.Set("X-Api-Key", "sk-test")
	spoofBody := []byte(`{"model":"claude-sonnet-5-5","metadata":{"user_id":` + quoteJSONString(sampleValidClaudeUserID()) + `},"system":[{"type":"text","text":"You are Codex, based on GPT-6."}],"messages":[{"role":"user","content":"hi"}]}`)

	beforeOut := eng.EvaluateBeforeAuth(app.InterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID: "req-indep", SourceFormat: "claude", Headers: headers, Body: spoofBody,
		},
	}, false)
	if beforeOut.Terminate {
		t.Fatalf("BeforeAuth (standard) should have allowed spoofed headers, got %+v", beforeOut)
	}

	afterOut := eng.EvaluateAfterAuth(app.InterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID: "req-indep", SourceFormat: "claude", ToFormat: "claude", Headers: headers,
			Metadata: map[string]any{"selected_auth_index": "idx-claude"},
		},
	}, false)
	if !afterOut.Terminate || afterOut.Event.EffectiveAction != config.ActionReject || len(afterOut.Event.ConflictSignals) == 0 {
		t.Fatalf("AfterAuth (strict) should reject downgraded spoof using cached strict profile, got %+v", afterOut)
	}
	if !strings.Contains(string(afterOut.ResponseBody), `"type":"error"`) {
		t.Fatalf("expected Claude error envelope, got %s", string(afterOut.ResponseBody))
	}
}

func TestRequestCacheTTLExpirationAndUnknownMethod(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	eng, _, disp := newTestStack(nil, func() time.Time { return now })
	defer eng.Shutdown()

	eng.PutRequestState("orphan-1", app.CachedRequestState{KeyMask: "sk-1****"})
	if _, ok := eng.GetRequestState("orphan-1"); !ok {
		t.Fatal("expected orphan-1 present before TTL")
	}
	now = now.Add(app.RequestCacheTTL + time.Minute)
	if _, ok := eng.GetRequestState("orphan-1"); ok {
		t.Fatal("expected orphan-1 expired after TTL")
	}

	raw, err := disp.DispatchSafe("does.not.exist", nil)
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

func TestManagementRegisterAndRoutes(t *testing.T) {
	mock := &mockHostCaller{
		auths: map[string]pluginapi.HostAuthFileEntry{
			"idx-1": {ID: "a1", AuthIndex: "idx-1", Name: "claude.json", Provider: "claude", AccountType: "oauth"},
			"idx-2": {ID: "a2", AuthIndex: "idx-2", Name: "claude-key", Provider: "claude", AccountType: "api_key"},
			"idx-3": {ID: "a3", AuthIndex: "idx-3", Name: "codex.json", Provider: "codex", AccountType: "oauth"},
		},
	}
	eng, _, disp := newTestStack(mock, nil)
	defer eng.Shutdown()

	regRaw, err := disp.HandleRPC(pluginabi.MethodManagementRegister, mustJSON(t, pluginapi.ManagementRegistrationRequest{
		BasePath:         "/v0/management",
		ResourceBasePath: "/v0/resource/plugins/my-custom-guard",
	}))
	if err != nil {
		t.Fatalf("management.register failed: %v", err)
	}
	regResp := decodeResult[management.RegistrationPayload](t, regRaw)
	if len(regResp.Resources) != 1 || regResp.Resources[0].Path != "/ui" {
		t.Fatalf("unexpected resources: %+v", regResp.Resources)
	}
	if len(regResp.Routes) != 17 {
		t.Fatalf("expected 17 management routes, got %d", len(regResp.Routes))
	}

	uiRaw, err := disp.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, management.Request{
		Method: http.MethodGet,
		Path:   "/v0/resource/plugins/my-custom-guard/ui",
	}))
	if err != nil {
		t.Fatalf("serve ui failed: %v", err)
	}
	uiResp := decodeResult[management.Response](t, uiRaw)
	if uiResp.StatusCode != http.StatusOK || !strings.Contains(strings.ToLower(string(uiResp.Body)), "<!doctype html>") {
		t.Fatalf("unexpected UI response: status=%d", uiResp.StatusCode)
	}

	credRaw, err := disp.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, management.Request{
		Method: http.MethodGet,
		Path:   "/v0/management/plugins/my-custom-guard/credentials",
	}))
	if err != nil {
		t.Fatalf("credentials route failed: %v", err)
	}
	credResp := decodeResult[management.Response](t, credRaw)
	var credBody struct {
		Credentials []management.SanitizedCredentialEntry           `json:"credentials"`
		Summary     map[string]management.ProviderCredentialSummary `json:"summary"`
	}
	if err := json.Unmarshal(credResp.Body, &credBody); err != nil {
		t.Fatalf("decode credentials body: %v", err)
	}
	if credBody.Summary["claude"].OAuth != 1 || credBody.Summary["claude"].APIKey != 1 || credBody.Summary["codex"].OAuth != 1 {
		t.Fatalf("unexpected credential summary: %+v", credBody.Summary)
	}

	draft := config.DefaultPluginConfig()
	draft.GlobalMode = config.GlobalModeEnforce
	simRaw, err := disp.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, management.Request{
		Method: http.MethodPost,
		Path:   "/v0/management/plugins/my-custom-guard/simulate",
		Body: mustJSON(t, app.SimulateRequest{
			APIKey:         "sk-demo-key",
			SourceFormat:   "openai-response",
			RequestPath:    "/v1/responses",
			TargetProvider: "claude",
			TargetAuthType: "oauth",
			Headers:        map[string]string{"User-Agent": "codex-tui/0.154.0 (Mac OS 26.5.2; arm64)", "Originator": "codex-tui"},
			Body:           `{"model":"claude-sonnet-5-5","instructions":"You are Codex.","input":[{"role":"user","content":"hi"}]}`,
			DraftConfig:    &draft,
		}),
	}))
	if err != nil {
		t.Fatalf("simulate route failed: %v", err)
	}
	simHTTP := decodeResult[management.Response](t, simRaw)
	var simResp app.SimulateResponse
	if err := json.Unmarshal(simHTTP.Body, &simResp); err != nil {
		t.Fatalf("decode simulate response: %v", err)
	}
	if !simResp.Terminated || simResp.FinalAction != config.ActionReject || simResp.StatusCode != 403 || simResp.ClientProfile.ClientType != config.ClientCodex {
		t.Fatalf("unexpected simulate response: %+v", simResp)
	}
	if st := eng.GetStatus(); st.Counters.Total != 0 {
		t.Fatalf("simulate polluted live counters: %+v", st.Counters)
	}

	eng.RecordDecision(audit.Event{
		Phase: "after_auth", KeyMask: "sk-a****1234", KeyFingerprint: "abc123",
		DetectedClient: config.ClientCodex, TargetProvider: "claude", EffectiveAction: config.ActionReject,
	}, true)
	evRaw, err := disp.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, management.Request{
		Method: http.MethodGet,
		Path:   "/v0/management/plugins/my-custom-guard/events",
		Query:  url.Values{"action": {"reject"}, "client": {"codex"}},
	}))
	if err != nil {
		t.Fatalf("events route failed: %v", err)
	}
	evHTTP := decodeResult[management.Response](t, evRaw)
	var evBody struct {
		Events []audit.Event `json:"events"`
		Count  int           `json:"count"`
	}
	if err := json.Unmarshal(evHTTP.Body, &evBody); err != nil || evBody.Count != 1 || evBody.Events[0].KeyFingerprint != "abc123" {
		t.Fatalf("unexpected events response: err=%v body=%+v", err, evBody)
	}

	if _, err := disp.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, management.Request{
		Method: http.MethodPost,
		Path:   "/v0/management/plugins/my-custom-guard/events/clear",
	})); err != nil {
		t.Fatalf("events clear failed: %v", err)
	}
	if st := eng.GetStatus(); st.Counters.Total != 0 || len(eng.QueryAuditEvents(audit.QueryFilter{})) != 0 {
		t.Fatalf("expected cleared stats and events, got %+v", st)
	}
}

func TestBehaviorConcurrencyMultiIPAntiProxyDistillationAndTraceID(t *testing.T) {
	// 1. Concurrency & lease reaping
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	eng, _, disp := newTestStack(nil, func() time.Time { return now })
	defer eng.Shutdown()

	compiled, err := config.ParseAndCompile([]byte(`
global_mode: enforce
storage:
  driver: memory
behavior_guard:
  enabled: true
  mode: enforce
  concurrency:
    enabled: true
    caller_max_concurrency: 2
    caller_max_rpm: 100
    caller_max_burst_10s: 100
    lease_ttl_seconds: 60
    retry_after_seconds: 7
`))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	eng.ApplyCompiledConfig(compiled)

	body := claudeBodyWithDevice(strings.Repeat("a", 64), false, true)
	makeReq := func(id string) app.InterceptRequest {
		return app.InterceptRequest{
			RequestInterceptRequest: pluginapi.RequestInterceptRequest{
				RequestID: id, SourceFormat: "claude",
				Headers: claudeHeadersWithIP("sk-conc-user", "203.0.113.10"), Body: body,
			},
		}
	}
	if out := eng.EvaluateBeforeAuth(makeReq("req-1"), false); out.Terminate {
		t.Fatalf("req-1 terminated: %+v", out.Event)
	}
	if out := eng.EvaluateBeforeAuth(makeReq("req-2"), false); out.Terminate {
		t.Fatalf("req-2 terminated: %+v", out.Event)
	}
	out3 := eng.EvaluateBeforeAuth(makeReq("req-3"), false)
	if !out3.Terminate || out3.StatusCode != http.StatusTooManyRequests || out3.ResponseHeader.Get("Retry-After") != "7" {
		t.Fatalf("expected 429 + Retry-After: 7, got %+v", out3)
	}
	_, _ = disp.HandleRPC(pluginabi.MethodRequestComplete, mustJSON(t, app.CompletionRequest{
		RequestCompletion: pluginapi.RequestCompletion{RequestID: "req-1", Outcome: pluginapi.RequestCompletionSucceeded},
	}))
	if out := eng.EvaluateBeforeAuth(makeReq("req-4"), false); out.Terminate {
		t.Fatalf("req-4 should pass after req-1 completed")
	}
	now = now.Add(65 * time.Second)
	if out := eng.EvaluateBeforeAuth(makeReq("req-5"), false); out.Terminate {
		t.Fatalf("req-5 should pass after lease TTL reap")
	}

	// 2. OAuth credential concurrency fallback
	mockOAuth := &mockHostCaller{
		auths: map[string]pluginapi.HostAuthFileEntry{
			"idx-oauth-1": {ID: "claude-1.json", AuthIndex: "idx-oauth-1", Provider: "claude", AccountType: "oauth"},
			"idx-oauth-2": {ID: "claude-2.json", AuthIndex: "idx-oauth-2", Provider: "claude", AccountType: "oauth"},
		},
	}
	engO, _, _ := newTestStack(mockOAuth, func() time.Time { return now })
	defer engO.Shutdown()
	cO, _ := config.ParseAndCompile([]byte("global_mode: enforce\nstorage:\n  driver: memory\nbehavior_guard:\n  enabled: true\n  mode: enforce\n  concurrency:\n    enabled: true\n    caller_max_concurrency: 10\n    oauth_auth_max_concurrency: 1\n"))
	engO.ApplyCompiledConfig(cO)
	r1 := app.InterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID: "oauth-req-1", SourceFormat: "claude", ToFormat: "claude",
			Headers: claudeHeadersWithIP("sk-user-a", "203.0.113.11"), Body: claudeBodyWithDevice(strings.Repeat("b", 64), false, true),
			Metadata: map[string]any{"selected_auth_index": "idx-oauth-1", "selected_auth_id": "claude-1.json"},
		},
	}
	engO.EvaluateBeforeAuth(r1, false)
	if out := engO.EvaluateAfterAuth(r1, false); out.Terminate {
		t.Fatalf("first oauth request failed")
	}
	r2 := r1
	r2.RequestID = "oauth-req-2"
	r2.Headers = claudeHeadersWithIP("sk-user-b", "203.0.113.12")
	engO.EvaluateBeforeAuth(r2, false)
	if out2 := engO.EvaluateAfterAuth(r2, false); !out2.Terminate || out2.TerminateScope != "credential" {
		t.Fatalf("expected credential fallback, got %+v", out2)
	}
	r2.Metadata = map[string]any{"selected_auth_index": "idx-oauth-2", "selected_auth_id": "claude-2.json"}
	if outRetry := engO.EvaluateAfterAuth(r2, false); outRetry.Terminate {
		t.Fatalf("retry on idle oauth-2 should pass")
	}

	// 3. Multi-IP serial roaming vs concurrent overlap
	engIP, _, _ := newTestStack(nil, func() time.Time { return now })
	defer engIP.Shutdown()
	cIP, _ := config.ParseAndCompile([]byte("global_mode: enforce\nstorage:\n  driver: memory\nbehavior_guard:\n  enabled: true\n  mode: enforce\n  multi_ip:\n    enabled: true\n    window_minutes: 10\n    overlap_seconds: 60\n    warn_concurrent_subnets: 2\n    abuse_concurrent_subnets: 3\n"))
	engIP.ApplyCompiledConfig(cIP)
	sendIP := func(id, key, ip string) app.EvalOutcome {
		out := engIP.EvaluateBeforeAuth(app.InterceptRequest{
			RequestInterceptRequest: pluginapi.RequestInterceptRequest{
				RequestID: id, SourceFormat: "claude", Headers: claudeHeadersWithIP(key, ip),
				Body: claudeBodyWithDevice(strings.Repeat("c", 64), false, true),
			},
		}, false)
		engIP.Behavior().ReleaseRequestLeases(id)
		return out
	}
	sendIP("r1", "sk-roamer", "198.51.100.10")
	now = now.Add(2 * time.Minute)
	sendIP("r2", "sk-roamer", "203.0.113.20")
	now = now.Add(2 * time.Minute)
	if out := sendIP("r3", "sk-roamer", "192.0.2.30"); out.Behavior.RiskScore != 0 {
		t.Fatalf("serial roaming scored %d", out.Behavior.RiskScore)
	}
	sendIP("s1", "sk-sharer", "198.51.100.10")
	now = now.Add(5 * time.Second)
	sendIP("s2", "sk-sharer", "203.0.113.20")
	now = now.Add(5 * time.Second)
	if out := sendIP("s3", "sk-sharer", "192.0.2.30"); out.Behavior.RiskScore < 60 {
		t.Fatalf("concurrent sharing expected >=60, got %+v", out.Behavior)
	}

	// 4. Anti-distillation + TraceID usage correlation + operator reset
	engD, _, dispD := newTestStack(nil, func() time.Time { return now })
	defer engD.Shutdown()
	cD, _ := config.ParseAndCompile([]byte(`
global_mode: enforce
storage:
  driver: memory
behavior_guard:
  enabled: true
  mode: enforce
  caller_id_headers: ["X-Guard-Caller-Id"]
  anti_distill:
    enabled: true
    min_samples: 10
    window_size: 20
    low_cache_hit_ratio: 0.10
    high_single_turn_ratio: 0.75
    low_tool_usage_ratio: 0.15
    low_interval_cv: 0.25
    high_output_input_ratio: 0.60
  thresholds:
    warn_score: 40
    degrade_score: 65
    block_score: 85
    auto_ban_minutes: 30
`))
	engD.ApplyCompiledConfig(cD)
	dBody := claudeBodyWithDevice(strings.Repeat("d", 64), true, false)
	for i := 0; i < 10; i++ {
		now = now.Add(2 * time.Second)
		reqID := fmt.Sprintf("distill-%d", i)
		traceID := fmt.Sprintf("trace-distill-%d", i)
		hdr := claudeHeadersWithIP("sk-distiller", "198.51.100.55")
		hdr.Set("X-Guard-Caller-Id", "newapi-distiller")
		engD.EvaluateBeforeAuth(app.InterceptRequest{
			RequestInterceptRequest: pluginapi.RequestInterceptRequest{
				RequestID: reqID, TraceID: traceID, SourceFormat: "claude", Headers: hdr, Body: dBody,
			},
		}, false)
		engD.Behavior().ReleaseRequestLeases(reqID)
		_, _ = dispD.HandleRPC(pluginabi.MethodUsageHandle, mustJSON(t, pluginapi.UsageRecord{
			RequestID: "attempt-uuid-" + reqID, TraceID: traceID, APIKey: "sk-distiller",
			Detail: pluginapi.UsageDetail{InputTokens: 500, OutputTokens: 1200, CacheReadTokens: 0},
		}))
	}
	now = now.Add(2 * time.Second)
	hdrFinal := claudeHeadersWithIP("sk-distiller", "198.51.100.55")
	hdrFinal.Set("X-Guard-Caller-Id", "newapi-distiller")
	finalOut := engD.EvaluateBeforeAuth(app.InterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID: "distill-final", SourceFormat: "claude", Headers: hdrFinal, Body: dBody,
		},
	}, false)
	if !finalOut.Terminate || finalOut.Behavior == nil || finalOut.Behavior.RiskScore < 85 {
		t.Fatalf("expected distillation block >=85 via TraceID usage correlation, got %+v", finalOut)
	}
	listRaw, _ := dispD.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, management.Request{
		Method: http.MethodGet, Path: "/v0/management/plugins/client-guard/risk/callers",
	}))
	var listPayload struct {
		Callers []behavior.CallerRiskSnapshot `json:"callers"`
	}
	_ = json.Unmarshal(decodeResult[management.Response](t, listRaw).Body, &listPayload)
	if len(listPayload.Callers) != 1 || !listPayload.Callers[0].Banned || listPayload.Callers[0].UsageSampleCount != 10 {
		t.Fatalf("unexpected caller risk snapshot: %+v", listPayload.Callers)
	}
	resetRaw, _ := dispD.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, management.Request{
		Method: http.MethodPost, Path: "/v0/management/plugins/client-guard/risk/action",
		Body: mustJSON(t, management.RiskActionRequest{CallerID: listPayload.Callers[0].CallerID, Action: "reset"}),
	}))
	if decodeResult[management.Response](t, resetRaw).StatusCode != http.StatusOK {
		t.Fatal("reset action failed")
	}
}

func TestSQLitePersistenceClusterBanPolicySyncAndAggregatedStats(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cluster.db")
	now := time.Now().UTC().Truncate(time.Second)

	cfgA := []byte("global_mode: audit\ndetection_level: standard\nstorage:\n  driver: sqlite\n  node_id: cpa-a\n  sqlite_path: " + dbPath + "\n  sync_interval_seconds: 1\n  sync_policy: true\n")
	cfgB := []byte("global_mode: audit\ndetection_level: loose\nstorage:\n  driver: sqlite\n  node_id: cpa-b\n  sqlite_path: " + dbPath + "\n  sync_interval_seconds: 1\n  sync_policy: true\n")

	engA, _, dispA := newTestStack(nil, func() time.Time { return now })
	defer engA.Shutdown()
	if _, err := dispA.HandleRPC(pluginabi.MethodPluginRegister, mustJSON(t, rpc.LifecycleRequest{ConfigYAML: cfgA})); err != nil {
		t.Fatalf("engA register: %v", err)
	}
	engB, _, dispB := newTestStack(nil, func() time.Time { return now })
	defer engB.Shutdown()
	if _, err := dispB.HandleRPC(pluginabi.MethodPluginRegister, mustJSON(t, rpc.LifecycleRequest{ConfigYAML: cfgB})); err != nil {
		t.Fatalf("engB register: %v", err)
	}

	// Push shared policy from Node A -> Node B syncs it while keeping local node_id cpa-b!
	shared := config.ExtractSharedPolicy(engA.CurrentConfig().Raw)
	shared.GlobalMode = config.GlobalModeEnforce
	shared.DetectionLevel = config.DetectionStrict
	shared.UpstreamMonitor.AutoIsolateEnabled = true
	pushRaw, errPush := dispA.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, management.Request{
		Method: http.MethodPost,
		Path:   "/v0/management/plugins/client-guard/storage/push-policy",
		Body:   mustJSON(t, shared),
	}))
	if errPush != nil || decodeResult[management.Response](t, pushRaw).StatusCode != http.StatusOK {
		t.Fatalf("push-policy failed: %v", errPush)
	}
	engB.ActiveStore().SyncRemotePolicy()
	if engB.CurrentConfig().Raw.GlobalMode != config.GlobalModeEnforce || engB.CurrentConfig().Raw.Storage.NodeID != "cpa-b" {
		t.Fatalf("node B did not sync shared policy cleanly: mode=%q node=%q", engB.CurrentConfig().Raw.GlobalMode, engB.CurrentConfig().Raw.Storage.NodeID)
	}

	// Ban sync + CSV/JSONL export + cluster aggregated counters
	engA.RecordDecision(audit.Event{
		Timestamp: now, Phase: "before_auth", KeyMask: "sk-a****1111", KeyLabel: "Claude专用",
		DetectedClient: config.ClientCodex, TargetProvider: "claude", EffectiveAction: config.ActionReject,
	}, true)
	_, _ = engA.Behavior().ApplyCallerAction("hdr:abuser-1", "ban", 60, "test cluster ban")
	engA.ActiveStore().FlushStats()

	engB.ActiveStore().SyncRemoteBans()
	if bans := engB.Behavior().ListCallerRisks(engB.CurrentConfig(), "banned", "", 10); len(bans) != 1 {
		t.Fatalf("expected node B to sync ban, got %+v", bans)
	}

	engB.RecordDecision(audit.Event{
		DetectedClient: config.ClientClaudeCode, TargetProvider: "claude", EffectiveAction: config.ActionAllow,
	}, false)
	stB := engB.GetStatus()
	if stB.Cluster == nil || stB.Cluster.TotalNodes != 2 || stB.Cluster.Counters.Total != 2 || stB.Cluster.Counters.Rejected != 1 {
		t.Fatalf("unexpected cluster status: %+v", stB.Cluster)
	}

	// Storage test & hot switch
	testRaw, _ := dispA.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, management.Request{
		Method: http.MethodPost, Path: "/v0/management/plugins/client-guard/storage/test",
		Body: mustJSON(t, config.StorageConfig{Driver: config.StorageDriverSQLite, SQLitePath: dbPath}),
	}))
	var testRes audit.StorageTestResult
	_ = json.Unmarshal(decodeResult[management.Response](t, testRaw).Body, &testRes)
	if !testRes.OK || testRes.Driver != config.StorageDriverSQLite {
		t.Fatalf("storage test failed: %+v", testRes)
	}
	if _, err := dispA.HandleRPC(pluginabi.MethodPluginReconfigure, mustJSON(t, rpc.LifecycleRequest{ConfigYAML: []byte("storage:\n  driver: memory\n")})); err != nil {
		t.Fatalf("hot switch to memory failed: %v", err)
	}
	if engA.StorageStatus().ActiveDriver != config.StorageDriverMemory {
		t.Fatalf("expected memory after hot switch")
	}

	// CSV / JSONL export on Node B
	csvRaw, _ := dispB.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, management.Request{
		Method: http.MethodGet, Path: "/v0/management/plugins/client-guard/events/export", Query: url.Values{"format": {"csv"}},
	}))
	if decodeResult[management.Response](t, csvRaw).StatusCode != http.StatusOK {
		t.Fatal("csv export failed")
	}
	jsonlRaw, _ := dispB.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, management.Request{
		Method: http.MethodGet, Path: "/v0/management/plugins/client-guard/events/export", Query: url.Values{"format": {"jsonl"}},
	}))
	if decodeResult[management.Response](t, jsonlRaw).StatusCode != http.StatusOK {
		t.Fatal("jsonl export failed")
	}
}

func TestUpstreamPoisonAttributionAlertAutoIsolateAndMetrics(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	mockHost := &mockHostCaller{
		auths: map[string]pluginapi.HostAuthFileEntry{
			"idx-oauth-1": {ID: "claude-pro-01.json", AuthIndex: "idx-oauth-1", Name: "claude-pro-01.json", Provider: "claude", AccountType: "oauth"},
		},
	}
	eng, alerts, disp := newTestStack(mockHost, func() time.Time { return now })
	defer eng.Shutdown()

	var alertMu sync.Mutex
	var alertPayloads []string
	alertDone := make(chan struct{}, 8)
	alerts.SendOverride = func(_ context.Context, _ string, payload []byte) (int, error) {
		alertMu.Lock()
		alertPayloads = append(alertPayloads, string(payload))
		alertMu.Unlock()
		alertDone <- struct{}{}
		return 200, nil
	}

	cfgYAML := `
global_mode: enforce
storage:
  driver: memory
  node_id: cpa-z
behavior_guard:
  enabled: true
  mode: enforce
upstream_monitor:
  enabled: true
  alert_on_poison: true
  auto_isolate_enabled: true
  isolate_threshold_400: 2
  isolate_window_minutes: 5
  isolate_duration_minutes: 15
alerting:
  enabled: true
  webhook_url: https://open.feishu.cn/open-apis/bot/v2/hook/test-poison-hook
  min_level: degrade
  cooldown_seconds: 60
`
	if _, err := disp.HandleRPC(pluginabi.MethodPluginRegister, mustLifecycleReq(t, cfgYAML)); err != nil {
		t.Fatalf("register: %v", err)
	}

	runRequest := func(reqID, traceID string, statusCode int, errMsg string) {
		hdrs := http.Header{
			"Authorization":     {"Bearer sk-poison-caller-123456"},
			"User-Agent":        {"claude-cli/2.1.300 (external, cli)"},
			"X-App":             {"cli"},
			"Anthropic-Version": {"2023-06-01"},
			"Anthropic-Beta":    {"claude-code-20250219"},
			"X-Guard-Real-IP":   {"203.0.113.88"},
			"X-Guard-Caller-Id": {"usr-bad-actor"},
		}
		if out := eng.EvaluateBeforeAuth(app.InterceptRequest{
			RequestInterceptRequest: pluginapi.RequestInterceptRequest{
				RequestID: reqID, TraceID: traceID, SourceFormat: "claude", Model: "claude-sonnet-4-6", RequestedModel: "claude-sonnet-4-6",
				Headers:  hdrs,
				Body:     []byte(`{"model":"claude-sonnet-4-6","metadata":{"user_id":"user_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef_account_11111111-1111-1111-1111-111111111111_session_22222222-2222-2222-2222-222222222222"},"messages":[{"role":"user","content":"hi"}]}`),
				Metadata: map[string]any{"request_path": "/v1/messages"},
			},
		}, false); out.Terminate {
			t.Fatalf("req %s terminated in before_auth", reqID)
		}
		if out := eng.EvaluateAfterAuth(app.InterceptRequest{
			RequestInterceptRequest: pluginapi.RequestInterceptRequest{
				RequestID: reqID, TraceID: traceID, SourceFormat: "claude", ToFormat: "claude", Model: "claude-sonnet-4-6", RequestedModel: "claude-sonnet-4-6",
				Headers:  hdrs,
				Metadata: map[string]any{"request_path": "/v1/messages", "selected_auth_id": "claude-pro-01.json", "selected_auth_index": "idx-oauth-1"},
			},
		}, false); out.Terminate {
			t.Fatalf("req %s terminated in after_auth: %+v", reqID, out)
		}
		_, _ = disp.HandleRPC(pluginabi.MethodRequestComplete, mustJSON(t, app.CompletionRequest{
			RequestCompletion: pluginapi.RequestCompletion{
				RequestID: reqID, TraceID: traceID, SourceFormat: "claude", Model: "claude-sonnet-4-6", RequestedModel: "claude-sonnet-4-6",
				Outcome: "error", StatusCode: statusCode, Error: errMsg,
			},
		}))
	}

	runRequest("req-1", "trace-1", 400, "invalid_request_error: thinking blocks cannot be modified")
	<-alertDone
	now = now.Add(20 * time.Second)
	runRequest("req-2", "trace-2", 401, "authentication_error: OAuth token revoked")
	<-alertDone

	if risks := eng.Behavior().ListCallerRisks(eng.CurrentConfig(), "banned", "", 10); len(risks) != 1 || risks[0].CallerID != "hdr:usr-bad-actor" {
		t.Fatalf("expected auto-isolation ban, got %+v", risks)
	}
	alertMu.Lock()
	if len(alertPayloads) < 2 || !strings.Contains(alertPayloads[0], "claude-pro-01.json") || !strings.Contains(alertPayloads[1], "已触发自动临时隔离并全集群广播") {
		t.Fatalf("unexpected alert payloads: %v", alertPayloads)
	}
	alertMu.Unlock()

	incRaw, _ := disp.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, management.Request{
		Method: http.MethodGet, Path: "/v0/management/plugins/client-guard/upstream/incidents", Query: url.Values{"category": {"poison"}},
	}))
	var incBody struct {
		Incidents    []upstream.Incident `json:"incidents"`
		Count        int                 `json:"count"`
		TotalPoisons int64               `json:"total_poisons"`
	}
	_ = json.Unmarshal(decodeResult[management.Response](t, incRaw).Body, &incBody)
	if incBody.Count != 2 || incBody.TotalPoisons != 2 || !incBody.Incidents[0].AutoIsolated {
		t.Fatalf("unexpected incidents: %+v", incBody)
	}

	metRaw, _ := disp.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, management.Request{
		Method: http.MethodGet, Path: "/v0/management/plugins/client-guard/metrics",
	}))
	metStr := string(decodeResult[management.Response](t, metRaw).Body)
	for _, want := range []string{
		`client_guard_info{version="2.5.0",node_id="cpa-z",global_mode="enforce",behavior_mode="enforce"} 1`,
		`client_guard_requests_total{node_id="cpa-z",action="allowed"} 2`,
		`client_guard_upstream_errors_total{node_id="cpa-z",provider="claude",category="poison"} 2`,
		`client_guard_upstream_poison_total{node_id="cpa-z"} 2`,
	} {
		if !strings.Contains(metStr, want) {
			t.Errorf("metrics missing %q\n%s", want, metStr)
		}
	}

	// Local 403 rejection must NOT pollute upstream poison counter!
	badHdr := sampleCodexHeaders()
	badHdr.Set("Authorization", "Bearer sk-local-reject")
	eng.EvaluateBeforeAuth(app.InterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID: "req-local", SourceFormat: "openai-response", Headers: badHdr, Body: []byte(`{"instructions":"You are Codex.","input":[]}`),
		},
	}, false)
	eng.EvaluateAfterAuth(app.InterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID: "req-local", SourceFormat: "openai-response", ToFormat: "claude", Headers: badHdr,
			Metadata: map[string]any{"selected_auth_id": "claude.json"},
		},
	}, false)
	_, _ = disp.HandleRPC(pluginabi.MethodRequestComplete, mustJSON(t, app.CompletionRequest{
		RequestCompletion: pluginapi.RequestCompletion{RequestID: "req-local", Outcome: "error", StatusCode: 403, Error: "denied locally"},
	}))
	if eng.Upstream().Snapshot().TotalPoisons != 2 {
		t.Fatalf("local 403 polluted upstream poison count: %+v", eng.Upstream().Snapshot())
	}
}
