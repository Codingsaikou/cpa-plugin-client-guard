package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/controlplane"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/protocol"
	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type stubHost struct {
	auths map[string]*pluginapi.HostAuthFileEntry
}

func (h *stubHost) GetAuthRuntime(authIndex string) (*pluginapi.HostAuthFileEntry, error) {
	if e, ok := h.auths[authIndex]; ok {
		return e, nil
	}
	return &pluginapi.HostAuthFileEntry{ID: authIndex, Provider: "claude", AccountType: "oauth"}, nil
}

func (h *stubHost) ListAuthFiles() ([]pluginapi.HostAuthFileEntry, error) {
	out := make([]pluginapi.HostAuthFileEntry, 0, len(h.auths))
	for _, e := range h.auths {
		if e != nil {
			out = append(out, *e)
		}
	}
	return out, nil
}

func (h *stubHost) Log(_, _, _ string, _ map[string]any) {}

func validClaudeHeaders(callerFP string) http.Header {
	h := make(http.Header)
	h.Set("User-Agent", "claude-cli/2.1.300 (external, cli)")
	h.Set("X-App", "cli")
	h.Set("Anthropic-Beta", "claude-code-20250219")
	h.Set("X-Guard-Caller-Id", callerFP)
	h.Set("X-Guard-Real-IP", "203.0.113.55")
	return h
}

func validClaudeBody() []byte {
	return []byte(`{"model":"claude-sonnet-4-5","system":"You are Claude Code.","metadata":{"user_id":"user_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef_account__session_11111111-1111-4111-8111-111111111111"},"messages":[{"role":"user","content":"hello"}],"tools":[{"name":"bash"}]}`)
}

func TestAgentControlPlaneEndToEndAndEnforcement(t *testing.T) {
	cpSvc, err := controlplane.NewService(controlplane.ServerConfig{
		ListenAddr: ":0",
		SQLitePath: filepath.Join(t.TempDir(), "cp.db"),
		AgentToken: "shared-secret",
	})
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	defer cpSvc.Close()

	// Configure enforce mode and OAuth concurrency cap = 2.
	pol, _, _, _ := cpSvc.GetPolicy()
	pol.GlobalMode = config.GlobalModeEnforce
	pol.OAuthAuthMaxConcurrency = 2
	pol.OAuthConcurrencyFallback = true
	if _, err := cpSvc.UpdatePolicy(context.Background(), pol, "tester"); err != nil {
		t.Fatalf("UpdatePolicy failed: %v", err)
	}

	// Ban one caller and degrade another caller in control plane.
	if err := cpSvc.ApplyDecisionAction(context.Background(), "tk_banned0000000001", "ban", "confirmed proxy", "admin", 60); err != nil {
		t.Fatalf("ban failed: %v", err)
	}
	if err := cpSvc.ApplyDecisionAction(context.Background(), "tk_degrade00000001", "degrade", "suspicious sharing", "admin", 60); err != nil {
		t.Fatalf("degrade failed: %v", err)
	}

	cpSrv := controlplane.NewServer(cpSvc, []byte("<html>console</html>"))
	ts := httptest.NewServer(cpSrv.Handler())
	defer ts.Close()

	eng := NewEngine(&stubHost{
		auths: map[string]*pluginapi.HostAuthFileEntry{
			"idx-oauth-1": {ID: "oauth-acct-1", Provider: "claude", AccountType: "oauth"},
			"idx-oauth-2": {ID: "oauth-acct-2", Provider: "claude", AccountType: "oauth"},
		},
	}, time.Now)
	defer eng.Shutdown()

	cfgYAML := []byte("enabled: true\nnode_id: cpa-z\ncontrol_plane_url: " + ts.URL + "\nagent_token: shared-secret\nconsole_public_url: https://admin-api.alden007.com:8443/guard/\n")
	if err := eng.ConfigureFromYAML(cfgYAML); err != nil {
		t.Fatalf("ConfigureFromYAML failed: %v", err)
	}

	// Deterministic snapshot sync.
	if err := eng.ShipperRef().PollSnapshotNow(context.Background()); err != nil {
		t.Fatalf("PollSnapshotNow failed: %v", err)
	}
	if !eng.CurrentSnapshot().FromCP || eng.CurrentSnapshot().Raw.GlobalMode != config.GlobalModeEnforce {
		t.Fatalf("expected enforce snapshot from control plane, got %+v", eng.CurrentSnapshot().Raw)
	}

	// 1. Banned caller rejected in BeforeAuth in O(1).
	banOut := eng.EvaluateBeforeAuth(InterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "req-ban",
			SourceFormat: "claude",
			Headers:      validClaudeHeaders("tk_banned0000000001"),
			Body:         validClaudeBody(),
		},
	})
	if !banOut.Terminate || banOut.StatusCode != 403 {
		t.Fatalf("expected 403 reject for banned caller, got %+v", banOut)
	}

	// 2. Degraded caller passes BeforeAuth, then gets smooth OAuth fallback (TerminateScope=credential) in AfterAuth.
	degReq := InterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "req-deg",
			SourceFormat: "claude",
			ToFormat:     "claude",
			Headers:      validClaudeHeaders("tk_degrade00000001"),
			Body:         validClaudeBody(),
			Metadata: map[string]any{
				"selected_auth_id":    "oauth-acct-1",
				"selected_auth_index": "idx-oauth-1",
			},
		},
	}
	if out := eng.EvaluateBeforeAuth(degReq); out.Terminate {
		t.Fatalf("degraded caller should pass BeforeAuth, got %+v", out)
	}
	if out := eng.EvaluateAfterAuth(degReq); !out.Terminate || out.TerminateScope != "credential" {
		t.Fatalf("expected credential-scope fallback for degraded caller on OAuth, got %+v", out)
	}

	// 3. Valid claude-desktop-3p request passes Rule B on Claude OAuth.
	h3p := validClaudeHeaders("tk_ok00000000000001")
	h3p.Set("User-Agent", "claude-cli/2.1.300 (external, claude-desktop-3p)")
	okReq1 := InterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "req-ok-1",
			SourceFormat: "claude",
			ToFormat:     "claude",
			Headers:      h3p,
			Body:         validClaudeBody(),
			Metadata: map[string]any{
				"selected_auth_id":    "oauth-acct-1",
				"selected_auth_index": "idx-oauth-1",
			},
		},
	}
	if out := eng.EvaluateBeforeAuth(okReq1); out.Terminate {
		t.Fatalf("valid desktop-3p rejected in BeforeAuth: %+v", out)
	}
	if out := eng.EvaluateAfterAuth(okReq1); out.Terminate {
		t.Fatalf("valid desktop-3p rejected in AfterAuth: %+v", out)
	}

	// 4. Per-OAuth concurrency cap = 2: 2nd request acquires slot, 3rd smoothly falls back, then release frees slot.
	okReq2 := okReq1
	okReq2.RequestID = "req-ok-2"
	eng.EvaluateBeforeAuth(okReq2)
	if out := eng.EvaluateAfterAuth(okReq2); out.Terminate {
		t.Fatalf("2nd concurrent OAuth request should succeed, got %+v", out)
	}

	okReq3 := okReq1
	okReq3.RequestID = "req-ok-3"
	eng.EvaluateBeforeAuth(okReq3)
	if out := eng.EvaluateAfterAuth(okReq3); !out.Terminate || out.TerminateScope != "credential" {
		t.Fatalf("3rd concurrent OAuth request should smoothly fallback (credential scope), got %+v", out)
	}

	// Release req-ok-1 lease -> req-ok-3 should now succeed!
	eng.HandleRequestComplete(CompletionRequest{
		RequestCompletion: pluginapi.RequestCompletion{RequestID: "req-ok-1", StatusCode: 200},
	})
	if out := eng.EvaluateAfterAuth(okReq3); out.Terminate {
		t.Fatalf("after lease release, req-ok-3 should succeed, got %+v", out)
	}

	// 5. Spoofed client (generic UA hitting Claude OAuth) rejected in AfterAuth Rule B.
	badH := make(http.Header)
	badH.Set("User-Agent", "python-requests/2.31.0")
	badH.Set("X-Guard-Caller-Id", "tk_spoof00000000001")
	badReq := InterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "req-bad",
			SourceFormat: "claude",
			ToFormat:     "claude",
			Headers:      badH,
			Body:         []byte(`{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":"hi"}]}`),
			Metadata: map[string]any{
				"selected_auth_id":    "oauth-acct-1",
				"selected_auth_index": "idx-oauth-1",
			},
		},
	}
	eng.EvaluateBeforeAuth(badReq)
	if out := eng.EvaluateAfterAuth(badReq); !out.Terminate || out.StatusCode != 403 {
		t.Fatalf("expected 403 reject for generic client on claude OAuth, got %+v", out)
	}

	// 6. Flush telemetry events to control plane & verify ingestion.
	eng.ShipperRef().FlushNow(context.Background())
	ov := cpSvc.Overview()
	if ov.TotalIngested == 0 || ov.TotalBlocked == 0 {
		t.Fatalf("expected control plane to ingest agent events, overview=%+v", ov)
	}
}

func TestAgentFailOpenAndLightweightMenuBridge(t *testing.T) {
	eng := NewEngine(&stubHost{}, time.Now)
	defer eng.Shutdown()

	// Point at an unreachable local port; agent MUST fail open and never block requests.
	cfgYAML := []byte("enabled: true\nnode_id: cpa-z\ncontrol_plane_url: http://127.0.0.1:1\nconsole_public_url: https://admin-api.alden007.com:8443/guard/\nfail_open: true\nlocal_fallback_mode: audit\n")
	if err := eng.ConfigureFromYAML(cfgYAML); err != nil {
		t.Fatalf("ConfigureFromYAML failed: %v", err)
	}

	start := time.Now()
	req := InterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "req-failopen",
			SourceFormat: "claude",
			ToFormat:     "claude",
			Headers:      validClaudeHeaders("tk_failopen0000001"),
			Body:         validClaudeBody(),
			Metadata: map[string]any{
				"selected_auth_id": "oauth-1",
			},
		},
	}
	if out := eng.EvaluateBeforeAuth(req); out.Terminate {
		t.Fatalf("fail-open should allow request")
	}
	if out := eng.EvaluateAfterAuth(req); out.Terminate {
		t.Fatalf("fail-open should allow request in AfterAuth")
	}
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("hot path should never block on dead control plane, took %v", elapsed)
	}

	// Verify CPA Management Center bridge HTML (<3KB) and RPC registration.
	disp := NewDispatcher(eng)
	regEnvRaw, err := disp.HandleRPC(pluginabi.MethodManagementRegister, []byte(`{"resource_base_path":"/v0/resource/plugins/client-guard"}`))
	if err != nil {
		t.Fatalf("management.register failed: %v", err)
	}
	if !strings.Contains(string(regEnvRaw), "风控控制台") {
		t.Fatalf("expected menu label in management.register response, got %s", string(regEnvRaw))
	}

	uiReqRaw, _ := json.Marshal(ManagementRequest{Method: http.MethodGet, Path: "/ui"})
	uiEnvRaw, err := disp.HandleRPC(pluginabi.MethodManagementHandle, uiReqRaw)
	if err != nil {
		t.Fatalf("management.handle /ui failed: %v", err)
	}
	var env pluginabi.Envelope
	if err := json.Unmarshal(uiEnvRaw, &env); err != nil || !env.OK {
		t.Fatalf("bad envelope: %v %s", err, string(uiEnvRaw))
	}
	var mgmtResp ManagementResponse
	if err := json.Unmarshal(env.Result, &mgmtResp); err != nil {
		t.Fatalf("decode ManagementResponse failed: %v", err)
	}
	if mgmtResp.StatusCode != 200 || len(mgmtResp.Body) > 4096 {
		t.Fatalf("expected compact 200 HTML bridge (<4KB), got status=%d len=%d", mgmtResp.StatusCode, len(mgmtResp.Body))
	}
	htmlStr := string(mgmtResp.Body)
	if !strings.Contains(htmlStr, "https://admin-api.alden007.com:8443/guard/?node=cpa-z&amp;embed=1") {
		t.Fatalf("bridge HTML missing embedded console URL: %s", htmlStr)
	}
	_ = protocol.RuntimeSnapshot{}
}
