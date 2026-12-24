package agent

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/controlplane"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/protocol"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func TestLocalPreBanImmediateBlockAndCleanUnbanReconciliation(t *testing.T) {
	curNow := time.Date(2026, 12, 24, 14, 8, 54, 0, time.UTC)
	nowFn := func() time.Time { return curNow }

	host := &stubHost{
		auths: map[string]*pluginapi.HostAuthFileEntry{
			"idx-j": {ID: "claude-j.json", Provider: "claude", AccountType: "oauth"},
		},
	}
	eng := NewEngine(host, nowFn)
	defer eng.Shutdown()

	baseSnap := protocol.RuntimeSnapshot{
		Revision:     10,
		GlobalMode:   config.GlobalModeEnforce,
		RejectStatus: 403,
		UpstreamRules: map[string]protocol.UpstreamGuardRule{
			"claude": {CredentialScope: config.ScopeOAuthOnly, AllowedClients: []string{"claude-code"}, Action: config.ActionReject},
		},
		ContentFilterAutoBan: protocol.ContentFilterAutoBanSnapshot{
			Enabled:   true,
			Keywords:  []string{"claude refusal (cyber)", "claude refusal (reasoning_extraction)"},
			Threshold: 1,
		},
		WhitelistCallers: []string{"hdr:tk_whitelist0000001"},
	}
	eng.applySnapshot(baseSnap)

	// 1. First request passes BeforeAuth/AfterAuth, then upstream returns cyber refusal.
	callerFP := "tk_heige00000000001"
	req1 := InterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "req-cyber-1",
			SourceFormat: "claude",
			ToFormat:     "claude",
			Headers:      validClaudeHeaders(callerFP),
			Body:         validClaudeBody(),
			Metadata:     map[string]any{"selected_auth_id": "claude-j.json", "selected_auth_index": "idx-j"},
		},
	}
	if out := eng.EvaluateBeforeAuth(req1); out.Terminate {
		t.Fatalf("expected req1 allowed before refusal, got %+v", out)
	}
	if out := eng.EvaluateAfterAuth(req1); out.Terminate {
		t.Fatalf("expected req1 allowed in AfterAuth, got %+v", out)
	}
	eng.HandleRequestComplete(CompletionRequest{
		RequestCompletion: pluginapi.RequestCompletion{
			RequestID:  "req-cyber-1",
			StatusCode: 400,
			Error:      "claude refusal (cyber): Cyber safeguards flagged this message.",
		},
	})

	// 2. Retry arriving 1ms later (before any control-plane sync) MUST be blocked immediately at 0ms.
	curNow = curNow.Add(time.Millisecond)
	req2 := req1
	req2.RequestID = "req-cyber-retry-1ms"
	out2 := eng.EvaluateBeforeAuth(req2)
	if !out2.Terminate || out2.StatusCode != 403 {
		t.Fatalf("expected immediate 0ms local pre-ban 403 on retry, got %+v", out2)
	}

	// 3. Control plane takes over authoritative ban at rev=11 -> local pre-ban clears cleanly.
	bannedSnap := baseSnap
	bannedSnap.Revision = 11
	bannedSnap.BannedCallers = map[string]protocol.DecisionEntry{
		"hdr:" + callerFP: {CallerID: "user:33", Action: protocol.DecisionBlock, Active: true, Reason: "auto cyber ban"},
	}
	eng.applySnapshot(bannedSnap)
	if eng.localPreBan.ActiveCount(curNow) != 0 {
		t.Fatalf("expected local pre-ban to be handed off once snapshot includes authoritative ban")
	}

	// 4. Admin unbans at rev=12 -> caller is immediately allowed with zero ghost pre-ban!
	unbannedSnap := baseSnap
	unbannedSnap.Revision = 12
	eng.applySnapshot(unbannedSnap)
	req3 := req1
	req3.RequestID = "req-after-unban"
	if out3 := eng.EvaluateBeforeAuth(req3); out3.Terminate {
		t.Fatalf("expected caller allowed immediately after admin unban, got %+v", out3)
	}

	// 5. Whitelisted caller is NEVER locally pre-banned.
	wlReq := req1
	wlReq.RequestID = "req-wl-1"
	wlReq.Headers = validClaudeHeaders("tk_whitelist0000001")
	eng.EvaluateBeforeAuth(wlReq)
	eng.EvaluateAfterAuth(wlReq)
	eng.HandleRequestComplete(CompletionRequest{
		RequestCompletion: pluginapi.RequestCompletion{
			RequestID:  "req-wl-1",
			StatusCode: 400,
			Error:      "claude refusal (cyber): test",
		},
	})
	wlReq.RequestID = "req-wl-2"
	if outWL := eng.EvaluateBeforeAuth(wlReq); outWL.Terminate {
		t.Fatalf("whitelisted caller must never be pre-banned, got %+v", outWL)
	}
}

func TestUrgentFlushAndLongPollCrossNodeInstantBanPropagation(t *testing.T) {
	cpSvc, err := controlplane.NewService(controlplane.ServerConfig{
		ListenAddr: ":0",
		SQLitePath: filepath.Join(t.TempDir(), "cp-longpoll.db"),
		AgentToken: "shared-secret",
	})
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	defer func() {
		cpSvc.BeginShutdown()
		cpSvc.Close()
	}()

	pol, _, _, _ := cpSvc.GetPolicy()
	pol.GlobalMode = config.GlobalModeEnforce
	pol.UpstreamMonitor.Enabled = true
	pol.UpstreamMonitor.ContentFilterAutoBanEnabled = true
	pol.UpstreamMonitor.ContentFilterAutoBanKeywords = []string{"claude refusal (cyber)"}
	pol.UpstreamMonitor.ContentFilterAutoBanThreshold = 1
	if _, err := cpSvc.UpdatePolicy(context.Background(), pol, "tester"); err != nil {
		t.Fatalf("UpdatePolicy failed: %v", err)
	}

	cpSrv := controlplane.NewServer(cpSvc, []byte("<html>ok</html>"))
	ts := httptest.NewServer(cpSrv.Handler())
	defer func() {
		cpSvc.BeginShutdown()
		ts.Close()
	}()

	host := &stubHost{
		auths: map[string]*pluginapi.HostAuthFileEntry{
			"idx-1": {ID: "claude-1.json", Provider: "claude", AccountType: "oauth"},
		},
	}

	engJ := NewEngine(host, time.Now)
	defer engJ.Shutdown()
	engH := NewEngine(host, time.Now)
	defer engH.Shutdown()

	if err := engJ.ConfigureFromYAML([]byte("enabled: true\nnode_id: cpa-j\ncontrol_plane_url: " + ts.URL + "\nagent_token: shared-secret\n")); err != nil {
		t.Fatalf("configure cpa-j failed: %v", err)
	}
	if err := engH.ConfigureFromYAML([]byte("enabled: true\nnode_id: cpa-h\ncontrol_plane_url: " + ts.URL + "\nagent_token: shared-secret\n")); err != nil {
		t.Fatalf("configure cpa-h failed: %v", err)
	}

	// Wait until both agents have bootstrapped from control plane (long-poll now armed on engH).
	waitUntil(t, 2*time.Second, func() bool {
		return engJ.CurrentSnapshot().FromCP && engH.CurrentSnapshot().FromCP
	}, "both nodes bootstrap snapshot")

	callerFP := "tk_crossnode0000001"
	reqJ := InterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "req-j-1",
			SourceFormat: "claude",
			ToFormat:     "claude",
			Headers:      validClaudeHeaders(callerFP),
			Body:         validClaudeBody(),
			Metadata:     map[string]any{"selected_auth_id": "claude-1.json", "selected_auth_index": "idx-1"},
		},
	}
	engJ.EvaluateBeforeAuth(reqJ)
	engJ.EvaluateAfterAuth(reqJ)

	start := time.Now()
	// cpa-j observes cyber refusal -> 0ms local pre-ban + UrgentFlush -> control plane -> Long-Poll push to cpa-h!
	engJ.HandleRequestComplete(CompletionRequest{
		RequestCompletion: pluginapi.RequestCompletion{
			RequestID:  "req-j-1",
			StatusCode: 400,
			Error:      "claude refusal (cyber): Cyber safeguards flagged this message.",
		},
	})

	// 1. Same node (cpa-j) blocks immediately at 0ms.
	reqJ2 := reqJ
	reqJ2.RequestID = "req-j-2"
	if out := engJ.EvaluateBeforeAuth(reqJ2); !out.Terminate || out.StatusCode != 403 {
		t.Fatalf("expected cpa-j 0ms local block, got %+v", out)
	}

	// 2. Peer node (cpa-h) MUST receive the ban push well under 1s (faster than old 1s flush + 3s poll!).
	waitUntil(t, 1200*time.Millisecond, func() bool {
		_, banned := engH.CurrentSnapshot().LookupBanned("hdr:"+callerFP, time.Now())
		return banned
	}, "cross-node long-poll ban propagation to cpa-h")

	elapsed := time.Since(start)
	reqH := reqJ
	reqH.RequestID = "req-h-1"
	if outH := engH.EvaluateBeforeAuth(reqH); !outH.Terminate || outH.StatusCode != 403 {
		t.Fatalf("expected peer node cpa-h to reject banned caller in %v, got %+v", elapsed, outH)
	}

	// 3. Admin unban propagates via Long-Poll to BOTH nodes within <1s.
	if err := cpSvc.ApplyDecisionAction(context.Background(), "hdr:"+callerFP, "unban", "cleared", "admin", 0); err != nil {
		t.Fatalf("unban failed: %v", err)
	}
	waitUntil(t, 1200*time.Millisecond, func() bool {
		_, bj := engJ.CurrentSnapshot().LookupBanned("hdr:"+callerFP, time.Now())
		_, bh := engH.CurrentSnapshot().LookupBanned("hdr:"+callerFP, time.Now())
		return !bj && !bh && engJ.localPreBan.ActiveCount(time.Now()) == 0
	}, "cross-node long-poll unban propagation")
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for %s", timeout, desc)
}
