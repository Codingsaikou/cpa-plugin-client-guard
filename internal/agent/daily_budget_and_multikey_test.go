package agent

import (
	"net/http"
	"testing"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/protocol"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type stubHostAuths struct {
	files []pluginapi.HostAuthFileEntry
}

func (s *stubHostAuths) GetAuthRuntime(authIndex string) (*pluginapi.HostAuthFileEntry, error) {
	for i := range s.files {
		if s.files[i].AuthIndex == authIndex {
			cp := s.files[i]
			return &cp, nil
		}
	}
	return nil, nil
}

func (s *stubHostAuths) ListAuthFiles() ([]pluginapi.HostAuthFileEntry, error) {
	return append([]pluginapi.HostAuthFileEntry(nil), s.files...), nil
}

func (s *stubHostAuths) Log(string, string, string, map[string]any) {}

func TestAgentDailyBudgetPauseAndMultiKeyRateLimitMerge(t *testing.T) {
	now := time.Date(2026, 12, 31, 15, 0, 0, 0, protocol.CSTLocation).UTC()
	host := &stubHostAuths{
		files: []pluginapi.HostAuthFileEntry{
			{ID: "claude-a.json", Name: "claude-a.json", Provider: "claude", Type: "claude", Status: "active"},
		},
	}
	eng := NewEngine(host, func() time.Time { return now })
	if err := eng.ConfigureFromYAML([]byte("enabled: true\nnode_id: cpa-b\ncontrol_plane_url: \"\"\n")); err != nil {
		t.Fatalf("ConfigureFromYAML: %v", err)
	}

	snap := protocol.RuntimeSnapshot{
		Revision:   10,
		GlobalMode: config.GlobalModeEnforce,
		OAuthQuotaGuard: protocol.OAuthQuotaGuardConfig{
			Enabled:              true,
			BlockSingleOnProtect: true,
		},
		ModelRateLimits: []protocol.ModelRateLimitRule{
			{
				ID:             "per-user-opus",
				Name:           "Per-User Opus",
				ModelPattern:   "claude-opus-*",
				Scope:          protocol.LimitScopePerCaller,
				Enabled:        true,
				MaxConcurrency: 0,
				MaxRPM:         2,
				MaxRPH:         0,
			},
		},
		CallerAliases: map[string]string{
			"hdr:tk_key_1": "user:22",
			"hdr:tk_key_2": "user:22",
		},
		DailyBudgetPausedAuths: map[string]time.Time{
			"claude-paused.json": now.Add(4 * time.Hour),
		},
	}
	eng.applySnapshot(snap)

	makeReq := func(reqID, callerKey, authID string) InterceptRequest {
		h := make(http.Header)
		h.Set("X-Guard-Caller-Id", callerKey)
		h.Set("User-Agent", "claude-cli/2.1.358 (external, cli)")
		return InterceptRequest{
			RequestInterceptRequest: pluginapi.RequestInterceptRequest{
				RequestID:    reqID,
				SourceFormat: "claude",
				ToFormat:     "claude",
				Model:        "claude-opus-5-5",
				Headers:      h,
				Metadata: map[string]any{
					"selected_auth_id": authID,
					"auth_type":        "oauth",
				},
			},
		}
	}

	// 1a. Multi-account node (claude-a.json is healthy backup): daily-budget paused auth falls back at credential scope.
	rPausedMulti := makeReq("req-paused-multi", "tk_key_1", "claude-paused.json")
	_ = eng.EvaluateBeforeAuth(rPausedMulti)
	outPausedMulti := eng.EvaluateAfterAuth(rPausedMulti)
	if !outPausedMulti.Terminate || outPausedMulti.StatusCode != http.StatusTooManyRequests || outPausedMulti.TerminateScope != "credential" {
		t.Fatalf("expected credential-scope fallback when healthy backup exists, got %+v", outPausedMulti)
	}

	// 1b. Single-account node (only claude-paused.json present): daily-budget pause rejects at request level with 429.
	host.files = []pluginapi.HostAuthFileEntry{
		{ID: "claude-paused.json", Name: "claude-paused.json", Provider: "claude", Type: "claude", Status: "active"},
	}
	eng.authListMu.Lock()
	eng.authListExp = time.Time{}
	eng.authListMu.Unlock()

	rPaused := makeReq("req-paused-single", "tk_key_1", "claude-paused.json")
	_ = eng.EvaluateBeforeAuth(rPaused)
	outPaused := eng.EvaluateAfterAuth(rPaused)
	if !outPaused.Terminate || outPaused.StatusCode != http.StatusTooManyRequests || outPaused.TerminateScope != "" {
		t.Fatalf("expected 429 request-level pause on single-account node, got %+v", outPaused)
	}

	// Restore claude-a.json for multi-key test.
	host.files = []pluginapi.HostAuthFileEntry{
		{ID: "claude-a.json", Name: "claude-a.json", Provider: "claude", Type: "claude", Status: "active"},
	}
	eng.authListMu.Lock()
	eng.authListExp = time.Time{}
	eng.authListMu.Unlock()

	// 2. Multi-key merge: 1 req with tk_key_1 + 1 req with tk_key_2 consumes the 2 RPM budget for user:22,
	//    so a 3rd req using tk_key_2 is rate-limited (429)!
	for i, key := range []string{"tk_key_1", "tk_key_2"} {
		req := makeReq("req-ok-"+string(rune('1'+i)), key, "claude-a.json")
		_ = eng.EvaluateBeforeAuth(req)
		out := eng.EvaluateAfterAuth(req)
		if out.Terminate {
			t.Fatalf("request %d (%s) should be allowed, got %+v", i+1, key, out)
		}
		eng.HandleRequestComplete(CompletionRequest{RequestCompletion: pluginapi.RequestCompletion{RequestID: req.RequestID, StatusCode: 200}})
	}
	r3 := makeReq("req-3", "tk_key_2", "claude-a.json")
	_ = eng.EvaluateBeforeAuth(r3)
	out3 := eng.EvaluateAfterAuth(r3)
	if !out3.Terminate || out3.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("3rd request across merged user:22 keys should be 429 rate-limited, got %+v", out3)
	}

	// 3. Heartbeat reports accurate auth inventory and dead reason.
	host.files = []pluginapi.HostAuthFileEntry{
		{ID: "claude-dead.json", Provider: "claude", Disabled: true, Status: "disabled", StatusMessage: "oauth_account_on_hold"},
	}
	eng.authListMu.Lock()
	eng.authListExp = time.Time{}
	eng.authListMu.Unlock()

	hb := eng.buildHeartbeat()
	if !hb.AuthInventoryReported {
		t.Fatalf("expected AuthInventoryReported=true")
	}
	sum := hb.ProviderAuths["claude"]
	if sum.Total != 1 || sum.Enabled != 0 || sum.Disabled != 1 || sum.DeadReason != "oauth_account_on_hold" {
		t.Fatalf("unexpected ProviderAuths summary: %+v", sum)
	}
}
