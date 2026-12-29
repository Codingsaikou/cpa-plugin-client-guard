package agent

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/protocol"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func TestQuotaProtectionSingleAccountSwitchAndMultiAccountFallback(t *testing.T) {
	curNow := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return curNow }

	// 1. Single-account node with BlockSingleOnProtect=false -> alert-only (NEVER blocks traffic).
	singleHost := &stubHost{
		auths: map[string]*pluginapi.HostAuthFileEntry{
			"idx-1": {ID: "claude-acct-1.json", Provider: "claude", AccountType: "oauth"},
		},
	}
	eng := NewEngine(singleHost, nowFn)
	defer eng.Shutdown()

	snap := protocol.RuntimeSnapshot{
		Revision:   1,
		GlobalMode: config.GlobalModeEnforce,
		UpstreamRules: map[string]protocol.UpstreamGuardRule{
			"claude": {CredentialScope: config.ScopeOAuthOnly, AllowedClients: []string{"claude-code"}, Action: config.ActionReject},
		},
		OAuthQuotaGuard: protocol.OAuthQuotaGuardConfig{
			Enabled:              true,
			Warn5hPercent:        70,
			Protect5hPercent:     85,
			Protect7dPercent:     90,
			BlockSingleOnProtect: false,
		},
	}
	eng.applySnapshot(snap)

	reset5h := curNow.Add(90 * time.Minute)
	eng.HandleUsageRecord(pluginapi.UsageRecord{
		RequestID: "u-1",
		Provider:  "claude",
		AuthID:    "claude-acct-1.json",
		AuthType:  "oauth",
		ResponseHeaders: http.Header{
			"Anthropic-Ratelimit-Unified-5h-Utilization": []string{"0.88"},
			"Anthropic-Ratelimit-Unified-5h-Reset":       []string{fmt.Sprintf("%d", reset5h.Unix())},
		},
	})

	req := InterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "req-single-1",
			SourceFormat: "claude",
			ToFormat:     "claude",
			Headers:      validClaudeHeaders("tk_user000000000001"),
			Body:         validClaudeBody(),
			Metadata: map[string]any{
				"selected_auth_id":    "claude-acct-1.json",
				"selected_auth_index": "idx-1",
			},
		},
	}
	eng.EvaluateBeforeAuth(req)
	if out := eng.EvaluateAfterAuth(req); out.Terminate {
		t.Fatalf("single-account node with BlockSingleOnProtect=false must allow traffic, got %+v", out)
	}

	// 2. Flip BlockSingleOnProtect=true -> single-account node pauses with 429 and Retry-After.
	snap.Revision = 2
	snap.OAuthQuotaGuard.BlockSingleOnProtect = true
	eng.applySnapshot(snap)

	req.RequestID = "req-single-2"
	eng.EvaluateBeforeAuth(req)
	out := eng.EvaluateAfterAuth(req)
	if !out.Terminate || out.TerminateScope != "" || out.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected request-level 429 pause when BlockSingleOnProtect=true, got %+v", out)
	}
	if out.ResponseHeader.Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 pause")
	}

	// 3. After official reset time passes, account automatically recovers without manual reset.
	curNow = reset5h.Add(10 * time.Second)
	req.RequestID = "req-single-3"
	eng.EvaluateBeforeAuth(req)
	if outRec := eng.EvaluateAfterAuth(req); outRec.Terminate {
		t.Fatalf("expected automatic recovery after 5h reset timestamp, got %+v", outRec)
	}

	// 4. Multi-account node (healthy backup exists) -> switches credential even when BlockSingleOnProtect=false.
	multiHost := &stubHost{
		auths: map[string]*pluginapi.HostAuthFileEntry{
			"idx-1": {ID: "claude-acct-1.json", Provider: "claude", AccountType: "oauth"},
			"idx-2": {ID: "claude-acct-2.json", Provider: "claude", AccountType: "oauth"},
		},
	}
	engMulti := NewEngine(multiHost, nowFn)
	defer engMulti.Shutdown()

	snapMulti := snap
	snapMulti.OAuthQuotaGuard.BlockSingleOnProtect = false
	engMulti.applySnapshot(snapMulti)

	engMulti.HandleUsageRecord(pluginapi.UsageRecord{
		RequestID: "u-multi",
		Provider:  "claude",
		AuthID:    "claude-acct-1.json",
		AuthType:  "oauth",
		ResponseHeaders: http.Header{
			"Anthropic-Ratelimit-Unified-5h-Utilization": []string{"0.91"},
			"Anthropic-Ratelimit-Unified-5h-Reset":       []string{fmt.Sprintf("%d", curNow.Add(time.Hour).Unix())},
		},
	})

	reqMulti := req
	reqMulti.RequestID = "req-multi-1"
	engMulti.EvaluateBeforeAuth(reqMulti)
	outMulti := engMulti.EvaluateAfterAuth(reqMulti)
	if !outMulti.Terminate || outMulti.TerminateScope != "credential" || outMulti.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected credential-scope backup fallback on multi-account node, got %+v", outMulti)
	}
}

func TestPerNodeQuotaAndLooserConcurrencyOverrideOuterCap(t *testing.T) {
	curNow := time.Date(2026, 12, 29, 13, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return curNow }
	intPtr := func(v int) *int { return &v }
	boolPtr := func(v bool) *bool { return &v }

	host := &stubHost{
		auths: map[string]*pluginapi.HostAuthFileEntry{
			"idx-1": {ID: "claude-acct-a.json", Provider: "claude", AccountType: "oauth"},
		},
	}

	// Build an engine acting as node "cpa-a" with a looser quota threshold (98% vs global 85%)
	// AND a looser node-specific model concurrency (4 vs global outer cap 2).
	eng := NewEngine(host, nowFn)
	defer eng.Shutdown()
	if err := eng.ConfigureFromYAML([]byte("enabled: true\nnode_id: cpa-a\n")); err != nil {
		t.Fatalf("ConfigureFromYAML failed: %v", err)
	}

	snap := protocol.RuntimeSnapshot{
		Revision:                1,
		GlobalMode:              config.GlobalModeEnforce,
		OAuthAuthMaxConcurrency: 2, // tighter global outer cap
		OAuthLeaseTTLSeconds:    300,
		UpstreamRules: map[string]protocol.UpstreamGuardRule{
			"claude": {CredentialScope: config.ScopeOAuthOnly, AllowedClients: []string{"claude-code"}, Action: config.ActionReject},
		},
		OAuthQuotaGuard: protocol.OAuthQuotaGuardConfig{
			Enabled:              true,
			Protect5hPercent:     85,
			BlockSingleOnProtect: true,
			NodeOverrides: map[string]protocol.OAuthQuotaNodeOverride{
				"cpa-a": {Protect5hPercent: intPtr(98)},
				"cpa-c": {Protect5hPercent: intPtr(80), BlockSingleOnProtect: boolPtr(true), MaxConcurrency: intPtr(1)},
			},
		},
		ModelRateLimits: []protocol.ModelRateLimitRule{
			{
				ID: "global-opus", ModelPattern: "claude-opus-*", Scope: protocol.LimitScopePerOAuthAuth,
				Enabled: true, MaxConcurrency: 2,
			},
			{
				ID: "node-a-opus", ModelPattern: "claude-opus-*", Scope: protocol.LimitScopePerOAuthAuth,
				Nodes: []string{"cpa-a"}, Enabled: true, MaxConcurrency: 4,
			},
		},
	}
	eng.applySnapshot(snap)

	// 1. Report 92% 5h quota on cpa-a: exceeds global 85%, but BELOW cpa-a's looser override 98% -> MUST allow!
	eng.HandleUsageRecord(pluginapi.UsageRecord{
		RequestID: "u-a-1",
		Provider:  "claude",
		AuthID:    "claude-acct-a.json",
		AuthType:  "oauth",
		ResponseHeaders: http.Header{
			"Anthropic-Ratelimit-Unified-5h-Utilization": []string{"0.92"},
			"Anthropic-Ratelimit-Unified-5h-Reset":       []string{fmt.Sprintf("%d", curNow.Add(time.Hour).Unix())},
		},
	})

	// 2. Send 4 concurrent claude-opus-5-5 requests on cpa-a:
	//    Global outer cap is 2, global model cap is 2, yet cpa-a explicit model rule is 4 -> ALL 4 MUST PASS, 5th blocked!
	for i := 1; i <= 4; i++ {
		req := InterceptRequest{
			RequestInterceptRequest: pluginapi.RequestInterceptRequest{
				RequestID:      fmt.Sprintf("req-a-%d", i),
				SourceFormat:   "claude",
				ToFormat:       "claude",
				Model:          "claude-opus-5-5",
				RequestedModel: "claude-opus-5-5",
				Headers:        validClaudeHeaders(fmt.Sprintf("tk_user00000000000%d", i)),
				Body:           validClaudeBody(),
				Metadata: map[string]any{
					"selected_auth_id":    "claude-acct-a.json",
					"selected_auth_index": "idx-1",
				},
			},
		}
		eng.EvaluateBeforeAuth(req)
		if out := eng.EvaluateAfterAuth(req); out.Terminate {
			t.Fatalf("cpa-a request %d must pass under looser quota(98%%) & model concurrency(4), got %+v", i, out)
		}
	}
	req5 := InterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:      "req-a-5",
			SourceFormat:   "claude",
			ToFormat:       "claude",
			Model:          "claude-opus-5-5",
			RequestedModel: "claude-opus-5-5",
			Headers:        validClaudeHeaders("tk_user000000000005"),
			Body:           validClaudeBody(),
			Metadata: map[string]any{
				"selected_auth_id":    "claude-acct-a.json",
				"selected_auth_index": "idx-1",
			},
		},
	}
	eng.EvaluateBeforeAuth(req5)
	if out5 := eng.EvaluateAfterAuth(req5); !out5.Terminate || out5.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("cpa-a 5th concurrent request should be 429 rate-limited, got %+v", out5)
	}

	// 3. Switch to tighter node "cpa-c": 82% quota triggers protection (override 80% < global 85%) -> 429!
	engC := NewEngine(host, nowFn)
	defer engC.Shutdown()
	if err := engC.ConfigureFromYAML([]byte("enabled: true\nnode_id: cpa-c\n")); err != nil {
		t.Fatalf("ConfigureFromYAML cpa-c failed: %v", err)
	}
	engC.applySnapshot(snap)
	engC.HandleUsageRecord(pluginapi.UsageRecord{
		RequestID: "u-c-1",
		Provider:  "claude",
		AuthID:    "claude-acct-a.json",
		AuthType:  "oauth",
		ResponseHeaders: http.Header{
			"Anthropic-Ratelimit-Unified-5h-Utilization": []string{"0.82"},
			"Anthropic-Ratelimit-Unified-5h-Reset":       []string{fmt.Sprintf("%d", curNow.Add(time.Hour).Unix())},
		},
	})
	reqC := req5
	reqC.RequestID = "req-c-1"
	engC.EvaluateBeforeAuth(reqC)
	if outC := engC.EvaluateAfterAuth(reqC); !outC.Terminate || outC.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("cpa-c at 82%% must trigger tighter 80%% quota protection, got %+v", outC)
	}
}

func TestSingleAccountFallbackDegradesTo429AndExemptBypassesOuterCap(t *testing.T) {
	curNow := time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return curNow }

	// Single active auth + one disabled auth -> NO healthy/enabled backup exists on this node.
	singleHost := &stubHost{
		auths: map[string]*pluginapi.HostAuthFileEntry{
			"idx-1": {ID: "claude-only.json", Provider: "claude", AccountType: "oauth"},
			"idx-2": {ID: "claude-disabled.json", Provider: "claude", AccountType: "oauth", Disabled: true},
		},
	}

	eng := NewEngine(singleHost, nowFn)
	defer eng.Shutdown()
	if err := eng.ConfigureFromYAML([]byte("enabled: true\nnode_id: cpa-single\n")); err != nil {
		t.Fatalf("ConfigureFromYAML failed: %v", err)
	}

	snap := protocol.RuntimeSnapshot{
		Revision:                 1,
		GlobalMode:               config.GlobalModeEnforce,
		OAuthAuthMaxConcurrency:  1,
		OAuthConcurrencyFallback: true, // enabled, but node has no backup!
		OAuthLeaseTTLSeconds:     300,
		UpstreamRules: map[string]protocol.UpstreamGuardRule{
			"claude": {CredentialScope: config.ScopeOAuthOnly, AllowedClients: []string{"claude-code"}, Action: config.ActionReject},
		},
		ModelRateLimits: []protocol.ModelRateLimitRule{
			{
				ID: "r-opus-fb", ModelPattern: "claude-opus-*", Scope: protocol.LimitScopePerOAuthAuth,
				Enabled: true, MaxConcurrency: 5, MaxRPM: 2, FallbackOnExceed: true,
			},
			{
				ID: "r-vip-exempt", ModelPattern: "claude-opus-*", Scope: protocol.LimitScopePerOAuthAuth,
				Nodes: []string{"cpa-vip"}, Enabled: true, MaxConcurrency: 0, MaxRPM: 0, MaxRPH: 0,
			},
		},
	}
	eng.applySnapshot(snap)

	makeReq := func(id string) InterceptRequest {
		return InterceptRequest{
			RequestInterceptRequest: pluginapi.RequestInterceptRequest{
				RequestID:      id,
				SourceFormat:   "claude",
				ToFormat:       "claude",
				Model:          "claude-opus-5-5",
				RequestedModel: "claude-opus-5-5",
				Headers:        validClaudeHeaders("tk_user000000000001"),
				Body:           validClaudeBody(),
				Metadata: map[string]any{
					"selected_auth_id":    "claude-only.json",
					"selected_auth_index": "idx-1",
				},
			},
		}
	}

	// 1. First request acquires outer cap=1.
	r1 := makeReq("s-1")
	eng.EvaluateBeforeAuth(r1)
	if out := eng.EvaluateAfterAuth(r1); out.Terminate {
		t.Fatalf("r1 should pass, got %+v", out)
	}

	// 2. Second concurrent request hits outer cap=1 with OAuthConcurrencyFallback=true,
	//    but since no enabled backup exists it MUST return request-level 429 (TerminateScope=="")
	//    AND rollback the RPM hit recorded in ModelLimiter!
	r2 := makeReq("s-2")
	eng.EvaluateBeforeAuth(r2)
	out2 := eng.EvaluateAfterAuth(r2)
	if !out2.Terminate || out2.TerminateScope != "" || out2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("single-account node with no backup must return request-level 429, got %+v", out2)
	}

	// 3. Complete r1 -> r3 MUST still pass (proving r2's RPM hit was rolled back so only 1/2 RPM was used).
	eng.HandleRequestComplete(CompletionRequest{RequestCompletion: pluginapi.RequestCompletion{RequestID: "s-1", StatusCode: 200}})
	r3 := makeReq("s-3")
	eng.EvaluateBeforeAuth(r3)
	if out3 := eng.EvaluateAfterAuth(r3); out3.Terminate {
		t.Fatalf("r3 should pass after r1 completed and r2 rolled back RPM, got %+v", out3)
	}
	eng.HandleRequestComplete(CompletionRequest{RequestCompletion: pluginapi.RequestCompletion{RequestID: "s-3", StatusCode: 200}})

	// 4. Now r1 + r3 consumed MaxRPM=2 -> r4 exceeds ModelLimiter with FallbackOnExceed=true on single-account node
	//    -> MUST also degrade cleanly to request-level 429 (TerminateScope=="")!
	r4 := makeReq("s-4")
	eng.EvaluateBeforeAuth(r4)
	out4 := eng.EvaluateAfterAuth(r4)
	if !out4.Terminate || out4.TerminateScope != "" || out4.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("single-account model fallback must degrade to request-level 429, got %+v", out4)
	}

	// 5. VIP node with 0/0/0 exempt rule bypasses global outer cap=1!
	engVIP := NewEngine(singleHost, nowFn)
	defer engVIP.Shutdown()
	if err := engVIP.ConfigureFromYAML([]byte("enabled: true\nnode_id: cpa-vip\n")); err != nil {
		t.Fatalf("ConfigureFromYAML vip failed: %v", err)
	}
	engVIP.applySnapshot(snap)
	for i := 1; i <= 3; i++ {
		rv := makeReq(fmt.Sprintf("vip-%d", i))
		engVIP.EvaluateBeforeAuth(rv)
		if out := engVIP.EvaluateAfterAuth(rv); out.Terminate {
			t.Fatalf("cpa-vip exempt request %d must bypass global outer cap=1, got %+v", i, out)
		}
	}
}
