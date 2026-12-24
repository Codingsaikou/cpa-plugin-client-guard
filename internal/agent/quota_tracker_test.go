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
