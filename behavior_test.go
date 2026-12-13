package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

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

func TestBehaviorConcurrencyLimitAndLeaseReap(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	eng := newGuardEngine(nil)
	defer eng.Shutdown()
	eng.nowFunc = func() time.Time { return now }

	compiled, err := parseAndCompileConfig([]byte(`
global_mode: enforce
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
		t.Fatalf("compile config: %v", err)
	}
	eng.applyCompiledConfig(compiled)

	body := claudeBodyWithDevice(strings.Repeat("a", 64), false, true)
	makeReq := func(id string) rpcInterceptRequest {
		return rpcInterceptRequest{
			RequestInterceptRequest: pluginapi.RequestInterceptRequest{
				RequestID:    id,
				SourceFormat: "claude",
				Headers:      claudeHeadersWithIP("sk-conc-user", "203.0.113.10"),
				Body:         body,
			},
		}
	}

	// First 2 requests acquire slots cleanly.
	if out := eng.evaluateBeforeAuth(makeReq("req-1"), false); out.Terminate {
		t.Fatalf("req-1 unexpectedly terminated: %+v", out.Event)
	}
	if out := eng.evaluateBeforeAuth(makeReq("req-2"), false); out.Terminate {
		t.Fatalf("req-2 unexpectedly terminated: %+v", out.Event)
	}

	// 3rd concurrent request hits HTTP 429 + Retry-After: 7.
	out3 := eng.evaluateBeforeAuth(makeReq("req-3"), false)
	if !out3.Terminate || out3.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 termination for req-3, got terminate=%v status=%d", out3.Terminate, out3.StatusCode)
	}
	if out3.ResponseHeader.Get("Retry-After") != "7" {
		t.Fatalf("expected Retry-After=7, got %q", out3.ResponseHeader.Get("Retry-After"))
	}

	// Completing req-1 immediately frees a concurrency slot.
	if _, errDone := eng.HandleRPC(pluginabi.MethodRequestComplete, mustJSON(t, rpcCompletionRequest{
		RequestCompletion: pluginapi.RequestCompletion{RequestID: "req-1", Outcome: pluginapi.RequestCompletionSucceeded},
	})); errDone != nil {
		t.Fatalf("OnComplete failed: %v", errDone)
	}
	if out := eng.evaluateBeforeAuth(makeReq("req-4"), false); out.Terminate {
		t.Fatalf("req-4 should succeed after req-1 completed, got: %+v", out.Event)
	}

	// Advance virtual clock beyond lease_ttl_seconds (60s) to verify stale lease reaping with zero time.Sleep.
	now = now.Add(65 * time.Second)
	if out := eng.evaluateBeforeAuth(makeReq("req-5"), false); out.Terminate {
		t.Fatalf("req-5 should succeed after stale leases reaped, got: %+v", out.Event)
	}
}

func TestBehaviorOAuthCredentialConcurrencyFallback(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	mock := &mockHostCaller{
		auths: map[string]pluginapi.HostAuthFileEntry{
			"idx-oauth-1": {ID: "claude-1.json", AuthIndex: "idx-oauth-1", Provider: "claude", AccountType: "oauth"},
			"idx-oauth-2": {ID: "claude-2.json", AuthIndex: "idx-oauth-2", Provider: "claude", AccountType: "oauth"},
		},
	}
	eng := newGuardEngine(newHostClient(mock))
	defer eng.Shutdown()
	eng.nowFunc = func() time.Time { return now }

	compiled, err := parseAndCompileConfig([]byte(`
global_mode: enforce
behavior_guard:
  enabled: true
  mode: enforce
  concurrency:
    enabled: true
    caller_max_concurrency: 10
    oauth_auth_max_concurrency: 1
`))
	if err != nil {
		t.Fatalf("compile config: %v", err)
	}
	eng.applyCompiledConfig(compiled)

	body := claudeBodyWithDevice(strings.Repeat("b", 64), false, true)
	req1 := rpcInterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "oauth-req-1",
			SourceFormat: "claude",
			ToFormat:     "claude",
			Headers:      claudeHeadersWithIP("sk-user-a", "203.0.113.11"),
			Body:         body,
			Metadata:     map[string]any{"selected_auth_index": "idx-oauth-1", "selected_auth_id": "claude-1.json"},
		},
	}
	eng.evaluateBeforeAuth(req1, false)
	if out := eng.evaluateAfterAuth(req1, false); out.Terminate {
		t.Fatalf("first request on oauth-1 should pass, got: %+v", out.Event)
	}

	// Second concurrent request targeting the same OAuth credential should trigger credential-scoped fallback.
	req2 := req1
	req2.RequestID = "oauth-req-2"
	req2.Headers = claudeHeadersWithIP("sk-user-b", "203.0.113.12")
	eng.evaluateBeforeAuth(req2, false)
	out2 := eng.evaluateAfterAuth(req2, false)
	if !out2.Terminate || out2.TerminateScope != "credential" || out2.Event.EffectiveAction != ActionFallback {
		t.Fatalf("expected credential-scoped fallback on saturated OAuth credential, got term=%v scope=%q action=%q", out2.Terminate, out2.TerminateScope, out2.Event.EffectiveAction)
	}

	// Retrying req2 on idle oauth-2 succeeds.
	req2.Metadata = map[string]any{"selected_auth_index": "idx-oauth-2", "selected_auth_id": "claude-2.json"}
	if outRetry := eng.evaluateAfterAuth(req2, false); outRetry.Terminate {
		t.Fatalf("retry on idle oauth-2 should succeed, got: %+v", outRetry.Event)
	}
}

func TestBehaviorMultiIPSerialRoamingVsConcurrentOverlap(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	eng := newGuardEngine(nil)
	defer eng.Shutdown()
	eng.nowFunc = func() time.Time { return now }

	compiled, err := parseAndCompileConfig([]byte(`
global_mode: enforce
behavior_guard:
  enabled: true
  mode: enforce
  multi_ip:
    enabled: true
    window_minutes: 10
    overlap_seconds: 60
    warn_concurrent_subnets: 2
    abuse_concurrent_subnets: 3
`))
	if err != nil {
		t.Fatalf("compile config: %v", err)
	}
	eng.applyCompiledConfig(compiled)

	body := claudeBodyWithDevice(strings.Repeat("c", 64), false, true)
	send := func(id, key, ip string) evalOutcome {
		req := rpcInterceptRequest{
			RequestInterceptRequest: pluginapi.RequestInterceptRequest{
				RequestID:    id,
				SourceFormat: "claude",
				Headers:      claudeHeadersWithIP(key, ip),
				Body:         body,
			},
		}
		out := eng.evaluateBeforeAuth(req, false)
		eng.behavior.ReleaseRequestLeases(id)
		return out
	}

	// 1. Serial roaming (home -> 2m gap -> office -> 2m gap -> 4G): must NOT trigger overlap.
	send("r1", "sk-roamer", "198.51.100.10")
	now = now.Add(2 * time.Minute)
	send("r2", "sk-roamer", "203.0.113.20")
	now = now.Add(2 * time.Minute)
	outRoam := send("r3", "sk-roamer", "192.0.2.30")
	if outRoam.Behavior == nil || outRoam.Behavior.RiskScore != 0 {
		t.Fatalf("serial roaming should stay score 0, got %+v", outRoam.Behavior)
	}

	// 2. Concurrent overlapping sharing (3 distinct /24 subnets interleaved within 20s).
	send("s1", "sk-sharer", "198.51.100.10")
	now = now.Add(5 * time.Second)
	send("s2", "sk-sharer", "203.0.113.20")
	now = now.Add(5 * time.Second)
	outShare := send("s3", "sk-sharer", "192.0.2.30")
	if outShare.Behavior == nil || outShare.Behavior.RiskScore < 60 {
		t.Fatalf("expected multi_ip_abuse score >= 60, got %+v", outShare.Behavior)
	}
	if !strings.Contains(strings.Join(outShare.Behavior.RiskTags, ","), "multi_ip_abuse") {
		t.Fatalf("expected multi_ip_abuse tag, got %v", outShare.Behavior.RiskTags)
	}
}

func TestBehaviorAntiProxyDeviceExplosionAndDegradeOAuth(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	mock := &mockHostCaller{
		auths: map[string]pluginapi.HostAuthFileEntry{
			"idx-oauth": {ID: "claude-sub.json", AuthIndex: "idx-oauth", Provider: "claude", AccountType: "oauth"},
			"idx-key":   {ID: "claude:apikey:abc", AuthIndex: "idx-key", Provider: "claude", AccountType: "api_key"},
		},
	}
	eng := newGuardEngine(newHostClient(mock))
	defer eng.Shutdown()
	eng.nowFunc = func() time.Time { return now }

	compiled, err := parseAndCompileConfig([]byte(`
global_mode: enforce
behavior_guard:
  enabled: true
  mode: enforce
  anti_proxy:
    enabled: true
    max_device_ids_24h: 3
    detect_proxy_headers: true
    datacenter_cidrs: ["47.0.0.0/8"]
  thresholds:
    warn_score: 40
    degrade_score: 65
    block_score: 95
`))
	if err != nil {
		t.Fatalf("compile config: %v", err)
	}
	eng.applyCompiledConfig(compiled)

	// 3 distinct device_ids in 1h (from residential IP, no Via header):
	// device_id_explosion (+55) + device_id_burst_1h (+25) = 80 -> degrade tier (65..94), NOT yet blocked (<95).
	var lastReq rpcInterceptRequest
	for i, ch := range []string{"1", "2", "3"} {
		now = now.Add(10 * time.Second)
		hdr := claudeHeadersWithIP("sk-reseller", "198.51.100.88")
		req := rpcInterceptRequest{
			RequestInterceptRequest: pluginapi.RequestInterceptRequest{
				RequestID:    fmt.Sprintf("dev-%d", i),
				SourceFormat: "claude",
				ToFormat:     "claude",
				Headers:      hdr,
				Body:         claudeBodyWithDevice(strings.Repeat(ch, 64), false, true),
				Metadata:     map[string]any{"selected_auth_index": "idx-oauth", "selected_auth_id": "claude-sub.json"},
			},
		}
		lastReq = req
		out := eng.evaluateBeforeAuth(req, false)
		if i < 2 {
			eng.behavior.ReleaseRequestLeases(req.RequestID)
			continue
		}
		if out.Terminate {
			t.Fatalf("expected degrade (non-terminating in BeforeAuth), got terminated: %+v", out.Behavior)
		}
		if out.Behavior == nil || !out.Behavior.DegradeOAuth {
			t.Fatalf("expected DegradeOAuth on 3rd distinct device_id, got %+v", out.Behavior)
		}
	}

	// In AfterAuth, degraded caller must be evicted from OAuth via fallback, but allowed on API key!
	afterOAuth := eng.evaluateAfterAuth(lastReq, false)
	if !afterOAuth.Terminate || afterOAuth.TerminateScope != "credential" || afterOAuth.Event.MatchedRule != "behavior:degrade_oauth" {
		t.Fatalf("expected degrade_oauth fallback on OAuth credential, got term=%v scope=%q rule=%q", afterOAuth.Terminate, afterOAuth.TerminateScope, afterOAuth.Event.MatchedRule)
	}

	lastReq.Metadata = map[string]any{"selected_auth_index": "idx-key", "selected_auth_id": "claude:apikey:abc"}
	afterAPIKey := eng.evaluateAfterAuth(lastReq, false)
	if afterAPIKey.Terminate {
		t.Fatalf("degraded caller should be allowed on non-OAuth API key fallback, got: %+v", afterAPIKey.Event)
	}
	eng.behavior.ReleaseRequestLeases(lastReq.RequestID)

	// 4th request adds Via proxy header (+25) + datacenter CIDR (+30) -> score 100 >= block_score(95) -> immediate BeforeAuth block!
	now = now.Add(10 * time.Second)
	proxyHdr := claudeHeadersWithIP("sk-reseller", "47.88.1.10")
	proxyHdr.Set("Via", "1.1 upstream-reseller")
	blockOut := eng.evaluateBeforeAuth(rpcInterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "dev-4",
			SourceFormat: "claude",
			Headers:      proxyHdr,
			Body:         claudeBodyWithDevice(strings.Repeat("3", 64), false, true),
		},
	}, false)
	if !blockOut.Terminate || blockOut.StatusCode != http.StatusForbidden {
		t.Fatalf("expected hard 403 block when Via + datacenter IP push score to 100, got term=%v status=%d behavior=%+v", blockOut.Terminate, blockOut.StatusCode, blockOut.Behavior)
	}
}

func TestBehaviorPassiveAntiDistillationViaUsagePlugin(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	eng := newGuardEngine(nil)
	defer eng.Shutdown()
	eng.nowFunc = func() time.Time { return now }

	compiled, err := parseAndCompileConfig([]byte(`
global_mode: enforce
behavior_guard:
  enabled: true
  mode: enforce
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
	if err != nil {
		t.Fatalf("compile config: %v", err)
	}
	eng.applyCompiledConfig(compiled)

	body := claudeBodyWithDevice(strings.Repeat("d", 64), true, false) // single-turn, no tools!

	// First 9 requests (< min_samples=10): score must stay 0 (no false positives on new users).
	for i := 0; i < 10; i++ {
		now = now.Add(2 * time.Second) // robotic 2.0s exact cadence (CV == 0)
		reqID := fmt.Sprintf("distill-%d", i)
		req := rpcInterceptRequest{
			RequestInterceptRequest: pluginapi.RequestInterceptRequest{
				RequestID:    reqID,
				SourceFormat: "claude",
				Headers:      claudeHeadersWithIP("sk-distiller", "198.51.100.55"),
				Body:         body,
			},
		}
		out := eng.evaluateBeforeAuth(req, false)
		eng.behavior.ReleaseRequestLeases(reqID)
		if i < 9 && out.Behavior.RiskScore != 0 {
			t.Fatalf("sample %d (< min_samples) unexpectedly scored %d", i+1, out.Behavior.RiskScore)
		}

		// Deliver real UsagePlugin callback: 0 cache read, short 500 input -> 1200 output (ratio 2.4).
		_, errUsage := eng.HandleRPC(pluginabi.MethodUsageHandle, mustJSON(t, pluginapi.UsageRecord{
			RequestID: reqID,
			APIKey:    "sk-distiller",
			Detail: pluginapi.UsageDetail{
				InputTokens:     500,
				OutputTokens:    1200,
				CacheReadTokens: 0,
			},
		}))
		if errUsage != nil {
			t.Fatalf("usage.handle failed: %v", errUsage)
		}
	}

	// Next request sees full distillation score: low_cache_hit(30)+high_single_turn(25)+low_tool_usage(20)+mechanical_cadence(25)+output_input_inversion(15) => capped 100 (block + auto-ban)!
	now = now.Add(2 * time.Second)
	finalReq := rpcInterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "distill-final",
			SourceFormat: "claude",
			Headers:      claudeHeadersWithIP("sk-distiller", "198.51.100.55"),
			Body:         body,
		},
	}
	finalOut := eng.evaluateBeforeAuth(finalReq, false)
	if !finalOut.Terminate || finalOut.Behavior == nil || finalOut.Behavior.RiskScore < 85 {
		t.Fatalf("expected distillation block (>=85), got term=%v behavior=%+v", finalOut.Terminate, finalOut.Behavior)
	}

	// Verify Risk Leaderboard + manual unban/reset management APIs.
	listRaw, errList := eng.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, rpcManagementReq{
		Method: http.MethodGet,
		Path:   "/v0/management/plugins/client-guard/risk/callers",
	}))
	if errList != nil {
		t.Fatalf("risk/callers failed: %v", errList)
	}
	listResp := decodeResult[rpcManagementResp](t, listRaw)
	var listPayload struct {
		Callers []CallerRiskSnapshot `json:"callers"`
	}
	if errDec := json.Unmarshal(listResp.Body, &listPayload); errDec != nil || len(listPayload.Callers) != 1 {
		t.Fatalf("expected 1 tracked caller, err=%v count=%d", errDec, len(listPayload.Callers))
	}
	if !listPayload.Callers[0].Banned {
		t.Fatalf("expected distiller to be auto-banned: %+v", listPayload.Callers[0])
	}

	// Operator unban + reset via management API.
	resetRaw, errReset := eng.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, rpcManagementReq{
		Method: http.MethodPost,
		Path:   "/v0/management/plugins/client-guard/risk/action",
		Body:   mustJSON(t, riskActionRequest{CallerID: listPayload.Callers[0].CallerID, Action: "reset"}),
	}))
	if errReset != nil {
		t.Fatalf("risk/action reset failed: %v", errReset)
	}
	resetResp := decodeResult[rpcManagementResp](t, resetRaw)
	if resetResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on reset, got %d: %s", resetResp.StatusCode, string(resetResp.Body))
	}
}

func TestAlertDispatcherFeishuCardAndCooldown(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	d := newAlertDispatcher(func() time.Time { return now })
	defer d.Shutdown()

	var mu sync.Mutex
	var sentBodies [][]byte
	doneCh := make(chan struct{}, 4)
	d.sendOverride = func(_ context.Context, _ string, payload []byte) (int, error) {
		mu.Lock()
		sentBodies = append(sentBodies, append([]byte(nil), payload...))
		mu.Unlock()
		doneCh <- struct{}{}
		return http.StatusOK, nil
	}

	cfg := AlertingConfig{
		Enabled:         true,
		WebhookURL:      "https://open.feishu.cn/open-apis/bot/v2/hook/test-token",
		MinLevel:        RiskLevelDegrade,
		CooldownSeconds: 300,
	}
	evt := alertEvent{
		PluginID:      "client-guard",
		CallerID:      "key:abc123",
		CallerDisplay: "sk-a****1234",
		RiskScore:     78,
		RiskLevel:     RiskLevelDegrade,
		Action:        ActionDegrade,
		RiskTags:      []string{"device_id_explosion"},
		Reason:        "3 distinct devices",
	}

	if !d.Enqueue(cfg, evt) {
		t.Fatal("first alert should be enqueued")
	}
	// Duplicate within cooldown window must be suppressed.
	if d.Enqueue(cfg, evt) {
		t.Fatal("second alert within cooldown should be suppressed")
	}

	select {
	case <-doneCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for async alert delivery")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(sentBodies) != 1 || !strings.Contains(string(sentBodies[0]), `"msg_type":"interactive"`) {
		t.Fatalf("expected Feishu interactive card payload, got %d payloads: %s", len(sentBodies), string(sentBodies[0]))
	}
}

func TestBehaviorUsageCorrelatesViaTraceIDForHeaderCaller(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	eng := newGuardEngine(nil)
	defer eng.Shutdown()
	eng.nowFunc = func() time.Time { return now }

	compiled, err := parseAndCompileConfig([]byte(`
global_mode: enforce
behavior_guard:
  enabled: true
  mode: enforce
  caller_id_headers: ["X-Guard-Caller-Id"]
  anti_distill:
    enabled: true
    min_samples: 10
    window_size: 20
`))
	if err != nil {
		t.Fatalf("compile config: %v", err)
	}
	eng.applyCompiledConfig(compiled)

	hdr := claudeHeadersWithIP("sk-shared-newapi-key", "203.0.113.10")
	hdr.Set("X-Guard-Caller-Id", "newapi-user-42")
	out := eng.evaluateBeforeAuth(rpcInterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "interceptor-uuid-1",
			TraceID:      "trace-9f8e7d6c",
			SourceFormat: "claude",
			Headers:      hdr,
			Body:         claudeBodyWithDevice(strings.Repeat("a", 64), true, false),
		},
	}, false)
	if out.Terminate {
		t.Fatalf("unexpected terminate on first request: %+v", out)
	}
	eng.behavior.ReleaseRequestLeases("interceptor-uuid-1")

	// CPA executor publishes UsageRecord with a distinct attempt RequestID but the same TraceID.
	_, errUsage := eng.HandleRPC(pluginabi.MethodUsageHandle, mustJSON(t, pluginapi.UsageRecord{
		RequestID: "executor-attempt-uuid-999",
		TraceID:   "trace-9f8e7d6c",
		APIKey:    "sk-shared-newapi-key",
		Detail: pluginapi.UsageDetail{
			InputTokens:     400,
			OutputTokens:    800,
			CacheReadTokens: 100,
		},
	}))
	if errUsage != nil {
		t.Fatalf("usage.handle failed: %v", errUsage)
	}

	callers := eng.behavior.ListCallerRisks(compiled, "", "", 10)
	if len(callers) != 1 || callers[0].CallerID != "hdr:newapi-user-42" {
		t.Fatalf("expected single header caller hdr:newapi-user-42, got %+v", callers)
	}
	if callers[0].UsageSampleCount != 1 {
		t.Fatalf("expected UsageSampleCount=1 correlated via TraceID, got %d (caller=%+v)", callers[0].UsageSampleCount, callers[0])
	}
	if callers[0].OutputInputRatio < 1.99 || callers[0].OutputInputRatio > 2.01 {
		t.Fatalf("expected OutputInputRatio=2.0, got %v", callers[0].OutputInputRatio)
	}
}
