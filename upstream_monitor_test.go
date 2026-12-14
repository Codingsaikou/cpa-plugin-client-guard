package main

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func TestUpstreamPoisonAttributionAlertAutoIsolateAndMetrics(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	mockHost := &mockHostCaller{
		auths: map[string]pluginapi.HostAuthFileEntry{
			"idx-oauth-1": {
				ID:          "claude-pro-01.json",
				AuthIndex:   "idx-oauth-1",
				Name:        "claude-pro-01.json",
				Provider:    "claude",
				AccountType: "oauth",
			},
		},
	}

	eng := newGuardEngine(newHostClient(mockHost))
	eng.nowFunc = func() time.Time { return now }
	defer eng.Shutdown()

	var alertMu sync.Mutex
	var alertPayloads []string
	alertDone := make(chan struct{}, 8)
	eng.alerts.sendOverride = func(_ context.Context, _ string, payload []byte) (int, error) {
		alertMu.Lock()
		alertPayloads = append(alertPayloads, string(payload))
		alertMu.Unlock()
		alertDone <- struct{}{}
		return 200, nil
	}

	cfgYAML := []byte(`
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
`)
	if _, err := eng.HandleRPC(pluginabi.MethodPluginRegister, mustJSON(t, lifecycleRequest{ConfigYAML: cfgYAML})); err != nil {
		t.Fatalf("register failed: %v", err)
	}

	runRequest := func(reqID, traceID string, statusCode int, errMsg string) {
		t.Helper()
		hdrs := http.Header{
			"Authorization":     {"Bearer sk-poison-caller-123456"},
			"User-Agent":        {"claude-cli/2.1.300 (external, cli)"},
			"X-App":             {"cli"},
			"Anthropic-Version": {"2023-06-01"},
			"Anthropic-Beta":    {"claude-code-20250219"},
			"X-Guard-Real-IP":   {"203.0.113.88"},
			"X-Guard-Caller-Id": {"usr-bad-actor"},
		}
		beforeOut := eng.evaluateBeforeAuth(rpcInterceptRequest{
			RequestInterceptRequest: pluginapi.RequestInterceptRequest{
				RequestID:      reqID,
				TraceID:        traceID,
				SourceFormat:   "claude",
				Model:          "claude-sonnet-4-6",
				RequestedModel: "claude-sonnet-4-6",
				Headers:        hdrs,
				Body:           []byte(`{"model":"claude-sonnet-4-6","metadata":{"user_id":"user_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef_account_11111111-1111-1111-1111-111111111111_session_22222222-2222-2222-2222-222222222222"},"system":"You are Claude Code.","messages":[{"role":"user","content":"hi"}]}`),
				Metadata:       map[string]any{"request_path": "/v1/messages"},
			},
		}, false)
		if beforeOut.Terminate {
			t.Fatalf("req %s unexpectedly terminated in before_auth: %+v", reqID, beforeOut)
		}

		afterOut := eng.evaluateAfterAuth(rpcInterceptRequest{
			RequestInterceptRequest: pluginapi.RequestInterceptRequest{
				RequestID:      reqID,
				TraceID:        traceID,
				SourceFormat:   "claude",
				ToFormat:       "claude",
				Model:          "claude-sonnet-4-6",
				RequestedModel: "claude-sonnet-4-6",
				Headers:        hdrs,
				Metadata: map[string]any{
					"request_path":        "/v1/messages",
					"selected_auth_id":    "claude-pro-01.json",
					"selected_auth_index": "idx-oauth-1",
				},
			},
		}, false)
		if afterOut.Terminate {
			t.Fatalf("req %s unexpectedly terminated in after_auth: %+v", reqID, afterOut)
		}

		if _, errComp := eng.HandleRPC(pluginabi.MethodRequestComplete, mustJSON(t, rpcCompletionRequest{
			RequestCompletion: pluginapi.RequestCompletion{
				RequestID:      reqID,
				TraceID:        traceID,
				SourceFormat:   "claude",
				Model:          "claude-sonnet-4-6",
				RequestedModel: "claude-sonnet-4-6",
				Outcome:        "error",
				StatusCode:     statusCode,
				Error:          errMsg,
			},
		})); errComp != nil {
			t.Fatalf("req %s complete failed: %v", reqID, errComp)
		}
	}

	// 1st upstream poison failure: thinking signature invalid -> recorded & fires Feishu alert, not yet auto-isolated (threshold=2).
	runRequest("req-1", "trace-1", 400, "invalid_request_error: thinking blocks cannot be modified")

	// Wait for first alert delivery.
	select {
	case <-alertDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for poison alert #1")
	}

	// 2nd upstream poison failure within window -> crosses threshold (2) -> triggers auto-isolation ban!
	now = now.Add(20 * time.Second)
	runRequest("req-2", "trace-2", 401, "authentication_error: OAuth token revoked")

	select {
	case <-alertDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for auto-isolation alert #2")
	}

	// Verify caller is now banned!
	risks := eng.behavior.ListCallerRisks(eng.currentConfig(), "banned", "", 10)
	if len(risks) != 1 || risks[0].CallerID != "hdr:usr-bad-actor" || !risks[0].Banned {
		t.Fatalf("expected hdr:usr-bad-actor to be auto-isolated, got %+v", risks)
	}

	// Verify Feishu card contains victim OAuth auth ID and culprit caller ID.
	alertMu.Lock()
	if len(alertPayloads) < 2 {
		t.Fatalf("expected 2 Feishu alerts, got %d", len(alertPayloads))
	}
	firstCard := alertPayloads[0]
	secondCard := alertPayloads[1]
	alertMu.Unlock()
	if !strings.Contains(firstCard, "claude-pro-01.json") || !strings.Contains(firstCard, "hdr:usr-bad-actor") || !strings.Contains(firstCard, "上游 OAuth 异常/投毒溯源告警") {
		t.Fatalf("unexpected first Feishu card: %s", firstCard)
	}
	if !strings.Contains(secondCard, "已触发自动临时隔离并全集群广播") {
		t.Fatalf("expected second Feishu card to report auto-isolation: %s", secondCard)
	}

	// Verify /upstream/incidents API returns both incidents attributed accurately.
	incRaw, errInc := eng.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, rpcManagementReq{
		Method: http.MethodGet,
		Path:   "/v0/management/plugins/client-guard/upstream/incidents",
		Query:  url.Values{"category": {"poison"}},
	}))
	if errInc != nil {
		t.Fatalf("upstream/incidents rpc failed: %v", errInc)
	}
	incResp := decodeResult[rpcManagementResp](t, incRaw)
	var incBody struct {
		Incidents    []UpstreamIncident `json:"incidents"`
		Count        int                `json:"count"`
		TotalErrors  int64              `json:"total_errors"`
		TotalPoisons int64              `json:"total_poisons"`
	}
	if err := json.Unmarshal(incResp.Body, &incBody); err != nil {
		t.Fatalf("decode incidents body: %v", err)
	}
	if incBody.Count != 2 || incBody.TotalPoisons != 2 || !incBody.Incidents[0].AutoIsolated || incBody.Incidents[0].TargetAuthID != "claude-pro-01.json" {
		t.Fatalf("unexpected incidents response: %+v", incBody)
	}

	// Verify total request counter was NOT double-counted by OnComplete audit events (2 requests -> Total == 2).
	if st := eng.getStatus(); st.Counters.Total != 2 || st.UpstreamPoisons != 2 {
		t.Fatalf("expected Total=2 and UpstreamPoisons=2, got total=%d poisons=%d", st.Counters.Total, st.UpstreamPoisons)
	}

	// Verify /metrics returns valid Prometheus exposition format containing expected metrics.
	metRaw, errMet := eng.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, rpcManagementReq{
		Method: http.MethodGet,
		Path:   "/v0/management/plugins/client-guard/metrics",
	}))
	if errMet != nil {
		t.Fatalf("metrics rpc failed: %v", errMet)
	}
	metResp := decodeResult[rpcManagementResp](t, metRaw)
	if metResp.StatusCode != http.StatusOK || !strings.Contains(metResp.Headers.Get("Content-Type"), "text/plain") {
		t.Fatalf("unexpected metrics response headers: status=%d hdr=%v", metResp.StatusCode, metResp.Headers)
	}
	bodyStr := string(metResp.Body)
	for _, want := range []string{
		`client_guard_info{version="2.4.0",node_id="cpa-z",global_mode="enforce",behavior_mode="enforce"} 1`,
		`client_guard_requests_total{node_id="cpa-z",action="allowed"} 2`,
		`client_guard_upstream_errors_total{node_id="cpa-z",provider="claude",category="poison"} 2`,
		`client_guard_upstream_poison_total{node_id="cpa-z"} 2`,
		`client_guard_banned_callers{node_id="cpa-z"} 1`,
	} {
		if !strings.Contains(bodyStr, want) {
			t.Errorf("metrics output missing %q\nfull output:\n%s", want, bodyStr)
		}
	}
}

func TestLocalRejectionNotCountedAsUpstreamPoison(t *testing.T) {
	eng := newGuardEngine(nil)
	defer eng.Shutdown()

	cfgYAML := []byte(`
global_mode: enforce
storage:
  driver: memory
`)
	if _, err := eng.HandleRPC(pluginabi.MethodPluginRegister, mustJSON(t, lifecycleRequest{ConfigYAML: cfgYAML})); err != nil {
		t.Fatalf("register failed: %v", err)
	}

	hdrs := http.Header{
		"Authorization": {"Bearer sk-local-reject-test"},
		"User-Agent":    {"codex-tui/0.154.0"},
		"Originator":    {"codex-tui"},
	}
	eng.evaluateBeforeAuth(rpcInterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "req-local-403",
			SourceFormat: "openai-response",
			Headers:      hdrs,
			Body:         []byte(`{"instructions":"You are Codex.","input":[{"role":"user","content":"hi"}]}`),
		},
	}, false)
	// Codex calling Claude upstream -> rejected locally in AfterAuth with 403.
	afterOut := eng.evaluateAfterAuth(rpcInterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "req-local-403",
			SourceFormat: "openai-response",
			ToFormat:     "claude",
			Headers:      hdrs,
			Metadata:     map[string]any{"selected_auth_id": "claude.json"},
		},
	}, false)
	if !afterOut.Terminate || afterOut.StatusCode != 403 {
		t.Fatalf("expected local 403 rejection, got %+v", afterOut)
	}

	// Host calls OnComplete with 403 -> must NOT be recorded as an upstream poison incident!
	if _, errComp := eng.HandleRPC(pluginabi.MethodRequestComplete, mustJSON(t, rpcCompletionRequest{
		RequestCompletion: pluginapi.RequestCompletion{
			RequestID:  "req-local-403",
			Outcome:    "error",
			StatusCode: 403,
			Error:      "Access denied by client consistency policy",
		},
	})); errComp != nil {
		t.Fatalf("complete failed: %v", errComp)
	}
	if snap := eng.upstream.Snapshot(); snap.TotalErrors != 0 || snap.TotalPoisons != 0 {
		t.Fatalf("local rejection leaked into upstream monitor: %+v", snap)
	}
}
