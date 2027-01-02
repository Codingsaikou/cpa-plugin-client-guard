package controlplane

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/upstream"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/protocol"
)

func TestTransientUpstreamErrorDebounceAndHTMLSanitization(t *testing.T) {
	base := time.Date(2026, 12, 25, 1, 0, 0, 0, time.UTC)
	cur := base
	a := NewAnalyzer(func() time.Time { return cur })

	pol := protocol.DefaultPolicyConfig()
	pol.GlobalMode = config.GlobalModeEnforce
	pol.UpstreamMonitor.Enabled = true
	pol.UpstreamMonitor.AlertOnPoison = true
	pol.UpstreamMonitor.ContentFilterAutoBanEnabled = true
	pol.UpstreamMonitor.ContentFilterAutoBanKeywords = []string{"claude refusal (cyber)"}
	pol.UpstreamMonitor.ContentFilterAutoBanThreshold = 1
	pol.Alerting.Enabled = true
	pol.Alerting.WebhookURL = "https://open.feishu.cn/open-apis/bot/v2/hook/test-hook"
	a.RefreshPolicy(pol)
	enricher := NewAppUserEnricher("")

	// 1. Single Cloudflare 504 HTML error -> recorded with sanitized summary, NO Feishu alert.
	rawCF504 := `<!DOCTYPE html><html><head><title>504 Gateway Time-out</title><style>body{margin:0;}</style></head><body><h1>504 Gateway Time-out</h1><div>Cloudflare Ray ID: <strong>a6f0447412345678</strong></div></body></html>`
	out1 := a.ProcessEvent(protocol.TelemetryEvent{
		Kind: protocol.EventKindCompletion, NodeID: "cpa-a", Timestamp: base,
		RequestID: "cf504-1", CallerID: "user:10", CallerDisplay: "alice",
		StatusCode: 504, TargetProvider: "codex", TargetAuthID: "codex-1.json", TargetAuthType: "oauth",
		ErrorSummary: rawCF504,
	}, pol, enricher)
	if out1.Incident == nil {
		t.Fatal("expected 504 incident to be recorded")
	}
	if strings.Contains(out1.Incident.ErrorSummary, "<style>") || !strings.Contains(out1.Incident.ErrorSummary, "504 Gateway Time-out") || !strings.Contains(out1.Incident.ErrorSummary, "a6f0447412345678") {
		t.Fatalf("expected clean sanitized 504 summary with Ray ID, got %q", out1.Incident.ErrorSummary)
	}
	if out1.AlertEvent != nil {
		t.Fatalf("expected single 504 hiccup NOT to trigger Feishu alert, got %+v", out1.AlertEvent)
	}

	// 2. Burst of 26 HTTP 503 auth_unavailable errors in 27 seconds (single-account CPA cooldown)
	// MUST all be recorded to incidents with clean summary, but emit ZERO Feishu alerts (span < 90s).
	for i := 0; i < 26; i++ {
		ts := base.Add(time.Duration(i+1) * time.Second)
		outBurst := a.ProcessEvent(protocol.TelemetryEvent{
			Kind: protocol.EventKindCompletion, NodeID: "cpa-a", Timestamp: ts,
			RequestID: fmt.Sprintf("unavail-%d", i), CallerID: "user:10", CallerDisplay: "alice",
			StatusCode: 503, TargetProvider: "codex", TargetAuthID: "", TargetAuthType: "",
			ErrorSummary: `auth_unavailable: no auth available (providers=codex, model=gpt-5.4; last upstream error: ` + rawCF504 + `)`,
		}, pol, enricher)
		if outBurst.Incident == nil {
			t.Fatalf("expected burst incident #%d recorded", i)
		}
		if strings.Contains(outBurst.Incident.ErrorSummary, "<style>") {
			t.Fatalf("expected nested HTML stripped in burst incident, got %q", outBurst.Incident.ErrorSummary)
		}
		if outBurst.AlertEvent != nil {
			t.Fatalf("expected 27s cooldown burst #%d NOT to alert Feishu, got %+v", i, outBurst.AlertEvent)
		}
	}

	// 3. Isolated Codex 500 stream closed & 408 timeout -> recorded, ZERO Feishu alerts.
	for _, tc := range []struct {
		code int
		msg  string
	}{
		{500, "upstream stream closed before a terminal event (last event: response.created)"},
		{408, "request timeout waiting for upstream response"},
	} {
		outIso := a.ProcessEvent(protocol.TelemetryEvent{
			Kind: protocol.EventKindCompletion, NodeID: "cpa-c", Timestamp: base.Add(10 * time.Second),
			RequestID: fmt.Sprintf("iso-%d", tc.code), CallerID: "user:11",
			StatusCode: tc.code, TargetProvider: "codex", TargetAuthID: "codex-c.json", TargetAuthType: "oauth",
			ErrorSummary: tc.msg,
		}, pol, enricher)
		if outIso.Incident == nil || outIso.AlertEvent != nil {
			t.Fatalf("expected isolated %d recorded without Feishu alert, inc=%v alert=%v", tc.code, outIso.Incident != nil, outIso.AlertEvent)
		}
	}

	// 4. Sustained real outage on cpa-b/codex-2.json: 5 failures spanning 95s inside 5m window ->
	// first 4 stay silent, 5th at +95s FIRES Feishu alert with failure count and duration.
	offsets := []time.Duration{0, 30 * time.Second, 60 * time.Second, 85 * time.Second, 95 * time.Second}
	for i, off := range offsets {
		outSus := a.ProcessEvent(protocol.TelemetryEvent{
			Kind: protocol.EventKindCompletion, NodeID: "cpa-b", Timestamp: base.Add(off),
			RequestID: fmt.Sprintf("sus-%d", i), CallerID: "user:12",
			StatusCode: 502, TargetProvider: "codex", TargetAuthID: "codex-2.json", TargetAuthType: "oauth",
			ErrorSummary: "502 Bad Gateway",
		}, pol, enricher)
		if i < 4 && outSus.AlertEvent != nil {
			t.Fatalf("expected failure #%d at %v NOT to alert yet, got %+v", i+1, off, outSus.AlertEvent)
		}
		if i == 4 {
			if outSus.AlertEvent == nil || outSus.AlertEvent.Action != "upstream_error" {
				t.Fatalf("expected 5th sustained failure at 95s to fire upstream_error alert, got %+v", outSus.AlertEvent)
			}
			if !strings.Contains(outSus.AlertEvent.Reason, "持续异常") || !strings.Contains(outSus.AlertEvent.Reason, "5 次") {
				t.Fatalf("expected sustained outage summary in alert reason, got %q", outSus.AlertEvent.Reason)
			}
		}
	}

	// 5. Critical incidents MUST still fire immediately on 1st hit (0 delay):
	// proxy error, OAuth poison (401), rate_limit (429), and content_filter (cyber).
	criticalCases := []struct {
		name       string
		statusCode int
		authType   string
		errMsg     string
		wantAction string
		wantCat    string
	}{
		{
			name:       "socks5 proxy failure",
			statusCode: 500, authType: "oauth",
			errMsg:     `Post "https://api.anthropic.com/v1/messages": socks connect tcp 1.2.3.4:9004: username/password authentication failed`,
			wantAction: "upstream_proxy_error", wantCat: upstream.CategoryServer5xx,
		},
		{
			name:       "oauth poison 401",
			statusCode: 401, authType: "oauth",
			errMsg:     `{"error":{"type":"authentication_error","message":"invalid token"}}`,
			wantAction: "upstream_poison", wantCat: upstream.CategoryPoison,
		},
		{
			name:       "rate limit 429",
			statusCode: 429, authType: "oauth",
			errMsg:     `{"error":{"type":"rate_limit_error","message":"rate limited"}}`,
			wantAction: "upstream_error", wantCat: upstream.CategoryRateLimit,
		},
		{
			name:       "content filter cyber",
			statusCode: 400, authType: "oauth",
			errMsg:     `claude refusal (cyber): Cyber safeguards flagged this message.`,
			wantAction: "upstream_content_filter_banned", wantCat: upstream.CategoryContentFilter,
		},
	}

	for i, tc := range criticalCases {
		outCrit := a.ProcessEvent(protocol.TelemetryEvent{
			Kind: protocol.EventKindCompletion, NodeID: "cpa-h", Timestamp: base.Add(time.Duration(i) * time.Second),
			RequestID: fmt.Sprintf("crit-%d", i), CallerID: fmt.Sprintf("user:%d", 50+i),
			StatusCode: tc.statusCode, TargetProvider: "claude", TargetAuthID: fmt.Sprintf("claude-%d.json", i),
			TargetAuthType: tc.authType, ErrorSummary: tc.errMsg,
			TriggerQuery: "sample prompt",
		}, pol, enricher)
		if outCrit.Incident == nil || outCrit.Incident.Category != tc.wantCat {
			t.Fatalf("%s: expected category %q, got %+v", tc.name, tc.wantCat, outCrit.Incident)
		}
		if outCrit.AlertEvent == nil || outCrit.AlertEvent.Action != tc.wantAction {
			t.Fatalf("%s: expected immediate 1st-hit alert %q, got %+v", tc.name, tc.wantAction, outCrit.AlertEvent)
		}
		if tc.wantCat == upstream.CategoryContentFilter && outCrit.AlertEvent.TriggerQuery != "sample prompt" {
			t.Fatalf("%s: expected TriggerQuery on content_filter alert, got %q", tc.name, outCrit.AlertEvent.TriggerQuery)
		}
		if tc.wantCat != upstream.CategoryContentFilter && outCrit.AlertEvent.TriggerQuery != "" {
			t.Fatalf("%s: TriggerQuery must be empty on non-content-filter alert, got %q", tc.name, outCrit.AlertEvent.TriggerQuery)
		}
	}

	// 6. Verify Service.ListIncidents also sanitizes legacy raw-HTML rows stored directly in DB.
	svc := newTestService(t, "")
	var mu sync.Mutex
	var gotAlert int
	svc.alerts.SendOverride = func(_ context.Context, _ string, _ []byte) (int, error) {
		mu.Lock()
		gotAlert++
		mu.Unlock()
		return http.StatusOK, nil
	}
	if err := svc.store.SaveIncident(context.Background(), upstream.Incident{
		NodeID: "cpa-legacy", Timestamp: base, Category: upstream.CategoryServer5xx,
		StatusCode: 504, TargetProvider: "codex", ErrorSummary: rawCF504,
	}); err != nil {
		t.Fatalf("SaveIncident failed: %v", err)
	}
	legacyList, err := svc.ListIncidents(context.Background(), "", 10)
	if err != nil || len(legacyList) != 1 {
		t.Fatalf("ListIncidents failed: len=%d err=%v", len(legacyList), err)
	}
	if strings.Contains(legacyList[0].ErrorSummary, "<style>") || !strings.Contains(legacyList[0].ErrorSummary, "504 Gateway Time-out") {
		t.Fatalf("expected legacy DB HTML incident sanitized on read, got %q", legacyList[0].ErrorSummary)
	}
}

func TestV393ProviderInferenceNoiseReductionAndProxyDebounce(t *testing.T) {
	base := time.Date(2027, 1, 2, 8, 0, 0, 0, time.UTC)
	cur := base
	a := NewAnalyzer(func() time.Time { return cur })

	pol := protocol.DefaultPolicyConfig()
	pol.GlobalMode = config.GlobalModeEnforce
	pol.UpstreamMonitor.Enabled = true
	pol.UpstreamMonitor.AlertOnPoison = true
	pol.Alerting.Enabled = true
	pol.Alerting.WebhookURL = "https://open.feishu.cn/open-apis/bot/v2/hook/test-hook"
	a.RefreshPolicy(pol)
	enricher := NewAppUserEnricher("")

	// 1. 503 auth_unavailable wrapping model_not_found with empty provider -> infers "codex", classifies client_400, zero Feishu alerts.
	outModel := a.ProcessEvent(protocol.TelemetryEvent{
		Kind: protocol.EventKindCompletion, NodeID: "cpa-a", Timestamp: cur,
		RequestID: "mnf-1", CallerID: "user:1", StatusCode: 503,
		TargetProvider: "", RequestedModel: "gpt-6.3-astra",
		ErrorSummary: `auth_unavailable: no auth available (providers=codex, model=gpt-6.3-astra; last upstream error: model_not_found: The 'gpt-6.3-astra' model is not supported when using Codex with a ChatGPT account.)`,
	}, pol, enricher)
	if outModel.Incident == nil {
		t.Fatal("expected model_not_found incident recorded")
	}
	if outModel.Incident.TargetProvider != "codex" {
		t.Fatalf("expected inferred provider codex, got %q", outModel.Incident.TargetProvider)
	}
	if outModel.Incident.Category != upstream.CategoryClient400 {
		t.Fatalf("expected category client_400, got %q", outModel.Incident.Category)
	}
	if outModel.AlertEvent != nil {
		t.Fatalf("expected model_not_found NOT to alert Feishu, got %+v", outModel.AlertEvent)
	}

	// 2. Local model_cooldown echo burst -> folds duplicates within 60s, never alerts Feishu.
	recordedCooldown := 0
	for i := 0; i < 10; i++ {
		outCD := a.ProcessEvent(protocol.TelemetryEvent{
			Kind: protocol.EventKindCompletion, NodeID: "cpa-b", Timestamp: cur.Add(time.Duration(i) * time.Second),
			RequestID: fmt.Sprintf("cd-%d", i), CallerID: "user:2", StatusCode: 503,
			TargetProvider: "", RequestedModel: "claude-opus-5-6",
			ErrorSummary: `{"error":{"code":"model_cooldown","last_upstream_error":"rate_limit_error: This request would exceed your account's rate limit"}}`,
		}, pol, enricher)
		if outCD.AlertEvent != nil {
			t.Fatalf("model_cooldown echo #%d must never alert Feishu, got %+v", i, outCD.AlertEvent)
		}
		if outCD.Incident != nil {
			recordedCooldown++
			if outCD.Incident.TargetProvider != "claude" {
				t.Fatalf("expected model prefix fallback provider claude, got %q", outCD.Incident.TargetProvider)
			}
			if outCD.Incident.Category != upstream.CategoryRateLimit {
				t.Fatalf("expected cooldown echo category rate_limit, got %q", outCD.Incident.Category)
			}
		}
	}
	if recordedCooldown != 1 {
		t.Fatalf("expected 10 cooldown echoes in 10s to fold to 1 recorded row, got %d", recordedCooldown)
	}
	// After 65s, a fresh cooldown echo records 1 more folded summary row.
	outCDAfter := a.ProcessEvent(protocol.TelemetryEvent{
		Kind: protocol.EventKindCompletion, NodeID: "cpa-b", Timestamp: cur.Add(65 * time.Second),
		RequestID: "cd-after", CallerID: "user:2", StatusCode: 503,
		TargetProvider: "", RequestedModel: "claude-opus-5-6",
		ErrorSummary: `{"error":{"code":"model_cooldown"}}`,
	}, pol, enricher)
	if outCDAfter.Incident == nil || outCDAfter.AlertEvent != nil {
		t.Fatalf("expected 1 folded cooldown row after 65s without alert, inc=%v alert=%v", outCDAfter.Incident != nil, outCDAfter.AlertEvent)
	}

	// 3. Transient proxy/network hiccups debounce to >=3 hits within 2 minutes on the same node.
	proxyErrs := []string{
		`Post "https://api.anthropic.com/v1/messages?beta=true": claude tls: dial upstream: socks connect tcp 43.247.29.1:1080: i/o timeout`,
		`Post "https://api.anthropic.com/v1/messages?beta=true": EOF`,
		`Post "https://api.anthropic.com/v1/messages?beta=true": read tcp 45.32.124.57:1234->103.227.167.3:9489: connection reset by peer`,
	}
	for i, msg := range proxyErrs {
		outP := a.ProcessEvent(protocol.TelemetryEvent{
			Kind: protocol.EventKindCompletion, NodeID: "cpa-f", Timestamp: cur.Add(time.Duration(i*20) * time.Second),
			RequestID: fmt.Sprintf("px-%d", i), CallerID: "user:3", StatusCode: 500,
			TargetProvider: "claude", TargetAuthID: "claude-f.json", TargetAuthType: "oauth",
			ErrorSummary: msg,
		}, pol, enricher)
		if outP.Incident == nil {
			t.Fatalf("proxy hit #%d should still be recorded to incidents", i+1)
		}
		if i < 2 && outP.AlertEvent != nil {
			t.Fatalf("transient proxy hit #%d must be debounced, got %+v", i+1, outP.AlertEvent)
		}
		if i == 2 {
			if outP.AlertEvent == nil || outP.AlertEvent.Action != "upstream_proxy_error" {
				t.Fatalf("3rd transient proxy hit within 2m should fire upstream_proxy_error, got %+v", outP.AlertEvent)
			}
			if !strings.Contains(outP.AlertEvent.Reason, "3 次") {
				t.Fatalf("expected failure count in debounced proxy alert, got %q", outP.AlertEvent.Reason)
			}
		}
	}
}

func TestV393DeadAuthProviderInferenceUnboundDriftAndDailyUsageAPI(t *testing.T) {
	mock := newMockNewAPIServer(t, []mockNewAPIChannel{
		{ID: 18, Name: "Anthropic-f", Type: 14, Status: 1, Group: "channel-f", BaseURL: "http://100.76.242.1:8323"},
		{ID: 24, Name: "OpenAI-b", Type: 1, Status: 1, Group: "channel-b", BaseURL: "http://100.111.106.46:8319"},
		{ID: 10, Name: "Anthropic-z", Type: 14, Status: 1, Group: "channel-z", BaseURL: "http://100.111.106.46:8399"},
		{ID: 25, Name: "Anthropic-disabled", Type: 14, Status: 2, Group: "channel-f", BaseURL: "http://100.76.242.1:8323"},
	})

	cur := time.Date(2027, 1, 2, 16, 0, 0, 0, protocol.CSTLocation).UTC()
	nowFn := func() time.Time { return cur }

	svc, err := NewService(ServerConfig{
		ListenAddr:       ":0",
		SQLitePath:       t.TempDir() + "/v393.db",
		AgentToken:       "ag",
		AdminToken:       "ad",
		NewAPIBaseURL:    mock.ts.URL,
		NewAPIAdminToken: "nap_test_secret",
		NewAPIAdminUser:  "1",
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Close()
	svc.nowFunc = nowFn
	svc.analyzer.nowFunc = nowFn

	pol := protocol.DefaultPolicyConfig()
	pol.GlobalMode = config.GlobalModeEnforce
	pol.NewAPIChannelSync = protocol.NewAPIChannelSyncConfig{
		Enabled: true,
		Bindings: []protocol.NewAPIChannelBinding{
			{ChannelID: 18, ChannelName: "Anthropic-f", NodeID: "cpa-f", Provider: "claude", Enabled: true},
		},
	}
	if _, errUp := svc.UpdatePolicy(context.Background(), pol, "test"); errUp != nil {
		t.Fatalf("UpdatePolicy: %v", errUp)
	}

	// Register nodes so drift detector knows cpa-f, cpa-b (native), and cpa-z (compat-only).
	svc.RecordHeartbeat(protocol.NodeHeartbeat{
		NodeID: "cpa-f", AgentVersion: "3.9.1", UptimeSeconds: 120, AuthInventoryReported: true,
		ProviderAuths: map[string]protocol.ProviderAuthSummary{"claude": {Total: 1, Enabled: 1}}, Timestamp: cur,
	})
	svc.RecordHeartbeat(protocol.NodeHeartbeat{
		NodeID: "cpa-b", AgentVersion: "3.9.1", UptimeSeconds: 120, AuthInventoryReported: true,
		ProviderAuths: map[string]protocol.ProviderAuthSummary{"codex": {Total: 1, Enabled: 1}}, Timestamp: cur,
	})
	svc.RecordHeartbeat(protocol.NodeHeartbeat{
		NodeID: "cpa-z", AgentVersion: "3.9.1", UptimeSeconds: 120, AuthInventoryReported: true,
		ProviderAuths: map[string]protocol.ProviderAuthSummary{"openai-compatibility": {Total: 1, Enabled: 1}}, Timestamp: cur,
	})

	// 1. Unbound drift detector must catch #24 OpenAI-b -> cpa-b, ignore #18 (bound), #25 (disabled), and #10 (compat-only cpa-z).
	svc.RefreshUnboundChannels(context.Background())
	ov := svc.Overview()
	if len(ov.UnboundChannels) != 1 || ov.UnboundChannels[0].ChannelID != 24 || ov.UnboundChannels[0].SuggestNode != "cpa-b" {
		t.Fatalf("expected only #24 OpenAI-b -> cpa-b unbound, got %+v", ov.UnboundChannels)
	}
	// Adding #24 to policy bindings immediately clears it from Overview().UnboundChannels.
	pol.NewAPIChannelSync.Bindings = append(pol.NewAPIChannelSync.Bindings, protocol.NewAPIChannelBinding{
		ChannelID: 24, ChannelName: "OpenAI-b", NodeID: "cpa-b", Provider: "codex", Enabled: true,
	})
	if _, errUp := svc.UpdatePolicy(context.Background(), pol, "test"); errUp != nil {
		t.Fatalf("UpdatePolicy bind #24: %v", errUp)
	}
	if len(svc.Overview().UnboundChannels) != 0 {
		t.Fatalf("expected unbound channels cleared immediately after binding, got %+v", svc.Overview().UnboundChannels)
	}

	// 2. Client HTTP 400 "thinking blocks cannot be modified" poison must NOT permanently disable healthy channel #18.
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{{
		Kind: protocol.EventKindCompletion, NodeID: "cpa-f", Timestamp: cur,
		CallerID: "user:10", TargetProvider: "claude", TargetAuthID: "claude-f.json", TargetAuthType: "oauth",
		StatusCode: 400, ErrorSummary: "thinking blocks cannot be modified in the latest assistant message",
	}})
	if got := mock.statusOf(18); got != NewAPIChannelStatusEnabled {
		t.Fatalf("client thinking signature HTTP 400 must not disable channel #18, got status=%d", got)
	}

	// 3. 503 auth_unavailable with EMPTY TargetProvider + providers=claude + invalid_grant MUST infer "claude" and disable #18!
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{{
		Kind: protocol.EventKindCompletion, NodeID: "cpa-f", Timestamp: cur.Add(5 * time.Second),
		CallerID: "user:10", TargetProvider: "", RequestedModel: "claude-opus-5-6",
		StatusCode:   503,
		ErrorSummary: `auth_unavailable: no auth available (providers=claude, model=claude-opus-5-6; last upstream error: unauthorized: "error": "invalid_grant")`,
	}})
	if got := mock.statusOf(18); got != NewAPIChannelStatusManuallyDisabled {
		t.Fatalf("expected 503 auth_unavailable invalid_grant to infer claude and disable #18, got status=%d", got)
	}

	// 4. ListAuthDailyUsage flushes live usage and returns CST rows sorted newest-first.
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{{
		Kind: protocol.EventKindUsage, NodeID: "cpa-b", Timestamp: cur,
		CallerID: "user:17", TargetProvider: "claude", TargetAuthID: "claude-b.json", TargetAuthType: "oauth",
		UpstreamModel: "claude-opus-4-6", InputTokens: 1000, OutputTokens: 100000, CacheRead: 1000000,
	}})
	rows, errDaily := svc.ListAuthDailyUsage(context.Background(), 7)
	if errDaily != nil {
		t.Fatalf("ListAuthDailyUsage: %v", errDaily)
	}
	if len(rows) != 1 || rows[0].NodeID != "cpa-b" || rows[0].CostUSD <= 0 || rows[0].DayCST != "2027-01-02" {
		t.Fatalf("unexpected daily usage rows: %+v", rows)
	}
}
