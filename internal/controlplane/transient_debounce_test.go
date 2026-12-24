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
