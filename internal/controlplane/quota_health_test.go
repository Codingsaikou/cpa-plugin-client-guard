package controlplane

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/protocol"
)

func TestControlPlaneQuotaHealthBurnRateAndFeishuAlerts(t *testing.T) {
	svc := newTestService(t, "")

	curNow := time.Date(2026, 12, 24, 14, 0, 0, 0, time.UTC)
	svc.nowFunc = func() time.Time { return curNow }
	svc.analyzer.nowFunc = func() time.Time { return curNow }

	fpA := TokenFingerprint("sk-heavy-user-alpha")
	fpB := TokenFingerprint("sk-light-user-beta")
	svc.enricher.SeedForTest([]UserMeta{
		{TokenFP: fpA, TokenID: 1, TokenName: "alpha-key", UserID: 10, Username: "alice_heavy"},
		{TokenFP: fpB, TokenID: 2, TokenName: "beta-key", UserID: 11, Username: "bob_light"},
	})

	alertCh := make(chan string, 8)
	var alertMu sync.Mutex
	var alertPayloads []string
	svc.alerts.SendOverride = func(_ context.Context, _ string, payload []byte) (int, error) {
		s := string(payload)
		alertMu.Lock()
		alertPayloads = append(alertPayloads, s)
		alertMu.Unlock()
		select {
		case alertCh <- s:
		default:
		}
		return http.StatusOK, nil
	}

	pol, _, _, _ := svc.GetPolicy()
	pol.GlobalMode = config.GlobalModeEnforce
	pol.Alerting.Enabled = true
	pol.Alerting.WebhookURL = "https://open.feishu.cn/open-apis/bot/v2/hook/quota-test"
	pol.OAuthQuotaGuard = protocol.OAuthQuotaGuardConfig{
		Enabled:              true,
		Warn5hPercent:        70,
		Warn7dPercent:        80,
		Warn1hBurnPercent:    35,
		Protect5hPercent:     85,
		Protect7dPercent:     90,
		BlockSingleOnProtect: false,
	}
	if _, err := svc.UpdatePolicy(context.Background(), pol, "tester"); err != nil {
		t.Fatalf("UpdatePolicy failed: %v", err)
	}
	if !svc.RuntimeSnapshot().OAuthQuotaGuard.Enabled || svc.RuntimeSnapshot().OAuthQuotaGuard.Protect5hPercent != 85 {
		t.Fatalf("expected OAuthQuotaGuard synced in RuntimeSnapshot, got %+v", svc.RuntimeSnapshot().OAuthQuotaGuard)
	}

	reset5h := curNow.Add(3 * time.Hour)
	reset7d := curNow.Add(72 * time.Hour)
	authID := "claude-11111111-pool01@gmail.com.json"

	// Record requests from two users (alice: 3, bob: 1) + initial baseline quota (30%).
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{Kind: protocol.EventKindRequest, NodeID: "cpa-h", Timestamp: curNow, RequestID: "r1", CallerID: "hdr:" + fpA, TargetProvider: "claude", TargetAuthID: authID, TargetAuthType: "oauth", EffectiveAction: config.ActionAllow},
		{Kind: protocol.EventKindRequest, NodeID: "cpa-h", Timestamp: curNow.Add(10 * time.Second), RequestID: "r2", CallerID: "hdr:" + fpA, TargetProvider: "claude", TargetAuthID: authID, TargetAuthType: "oauth", EffectiveAction: config.ActionAllow},
		{Kind: protocol.EventKindRequest, NodeID: "cpa-h", Timestamp: curNow.Add(20 * time.Second), RequestID: "r3", CallerID: "hdr:" + fpA, TargetProvider: "claude", TargetAuthID: authID, TargetAuthType: "oauth", EffectiveAction: config.ActionAllow},
		{Kind: protocol.EventKindRequest, NodeID: "cpa-h", Timestamp: curNow.Add(30 * time.Second), RequestID: "r4", CallerID: "hdr:" + fpB, TargetProvider: "claude", TargetAuthID: authID, TargetAuthType: "oauth", EffectiveAction: config.ActionAllow},
		{
			Kind: protocol.EventKindUsage, NodeID: "cpa-h", Timestamp: curNow.Add(35 * time.Second),
			RequestID: "r4", TargetProvider: "claude", TargetAuthID: authID, TargetAuthType: "oauth",
			InputTokens: 1000, OutputTokens: 200,
			Quota: &protocol.QuotaObservation{
				Source: "claude", Has5h: true, Used5hPct: 30.0, Reset5hAt: &reset5h, Status5h: "allowed",
				Has7d: true, Used7dPct: 40.0, Reset7dAt: &reset7d, Status7d: "allowed",
			},
		},
	})

	views := svc.ListAuthHealth()
	if len(views) != 1 {
		t.Fatalf("expected 1 auth health view, got %d", len(views))
	}
	if views[0].Reqs24h != 4 {
		t.Fatalf("expected Reqs24h=4 (usage event must not double count), got %d", views[0].Reqs24h)
	}
	if views[0].QuotaLevel != protocol.QuotaLevelNormal || views[0].Quota5hPct == nil || *views[0].Quota5hPct != 30.0 {
		t.Fatalf("unexpected initial quota view: %+v", views[0])
	}

	// 25 minutes later: 5h jumps to 72% (+42%/h burn) -> triggers warn alert with top callers.
	curNow = curNow.Add(25 * time.Minute)
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind: protocol.EventKindUsage, NodeID: "cpa-h", Timestamp: curNow,
			RequestID: "r5", TargetProvider: "claude", TargetAuthID: authID, TargetAuthType: "oauth",
			Quota: &protocol.QuotaObservation{
				Source: "claude", Has5h: true, Used5hPct: 72.0, Reset5hAt: &reset5h, Status5h: "allowed_warning",
				Has7d: true, Used7dPct: 45.0, Reset7dAt: &reset7d, Status7d: "allowed",
			},
		},
	})

	select {
	case card := <-alertCh:
		if !strings.Contains(card, "官方水位预警") || !strings.Contains(card, "alice_heavy (3次)") || !strings.Contains(card, "+42.0%/h") {
			t.Fatalf("unexpected warn Feishu card: %s", card)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for quota warn alert")
	}

	views = svc.ListAuthHealth()
	if views[0].QuotaLevel != protocol.QuotaLevelWarn || views[0].HealthStatus != AuthHealthCrowded {
		t.Fatalf("expected warn/crowded state, got level=%s status=%s", views[0].QuotaLevel, views[0].HealthStatus)
	}
	if views[0].Quota1hBurnPct == nil || *views[0].Quota1hBurnPct != 42.0 {
		t.Fatalf("expected 1h burn=42.0, got %v", views[0].Quota1hBurnPct)
	}
	if len(views[0].TopCallers1h) != 2 || views[0].TopCallers1h[0].Display != "alice_heavy" || views[0].TopCallers1h[0].Reqs1h != 3 {
		t.Fatalf("unexpected top callers 1h: %+v", views[0].TopCallers1h)
	}

	// 5 minutes later: 5h hits 88% -> escalates immediately to protect alert despite warn cooldown.
	curNow = curNow.Add(5 * time.Minute)
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind: protocol.EventKindUsage, NodeID: "cpa-h", Timestamp: curNow,
			RequestID: "r6", TargetProvider: "claude", TargetAuthID: authID, TargetAuthType: "oauth",
			Quota: &protocol.QuotaObservation{
				Source: "claude", Has5h: true, Used5hPct: 88.0, Reset5hAt: &reset5h, Status5h: "allowed_warning",
				Has7d: true, Used7dPct: 48.0, Reset7dAt: &reset7d, Status7d: "allowed",
			},
		},
	})

	select {
	case card := <-alertCh:
		if !strings.Contains(card, "触及官方水位保护线") || !strings.Contains(card, "仅报警不拦截") {
			t.Fatalf("unexpected protect Feishu card: %s", card)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for escalated protect alert")
	}

	views = svc.ListAuthHealth()
	if views[0].QuotaLevel != protocol.QuotaLevelProtect || views[0].HealthStatus != AuthHealthOverloaded {
		t.Fatalf("expected protect/overloaded state, got level=%s status=%s", views[0].QuotaLevel, views[0].HealthStatus)
	}

	// After 5h reset passes, view automatically shows 0% and recovers to normal.
	curNow = reset5h.Add(15 * time.Second)
	views = svc.ListAuthHealth()
	if views[0].Quota5hPct == nil || *views[0].Quota5hPct != 0 || views[0].QuotaLevel != protocol.QuotaLevelNormal {
		t.Fatalf("expected auto-reset to 0%% normal after reset5h, got %+v", views[0])
	}
}

func TestComputeQuota1hBurnHandlesWindowReset(t *testing.T) {
	base := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)
	oldReset := base.Add(10 * time.Minute).Unix()
	newReset := base.Add(5*time.Hour + 10*time.Minute).Unix()

	history := []quota5hPoint{
		{ts: base.Add(-40 * time.Minute), pct: 75, resetUnix: oldReset},
		{ts: base.Add(-25 * time.Minute), pct: 88, resetUnix: oldReset},
		{ts: base.Add(-15 * time.Minute), pct: 4, resetUnix: newReset},
		{ts: base.Add(-5 * time.Minute), pct: 22, resetUnix: newReset},
		{ts: base, pct: 41, resetUnix: newReset},
	}

	burn, ok := computeQuota1hBurn(history, base)
	if !ok {
		t.Fatalf("expected valid 1h burn across post-reset samples")
	}
	if burn != 37.0 {
		t.Fatalf("expected burn=37.0 (41 - 4 after reset), got %.1f", burn)
	}
}

func TestControlPlanePerNodeQuotaOverride(t *testing.T) {
	svc := newTestService(t, "")
	curNow := time.Date(2026, 12, 29, 14, 0, 0, 0, time.UTC)
	svc.nowFunc = func() time.Time { return curNow }
	svc.analyzer.nowFunc = func() time.Time { return curNow }

	intPtr := func(v int) *int { return &v }
	pol, _, _, _ := svc.GetPolicy()
	pol.GlobalMode = config.GlobalModeEnforce
	pol.OAuthQuotaGuard = protocol.OAuthQuotaGuardConfig{
		Enabled:          true,
		Warn5hPercent:    85,
		Protect5hPercent: 90,
		NodeOverrides: map[string]protocol.OAuthQuotaNodeOverride{
			"cpa-c": {Warn5hPercent: intPtr(70), Protect5hPercent: intPtr(80)}, // tighter
			"cpa-a": {Warn5hPercent: intPtr(95), Protect5hPercent: intPtr(98)}, // looser
		},
	}
	if _, err := svc.UpdatePolicy(context.Background(), pol, "tester"); err != nil {
		t.Fatalf("UpdatePolicy failed: %v", err)
	}

	reset5h := curNow.Add(2 * time.Hour)
	// Report 92% on cpa-a (looser override 98%) and 83% on cpa-c (tighter override 80%).
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind: protocol.EventKindUsage, NodeID: "cpa-a", Timestamp: curNow, RequestID: "ua-1",
			TargetProvider: "claude", TargetAuthID: "claude-a.json", TargetAuthType: "oauth",
			Quota: &protocol.QuotaObservation{Source: "claude", Has5h: true, Used5hPct: 92.0, Reset5hAt: &reset5h},
		},
		{
			Kind: protocol.EventKindUsage, NodeID: "cpa-c", Timestamp: curNow, RequestID: "uc-1",
			TargetProvider: "claude", TargetAuthID: "claude-c.json", TargetAuthType: "oauth",
			Quota: &protocol.QuotaObservation{Source: "claude", Has5h: true, Used5hPct: 83.0, Reset5hAt: &reset5h},
		},
	})

	views := svc.ListAuthHealth()
	byNode := make(map[string]OAuthAuthHealthView, len(views))
	for _, v := range views {
		byNode[v.NodeID] = v
	}

	if got := byNode["cpa-a"].QuotaLevel; got != protocol.QuotaLevelNormal {
		t.Fatalf("cpa-a at 92%% must stay normal under looser override (warn 95%% / protect 98%%), got %s", got)
	}
	if got := byNode["cpa-c"].QuotaLevel; got != protocol.QuotaLevelProtect {
		t.Fatalf("cpa-c at 83%% must reach protect under tighter override (protect 80%%), got %s", got)
	}
	if !svc.analyzer.AllActiveAuthsProtected("cpa-c", "claude", "", pol.OAuthQuotaGuard, curNow) {
		t.Fatalf("expected cpa-c active auth to be protected under 80%% override")
	}
	if svc.analyzer.AllActiveAuthsProtected("cpa-a", "claude", "other.json", pol.OAuthQuotaGuard, curNow) {
		t.Fatalf("expected cpa-a at 92%% to remain healthy backup under 98%% override")
	}
}
