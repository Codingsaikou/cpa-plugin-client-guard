package controlplane

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/protocol"
	"github.com/MoeForge/moego/json"
)

type mockNewAPIChannel struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Type    int    `json:"type"`
	Status  int    `json:"status"`
	Group   string `json:"group"`
	BaseURL string `json:"base_url"`
}

type mockNewAPIServer struct {
	mu       sync.Mutex
	channels map[int64]*mockNewAPIChannel
	updates  []string
	ts       *httptest.Server
}

func newMockNewAPIServer(t *testing.T, initial []mockNewAPIChannel) *mockNewAPIServer {
	t.Helper()
	m := &mockNewAPIServer{
		channels: make(map[int64]*mockNewAPIChannel, len(initial)),
	}
	for _, c := range initial {
		cp := c
		m.channels[cp.ID] = &cp
	}
	m.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer nap_test_secret" || r.Header.Get("New-Api-User") != "1" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")

		// GET /api/channel/
		if r.Method == http.MethodGet && (r.URL.Path == "/api/channel/" || r.URL.Path == "/api/channel") {
			m.mu.Lock()
			items := make([]mockNewAPIChannel, 0, len(m.channels))
			for _, ch := range m.channels {
				items = append(items, *ch)
			}
			m.mu.Unlock()
			raw, _ := json.Marshal(map[string]any{
				"success": true,
				"data":    map[string]any{"items": items},
			})
			_, _ = w.Write(raw)
			return
		}

		// POST /api/channel/:id/status
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/channel/") && strings.HasSuffix(r.URL.Path, "/status") {
			idStr := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/channel/"), "/status")
			id, errID := strconv.ParseInt(idStr, 10, 64)
			if errID != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var body struct {
				Status int `json:"status"`
			}
			if errDec := decodeJSONBody(r, &body); errDec != nil || (body.Status != 1 && body.Status != 2) {
				_, _ = w.Write([]byte(`{"success":false,"message":"Invalid parameters"}`))
				return
			}
			m.mu.Lock()
			ch, ok := m.channels[id]
			if ok {
				ch.Status = body.Status
				m.updates = append(m.updates, fmt.Sprintf("%d->%d", id, body.Status))
			}
			m.mu.Unlock()
			if !ok {
				_, _ = w.Write([]byte(`{"success":false,"message":"not found"}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"data":true,"message":""}`))
			return
		}

		// GET /api/channel/:id
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/channel/") {
			idStr := strings.TrimPrefix(r.URL.Path, "/api/channel/")
			id, errID := strconv.ParseInt(idStr, 10, 64)
			if errID != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			m.mu.Lock()
			ch, ok := m.channels[id]
			var cp mockNewAPIChannel
			if ok {
				cp = *ch
			}
			m.mu.Unlock()
			if !ok {
				_, _ = w.Write([]byte(`{"success":false,"message":"not found"}`))
				return
			}
			raw, _ := json.Marshal(map[string]any{"success": true, "data": cp})
			_, _ = w.Write(raw)
			return
		}

		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(m.ts.Close)
	return m
}

func (m *mockNewAPIServer) statusOf(id int64) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ch, ok := m.channels[id]; ok {
		return ch.Status
	}
	return 0
}

func TestNewAPIChannelAutoPauseRestartPersistenceAndAutoResume(t *testing.T) {
	mock := newMockNewAPIServer(t, []mockNewAPIChannel{
		{ID: 1, Name: "Anthropic-A", Type: 14, Status: 1, Group: "channel-a", BaseURL: "http://100.76.242.1:8318"},
		{ID: 2, Name: "OpenAI-A", Type: 1, Status: 1, Group: "channel-a", BaseURL: "http://100.76.242.1:8318"},
		{ID: 3, Name: "Anthropic-C", Type: 14, Status: 1, Group: "channel-c", BaseURL: "http://100.76.242.1:8320"},
		{ID: 4, Name: "Anthropic-ManualOff", Type: 14, Status: 2, Group: "channel-d", BaseURL: "http://100.76.242.1:8321"},
	})

	dbPath := filepath.Join(t.TempDir(), "channel-sync.db")
	base := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	cur := base
	nowFn := func() time.Time { return cur }

	newSvc := func() *Service {
		svc, err := NewService(ServerConfig{
			ListenAddr:       ":0",
			SQLitePath:       dbPath,
			AgentToken:       "ag",
			AdminToken:       "ad",
			NewAPIBaseURL:    mock.ts.URL,
			NewAPIAdminToken: "nap_test_secret",
			NewAPIAdminUser:  "1",
		})
		if err != nil {
			t.Fatalf("NewService failed: %v", err)
		}
		svc.nowFunc = nowFn
		svc.analyzer.nowFunc = nowFn
		return svc
	}

	svc := newSvc()

	// Register live CPA nodes and test DiscoverNewAPIChannels auto-suggestion.
	for _, nid := range []string{"cpa-a", "cpa-c", "cpa-d"} {
		svc.RecordHeartbeat(protocol.NodeHeartbeat{NodeID: nid, AgentVersion: "3.8.0", GlobalMode: "enforce"})
	}
	discovered, err := svc.DiscoverNewAPIChannels(context.Background())
	if err != nil || len(discovered) != 4 {
		t.Fatalf("DiscoverNewAPIChannels failed: len=%d err=%v", len(discovered), err)
	}
	if discovered[2].ID != 3 || discovered[2].Provider != "claude" || discovered[2].SuggestNode != "cpa-c" {
		t.Fatalf("unexpected suggested mapping for channel #3: %+v", discovered[2])
	}
	if discovered[1].ID != 2 || discovered[1].Provider != "codex" || discovered[1].SuggestNode != "cpa-a" {
		t.Fatalf("unexpected suggested mapping for channel #2: %+v", discovered[1])
	}

	// Enable policy + New API channel sync bindings.
	pol, _, _, _ := svc.GetPolicy()
	pol.GlobalMode = config.GlobalModeEnforce
	pol.OAuthQuotaGuard.Enabled = true
	pol.OAuthQuotaGuard.Protect5hPercent = 95
	pol.OAuthQuotaGuard.Protect7dPercent = 95
	pol.NewAPIChannelSync = protocol.NewAPIChannelSyncConfig{
		Enabled: true,
		Bindings: []protocol.NewAPIChannelBinding{
			{ChannelID: 1, ChannelName: "Anthropic-A", NodeID: "cpa-a", Provider: "claude", Enabled: true},
			{ChannelID: 2, ChannelName: "OpenAI-A", NodeID: "cpa-a", Provider: "codex", Enabled: true},
			{ChannelID: 3, ChannelName: "Anthropic-C", NodeID: "cpa-c", Provider: "claude", Enabled: true},
			{ChannelID: 4, ChannelName: "Anthropic-ManualOff", NodeID: "cpa-d", Provider: "claude", Enabled: true},
		},
	}
	if _, err := svc.UpdatePolicy(context.Background(), pol, "tester"); err != nil {
		t.Fatalf("UpdatePolicy failed: %v", err)
	}

	resetAt := base.Add(2 * time.Hour)

	// 1. Provider isolation on cpa-a: claude hits 96% -> ONLY Anthropic-A (#1) pauses; OpenAI-A (#2) stays enabled!
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind: protocol.EventKindUsage, NodeID: "cpa-a", Timestamp: base,
			RequestID: "u-a-1", TargetProvider: "claude", TargetAuthID: "claude-a.json", TargetAuthType: "oauth",
			Quota: &protocol.QuotaObservation{Source: "claude", Has5h: true, Used5hPct: 96, Reset5hAt: &resetAt},
		},
	})
	if mock.statusOf(1) != 2 {
		t.Fatalf("expected Anthropic-A (#1) paused to status=2, got %d", mock.statusOf(1))
	}
	if mock.statusOf(2) != 1 {
		t.Fatalf("expected OpenAI-A (#2) on same node to remain enabled status=1, got %d", mock.statusOf(2))
	}

	// 2. Ownership guard: cpa-d (#4) was ALREADY manually disabled (status=2) -> must NOT create a pause record.
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind: protocol.EventKindUsage, NodeID: "cpa-d", Timestamp: base,
			RequestID: "u-d-1", TargetProvider: "claude", TargetAuthID: "claude-d.json", TargetAuthType: "oauth",
			Quota: &protocol.QuotaObservation{Source: "claude", Has5h: true, Used5hPct: 97, Reset5hAt: &resetAt},
		},
	})
	for _, p := range svc.ListActiveChannelPauses() {
		if p.ChannelID == 4 {
			t.Fatalf("must never adopt an already manually disabled channel #4: %+v", p)
		}
	}

	// 3. Official 429 fallback vs non-quota 429 exclusion on cpa-c:
	// First seed reset_at from a 92% normal usage response, then test non-quota 429 ("Usage credits are required"),
	// then test real account-quota 429 ("exceed your account's rate limit").
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind: protocol.EventKindUsage, NodeID: "cpa-c", Timestamp: base,
			RequestID: "u-c-92", TargetProvider: "claude", TargetAuthID: "claude-c.json", TargetAuthType: "oauth",
			Quota: &protocol.QuotaObservation{Source: "claude", Has5h: true, Used5hPct: 92, Reset5hAt: &resetAt},
		},
		{
			Kind: protocol.EventKindCompletion, NodeID: "cpa-c", Timestamp: base.Add(10 * time.Second),
			RequestID: "c-credits-429", StatusCode: 429, TargetProvider: "claude", TargetAuthID: "claude-c.json", TargetAuthType: "oauth",
			ErrorSummary: `{"type":"error","error":{"type":"rate_limit_error","message":"Usage credits are required for this model."}}`,
		},
	})
	if mock.statusOf(3) != 1 {
		t.Fatalf("non-quota credits 429 must NOT disable channel #3, got status=%d", mock.statusOf(3))
	}

	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind: protocol.EventKindCompletion, NodeID: "cpa-c", Timestamp: base.Add(20 * time.Second),
			RequestID: "c-quota-429", StatusCode: 429, TargetProvider: "claude", TargetAuthID: "claude-c.json", TargetAuthType: "oauth",
			ErrorSummary: `{"type":"error","error":{"type":"rate_limit_error","message":"This request would exceed your account's rate limit. Please try again later."}}`,
		},
	})
	if mock.statusOf(3) != 2 {
		t.Fatalf("real account-quota 429 must pause channel #3, got status=%d", mock.statusOf(3))
	}

	// Verify ListAuthHealth surfaces pause metadata.
	views := svc.ListAuthHealth()
	var sawPausedC bool
	for _, v := range views {
		if v.NodeID == "cpa-c" && v.PausedChannelID == 3 && v.PausedResumeAt != nil {
			sawPausedC = true
		}
	}
	if !sawPausedC {
		t.Fatalf("expected ListAuthHealth to include paused_channel_id=3 for cpa-c, got %+v", views)
	}

	// 4. Simulate control-plane restart: close & reopen Service on the same DB!
	svc.Close()
	svc2 := newSvc()
	defer svc2.Close()

	pausesAfterRestart := svc2.ListActiveChannelPauses()
	if len(pausesAfterRestart) != 2 {
		t.Fatalf("expected 2 persisted active pauses (#1 and #3) after restart, got %+v", pausesAfterRestart)
	}

	// Poison claude-a.json on cpa-a BEFORE reset arrives -> #1 must NOT auto-resume!
	svc2.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind: protocol.EventKindCompletion, NodeID: "cpa-a", Timestamp: base.Add(30 * time.Minute),
			RequestID: "poison-a", StatusCode: 401, TargetProvider: "claude", TargetAuthID: "claude-a.json", TargetAuthType: "oauth",
			ErrorSummary: "authentication_error: account revoked",
		},
	})

	// Before reset_at + 60s -> neither channel resumes yet.
	cur = resetAt.Add(30 * time.Second)
	svc2.checkChannelAutoResumes(context.Background())
	if mock.statusOf(3) != 2 {
		t.Fatalf("channel #3 should stay paused during 60s buffer, got status=%d", mock.statusOf(3))
	}

	// After reset_at + 60s -> #3 auto-resumes to 1; #1 stays disabled (2) due to poison guard; #4 stays disabled (2) due to ownership guard!
	cur = resetAt.Add(65 * time.Second)
	svc2.checkChannelAutoResumes(context.Background())
	if mock.statusOf(3) != 1 {
		t.Fatalf("expected channel #3 auto-resumed to status=1 after reset+60s, got %d", mock.statusOf(3))
	}
	if mock.statusOf(1) != 2 {
		t.Fatalf("expected poisoned channel #1 to STAY disabled (status=2), got %d", mock.statusOf(1))
	}
	if mock.statusOf(4) != 2 {
		t.Fatalf("expected manually disabled channel #4 to STAY disabled (status=2), got %d", mock.statusOf(4))
	}
	if left := svc2.ListActiveChannelPauses(); len(left) != 0 {
		t.Fatalf("expected all due pauses cleared, got %+v", left)
	}
}

func TestMultiAccountNodeDoesNotPauseChannelWhileBackupHealthy(t *testing.T) {
	mock := newMockNewAPIServer(t, []mockNewAPIChannel{
		{ID: 10, Name: "Anthropic-Multi", Type: 14, Status: 1, Group: "channel-m"},
	})
	base := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)
	svc, err := NewService(ServerConfig{
		ListenAddr:       ":0",
		SQLitePath:       filepath.Join(t.TempDir(), "multi.db"),
		AgentToken:       "ag",
		AdminToken:       "ad",
		NewAPIBaseURL:    mock.ts.URL,
		NewAPIAdminToken: "nap_test_secret",
		NewAPIAdminUser:  "1",
	})
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	defer svc.Close()
	svc.nowFunc = func() time.Time { return base }
	svc.analyzer.nowFunc = func() time.Time { return base }

	pol, _, _, _ := svc.GetPolicy()
	pol.GlobalMode = config.GlobalModeEnforce
	pol.OAuthQuotaGuard.Enabled = true
	pol.OAuthQuotaGuard.Protect5hPercent = 95
	pol.NewAPIChannelSync = protocol.NewAPIChannelSyncConfig{
		Enabled: true,
		Bindings: []protocol.NewAPIChannelBinding{
			{ChannelID: 10, ChannelName: "Anthropic-Multi", NodeID: "cpa-m", Provider: "claude", Enabled: true},
		},
	}
	if _, err := svc.UpdatePolicy(context.Background(), pol, "tester"); err != nil {
		t.Fatalf("UpdatePolicy failed: %v", err)
	}

	resetAt := base.Add(2 * time.Hour)
	// Account 1 is healthy (25%), Account 2 hits 96% -> channel #10 must STAY enabled!
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind: protocol.EventKindUsage, NodeID: "cpa-m", Timestamp: base,
			RequestID: "m1", TargetProvider: "claude", TargetAuthID: "claude-1.json", TargetAuthType: "oauth",
			Quota: &protocol.QuotaObservation{Source: "claude", Has5h: true, Used5hPct: 25, Reset5hAt: &resetAt},
		},
		{
			Kind: protocol.EventKindUsage, NodeID: "cpa-m", Timestamp: base.Add(time.Second),
			RequestID: "m2", TargetProvider: "claude", TargetAuthID: "claude-2.json", TargetAuthType: "oauth",
			Quota: &protocol.QuotaObservation{Source: "claude", Has5h: true, Used5hPct: 96, Reset5hAt: &resetAt},
		},
	})
	if mock.statusOf(10) != 1 {
		t.Fatalf("multi-account node with healthy backup must NOT pause channel #10, got status=%d", mock.statusOf(10))
	}

	// Now Account 1 ALSO hits 96% -> all active accounts protected -> channel #10 pauses!
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind: protocol.EventKindUsage, NodeID: "cpa-m", Timestamp: base.Add(2 * time.Second),
			RequestID: "m3", TargetProvider: "claude", TargetAuthID: "claude-1.json", TargetAuthType: "oauth",
			Quota: &protocol.QuotaObservation{Source: "claude", Has5h: true, Used5hPct: 96, Reset5hAt: &resetAt},
		},
	})
	if mock.statusOf(10) != 2 {
		t.Fatalf("expected channel #10 paused once all active accounts hit protect line, got status=%d", mock.statusOf(10))
	}

	// Manual resume endpoint immediately restores channel #10 to status=1.
	if err := svc.ManualResumeChannel(context.Background(), 10, "admin"); err != nil {
		t.Fatalf("ManualResumeChannel failed: %v", err)
	}
	if mock.statusOf(10) != 1 || len(svc.ListActiveChannelPauses()) != 0 {
		t.Fatalf("expected manual resume to enable #10 and clear pause, status=%d pauses=%d", mock.statusOf(10), len(svc.ListActiveChannelPauses()))
	}
}

func TestWhitelistUserExpansionAndChannelPauseAlertBypassesQuotaCooldown(t *testing.T) {
	mock := newMockNewAPIServer(t, []mockNewAPIChannel{
		{ID: 5, Name: "Anthropic-E", Type: 14, Status: 1, Group: "channel-e", BaseURL: "http://100.76.242.1:8322"},
	})
	svc, err := NewService(ServerConfig{
		ListenAddr:       ":0",
		SQLitePath:       filepath.Join(t.TempDir(), "wl-alert.db"),
		AgentToken:       "ag",
		AdminToken:       "ad",
		NewAPIBaseURL:    mock.ts.URL,
		NewAPIAdminToken: "nap_test_secret",
		NewAPIAdminUser:  "1",
	})
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	defer svc.Close()

	base := time.Date(2026, 12, 29, 16, 0, 0, 0, time.UTC)
	cur := base
	svc.nowFunc = func() time.Time { return cur }
	svc.analyzer.nowFunc = func() time.Time { return cur }

	// Seed user:42 with one token fingerprint.
	fp1 := TokenFingerprint("sk-whitelist-user-key-1")
	svc.enricher.SeedForTest([]UserMeta{
		{TokenFP: fp1, TokenID: 1, TokenName: "k1", UserID: 42, Username: "vip_tester"},
	})

	alertCh := make(chan string, 8)
	svc.SetAlertSendOverrideForTest(func(_ context.Context, _ string, payload []byte) (int, error) {
		alertCh <- string(payload)
		return http.StatusOK, nil
	})

	pol, _, _, _ := svc.GetPolicy()
	pol.GlobalMode = config.GlobalModeEnforce
	pol.WhitelistCallers = []string{"user:42"}
	pol.Alerting.Enabled = true
	pol.Alerting.WebhookURL = "https://open.feishu.cn/open-apis/bot/v2/hook/test-pause"
	pol.OAuthQuotaGuard.Enabled = true
	pol.OAuthQuotaGuard.Protect5hPercent = 95
	// Channel sync initially disabled so first 96% hit puts upstream_quota_protect into 30m cooldown.
	pol.NewAPIChannelSync = protocol.NewAPIChannelSyncConfig{
		Enabled: false,
		Bindings: []protocol.NewAPIChannelBinding{
			{ChannelID: 5, ChannelName: "Anthropic-E", NodeID: "cpa-e", Provider: "claude", Enabled: true},
		},
	}
	if _, err := svc.UpdatePolicy(context.Background(), pol, "tester"); err != nil {
		t.Fatalf("UpdatePolicy failed: %v", err)
	}

	// 1. Verify RuntimeSnapshot expands "user:42" to its token fingerprint keys for thin CPA agents,
	//    while stored PolicyConfig keeps clean ["user:42"].
	snap := svc.RuntimeSnapshot()
	foundExpanded := false
	for _, w := range snap.WhitelistCallers {
		if w == "hdr:"+fp1 {
			foundExpanded = true
			break
		}
	}
	if !foundExpanded {
		t.Fatalf("expected RuntimeSnapshot.WhitelistCallers to include hdr:%s, got %v", fp1, snap.WhitelistCallers)
	}
	storedPol, _, _, _ := svc.GetPolicy()
	if len(storedPol.WhitelistCallers) != 1 || storedPol.WhitelistCallers[0] != "user:42" {
		t.Fatalf("stored PolicyConfig.WhitelistCallers should stay untouched, got %v", storedPol.WhitelistCallers)
	}

	// Verify adding a 2nd token for user:42 and calling expireDecisionsAndRebuild(true) expands the new token!
	fp2 := TokenFingerprint("sk-whitelist-user-key-2")
	svc.enricher.SeedForTest([]UserMeta{
		{TokenFP: fp2, TokenID: 2, TokenName: "k2", UserID: 42, Username: "vip_tester"},
	})
	svc.expireDecisionsAndRebuild(true)
	foundExpanded2 := false
	for _, w := range svc.RuntimeSnapshot().WhitelistCallers {
		if w == "hdr:"+fp2 {
			foundExpanded2 = true
			break
		}
	}
	if !foundExpanded2 {
		t.Fatalf("expected snapshot rebuild on token refresh to include new key hdr:%s", fp2)
	}

	// 2. Hit 96% -> sends upstream_quota_protect alert (starts 30m cooldown on that key).
	resetAt := base.Add(2 * time.Hour)
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind: protocol.EventKindUsage, NodeID: "cpa-e", Timestamp: cur, RequestID: "qe-1",
			TargetProvider: "claude", TargetAuthID: "claude-e.json", TargetAuthType: "oauth",
			Quota: &protocol.QuotaObservation{Source: "claude", Has5h: true, Used5hPct: 96, Reset5hAt: &resetAt},
		},
	})
	select {
	case <-alertCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected initial upstream_quota_protect alert")
	}

	// 3. 2 minutes later (still inside 30m quota cooldown), enable channel sync and report 97% ->
	//    channel #5 pauses AND a dedicated channel-paused Feishu alert MUST be delivered!
	cur = cur.Add(2 * time.Minute)
	pol.NewAPIChannelSync.Enabled = true
	if _, err := svc.UpdatePolicy(context.Background(), pol, "tester"); err != nil {
		t.Fatalf("UpdatePolicy enable sync failed: %v", err)
	}
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind: protocol.EventKindUsage, NodeID: "cpa-e", Timestamp: cur, RequestID: "qe-2",
			TargetProvider: "claude", TargetAuthID: "claude-e.json", TargetAuthType: "oauth",
			Quota: &protocol.QuotaObservation{Source: "claude", Has5h: true, Used5hPct: 97, Reset5hAt: &resetAt},
		},
	})
	if mock.statusOf(5) != 2 {
		t.Fatalf("expected channel #5 paused, got status=%d", mock.statusOf(5))
	}
	select {
	case card := <-alertCh:
		if !strings.Contains(card, "Anthropic-E") || !strings.Contains(card, "自动暂停") {
			t.Fatalf("expected dedicated channel-paused Feishu card, got: %s", card)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("channel-paused Feishu notification was swallowed by 30m quota cooldown!")
	}
}
