package controlplane

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/protocol"
)

func TestDeadAuthCircuitBreakerPermanentPauseAndMultiAccountGuard(t *testing.T) {
	mock := newMockNewAPIServer(t, []mockNewAPIChannel{
		{ID: 10, Name: "Anthropic-G", Type: 14, Status: 1, Group: "channel-g", BaseURL: "http://100.76.242.1:8324"},
		{ID: 11, Name: "Anthropic-Multi", Type: 14, Status: 1, Group: "channel-m", BaseURL: "http://100.76.242.1:8325"},
	})

	dbPath := filepath.Join(t.TempDir(), "dead-auth.db")
	cur := time.Date(2026, 12, 30, 23, 19, 0, 0, protocol.CSTLocation).UTC()
	nowFn := func() time.Time { return cur }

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
			{ChannelID: 10, ChannelName: "Anthropic-G", NodeID: "cpa-g", Provider: "claude", Enabled: true},
			{ChannelID: 11, ChannelName: "Anthropic-Multi", NodeID: "cpa-m", Provider: "claude", Enabled: true},
		},
	}
	if _, errUp := svc.UpdatePolicy(context.Background(), pol, "test"); errUp != nil {
		t.Fatalf("UpdatePolicy: %v", errUp)
	}

	// Seed a pending auto-resume pause on channel #10 to verify dead-auth cancels it permanently.
	svc.mu.Lock()
	svc.channelPauses[10] = ChannelPauseEntry{
		ChannelID:   10,
		ChannelName: "Anthropic-G",
		NodeID:      "cpa-g",
		Provider:    "claude",
		AuthID:      "claude-dead.json",
		PausedAt:    cur.Add(-10 * time.Minute),
		ResumeAt:    cur.Add(5 * time.Minute),
		Active:      true,
	}
	svc.mu.Unlock()

	// Multi-account node cpa-m has a healthy backup auth seen recently.
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind:           protocol.EventKindRequest,
			NodeID:         "cpa-m",
			Timestamp:      cur,
			CallerID:       "user:1",
			TargetProvider: "claude",
			TargetAuthID:   "claude-backup.json",
			TargetAuthType: "oauth",
		},
	})

	// 401 OAuth revoked hits single-account cpa-g AND one credential on multi-account cpa-m.
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind:           protocol.EventKindCompletion,
			NodeID:         "cpa-g",
			Timestamp:      cur,
			CallerID:       "user:22",
			TargetProvider: "claude",
			TargetAuthID:   "claude-dead.json",
			TargetAuthType: "oauth",
			StatusCode:     401,
			ErrorSummary:   "OAuth access token has been revoked (account_on_hold)",
		},
		{
			Kind:           protocol.EventKindCompletion,
			NodeID:         "cpa-m",
			Timestamp:      cur,
			CallerID:       "user:22",
			TargetProvider: "claude",
			TargetAuthID:   "claude-bad-1.json",
			TargetAuthType: "oauth",
			StatusCode:     401,
			ErrorSummary:   "OAuth access token has been revoked",
		},
	})

	if got := mock.statusOf(10); got != NewAPIChannelStatusManuallyDisabled {
		t.Fatalf("single-account cpa-g status = %d, want disabled (2)", got)
	}
	if got := mock.statusOf(11); got != NewAPIChannelStatusEnabled {
		t.Fatalf("multi-account cpa-m with healthy backup status = %d, want enabled (1)", got)
	}

	// Advancing well past previous ResumeAt must NEVER auto-resume dead channel #10.
	cur = cur.Add(2 * time.Hour)
	svc.checkChannelAutoResumes(context.Background())
	if got := mock.statusOf(10); got != NewAPIChannelStatusManuallyDisabled {
		t.Fatalf("dead channel #10 was wrongly auto-resumed: status = %d", got)
	}
}

func TestHeartbeatZeroAuthInventoryCircuitBreaker(t *testing.T) {
	mock := newMockNewAPIServer(t, []mockNewAPIChannel{
		{ID: 20, Name: "Anthropic-D", Type: 14, Status: 1, Group: "channel-d", BaseURL: "http://100.76.242.1:8321"},
		{ID: 21, Name: "Anthropic-Cooldown", Type: 14, Status: 1, Group: "channel-e", BaseURL: "http://100.76.242.1:8322"},
	})

	dbPath := filepath.Join(t.TempDir(), "hb-zero-auth.db")
	cur := time.Date(2026, 12, 31, 10, 0, 0, 0, protocol.CSTLocation).UTC()
	nowFn := func() time.Time { return cur }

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
			{ChannelID: 20, ChannelName: "Anthropic-D", NodeID: "cpa-d", Provider: "claude", Enabled: true},
			{ChannelID: 21, ChannelName: "Anthropic-Cooldown", NodeID: "cpa-e", Provider: "claude", Enabled: true},
		},
	}
	if _, errUp := svc.UpdatePolicy(context.Background(), pol, "test"); errUp != nil {
		t.Fatalf("UpdatePolicy: %v", errUp)
	}

	// Transient cooldown-only unavailability (Disabled=0, DeadReason="") must NEVER pause channel #21.
	for i := 0; i < 3; i++ {
		svc.RecordHeartbeat(protocol.NodeHeartbeat{
			NodeID:                "cpa-e",
			AgentVersion:          "3.9.0",
			UptimeSeconds:         120,
			AuthInventoryReported: true,
			ProviderAuths: map[string]protocol.ProviderAuthSummary{
				"claude": {Total: 1, Enabled: 0, Disabled: 0, Unavailable: 1},
			},
			Timestamp: cur,
		})
	}
	// Empty slot (Total=0) during boot (<30s uptime) must NOT pause yet.
	svc.RecordHeartbeat(protocol.NodeHeartbeat{
		NodeID:                "cpa-d",
		AgentVersion:          "3.9.0",
		UptimeSeconds:         10,
		AuthInventoryReported: true,
		ProviderAuths:         map[string]protocol.ProviderAuthSummary{},
		Timestamp:             cur,
	})
	if mock.statusOf(20) != NewAPIChannelStatusEnabled || mock.statusOf(21) != NewAPIChannelStatusEnabled {
		t.Fatalf("premature disable: d=%d e=%d", mock.statusOf(20), mock.statusOf(21))
	}

	// First mature empty heartbeat increments streak to 1 (not disabled yet).
	svc.RecordHeartbeat(protocol.NodeHeartbeat{
		NodeID:                "cpa-d",
		AgentVersion:          "3.9.0",
		UptimeSeconds:         60,
		AuthInventoryReported: true,
		ProviderAuths:         map[string]protocol.ProviderAuthSummary{},
		Timestamp:             cur,
	})
	if mock.statusOf(20) != NewAPIChannelStatusEnabled {
		t.Fatalf("should require 2 consecutive empty heartbeats without explicit DeadReason")
	}

	// Second consecutive empty heartbeat triggers async disable of channel #20.
	svc.RecordHeartbeat(protocol.NodeHeartbeat{
		NodeID:                "cpa-d",
		AgentVersion:          "3.9.0",
		UptimeSeconds:         75,
		AuthInventoryReported: true,
		ProviderAuths:         map[string]protocol.ProviderAuthSummary{},
		Timestamp:             cur.Add(15 * time.Second),
	})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && mock.statusOf(20) != NewAPIChannelStatusManuallyDisabled {
		time.Sleep(10 * time.Millisecond)
	}
	if mock.statusOf(20) != NewAPIChannelStatusManuallyDisabled {
		t.Fatalf("expected cpa-d empty slot to disable channel #20, got %d", mock.statusOf(20))
	}
	if mock.statusOf(21) != NewAPIChannelStatusEnabled {
		t.Fatalf("transient cooldown cpa-e should remain enabled, got %d", mock.statusOf(21))
	}

	// OpenAI-compatibility fallback node (e.g. cpa-z serving GLM aliases for claude/codex) must NEVER be paused.
	mockCompat := newMockNewAPIServer(t, []mockNewAPIChannel{
		{ID: 22, Name: "Anthropic-Z", Type: 14, Status: 1, Group: "channel-z", BaseURL: "http://100.111.106.46:8399"},
	})
	svcCompat, errC := NewService(ServerConfig{
		ListenAddr:       ":0",
		SQLitePath:       filepath.Join(t.TempDir(), "hb-compat.db"),
		AgentToken:       "ag",
		AdminToken:       "ad",
		NewAPIBaseURL:    mockCompat.ts.URL,
		NewAPIAdminToken: "nap_test_secret",
		NewAPIAdminUser:  "1",
	})
	if errC != nil {
		t.Fatalf("NewService compat: %v", errC)
	}
	defer svcCompat.Close()
	polC := protocol.DefaultPolicyConfig()
	polC.GlobalMode = config.GlobalModeEnforce
	polC.NewAPIChannelSync = protocol.NewAPIChannelSyncConfig{
		Enabled: true,
		Bindings: []protocol.NewAPIChannelBinding{
			{ChannelID: 22, ChannelName: "Anthropic-Z", NodeID: "cpa-z", Provider: "claude", Enabled: true},
		},
	}
	if _, errUp := svcCompat.UpdatePolicy(context.Background(), polC, "test"); errUp != nil {
		t.Fatalf("UpdatePolicy compat: %v", errUp)
	}
	for i := 0; i < 3; i++ {
		svcCompat.RecordHeartbeat(protocol.NodeHeartbeat{
			NodeID:                "cpa-z",
			AgentVersion:          "3.9.1",
			UptimeSeconds:         120,
			AuthInventoryReported: true,
			ProviderAuths: map[string]protocol.ProviderAuthSummary{
				"openai-compatibility": {Total: 1, Enabled: 1},
			},
			Timestamp: cur,
		})
	}
	if mockCompat.statusOf(22) != NewAPIChannelStatusEnabled {
		t.Fatalf("openai-compatibility node cpa-z should never be falsely paused, got status=%d", mockCompat.statusOf(22))
	}
}

func TestDailyBudgetRampPersistencePauseAutoResumeAndManualBypass(t *testing.T) {
	mock := newMockNewAPIServer(t, []mockNewAPIChannel{
		{ID: 30, Name: "Anthropic-B", Type: 14, Status: 1, Group: "channel-b", BaseURL: "http://100.76.242.1:8319"},
	})

	dbPath := filepath.Join(t.TempDir(), "daily-budget.db")
	cur := time.Date(2026, 12, 31, 14, 0, 0, 0, protocol.CSTLocation).UTC()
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
			t.Fatalf("NewService: %v", err)
		}
		svc.nowFunc = nowFn
		svc.analyzer.nowFunc = nowFn
		return svc
	}

	svc := newSvc()
	pol := protocol.DefaultPolicyConfig()
	pol.GlobalMode = config.GlobalModeEnforce
	pol.WhitelistCallers = []string{"user:99"}
	pol.OAuthQuotaGuard.BlockSingleOnProtect = true
	capUSD := 38.0
	pol.OAuthQuotaGuard.NodeOverrides = map[string]protocol.OAuthQuotaNodeOverride{
		"cpa-b": {
			DailyBudgetUSD: &capUSD,
		},
	}
	pol.NewAPIChannelSync = protocol.NewAPIChannelSyncConfig{
		Enabled: true,
		Bindings: []protocol.NewAPIChannelBinding{
			{ChannelID: 30, ChannelName: "Anthropic-B", NodeID: "cpa-b", Provider: "claude", Enabled: true},
		},
	}
	if _, errUp := svc.UpdatePolicy(context.Background(), pol, "test"); errUp != nil {
		t.Fatalf("UpdatePolicy: %v", errUp)
	}

	// Brand-new Pro auth (Day 1 warmup limit = $38).
	// Send $25 worth of Opus usage from a whitelisted caller (1M output tokens = $25).
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind:           protocol.EventKindUsage,
			NodeID:         "cpa-b",
			Timestamp:      cur,
			CallerID:       "user:99",
			TargetProvider: "claude",
			TargetAuthID:   "claude-new-pro.json",
			TargetAuthType: "oauth",
			UpstreamModel:  "claude-opus-4-6",
			OutputTokens:   1_000_000, // $25
		},
	})
	if mock.statusOf(30) != NewAPIChannelStatusEnabled {
		t.Fatalf("should stay enabled at $25/$38, got %d", mock.statusOf(30))
	}

	// Close & restart control plane to verify SQLite/PG persistence of today's $25 spend!
	svc.Close()
	svc = newSvc()
	defer svc.Close()

	// Add another $15 (600k output tokens -> total $40 >= $38 Day 1 warmup cap).
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind:           protocol.EventKindUsage,
			NodeID:         "cpa-b",
			Timestamp:      cur.Add(5 * time.Minute),
			CallerID:       "user:10",
			TargetProvider: "claude",
			TargetAuthID:   "claude-new-pro.json",
			TargetAuthType: "oauth",
			UpstreamModel:  "claude-opus-4-6",
			OutputTokens:   600_000, // $15 -> total $40
		},
	})

	if mock.statusOf(30) != NewAPIChannelStatusManuallyDisabled {
		t.Fatalf("expected channel #30 paused at $40/$38, got status %d", mock.statusOf(30))
	}
	snap := svc.RuntimeSnapshot()
	if _, ok := snap.DailyBudgetPausedAuths["claude-new-pro.json"]; !ok {
		t.Fatalf("expected claude-new-pro.json in RuntimeSnapshot.DailyBudgetPausedAuths")
	}

	// Verify health view reports exact spend and cap.
	views := svc.ListAuthHealth()
	if len(views) != 1 || views[0].TodayCostUSD < 39.9 || views[0].DailyLimitUSD != 38 || views[0].DailyBudgetLevel != protocol.QuotaLevelProtect {
		t.Fatalf("unexpected auth health view: %+v", views)
	}

	// Admin manual resume should re-enable channel and prevent re-pausing on the same CST day.
	if errRes := svc.ManualResumeChannel(context.Background(), 30, "admin"); errRes != nil {
		t.Fatalf("ManualResumeChannel: %v", errRes)
	}
	if mock.statusOf(30) != NewAPIChannelStatusEnabled {
		t.Fatalf("expected enabled after manual resume, got %d", mock.statusOf(30))
	}
	if _, ok := svc.RuntimeSnapshot().DailyBudgetPausedAuths["claude-new-pro.json"]; ok {
		t.Fatalf("manual resume should clear DailyBudgetPausedAuths for today")
	}
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind:           protocol.EventKindUsage,
			NodeID:         "cpa-b",
			Timestamp:      cur.Add(10 * time.Minute),
			TargetProvider: "claude",
			TargetAuthID:   "claude-new-pro.json",
			TargetAuthType: "oauth",
			UpstreamModel:  "claude-opus-4-6",
			OutputTokens:   200_000, // +$5
		},
	})
	if mock.statusOf(30) != NewAPIChannelStatusEnabled {
		t.Fatalf("channel should NOT re-pause on same day after manual resume")
	}

	// Advance to next CST day (Day 2, still $38 warmup), hit $38, then advance past midnight to verify auto-resume!
	cur = time.Date(2027, 1, 1, 10, 0, 0, 0, protocol.CSTLocation).UTC()
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind:           protocol.EventKindUsage,
			NodeID:         "cpa-b",
			Timestamp:      cur,
			TargetProvider: "claude",
			TargetAuthID:   "claude-new-pro.json",
			TargetAuthType: "oauth",
			UpstreamModel:  "claude-opus-4-6",
			OutputTokens:   1_600_000, // $40 >= $38
		},
	})
	if mock.statusOf(30) != NewAPIChannelStatusManuallyDisabled {
		t.Fatalf("expected Day 2 pause at $40/$38, got %d", mock.statusOf(30))
	}

	cur = time.Date(2027, 1, 2, 0, 2, 0, 0, protocol.CSTLocation).UTC()
	svc.checkChannelAutoResumes(context.Background())
	if mock.statusOf(30) != NewAPIChannelStatusEnabled {
		t.Fatalf("expected automatic resume after 00:01 CST, got %d", mock.statusOf(30))
	}
}

func TestMultiKeyAliasesExportedInSnapshot(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "multikey.db")
	svc, err := NewService(ServerConfig{
		ListenAddr: ":0",
		SQLitePath: dbPath,
		AgentToken: "ag",
		AdminToken: "ad",
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Close()

	svc.enricher.SeedForTest([]UserMeta{
		{TokenFP: "tk_solo", UserID: 1, Username: "solo"},
		{TokenFP: "tk_multi_1", UserID: 22, Username: "yunqiang"},
		{TokenFP: "tk_multi_2", UserID: 22, Username: "yunqiang"},
	})
	svc.mu.Lock()
	svc.rebuildSnapshotLocked()
	svc.mu.Unlock()

	aliases := svc.RuntimeSnapshot().CallerAliases
	if aliases["hdr:tk_multi_1"] != "user:22" || aliases["hdr:tk_multi_2"] != "user:22" {
		t.Fatalf("expected multi-key aliases for user:22, got %+v", aliases)
	}
	if _, exists := aliases["hdr:tk_solo"]; exists {
		t.Fatalf("single-key user should not bloat CallerAliases: %+v", aliases)
	}
}

func TestDailyBudgetExtendsEarlier5hPauseAndDefersResume(t *testing.T) {
	mock := newMockNewAPIServer(t, []mockNewAPIChannel{
		{ID: 40, Name: "Anthropic-Overlap", Type: 14, Status: 1, Group: "channel-o", BaseURL: "http://100.76.242.1:8330"},
	})
	dbPath := filepath.Join(t.TempDir(), "overlap-pause.db")
	cur := time.Date(2026, 12, 31, 17, 0, 0, 0, protocol.CSTLocation).UTC()
	nowFn := func() time.Time { return cur }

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
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Close()
	svc.nowFunc = nowFn
	svc.analyzer.nowFunc = nowFn

	limit := 30.0
	pol := protocol.DefaultPolicyConfig()
	pol.GlobalMode = config.GlobalModeEnforce
	pol.OAuthQuotaGuard.Protect5hPercent = 95
	pol.OAuthQuotaGuard.BlockSingleOnProtect = true
	pol.OAuthQuotaGuard.NodeOverrides = map[string]protocol.OAuthQuotaNodeOverride{
		"cpa-o": {
			DailyBudgetUSD: &limit,
		},
	}
	pol.NewAPIChannelSync = protocol.NewAPIChannelSyncConfig{
		Enabled: true,
		Bindings: []protocol.NewAPIChannelBinding{
			{ChannelID: 40, ChannelName: "Anthropic-Overlap", NodeID: "cpa-o", Provider: "claude", Enabled: true},
		},
	}
	if _, errUp := svc.UpdatePolicy(context.Background(), pol, "test"); errUp != nil {
		t.Fatalf("UpdatePolicy: %v", errUp)
	}

	// Single request hits BOTH 5h 96% (reset at 19:00 CST) AND daily budget $35/$30 (reset at 00:01 CST).
	reset5h := cur.Add(2 * time.Hour)
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind:           protocol.EventKindUsage,
			NodeID:         "cpa-o",
			Timestamp:      cur,
			TargetProvider: "claude",
			TargetAuthID:   "claude-overlap.json",
			TargetAuthType: "oauth",
			UpstreamModel:  "claude-opus-4-6",
			OutputTokens:   1_400_000, // $35 >= $30
			Quota: &protocol.QuotaObservation{
				Source:    "claude",
				Has5h:     true,
				Used5hPct: 96,
				Reset5hAt: &reset5h,
				Status5h:  "allowed_warning",
			},
		},
	})
	if mock.statusOf(40) != NewAPIChannelStatusManuallyDisabled {
		t.Fatalf("expected channel #40 paused, got %d", mock.statusOf(40))
	}

	// At 19:05 CST (past 5h reset, BEFORE midnight), channel MUST stay paused until 00:01 CST!
	cur = cur.Add(2*time.Hour + 5*time.Minute)
	svc.checkChannelAutoResumes(context.Background())
	if mock.statusOf(40) != NewAPIChannelStatusManuallyDisabled {
		t.Fatalf("channel #40 resumed prematurely at 5h reset while daily budget still exhausted!")
	}

	// At 00:02 CST next day, channel auto-resumes cleanly.
	cur = time.Date(2027, 1, 1, 0, 2, 0, 0, protocol.CSTLocation).UTC()
	svc.checkChannelAutoResumes(context.Background())
	if mock.statusOf(40) != NewAPIChannelStatusEnabled {
		t.Fatalf("channel #40 did not resume after 00:01 CST: status=%d", mock.statusOf(40))
	}
}

func TestMultiUserHighFrequencyOverlapAlertCalibration(t *testing.T) {
	now := time.Date(2026, 12, 31, 20, 0, 0, 0, protocol.CSTLocation).UTC()
	cur := now
	az := NewAnalyzer(func() time.Time { return cur })
	pol := protocol.DefaultPolicyConfig()
	az.RefreshPolicy(pol)
	enricher := NewAppUserEnricher("")

	// 1. Low-frequency normal sharing (21 overlapping mins, only 4 reqs/min = 84 reqs < 180): MUST NOT alert!
	for m := 0; m < 21; m++ {
		ts := now.Add(time.Duration(m) * time.Minute)
		cur = ts
		for _, u := range []string{"user:38", "user:13"} {
			for r := 0; r < 2; r++ {
				out := az.ProcessEvent(protocol.TelemetryEvent{
					Kind:            protocol.EventKindRequest,
					NodeID:          "cpa-f",
					Timestamp:       ts.Add(time.Duration(r) * time.Second),
					CallerID:        u,
					CallerDisplay:   u,
					TargetProvider:  "claude",
					TargetAuthID:    "claude-safe.json",
					TargetAuthType:  "oauth",
					EffectiveAction: config.ActionAllow,
				}, pol, enricher)
				if out.OverlapAlertEvent != nil {
					t.Fatalf("low-frequency sharing should not trigger overlap alert at min=%d", m)
				}
			}
		}
	}

	// 2. High-intensity colliding pair (20 overlapping mins, 10 reqs/min = 200 reqs >= 180): MUST fire exactly once!
	alertCount := 0
	for m := 0; m < 22; m++ {
		ts := now.Add(time.Duration(m) * time.Minute)
		cur = ts
		for _, u := range []string{"user:17", "user:22"} {
			for r := 0; r < 5; r++ {
				out := az.ProcessEvent(protocol.TelemetryEvent{
					Kind:            protocol.EventKindRequest,
					NodeID:          "cpa-g",
					Timestamp:       ts.Add(time.Duration(r) * time.Second),
					CallerID:        u,
					CallerDisplay:   u,
					TargetProvider:  "claude",
					TargetAuthID:    "claude-hot.json",
					TargetAuthType:  "oauth",
					EffectiveAction: config.ActionAllow,
				}, pol, enricher)
				if out.OverlapAlertEvent != nil {
					alertCount++
					if out.OverlapAlertEvent.Action != "upstream_auth_overlap_warn" {
						t.Fatalf("unexpected alert action: %s", out.OverlapAlertEvent.Action)
					}
				}
			}
		}
	}
	if alertCount != 1 {
		t.Fatalf("expected exactly 1 overlap alert (with 1h cooldown), got %d", alertCount)
	}

	views := az.ListAuthHealthViews()
	foundHot := false
	for _, v := range views {
		if v.AuthID == "claude-hot.json" {
			foundHot = true
			if !v.OverlapWarned || v.OverlapMins1h < 20 || v.OverlapReqs1h < 180 {
				t.Fatalf("expected OverlapWarned=true on claude-hot.json, got %+v", v)
			}
		}
		if v.AuthID == "claude-safe.json" && v.OverlapWarned {
			t.Fatalf("expected OverlapWarned=false on low-frequency claude-safe.json, got %+v", v)
		}
	}
	if !foundHot {
		t.Fatalf("claude-hot.json missing from auth health views")
	}
}
