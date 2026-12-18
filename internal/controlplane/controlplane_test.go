package controlplane

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/protocol"
	"github.com/MoeForge/moego/json"
)

func newTestService(t *testing.T, newapiURL string) *Service {
	t.Helper()
	cfg := ServerConfig{
		ListenAddr:       ":0",
		SQLitePath:       filepath.Join(t.TempDir(), "guard-cp.db"),
		AgentToken:       "agent-secret-token",
		AdminToken:       "admin-secret-token",
		TrustProxyAuth:   true,
		NewAPIBaseURL:    newapiURL,
		NewAPIAdminToken: "newapi-root-token",
		NewAPIAdminUser:  "1",
	}
	svc, err := NewService(cfg)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	t.Cleanup(svc.Close)
	return svc
}

func TestTokenFingerprintParity(t *testing.T) {
	// Must produce identical tk_<sha256_16> whether raw key has sk- prefix or not.
	raw := "0123456789abcdef0123456789abcdef0123456789abcdef"
	fpNoPrefix := TokenFingerprint(raw)
	fpWithPrefix := TokenFingerprint("sk-" + raw)
	if fpNoPrefix == "" || fpNoPrefix != fpWithPrefix {
		t.Fatalf("expected identical fingerprint, got %q vs %q", fpNoPrefix, fpWithPrefix)
	}
	if !strings.HasPrefix(fpNoPrefix, "tk_") || len(fpNoPrefix) != 19 {
		t.Fatalf("unexpected fingerprint shape: %q", fpNoPrefix)
	}
}

func TestMultiNodeAggregationEnricherAndSnapshotExpansion(t *testing.T) {
	svc := newTestService(t, "")

	fp1 := TokenFingerprint("sk-user42-key-alpha")
	fp2 := TokenFingerprint("sk-user42-key-beta")
	svc.enricher.SeedForTest([]UserMeta{
		{TokenFP: fp1, TokenID: 101, TokenName: "laptop-key", UserID: 42, Username: "alice_reseller", UserGroup: "vip"},
		{TokenFP: fp2, TokenID: 102, TokenName: "server-key", UserID: 42, Username: "alice_reseller", UserGroup: "vip"},
	})

	var alertPayloads []string
	var alertMu sync.Mutex
	svc.alerts.SendOverride = func(_ context.Context, _ string, payload []byte) (int, error) {
		alertMu.Lock()
		alertPayloads = append(alertPayloads, string(payload))
		alertMu.Unlock()
		return http.StatusOK, nil
	}

	// Switch policy to enforce and enable Feishu inspection alerts.
	// In v3.3.0, multi-IP sharing emits an alert-only inspection warning and NEVER auto-bans.
	pol, _, _, _ := svc.GetPolicy()
	pol.GlobalMode = config.GlobalModeEnforce
	pol.MultiIP.Enabled = true
	pol.MultiIP.OverlapSeconds = 60
	pol.MultiIP.AbuseConcurrentSubnets = 3
	pol.Alerting.Enabled = true
	pol.Alerting.WebhookURL = "https://open.feishu.cn/open-apis/bot/v2/hook/test-hook"
	if _, err := svc.UpdatePolicy(context.Background(), pol, "tester"); err != nil {
		t.Fatalf("UpdatePolicy failed: %v", err)
	}

	now := time.Now()
	// Send events from 3 different CPA nodes using 2 different tokens belonging to user:42.
	events := []protocol.TelemetryEvent{
		{
			Kind: protocol.EventKindRequest, NodeID: "cpa-a", Timestamp: now,
			RequestID: "r1", CallerID: "hdr:" + fp1, ClientIP: "11.1.1.10", Subnet: "11.1.1.0/24",
			DetectedClient: config.ClientClaudeCode, DeviceIDHash: "dev-1", UAVariant: "claude-cli/2.1.300",
			ProxyHeaders: []string{"via"}, EffectiveAction: config.ActionAllow,
		},
		{
			Kind: protocol.EventKindRequest, NodeID: "cpa-b", Timestamp: now.Add(5 * time.Second),
			RequestID: "r2", CallerID: "hdr:" + fp2, ClientIP: "22.2.2.20", Subnet: "22.2.2.0/24",
			DetectedClient: config.ClientClaudeCode, DeviceIDHash: "dev-2", UAVariant: "claude-cli/2.1.300",
			EffectiveAction: config.ActionAllow,
		},
		{
			Kind: protocol.EventKindRequest, NodeID: "cpa-z", Timestamp: now.Add(10 * time.Second),
			RequestID: "r3", CallerID: "hdr:" + fp1, ClientIP: "33.3.3.30", Subnet: "33.3.3.0/24",
			DetectedClient: config.ClientClaudeCode, DeviceIDHash: "dev-3", UAVariant: "claude-cli/2.1.300",
			EffectiveAction: config.ActionAllow,
		},
	}

	res := svc.IngestEvents(context.Background(), events)
	if res.Accepted != 3 {
		t.Fatalf("expected accepted=3, got %d", res.Accepted)
	}

	callers := svc.ListCallers("", "alice", 20)
	if len(callers) != 1 {
		t.Fatalf("expected 1 merged user profile, got %d", len(callers))
	}
	c := callers[0]
	if c.CallerID != "user:42" || c.Username != "alice_reseller" {
		t.Fatalf("expected canonical user:42 (alice_reseller), got %q (%q)", c.CallerID, c.Username)
	}
	if len(c.ActiveNodes) != 3 {
		t.Fatalf("expected 3 active nodes, got %v", c.ActiveNodes)
	}
	if len(c.TokenNames) != 2 {
		t.Fatalf("expected 2 merged token names, got %v", c.TokenNames)
	}
	if c.RiskScore != 0 || c.RiskLevel != config.RiskLevelWarn || !containsTag(c.RiskTags, "multi_ip_sharing") {
		t.Fatalf("expected alert-only multi_ip_sharing warning, got score=%d level=%s tags=%v", c.RiskScore, c.RiskLevel, c.RiskTags)
	}
	if _, autoBanned := svc.RuntimeSnapshot().BannedCallers["user:42"]; autoBanned {
		t.Fatalf("expected multi_ip_sharing inspection NEVER to auto-ban")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		alertMu.Lock()
		n := len(alertPayloads)
		alertMu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	alertMu.Lock()
	joinedAlerts := strings.Join(alertPayloads, "\n")
	alertMu.Unlock()
	if !strings.Contains(joinedAlerts, "用户异常巡检提醒") || !strings.Contains(joinedAlerts, "multi_ip_sharing") {
		t.Fatalf("expected Feishu inspection alert for multi_ip_sharing, got: %s", joinedAlerts)
	}

	// Admin manual ban must expand user:42 to BOTH token fingerprints (raw and hdr: prefixed) in RuntimeSnapshot.
	if err := svc.ApplyDecisionAction(context.Background(), "user:42", "ban", "admin confirmed sharing", "admin", 60); err != nil {
		t.Fatalf("manual ban failed: %v", err)
	}
	snap := svc.RuntimeSnapshot()
	for _, k := range []string{"user:42", fp1, "hdr:" + fp1, fp2, "hdr:" + fp2} {
		if _, ok := snap.BannedCallers[k]; !ok {
			t.Fatalf("expected key %q in BannedCallers snapshot, keys=%v", k, snap.BannedCallers)
		}
	}
}

func containsTag(tags []string, want string) bool {
	for _, t := range tags {
		if t == want {
			return true
		}
	}
	return false
}

func TestUpstreamPoisonAttributionAndPassiveDistill(t *testing.T) {
	svc := newTestService(t, "")
	pol, _, _, _ := svc.GetPolicy()
	pol.GlobalMode = config.GlobalModeEnforce
	pol.AntiDistill.MinSamples = 3
	pol.UpstreamMonitor.Enabled = true
	pol.UpstreamMonitor.AutoIsolateEnabled = true
	if _, err := svc.UpdatePolicy(context.Background(), pol, "tester"); err != nil {
		t.Fatalf("UpdatePolicy failed: %v", err)
	}

	now := time.Now()
	// 1) Passive anti-distillation via request + usage correlation by RequestID.
	var batch []protocol.TelemetryEvent
	for i := 0; i < 4; i++ {
		rid := fmt.Sprintf("distill-req-%d", i)
		batch = append(batch,
			protocol.TelemetryEvent{
				Kind: protocol.EventKindRequest, NodeID: "cpa-z", Timestamp: now.Add(time.Duration(i*5) * time.Second),
				RequestID: rid, CallerID: "hdr:tk_distiller000001", ClientIP: "44.4.4.1", Subnet: "44.4.4.0/24",
				DetectedClient: config.ClientClaudeCode, SingleTurn: true, HasTools: false, EffectiveAction: config.ActionAllow,
			},
			protocol.TelemetryEvent{
				Kind: protocol.EventKindUsage, NodeID: "cpa-z", Timestamp: now.Add(time.Duration(i*5+1) * time.Second),
				RequestID: rid, InputTokens: 500, OutputTokens: 2000, CacheRead: 0, CacheCreation: 0,
			},
		)
	}
	svc.IngestEvents(context.Background(), batch)
	callers := svc.ListCallers("", "distiller", 10)
	if len(callers) != 1 {
		t.Fatalf("expected distiller profile, got %d", len(callers))
	}
	if callers[0].UsageSampleCount != 4 || callers[0].RiskScore != 0 || callers[0].RiskLevel != config.RiskLevelWarn || !containsTag(callers[0].RiskTags, "low_cache_bulk") {
		t.Fatalf("expected alert-only low_cache_bulk warning with 4 usage samples, got score=%d level=%s usage=%d tags=%v", callers[0].RiskScore, callers[0].RiskLevel, callers[0].UsageSampleCount, callers[0].RiskTags)
	}
	if _, banned := svc.RuntimeSnapshot().BannedCallers["hdr:tk_distiller000001"]; banned {
		t.Fatalf("expected low_cache_bulk inspection NOT to auto-ban")
	}

	// 2) Upstream OAuth poison attribution -> incident recorded & caller isolated.
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind: protocol.EventKindCompletion, NodeID: "cpa-z", Timestamp: now.Add(30 * time.Second),
			RequestID: "poison-1", CallerID: "hdr:tk_poisoner0000001", ClientIP: "55.5.5.1",
			DetectedClient: config.ClientClaudeCode, TargetProvider: "claude", TargetAuthID: "oauth-acct-99",
			TargetAuthType: "oauth", StatusCode: 403, ErrorSummary: "organization has been disabled due to policy violation",
		},
	})
	incs, err := svc.ListIncidents(context.Background(), "", 20)
	if err != nil {
		t.Fatalf("ListIncidents failed: %v", err)
	}
	if len(incs) != 1 || incs[0].TargetAuthID != "oauth-acct-99" {
		t.Fatalf("expected 1 poison incident for oauth-acct-99, got %+v", incs)
	}
	if _, banned := svc.RuntimeSnapshot().BannedCallers["hdr:tk_poisoner0000001"]; !banned {
		t.Fatalf("expected poisoner caller to be auto-isolated in snapshot")
	}
}

func TestHTTPAPIAuthSnapshotETagGzipAndManualNewAPIBan(t *testing.T) {
	var newapiCalls atomic.Int32
	mockNewAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/user/manage" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer newapi-root-token" || r.Header.Get("New-Api-User") != "1" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		newapiCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"message":""}`))
	}))
	defer mockNewAPI.Close()

	svc := newTestService(t, mockNewAPI.URL)
	srv := NewServer(svc, []byte("<html>v3 console</html>"))
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Agent endpoint requires X-Guard-Agent-Token.
	resp, err := http.Get(ts.URL + "/api/v1/runtime/snapshot")
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without agent token, got %d", resp.StatusCode)
	}

	// 2. Snapshot ETag & 304 Not Modified.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/runtime/snapshot", nil)
	req.Header.Set("X-Guard-Agent-Token", "agent-secret-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("snapshot request failed: %v", err)
	}
	etag := resp.Header.Get("ETag")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || etag == "" {
		t.Fatalf("expected 200 with ETag, got status=%d etag=%q", resp.StatusCode, etag)
	}

	req304, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/runtime/snapshot", nil)
	req304.Header.Set("X-Guard-Agent-Token", "agent-secret-token")
	req304.Header.Set("If-None-Match", etag)
	resp304, err := http.DefaultClient.Do(req304)
	if err != nil {
		t.Fatalf("snapshot 304 request failed: %v", err)
	}
	_ = resp304.Body.Close()
	if resp304.StatusCode != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified, got %d", resp304.StatusCode)
	}

	// 3. Gzip NDJSON batch ingestion + heartbeat.
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	evLine, _ := json.Marshal(protocol.TelemetryEvent{
		Kind: protocol.EventKindBlock, NodeID: "cpa-z", CallerID: "hdr:tk_gz001",
		DetectedClient: config.ClientClaudeCode, EffectiveAction: config.ActionReject, Reason: "spoofed_client",
	})
	_, _ = gw.Write(evLine)
	_, _ = gw.Write([]byte("\n"))
	_ = gw.Close()

	reqIn, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/ingest/events", &gzBuf)
	reqIn.Header.Set("X-Guard-Agent-Token", "agent-secret-token")
	reqIn.Header.Set("Content-Encoding", "gzip")
	respIn, err := http.DefaultClient.Do(reqIn)
	if err != nil {
		t.Fatalf("ingest failed: %v", err)
	}
	_ = respIn.Body.Close()
	if respIn.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from gzip ingest, got %d", respIn.StatusCode)
	}

	// 4. Admin API accepts Nginx proxy auth (X-Guard-Admin-Verified: 1) and enforces confirm=true on NewAPI ban.
	reqBadConfirm, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/admin/newapi/user-action",
		strings.NewReader(`{"user_id":42,"action":"disable","reason":"abuse","confirm":false}`))
	reqBadConfirm.Header.Set("X-Guard-Admin-Verified", "1")
	respBad, _ := http.DefaultClient.Do(reqBadConfirm)
	_ = respBad.Body.Close()
	if respBad.StatusCode != http.StatusBadRequest || newapiCalls.Load() != 0 {
		t.Fatalf("expected 400 when confirm=false, got status=%d calls=%d", respBad.StatusCode, newapiCalls.Load())
	}

	reqConfirm, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/admin/newapi/user-action",
		strings.NewReader(`{"user_id":42,"action":"disable","reason":"confirmed proxy reseller","confirm":true}`))
	reqConfirm.Header.Set("X-Guard-Admin-Verified", "1")
	respOK, _ := http.DefaultClient.Do(reqConfirm)
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK || newapiCalls.Load() != 1 {
		t.Fatalf("expected 200 and 1 NewAPI call, got status=%d calls=%d", respOK.StatusCode, newapiCalls.Load())
	}

	// 5. Prometheus /metrics renders without error.
	respMet, err := http.Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatalf("metrics failed: %v", err)
	}
	_ = respMet.Body.Close()
	if respMet.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from /metrics, got %d", respMet.StatusCode)
	}
}

func TestCachedClaudeCodeOutputInputRatioNoFalsePositive(t *testing.T) {
	svc := newTestService(t, "")
	pol, _, _, _ := svc.GetPolicy()
	pol.AntiDistill.Enabled = true
	pol.AntiDistill.MinSamples = 5
	pol.AntiDistill.LowCacheHitRatio = 0.25
	pol.AntiDistill.HighOutputInputRatio = 0.60
	if _, err := svc.UpdatePolicy(context.Background(), pol, "tester"); err != nil {
		t.Fatalf("UpdatePolicy failed: %v", err)
	}

	now := time.Now()
	// 1. Realistic cached Claude Code session: uncached input=2, cache_read=140000, cache_creation=3000, output=600.
	// Previously output/input divided by input=2 -> ratio 300.0 (false positive output_input_inversion!).
	var events []protocol.TelemetryEvent
	for i := 0; i < 6; i++ {
		reqID := fmt.Sprintf("cc-req-%d", i)
		ts := now.Add(time.Duration(i*15) * time.Second)
		events = append(events,
			protocol.TelemetryEvent{
				Kind: protocol.EventKindRequest, NodeID: "cpa-c", Timestamp: ts,
				RequestID: reqID, CallerID: "user:17", CallerDisplay: "zhujunwei_dxm",
				ClientIP: "223.223.178.6", Subnet: "223.223.178.0/24",
				DetectedClient: config.ClientClaudeCode, DeviceIDHash: "dev-cc",
				UAVariant:    "claude-cli/2.1.347 (external, cli)",
				MessageCount: 40 + i, HasTools: true, HasToolResult: true,
				EffectiveAction: config.ActionAllow,
			},
			protocol.TelemetryEvent{
				Kind: protocol.EventKindUsage, NodeID: "cpa-c", Timestamp: ts.Add(3 * time.Second),
				RequestID: reqID, InputTokens: 2, OutputTokens: 600,
				CacheRead: 140000, CacheCreation: 3000,
			},
		)
	}

	// 2. Genuine uncached distiller: input=150, cache_read=0, cache_creation=0, output=600 (ratio=4.0).
	for i := 0; i < 6; i++ {
		reqID := fmt.Sprintf("dist-req-%d", i)
		ts := now.Add(time.Duration(i*10) * time.Second)
		events = append(events,
			protocol.TelemetryEvent{
				Kind: protocol.EventKindRequest, NodeID: "cpa-c", Timestamp: ts,
				RequestID: reqID, CallerID: "user:99", CallerDisplay: "distiller",
				ClientIP: "198.51.100.10", Subnet: "198.51.100.0/24",
				DetectedClient: config.ClientGeneric, DeviceIDHash: "dev-dist",
				UAVariant:    "python-requests/2.31",
				MessageCount: 1, SingleTurn: true, HasTools: false, HasToolResult: false,
				EffectiveAction: config.ActionAudit,
			},
			protocol.TelemetryEvent{
				Kind: protocol.EventKindUsage, NodeID: "cpa-c", Timestamp: ts.Add(2 * time.Second),
				RequestID: reqID, InputTokens: 150, OutputTokens: 600,
				CacheRead: 0, CacheCreation: 0,
			},
		)
	}

	svc.IngestEvents(context.Background(), events)

	ccList := svc.ListCallers("", "zhujunwei", 10)
	if len(ccList) != 1 {
		t.Fatalf("expected 1 Claude Code caller, got %d", len(ccList))
	}
	cc := ccList[0]
	if cc.RiskScore != 0 || cc.RiskLevel != config.RiskLevelNormal || len(cc.RiskTags) != 0 {
		t.Fatalf("expected clean normal profile for genuine cached Claude Code user, got score=%d level=%s tags=%v ratio=%.4f", cc.RiskScore, cc.RiskLevel, cc.RiskTags, cc.OutputInputRatio)
	}
	if cc.CacheHitRatio < 0.95 || cc.CacheHitRatio > 0.99 {
		t.Fatalf("expected realistic cache hit ratio ~0.979 including cache_creation, got %.4f", cc.CacheHitRatio)
	}
	if cc.OutputInputRatio >= 0.01 {
		t.Fatalf("expected tiny output/input ratio ~0.0042, got %.4f", cc.OutputInputRatio)
	}

	distList := svc.ListCallers("", "distiller", 10)
	if len(distList) != 1 {
		t.Fatalf("expected 1 distiller caller, got %d", len(distList))
	}
	dist := distList[0]
	if dist.OutputInputRatio < 3.9 {
		t.Fatalf("expected distiller output/input ratio ~4.0, got %.4f", dist.OutputInputRatio)
	}
	if !containsTag(dist.RiskTags, "low_cache_bulk") {
		t.Fatalf("expected distiller to trigger low_cache_bulk, got tags=%v", dist.RiskTags)
	}
}

func TestCodexInclusiveCacheAndPerNodeModeOverride(t *testing.T) {
	svc := newTestService(t, "")
	pol, _, _, _ := svc.GetPolicy()
	pol.GlobalMode = config.GlobalModeAudit
	pol.NodeModes = map[string]string{
		"cpa-i": config.GlobalModeEnforce,
		"cpa-z": config.GlobalModeBypass,
		"bad":   "invalid_mode",
	}
	if _, err := svc.UpdatePolicy(context.Background(), pol, "tester"); err != nil {
		t.Fatalf("UpdatePolicy failed: %v", err)
	}

	snap := svc.RuntimeSnapshot()
	if snap.EffectiveModeForNode("cpa-i") != config.GlobalModeEnforce {
		t.Fatalf("expected cpa-i=enforce, got %q", snap.EffectiveModeForNode("cpa-i"))
	}
	if snap.EffectiveModeForNode("cpa-z") != config.GlobalModeBypass {
		t.Fatalf("expected cpa-z=bypass, got %q", snap.EffectiveModeForNode("cpa-z"))
	}
	if snap.EffectiveModeForNode("cpa-a") != config.GlobalModeAudit {
		t.Fatalf("expected cpa-a=audit (global fallback), got %q", snap.EffectiveModeForNode("cpa-a"))
	}
	if _, exists := snap.NodeModes["bad"]; exists {
		t.Fatalf("expected invalid node mode to be stripped, got %+v", snap.NodeModes)
	}

	// Verify OpenAI/Codex inclusive cached_tokens does not halve cache_hit_ratio.
	now := time.Now()
	var events []protocol.TelemetryEvent
	for i := 0; i < 6; i++ {
		reqID := fmt.Sprintf("codex-req-%d", i)
		ts := now.Add(time.Duration(i*15) * time.Second)
		events = append(events,
			protocol.TelemetryEvent{
				Kind: protocol.EventKindRequest, NodeID: "cpa-a", Timestamp: ts,
				RequestID: reqID, CallerID: "user:18", CallerDisplay: "hejie01_dxm",
				ClientIP: "11.22.33.44", Subnet: "11.22.33.0/24",
				DetectedClient: config.ClientCodex, UAVariant: "codex_cli_rs/0.154.0",
				MessageCount: 25 + i, HasTools: true, HasToolResult: true,
				EffectiveAction: config.ActionAllow,
			},
			protocol.TelemetryEvent{
				Kind: protocol.EventKindUsage, NodeID: "cpa-a", Timestamp: ts.Add(2 * time.Second),
				RequestID: reqID, InputTokens: 100000, OutputTokens: 200,
				CacheRead: 99000, // Even when CacheInclusive is false (CPA v8.0.80 sets both CacheReadTokens and CachedTokens for Codex).
			},
		)
	}
	svc.IngestEvents(context.Background(), events)

	got := svc.ListCallers("", "hejie01", 10)
	if len(got) != 1 {
		t.Fatalf("expected 1 codex caller, got %d", len(got))
	}
	if got[0].CacheHitRatio < 0.985 || got[0].CacheHitRatio > 0.995 {
		t.Fatalf("expected inclusive Codex cache_hit_ratio ~0.99, got %.4f", got[0].CacheHitRatio)
	}
	if got[0].OutputInputRatio < 0.0019 || got[0].OutputInputRatio > 0.0021 {
		t.Fatalf("expected Codex output_input_ratio ~0.0020, got %.4f", got[0].OutputInputRatio)
	}
}

func TestUpstreamProxyAnd5xxAlertsTriggeredWithCooldown(t *testing.T) {
	svc := newTestService(t, "")
	var sent int32
	var payloadVal atomic.Value
	svc.alerts.SendOverride = func(_ context.Context, _ string, payload []byte) (int, error) {
		payloadVal.Store(string(payload))
		atomic.AddInt32(&sent, 1)
		return http.StatusOK, nil
	}

	pol, _, _, _ := svc.GetPolicy()
	pol.Alerting.Enabled = true
	pol.Alerting.WebhookURL = "https://open.feishu.cn/open-apis/bot/v2/hook/test-hook"
	pol.Alerting.MinLevel = config.RiskLevelBlock
	pol.Alerting.CooldownSeconds = 300
	pol.UpstreamMonitor.Enabled = true
	pol.UpstreamMonitor.AlertOnPoison = true
	if _, err := svc.UpdatePolicy(context.Background(), pol, "tester"); err != nil {
		t.Fatalf("UpdatePolicy failed: %v", err)
	}

	now := time.Now()
	// Two identical SOCKS5 proxy auth failures on cpa-g within 5s -> alert once immediately, second deduplicated.
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind: protocol.EventKindCompletion, NodeID: "cpa-g", Timestamp: now,
			RequestID: "r1", TraceID: "t1", CallerID: "user:37", CallerDisplay: "tantomark_internal",
			StatusCode: 500, Outcome: "failed", TargetProvider: "claude", TargetAuthType: "oauth",
			TargetAuthID: "claude-fe293746-ericclaude548@gmail.com.json",
			ErrorSummary: `Post "https://api.anthropic.com/v1/messages": socks connect tcp 103.120.22.79:8991: username/password authentication failed`,
		},
		{
			Kind: protocol.EventKindCompletion, NodeID: "cpa-g", Timestamp: now.Add(3 * time.Second),
			RequestID: "r2", TraceID: "t2", CallerID: "user:37", CallerDisplay: "tantomark_internal",
			StatusCode: 500, Outcome: "failed", TargetProvider: "claude", TargetAuthType: "oauth",
			TargetAuthID: "claude-fe293746-ericclaude548@gmail.com.json",
			ErrorSummary: `Post "https://api.anthropic.com/v1/messages": socks connect tcp 103.120.22.79:8991: username/password authentication failed`,
		},
	})

	// Wait briefly for async dispatcher goroutine.
	deadline := time.Now().Add(2 * time.Second)
	for atomic.LoadInt32(&sent) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if got := atomic.LoadInt32(&sent); got != 1 {
		t.Fatalf("expected exactly 1 deduplicated proxy alert, got %d", got)
	}
	lastPayload, _ := payloadVal.Load().(string)
	if !strings.Contains(lastPayload, "上游代理/链路故障告警") || !strings.Contains(lastPayload, "cpa-g") {
		t.Fatalf("expected Feishu proxy outage card for cpa-g, got: %s", lastPayload)
	}
}

func TestAuthHealthContentFilterAndNodeOfflineRecovery(t *testing.T) {
	svc := newTestService(t, "")
	var sentPayloads []string
	var mu sync.Mutex
	svc.alerts.SendOverride = func(_ context.Context, _ string, payload []byte) (int, error) {
		mu.Lock()
		sentPayloads = append(sentPayloads, string(payload))
		mu.Unlock()
		return http.StatusOK, nil
	}

	pol, _, _, _ := svc.GetPolicy()
	pol.Alerting.Enabled = true
	pol.Alerting.WebhookURL = "https://open.feishu.cn/open-apis/bot/v2/hook/test-hook"
	pol.Alerting.MinLevel = config.RiskLevelBlock
	pol.UpstreamMonitor.Enabled = true
	pol.UpstreamMonitor.AlertOnPoison = true
	pol.ModelRateLimits = []protocol.ModelRateLimitRule{
		{
			Name: "fable限流", ModelPattern: "claude-fable-5*",
			Scope: protocol.LimitScopePerOAuthAuth, Enabled: true,
			MaxConcurrency: 2, MaxRPM: 10, MaxRPH: 120, FallbackOnExceed: true,
		},
	}
	if _, err := svc.UpdatePolicy(context.Background(), pol, "tester"); err != nil {
		t.Fatalf("UpdatePolicy failed: %v", err)
	}
	snap := svc.RuntimeSnapshot()
	if len(snap.ModelRateLimits) != 1 || snap.ModelRateLimits[0].ModelPattern != "claude-fable-5*" {
		t.Fatalf("expected model_rate_limits in snapshot, got %+v", snap.ModelRateLimits)
	}

	// 1. Ingest 3 callers hitting the same OAuth credential + 1 content filtering rejection.
	now := time.Now()
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind: protocol.EventKindRequest, NodeID: "cpa-d", Timestamp: now,
			RequestID: "req-1", CallerID: "user:8", CallerDisplay: "hejie_dxm",
			DetectedClient: config.ClientClaudeCode, TargetProvider: "claude",
			TargetAuthID: "claude-test.json", TargetAuthType: "oauth", EffectiveAction: config.ActionAllow,
		},
		{
			Kind: protocol.EventKindRequest, NodeID: "cpa-d", Timestamp: now.Add(time.Second),
			RequestID: "req-2", CallerID: "user:12", CallerDisplay: "xuzhihong_dxm",
			DetectedClient: config.ClientClaudeCode, TargetProvider: "claude",
			TargetAuthID: "claude-test.json", TargetAuthType: "oauth", EffectiveAction: config.ActionAllow,
		},
		{
			Kind: protocol.EventKindRequest, NodeID: "cpa-d", Timestamp: now.Add(2 * time.Second),
			RequestID: "req-3", CallerID: "user:26", CallerDisplay: "dongdong_internal",
			DetectedClient: config.ClientClaudeCode, TargetProvider: "claude",
			TargetAuthID: "claude-test.json", TargetAuthType: "oauth", EffectiveAction: config.ActionAllow,
		},
		{
			Kind: protocol.EventKindCompletion, NodeID: "cpa-d", Timestamp: now.Add(3 * time.Second),
			RequestID: "req-3", CallerID: "user:26", CallerDisplay: "dongdong_internal",
			StatusCode: 502, Outcome: "failed", TargetProvider: "claude",
			TargetAuthID: "claude-test.json", TargetAuthType: "oauth",
			ErrorSummary: `{"type":"error","error":{"type":"invalid_request_error","message":"Output blocked by content filtering policy"}}`,
		},
		{
			Kind: protocol.EventKindCompletion, NodeID: "cpa-d", Timestamp: now.Add(4 * time.Second),
			RequestID: "req-4", CallerID: "user:26", CallerDisplay: "dongdong_internal",
			StatusCode: 400, Outcome: "failed", TargetProvider: "claude",
			TargetAuthID: "claude-test.json", TargetAuthType: "oauth",
			ErrorSummary: `claude refusal (cyber): Cyber safeguards flagged this message. If this is legitimate security work, you can apply for the Cyber Verification Program.`,
		},
		{
			Kind: protocol.EventKindCompletion, NodeID: "cpa-d", Timestamp: now.Add(5 * time.Second),
			RequestID: "req-5", CallerID: "user:26", CallerDisplay: "dongdong_internal",
			StatusCode: 400, Outcome: "failed", TargetProvider: "claude",
			TargetAuthID: "claude-test.json", TargetAuthType: "oauth",
			ErrorSummary: `claude refusal (reasoning_extraction): This request was blocked as it seems to violate Anthropic's Terms of Service restrictions on reverse engineering.`,
		},
	})

	health := svc.ListAuthHealth()
	if len(health) != 1 {
		t.Fatalf("expected 1 oauth auth health entry, got %d", len(health))
	}
	if health[0].ActiveCallers24h != 3 || health[0].ContentFilter24h != 3 || health[0].HealthStatus != AuthHealthOverloaded {
		t.Fatalf("unexpected auth health: %+v", health[0])
	}

	callers := svc.ListCallers("", "dongdong", 5)
	if len(callers) != 1 || callers[0].RiskLevel != config.RiskLevelWarn || !containsTag(callers[0].RiskTags, "content_safety_violation") {
		t.Fatalf("expected content_safety_violation warning tag for 3 refusal hits, got %+v", callers)
	}

	// 2. Test node offline (>60s) and recovery Feishu alerts via controllable clock.
	base := time.Now()
	svc.nowFunc = func() time.Time { return base }
	svc.RecordHeartbeat(protocol.NodeHeartbeat{NodeID: "cpa-i", AgentVersion: "3.1.0", GlobalMode: "enforce"})
	svc.nowFunc = func() time.Time { return base.Add(75 * time.Second) }
	svc.checkNodeLiveness()
	svc.nowFunc = func() time.Time { return base.Add(90 * time.Second) }
	svc.RecordHeartbeat(protocol.NodeHeartbeat{NodeID: "cpa-i", AgentVersion: "3.1.0", GlobalMode: "enforce"})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(sentPayloads)
		mu.Unlock()
		if n >= 3 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	mu.Lock()
	joined := strings.Join(sentPayloads, "\n")
	count := len(sentPayloads)
	mu.Unlock()
	if count < 3 {
		t.Fatalf("expected >=3 alerts (content_filter, node_offline, node_recovered), got %d", count)
	}
	for _, want := range []string{"上游内容安全 / Usage Policy 审查告警", "CPA 节点失联离线告警", "CPA 节点恢复在线通知"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing expected Feishu card %q in payloads", want)
		}
	}

	// 3. Verify audit event pagination (limit/offset returned) and case-insensitive search.
	page1, err := svc.QueryEvents(context.Background(), AuditEventFilter{Query: "CONTENT FILTERING", Limit: 1, Offset: 0})
	if err != nil {
		t.Fatalf("QueryEvents failed: %v", err)
	}
	if page1.Total != 1 || page1.Limit != 1 || page1.Offset != 0 || len(page1.Events) != 1 {
		t.Fatalf("expected case-insensitive match with limit=1 offset=0, got %+v", page1)
	}

	// 4. Verify plugin-local 429 ("request terminated by plugin") is never miscounted as upstream 429,
	// and DismissAuthHealth cleanly removes a retired credential from the 24h health dashboard.
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind: protocol.EventKindCompletion, NodeID: "cpa-d", Timestamp: now.Add(6 * time.Second),
			RequestID: "req-local-429", CallerID: "user:26", CallerDisplay: "dongdong_internal",
			StatusCode: 429, Outcome: "failed", TargetProvider: "claude",
			TargetAuthID: "claude-test.json", TargetAuthType: "oauth",
			ErrorSummary: "request terminated by plugin",
		},
	})
	healthAfterLocal := svc.ListAuthHealth()
	if len(healthAfterLocal) != 1 || healthAfterLocal[0].RateLimit42924h != 0 {
		t.Fatalf("expected plugin-local 429 not counted as upstream 429, got %+v", healthAfterLocal)
	}
	if err := svc.DismissAuthHealth(context.Background(), "cpa-d", "claude-test.json"); err != nil {
		t.Fatalf("DismissAuthHealth failed: %v", err)
	}
	if got := svc.ListAuthHealth(); len(got) != 0 {
		t.Fatalf("expected dismissed auth to be removed from auth-health, got %+v", got)
	}
}

func TestContentFilterAutoBanCyberReasoningAndNewAPISync(t *testing.T) {
	var newapiCalls atomic.Int32
	mockNewAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/user/manage" && r.Method == http.MethodPost {
			newapiCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"message":""}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer mockNewAPI.Close()

	dbPath := filepath.Join(t.TempDir(), "cf-autoban.db")
	svc, err := NewService(ServerConfig{
		ListenAddr:       ":0",
		SQLitePath:       dbPath,
		AgentToken:       "agent-tok",
		AdminToken:       "admin-tok",
		NewAPIBaseURL:    mockNewAPI.URL,
		NewAPIAdminToken: "newapi-tok",
		NewAPIAdminUser:  "1",
	})
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	t.Cleanup(svc.Close)

	var alertPayloads []string
	var mu sync.Mutex
	svc.alerts.SendOverride = func(_ context.Context, _ string, payload []byte) (int, error) {
		mu.Lock()
		alertPayloads = append(alertPayloads, string(payload))
		mu.Unlock()
		return http.StatusOK, nil
	}

	fpCyber := TokenFingerprint("sk-cyber-user-key")
	fpReason := TokenFingerprint("sk-reason-user-key")
	fpWhite := TokenFingerprint("sk-white-user-key")
	svc.enricher.SeedForTest([]UserMeta{
		{TokenFP: fpCyber, TokenID: 1, TokenName: "cyber-k", UserID: 32, Username: "cyber_tester"},
		{TokenFP: fpReason, TokenID: 2, TokenName: "reason-k", UserID: 17, Username: "reason_tester"},
		{TokenFP: fpWhite, TokenID: 3, TokenName: "white-k", UserID: 99, Username: "boss_whitelist"},
	})

	pol, _, _, _ := svc.GetPolicy()
	pol.GlobalMode = config.GlobalModeEnforce
	pol.WhitelistCallers = []string{"user:99"}
	pol.Alerting.Enabled = true
	pol.Alerting.WebhookURL = "https://open.feishu.cn/open-apis/bot/v2/hook/test-hook"
	pol.Alerting.MinLevel = config.RiskLevelBlock
	pol.UpstreamMonitor.Enabled = true
	pol.UpstreamMonitor.AlertOnPoison = true
	pol.UpstreamMonitor.ContentFilterAutoBanEnabled = true
	pol.UpstreamMonitor.ContentFilterAutoBanKeywords = []string{
		"claude refusal (cyber)",
		"claude refusal (reasoning_extraction)",
		"custom policy sentinel",
	}
	pol.UpstreamMonitor.ContentFilterAutoBanThreshold = 1
	pol.UpstreamMonitor.ContentFilterAutoBanMinutes = 0 // permanent until manual unban
	pol.UpstreamMonitor.ContentFilterAutoDisableNewAPI = false
	if _, err := svc.UpdatePolicy(context.Background(), pol, "tester"); err != nil {
		t.Fatalf("UpdatePolicy failed: %v", err)
	}

	now := time.Now()
	// 1. Cyber refusal -> 1-hit permanent CPA block, OAuth account stays overloaded (NOT poisoned), NewAPI not called when flag=false.
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind: protocol.EventKindCompletion, NodeID: "cpa-l", Timestamp: now,
			RequestID: "cf-cyber-1", TraceID: "tr-cyber-1", CallerID: "hdr:" + fpCyber,
			ClientIP: "198.51.100.2", DetectedClient: config.ClientClaudeCode,
			TargetProvider: "claude", TargetAuthID: "claude-healthy-acct.json", TargetAuthType: "oauth",
			UpstreamModel: "claude-opus-5-5", StatusCode: 400, Outcome: "failed",
			ErrorSummary: "claude refusal (cyber): Cyber safeguards flagged this message.",
		},
		// Whitelisted caller must NOT be banned even on cyber refusal.
		{
			Kind: protocol.EventKindCompletion, NodeID: "cpa-l", Timestamp: now.Add(time.Second),
			RequestID: "cf-white-1", CallerID: "hdr:" + fpWhite,
			ClientIP: "198.51.100.3", DetectedClient: config.ClientClaudeCode,
			TargetProvider: "claude", TargetAuthID: "claude-healthy-acct.json", TargetAuthType: "oauth",
			UpstreamModel: "claude-opus-5-5", StatusCode: 400, Outcome: "failed",
			ErrorSummary: "claude refusal (cyber): Cyber safeguards flagged this message.",
		},
	})

	snap := svc.RuntimeSnapshot()
	decCyber, ok := snap.BannedCallers["user:32"]
	if !ok || !decCyber.Active || decCyber.Action != protocol.DecisionBlock || decCyber.ExpiresAt != nil || decCyber.Source != protocol.DecisionSourceAutoContentSafety {
		t.Fatalf("expected permanent auto_content_safety block for user:32, got ok=%v dec=%+v", ok, decCyber)
	}
	if _, expandedOK := snap.BannedCallers["hdr:"+fpCyber]; !expandedOK {
		t.Fatalf("expected expanded token fingerprint in BannedCallers")
	}
	if _, whiteBanned := snap.BannedCallers["user:99"]; whiteBanned {
		t.Fatalf("expected whitelisted user:99 NOT to be auto-banned")
	}
	if newapiCalls.Load() != 0 {
		t.Fatalf("expected 0 NewAPI calls when content_filter_auto_disable_newapi=false, got %d", newapiCalls.Load())
	}

	// Healthy OAuth account must NOT be marked poisoned.
	health := svc.ListAuthHealth()
	if len(health) != 1 || health[0].PoisonCount24h != 0 || health[0].HealthStatus == AuthHealthPoisoned {
		t.Fatalf("expected content_filter not to mislabel OAuth credential as poisoned, got %+v", health)
	}

	// 2. Enable NewAPI auto-disable + test reasoning_extraction -> CPA block + NewAPI disable (idempotent on 2nd hit).
	pol.UpstreamMonitor.ContentFilterAutoDisableNewAPI = true
	if _, err := svc.UpdatePolicy(context.Background(), pol, "tester"); err != nil {
		t.Fatalf("UpdatePolicy failed: %v", err)
	}
	for i := 0; i < 2; i++ {
		svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
			{
				Kind: protocol.EventKindCompletion, NodeID: "cpa-c", Timestamp: now.Add(time.Duration(5+i) * time.Second),
				RequestID: fmt.Sprintf("cf-reason-%d", i), CallerID: "hdr:" + fpReason,
				ClientIP: "198.51.100.4", DetectedClient: config.ClientClaudeCode,
				TargetProvider: "claude", TargetAuthID: "claude-healthy-acct.json", TargetAuthType: "oauth",
				UpstreamModel: "claude-opus-5-5", StatusCode: 400, Outcome: "failed",
				ErrorSummary: "claude refusal (reasoning_extraction): This request was blocked.",
			},
		})
	}
	decReason, okReason := svc.RuntimeSnapshot().BannedCallers["user:17"]
	if !okReason || !decReason.NewAPIBanned || decReason.ExpiresAt != nil {
		t.Fatalf("expected permanent block with NewAPIBanned=true for user:17, got ok=%v dec=%+v", okReason, decReason)
	}
	if newapiCalls.Load() != 1 {
		t.Fatalf("expected idempotent 1 NewAPI disable call across 2 hits, got %d", newapiCalls.Load())
	}

	// 3. Threshold=2 + custom non-hardcoded keyword: 1st hit must NOT ban, 2nd hit must ban.
	pol.UpstreamMonitor.ContentFilterAutoBanThreshold = 2
	pol.UpstreamMonitor.ContentFilterAutoDisableNewAPI = false
	if _, err := svc.UpdatePolicy(context.Background(), pol, "tester"); err != nil {
		t.Fatalf("UpdatePolicy failed: %v", err)
	}
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind: protocol.EventKindCompletion, NodeID: "cpa-a", Timestamp: now.Add(10 * time.Second),
			RequestID: "cf-custom-1", CallerID: "user:55", CallerDisplay: "custom_user",
			TargetProvider: "claude", TargetAuthID: "claude-healthy-acct.json", TargetAuthType: "oauth",
			StatusCode: 400, Outcome: "failed", ErrorSummary: "upstream custom policy sentinel triggered",
		},
	})
	if _, banned := svc.RuntimeSnapshot().BannedCallers["user:55"]; banned {
		t.Fatalf("expected user:55 not banned after 1 hit when threshold=2")
	}
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind: protocol.EventKindCompletion, NodeID: "cpa-a", Timestamp: now.Add(12 * time.Second),
			RequestID: "cf-custom-2", CallerID: "user:55", CallerDisplay: "custom_user",
			TargetProvider: "claude", TargetAuthID: "claude-healthy-acct.json", TargetAuthType: "oauth",
			StatusCode: 400, Outcome: "failed", ErrorSummary: "upstream custom policy sentinel triggered",
		},
	})
	if _, banned := svc.RuntimeSnapshot().BannedCallers["user:55"]; !banned {
		t.Fatalf("expected user:55 banned after 2nd hit when threshold=2")
	}

	// 4. Verify Feishu cards were sent for auto-bans.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(alertPayloads)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	mu.Lock()
	joined := strings.Join(alertPayloads, "\n")
	mu.Unlock()
	for _, want := range []string{"高危内容安全拒答 · 已自动封禁账号", "已在全集群 CPA 永久封禁", "已同步禁用 NewAPI 源头账号"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing expected Feishu content %q in payloads: %s", want, joined)
		}
	}

	// 5. Simulate control-plane restart: permanently banned callers must remain visible in ListCallers for manual unban.
	svc2, err := NewService(ServerConfig{ListenAddr: ":0", SQLitePath: dbPath})
	if err != nil {
		t.Fatalf("restart NewService failed: %v", err)
	}
	defer svc2.Close()
	bannedViews := svc2.ListCallers("banned", "", 20)
	if len(bannedViews) < 3 {
		t.Fatalf("expected persisted banned callers visible after restart, got %d (%+v)", len(bannedViews), bannedViews)
	}
}

func TestAdminAPIAndConsoleGzipCompression(t *testing.T) {
	svc := newTestService(t, "")
	html := "<html><body>" + strings.Repeat("client-guard-console-payload ", 128) + "</body></html>"
	srv := NewServer(svc, []byte(html))
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Disable automatic Go Transport decompression so we inspect the raw gzip response headers & body.
	rawClient := &http.Client{Transport: &http.Transport{DisableCompression: true}}

	// 1. Pre-compressed console SPA HTML.
	reqHTML, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	reqHTML.Header.Set("Accept-Encoding", "gzip")
	respHTML, err := rawClient.Do(reqHTML)
	if err != nil {
		t.Fatalf("GET / failed: %v", err)
	}
	defer func() { _ = respHTML.Body.Close() }()
	if respHTML.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzip Content-Encoding on /, got %q", respHTML.Header.Get("Content-Encoding"))
	}
	gr, errGR := gzip.NewReader(respHTML.Body)
	if errGR != nil {
		t.Fatalf("gzip.NewReader on / failed: %v", errGR)
	}
	var decoded bytes.Buffer
	_, _ = decoded.ReadFrom(gr)
	_ = gr.Close()
	if decoded.String() != html {
		t.Fatalf("decoded HTML mismatch: len=%d want=%d", decoded.Len(), len(html))
	}

	// 2. Gzipped admin events JSON API.
	reqEv, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/admin/events?limit=50&offset=0", nil)
	reqEv.Header.Set("Accept-Encoding", "gzip")
	reqEv.Header.Set("X-Guard-Admin-Verified", "1")
	respEv, err := rawClient.Do(reqEv)
	if err != nil {
		t.Fatalf("GET /api/v1/admin/events failed: %v", err)
	}
	defer func() { _ = respEv.Body.Close() }()
	if respEv.StatusCode != http.StatusOK || respEv.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected 200 gzip on /api/v1/admin/events, got status=%d encoding=%q", respEv.StatusCode, respEv.Header.Get("Content-Encoding"))
	}
	gr2, errGR2 := gzip.NewReader(respEv.Body)
	if errGR2 != nil {
		t.Fatalf("gzip.NewReader on /events failed: %v", errGR2)
	}
	var evBuf bytes.Buffer
	_, _ = evBuf.ReadFrom(gr2)
	_ = gr2.Close()
	var page AuditEventPage
	if errDec := json.Unmarshal(evBuf.Bytes(), &page); errDec != nil {
		t.Fatalf("invalid JSON after gunzip: %v", errDec)
	}
}

func TestCallerProfilePersistenceAndPerCallerFallbackSanitization(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "persist-v330.db")
	svc, err := NewService(ServerConfig{
		ListenAddr: ":0",
		SQLitePath: dbPath,
	})
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	// 1. UpdatePolicy must force FallbackOnExceed=false for per_caller and per_node scopes,
	// while keeping FallbackOnExceed=true for per_oauth_auth.
	pol, _, _, _ := svc.GetPolicy()
	pol.ModelRateLimits = []protocol.ModelRateLimitRule{
		{ID: "r-oauth", Name: "oauth-rule", ModelPattern: "claude-opus-*", Scope: protocol.LimitScopePerOAuthAuth, Enabled: true, MaxRPH: 300, FallbackOnExceed: true},
		{ID: "r-caller", Name: "caller-rule", ModelPattern: "claude-opus-*", Scope: protocol.LimitScopePerCaller, Enabled: true, MaxRPH: 150, FallbackOnExceed: true},
		{ID: "r-node", Name: "node-rule", ModelPattern: "*", Scope: protocol.LimitScopePerNode, Enabled: true, MaxRPH: 600, FallbackOnExceed: true},
	}
	if _, err := svc.UpdatePolicy(context.Background(), pol, "tester"); err != nil {
		t.Fatalf("UpdatePolicy failed: %v", err)
	}
	savedPol, _, _, _ := svc.GetPolicy()
	if !savedPol.ModelRateLimits[0].FallbackOnExceed {
		t.Fatalf("expected per_oauth_auth to preserve fallback_on_exceed=true")
	}
	if savedPol.ModelRateLimits[1].FallbackOnExceed {
		t.Fatalf("expected per_caller fallback_on_exceed to be sanitized to false")
	}
	if savedPol.ModelRateLimits[2].FallbackOnExceed {
		t.Fatalf("expected per_node fallback_on_exceed to be sanitized to false")
	}

	// 2. Ingest activity spanning 3 distinct hours + 1 content filter hit, then shut down cleanly.
	now := time.Now().Truncate(time.Minute)
	fp := TokenFingerprint("sk-persist-user40")
	svc.enricher.SeedForTest([]UserMeta{
		{TokenFP: fp, TokenID: 40, TokenName: "work-key", UserID: 40, Username: "leopodwang_internal", UserGroup: "internal"},
	})
	svc.IngestEvents(context.Background(), []protocol.TelemetryEvent{
		{
			Kind: protocol.EventKindRequest, NodeID: "cpa-h", Timestamp: now.Add(-4 * time.Hour),
			RequestID: "p-1", CallerID: "hdr:" + fp, ClientIP: "104.30.170.240", Subnet: "104.30.170.0/24",
			DetectedClient: config.ClientClaudeCode, DeviceIDHash: "dev-h1", EffectiveAction: config.ActionAllow,
		},
		{
			Kind: protocol.EventKindRequest, NodeID: "cpa-h", Timestamp: now.Add(-2 * time.Hour),
			RequestID: "p-2", CallerID: "hdr:" + fp, ClientIP: "104.30.170.240", Subnet: "104.30.170.0/24",
			DetectedClient: config.ClientClaudeCode, DeviceIDHash: "dev-h1", EffectiveAction: config.ActionAllow,
		},
		{
			Kind: protocol.EventKindRequest, NodeID: "cpa-h", Timestamp: now,
			RequestID: "p-3", CallerID: "hdr:" + fp, ClientIP: "104.30.170.240", Subnet: "104.30.170.0/24",
			DetectedClient: config.ClientClaudeCode, DeviceIDHash: "dev-h1", EffectiveAction: config.ActionAllow,
		},
		{
			Kind: protocol.EventKindCompletion, NodeID: "cpa-h", Timestamp: now.Add(time.Second),
			RequestID: "p-4", CallerID: "hdr:" + fp, ClientIP: "104.30.170.240",
			DetectedClient: config.ClientClaudeCode, TargetProvider: "claude", TargetAuthID: "claude-alden.json",
			TargetAuthType: "oauth", StatusCode: 400, Outcome: "failed",
			ErrorSummary: "Output blocked by content filtering policy",
		},
	})
	svc.Close() // Triggers graceful flush to cg_caller_profiles.

	// 3. Restart service on same DB and confirm active hours, request count, device count, and content-safety tag survived.
	svc2, err := NewService(ServerConfig{
		ListenAddr: ":0",
		SQLitePath: dbPath,
	})
	if err != nil {
		t.Fatalf("restart NewService failed: %v", err)
	}
	defer svc2.Close()

	got := svc2.ListCallers("", "leopodwang", 10)
	if len(got) != 1 {
		t.Fatalf("expected 1 hydrated caller after restart, got %d", len(got))
	}
	u := got[0]
	if u.CallerID != "user:40" || u.Username != "leopodwang_internal" {
		t.Fatalf("unexpected identity after restart: %+v", u)
	}
	if u.ActiveHours24h != 3 || u.TotalRequests != 3 || u.DeviceIDs24h != 1 {
		t.Fatalf("expected persisted active_hours=3 total_requests=3 devices=1, got hours=%d reqs=%d devs=%d", u.ActiveHours24h, u.TotalRequests, u.DeviceIDs24h)
	}
	if !containsTag(u.RiskTags, "content_safety_violation") || u.RiskLevel != config.RiskLevelWarn {
		t.Fatalf("expected persisted content_safety_violation tag after restart, got level=%s tags=%v", u.RiskLevel, u.RiskTags)
	}
}
