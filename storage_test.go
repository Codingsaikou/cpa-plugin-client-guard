package main

import (
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
)

func TestSQLitePersistenceAcrossRestartAndClusterBanSync(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "sub", "guard.db")
	now := time.Now().UTC().Truncate(time.Second)

	cfgYAML := []byte(`
global_mode: enforce
storage:
  driver: sqlite
  node_id: cpa-node-1
  sqlite_path: ` + dbPath + `
  retention_days: 30
  sync_interval_seconds: 1
`)

	// Node 1 boots, records audit events and bans one caller, then shuts down cleanly.
	eng1 := newGuardEngine(nil)
	eng1.nowFunc = func() time.Time { return now }
	if _, err := eng1.HandleRPC(pluginabi.MethodPluginRegister, mustJSON(t, lifecycleRequest{ConfigYAML: cfgYAML})); err != nil {
		t.Fatalf("eng1 register failed: %v", err)
	}

	eng1.recordDecision(AuditEvent{
		Timestamp:       now.Add(-2 * time.Minute),
		Phase:           "before_auth",
		GlobalMode:      GlobalModeEnforce,
		KeyMask:         "sk-a****1111",
		KeyFingerprint:  "fp-1111",
		KeyLabel:        "Claude专用",
		DetectedClient:  ClientCodex,
		TargetProvider:  "claude",
		MatchedRule:     "api_key:Claude专用",
		RuleAction:      ActionReject,
		EffectiveAction: ActionReject,
		Reason:          "API key binding requires client [claude-code], detected codex",
		CallerID:        "hdr:abuser-1",
		ClientIP:        "198.51.100.10",
		RiskScore:       95,
		RiskLevel:       RiskLevelBlock,
		RiskTags:        []string{"multi_ip_abuse", "datacenter_ip"},
	}, true)

	if _, errBan := eng1.behavior.ApplyCallerAction("hdr:abuser-1", "ban", 60, "test cluster ban"); errBan != nil {
		t.Fatalf("ban caller failed: %v", errBan)
	}

	// Shut down eng1 cleanly — drains async batch queue and flushes node stats!
	eng1.Shutdown()

	// Simulate restart of Node 1 + a second CPA Node 2 sharing the same database.
	eng1Reloaded := newGuardEngine(nil)
	eng1Reloaded.nowFunc = func() time.Time { return now.Add(30 * time.Second) }
	defer eng1Reloaded.Shutdown()
	if _, err := eng1Reloaded.HandleRPC(pluginabi.MethodPluginRegister, mustJSON(t, lifecycleRequest{ConfigYAML: cfgYAML})); err != nil {
		t.Fatalf("eng1 reload failed: %v", err)
	}

	// Verify counters & events survived restart.
	st := eng1Reloaded.getStatus()
	if st.Counters.Total != 1 || st.Counters.Rejected != 1 {
		t.Fatalf("expected persisted counters (total=1, rejected=1), got %+v", st.Counters)
	}
	if st.Storage.ActiveDriver != StorageDriverSQLite || !st.Storage.Connected || st.Storage.PersistedEvents != 1 {
		t.Fatalf("unexpected storage status: %+v", st.Storage)
	}

	res := eng1Reloaded.queryAuditEventsResult(auditQueryFilter{Action: "reject", NodeID: "cpa-node-1", Limit: 10})
	if res.Total != 1 || len(res.Events) != 1 || res.Events[0].KeyLabel != "Claude专用" {
		t.Fatalf("expected 1 persisted event from cpa-node-1, got %+v", res)
	}

	// Verify ban survived restart on Node 1.
	risks := eng1Reloaded.behavior.ListCallerRisks(eng1Reloaded.currentConfig(), "banned", "", 10)
	if len(risks) != 1 || risks[0].CallerID != "hdr:abuser-1" || !risks[0].Banned {
		t.Fatalf("expected persisted ban for hdr:abuser-1, got %+v", risks)
	}

	// Verify CSV and JSONL export routes via management RPC.
	csvRaw, errCSV := eng1Reloaded.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, rpcManagementReq{
		Method: http.MethodGet,
		Path:   "/v0/management/plugins/client-guard/events/export",
		Query:  url.Values{"format": {"csv"}},
	}))
	if errCSV != nil {
		t.Fatalf("csv export failed: %v", errCSV)
	}
	csvResp := decodeResult[rpcManagementResp](t, csvRaw)
	if csvResp.StatusCode != http.StatusOK || !strings.Contains(string(csvResp.Body), "Claude专用") {
		t.Fatalf("unexpected csv export: status=%d body=%s", csvResp.StatusCode, string(csvResp.Body))
	}

	jsonlRaw, errJL := eng1Reloaded.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, rpcManagementReq{
		Method: http.MethodGet,
		Path:   "/v0/management/plugins/client-guard/events/export",
		Query:  url.Values{"format": {"jsonl"}},
	}))
	if errJL != nil {
		t.Fatalf("jsonl export failed: %v", errJL)
	}
	jlResp := decodeResult[rpcManagementResp](t, jsonlRaw)
	if jlResp.StatusCode != http.StatusOK || !strings.Contains(string(jlResp.Body), `"node_id":"cpa-node-1"`) {
		t.Fatalf("unexpected jsonl export: status=%d body=%s", jlResp.StatusCode, string(jlResp.Body))
	}

	// Simulate Node 2 starting against the same DB — should immediately inherit Node 1's ban.
	cfgNode2YAML := []byte(`
global_mode: enforce
storage:
  driver: sqlite
  node_id: cpa-node-2
  sqlite_path: ` + dbPath + `
  sync_interval_seconds: 1
`)
	eng2 := newGuardEngine(nil)
	eng2.nowFunc = func() time.Time { return now.Add(40 * time.Second) }
	defer eng2.Shutdown()
	if _, err := eng2.HandleRPC(pluginabi.MethodPluginRegister, mustJSON(t, lifecycleRequest{ConfigYAML: cfgNode2YAML})); err != nil {
		t.Fatalf("eng2 register failed: %v", err)
	}
	risks2 := eng2.behavior.ListCallerRisks(eng2.currentConfig(), "banned", "", 10)
	if len(risks2) != 1 || risks2[0].CallerID != "hdr:abuser-1" {
		t.Fatalf("expected node-2 to inherit active ban from shared store, got %+v", risks2)
	}

	// Node 1 unbans caller -> Node 2 syncs unban cleanly.
	if _, errUnban := eng1Reloaded.behavior.ApplyCallerAction("hdr:abuser-1", "unban", 0, ""); errUnban != nil {
		t.Fatalf("unban on node-1 failed: %v", errUnban)
	}
	eng2.activeStore().syncRemoteBans()
	risks2After := eng2.behavior.ListCallerRisks(eng2.currentConfig(), "banned", "", 10)
	if len(risks2After) != 0 {
		t.Fatalf("expected node-2 to lift ban after remote unban sync, got %+v", risks2After)
	}
}

func TestStorageHotSwitchAndTestConnection(t *testing.T) {
	dbA := filepath.Join(t.TempDir(), "a.db")
	eng := newGuardEngine(nil)
	defer eng.Shutdown()

	// Test /storage/test on SQLite path.
	testRaw, errTest := eng.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, rpcManagementReq{
		Method: http.MethodPost,
		Path:   "/v0/management/plugins/client-guard/storage/test",
		Body:   mustJSON(t, StorageConfig{Driver: StorageDriverSQLite, SQLitePath: dbA}),
	}))
	if errTest != nil {
		t.Fatalf("storage/test rpc failed: %v", errTest)
	}
	testResp := decodeResult[rpcManagementResp](t, testRaw)
	var testRes StorageTestResult
	if errDec := json.Unmarshal(testResp.Body, &testRes); errDec != nil || !testRes.OK || testRes.Driver != StorageDriverSQLite {
		t.Fatalf("expected ok sqlite storage test, got status=%d res=%+v", testResp.StatusCode, testRes)
	}

	// Start in sqlite, switch to memory, then switch back to sqlite without crashing.
	cfgSQLite := []byte("storage:\n  driver: sqlite\n  sqlite_path: " + dbA + "\n")
	if _, err := eng.HandleRPC(pluginabi.MethodPluginRegister, mustJSON(t, lifecycleRequest{ConfigYAML: cfgSQLite})); err != nil {
		t.Fatalf("register sqlite failed: %v", err)
	}
	if st := eng.storageStatus(); st.ActiveDriver != StorageDriverSQLite || !st.Connected {
		t.Fatalf("expected active sqlite store, got %+v", st)
	}

	cfgMem := []byte("storage:\n  driver: memory\n")
	if _, err := eng.HandleRPC(pluginabi.MethodPluginReconfigure, mustJSON(t, lifecycleRequest{ConfigYAML: cfgMem})); err != nil {
		t.Fatalf("reconfigure memory failed: %v", err)
	}
	if st := eng.storageStatus(); st.ActiveDriver != StorageDriverMemory {
		t.Fatalf("expected active memory store after hot switch, got %+v", st)
	}

	if _, err := eng.HandleRPC(pluginabi.MethodPluginReconfigure, mustJSON(t, lifecycleRequest{ConfigYAML: cfgSQLite})); err != nil {
		t.Fatalf("reconfigure back to sqlite failed: %v", err)
	}
	if st := eng.storageStatus(); st.ActiveDriver != StorageDriverSQLite || !st.Connected {
		t.Fatalf("expected sqlite store restored after hot switch, got %+v", st)
	}
}

func TestBuildMySQLDSNAndMasking(t *testing.T) {
	t.Setenv("TEST_CG_MYSQL_PASS", "super-secret-pw")
	dsn, target, err := buildMySQLDSN(MySQLStoreConfig{
		Host:        "100.64.0.10",
		Port:        3306,
		User:        "cpa_guard",
		PasswordEnv: "TEST_CG_MYSQL_PASS",
		Database:    "client_guard",
		Params:      "tls=skip-verify",
	})
	if err != nil {
		t.Fatalf("buildMySQLDSN failed: %v", err)
	}
	if !strings.Contains(dsn, "super-secret-pw") || !strings.Contains(dsn, "charset=utf8mb4") || !strings.Contains(dsn, "tls=skip-verify") {
		t.Fatalf("unexpected dsn: %s", dsn)
	}
	if strings.Contains(target, "super-secret-pw") || target != "cpa_guard@100.64.0.10:3306/client_guard" {
		t.Fatalf("masked target leaked password or unexpected format: %q", target)
	}

	if _, errVal := parseAndCompileConfig([]byte("storage:\n  driver: mysql\n  mysql:\n    table_prefix: 'bad;drop--'\n")); errVal == nil {
		t.Fatal("expected invalid table_prefix to be rejected")
	}
}

func TestBuildPostgresDSNRebindAndAliases(t *testing.T) {
	t.Setenv("TEST_CG_PG_PASS", "pg-secret-pw")

	// 1. Structured fields with PasswordEnv + Schema + SSLMode
	dsn, target, err := buildPostgresDSN(PostgresStoreConfig{
		Host:        "100.111.106.46",
		Port:        5432,
		User:        "client_guard",
		PasswordEnv: "TEST_CG_PG_PASS",
		Database:    "client_guard",
		Schema:      "guard_schema",
		SSLMode:     "disable",
	})
	if err != nil {
		t.Fatalf("buildPostgresDSN failed: %v", err)
	}
	if !strings.Contains(dsn, "pg-secret-pw") || !strings.Contains(dsn, "sslmode=disable") || !strings.Contains(dsn, "search_path=guard_schema") {
		t.Fatalf("unexpected postgres dsn: %s", dsn)
	}
	if strings.Contains(target, "pg-secret-pw") || target != "client_guard@100.111.106.46:5432/client_guard (guard_schema)" {
		t.Fatalf("masked target leaked password or unexpected format: %q", target)
	}

	// 2. URI DSN with env placeholder
	uriDSN, uriTarget, errURI := buildPostgresDSN(PostgresStoreConfig{
		DSN: "postgres://cg:${TEST_CG_PG_PASS}@127.0.0.1:5432/app?sslmode=require",
	})
	if errURI != nil {
		t.Fatalf("buildPostgresDSN URI failed: %v", errURI)
	}
	if !strings.Contains(uriDSN, "pg-secret-pw") || !strings.Contains(uriDSN, "connect_timeout=5") {
		t.Fatalf("unexpected uri dsn: %s", uriDSN)
	}
	if strings.Contains(uriTarget, "pg-secret-pw") || uriTarget != "cg@127.0.0.1:5432/app" {
		t.Fatalf("unexpected uri target: %q", uriTarget)
	}

	// 3. Rebind placeholders for Postgres vs SQLite/MySQL
	pgStore := &persistentStore{driver: StorageDriverPostgres}
	got := pgStore.rebind("SELECT * FROM cg_audit_events WHERE node_id = ? AND created_at >= ? LIMIT ?")
	want := "SELECT * FROM cg_audit_events WHERE node_id = $1 AND created_at >= $2 LIMIT $3"
	if got != want {
		t.Fatalf("rebind mismatch: got %q, want %q", got, want)
	}
	sqStore := &persistentStore{driver: StorageDriverSQLite}
	if sqStore.rebind("SELECT ?") != "SELECT ?" {
		t.Fatal("sqlite query should not be rebound")
	}

	// 4. Driver aliases (pgsql / postgresql / pg -> postgres) and validation
	for _, alias := range []string{"postgres", "postgresql", "pgsql", "pg"} {
		compiled, errCfg := parseAndCompileConfig([]byte("storage:\n  driver: " + alias + "\n  postgres:\n    host: 127.0.0.1\n    user: cg\n    database: client_guard\n"))
		if errCfg != nil {
			t.Fatalf("alias %q failed: %v", alias, errCfg)
		}
		if compiled.raw.Storage.Driver != StorageDriverPostgres {
			t.Fatalf("alias %q normalized to %q, want postgres", alias, compiled.raw.Storage.Driver)
		}
	}
	if _, errBad := parseAndCompileConfig([]byte("storage:\n  driver: postgres\n  postgres:\n    host: 127.0.0.1\n    user: cg\n    database: client_guard\n    schema: 'bad;drop'\n")); errBad == nil {
		t.Fatal("expected invalid postgres schema to be rejected")
	}
}

func TestSharedPolicySyncAndClusterAggregatedStats(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cluster.db")
	now := time.Now().UTC().Truncate(time.Second)

	cfgNode1 := []byte(`
global_mode: audit
detection_level: standard
storage:
  driver: sqlite
  node_id: cpa-a
  sqlite_path: ` + dbPath + `
  sync_interval_seconds: 1
  sync_policy: true
`)
	cfgNode2 := []byte(`
global_mode: audit
detection_level: loose
storage:
  driver: sqlite
  node_id: cpa-b
  sqlite_path: ` + dbPath + `
  sync_interval_seconds: 1
  sync_policy: true
`)

	engA := newGuardEngine(nil)
	engA.nowFunc = func() time.Time { return now }
	defer engA.Shutdown()
	if _, err := engA.HandleRPC(pluginabi.MethodPluginRegister, mustJSON(t, lifecycleRequest{ConfigYAML: cfgNode1})); err != nil {
		t.Fatalf("engA register failed: %v", err)
	}

	engB := newGuardEngine(nil)
	engB.nowFunc = func() time.Time { return now }
	defer engB.Shutdown()
	if _, err := engB.HandleRPC(pluginabi.MethodPluginRegister, mustJSON(t, lifecycleRequest{ConfigYAML: cfgNode2})); err != nil {
		t.Fatalf("engB register failed: %v", err)
	}

	// Node A pushes an updated shared policy (global_mode=enforce, detection_level=strict) via management API.
	shared := extractSharedPolicy(engA.currentConfig().raw)
	shared.GlobalMode = GlobalModeEnforce
	shared.DetectionLevel = DetectionStrict
	shared.UpstreamMonitor.AutoIsolateEnabled = true

	pushRaw, errPush := engA.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, rpcManagementReq{
		Method: http.MethodPost,
		Path:   "/v0/management/plugins/client-guard/storage/push-policy",
		Body:   mustJSON(t, shared),
	}))
	if errPush != nil {
		t.Fatalf("push-policy rpc failed: %v", errPush)
	}
	pushResp := decodeResult[rpcManagementResp](t, pushRaw)
	if pushResp.StatusCode != http.StatusOK {
		t.Fatalf("push-policy status=%d body=%s", pushResp.StatusCode, string(pushResp.Body))
	}

	// Trigger Node B sync and verify it adopted Node A's shared policy while preserving its local node_id!
	engB.activeStore().syncRemotePolicy()
	if gotMode := engB.currentConfig().raw.GlobalMode; gotMode != GlobalModeEnforce {
		t.Fatalf("expected Node B global_mode=enforce after sync, got %q", gotMode)
	}
	if gotLevel := engB.currentConfig().raw.DetectionLevel; gotLevel != DetectionStrict {
		t.Fatalf("expected Node B detection_level=strict after sync, got %q", gotLevel)
	}
	if !engB.currentConfig().raw.UpstreamMonitor.AutoIsolateEnabled {
		t.Fatal("expected Node B upstream_monitor.auto_isolate_enabled=true after sync")
	}
	if gotNodeID := engB.currentConfig().raw.Storage.NodeID; gotNodeID != "cpa-b" {
		t.Fatalf("expected Node B local node_id preserved as cpa-b, got %q", gotNodeID)
	}

	// Verify Node C booting fresh with sync_policy=true pulls rev 1 immediately on startup.
	cfgNode3 := []byte(`
global_mode: audit
storage:
  driver: sqlite
  node_id: cpa-c
  sqlite_path: ` + dbPath + `
  sync_policy: true
`)
	engC := newGuardEngine(nil)
	engC.nowFunc = func() time.Time { return now }
	defer engC.Shutdown()
	if _, err := engC.HandleRPC(pluginabi.MethodPluginRegister, mustJSON(t, lifecycleRequest{ConfigYAML: cfgNode3})); err != nil {
		t.Fatalf("engC register failed: %v", err)
	}
	if got := engC.currentConfig().raw.GlobalMode; got != GlobalModeEnforce {
		t.Fatalf("expected freshly booted Node C to inherit cluster global_mode=enforce, got %q", got)
	}
	if rev := engC.storageStatus().PolicyRevision; rev != 1 {
		t.Fatalf("expected Node C policy_revision=1, got %d", rev)
	}

	// Record traffic on Node A and Node B, flush Node A stats to DB, then check Cluster aggregate on Node B.
	engA.recordDecision(AuditEvent{
		DetectedClient:  ClientClaudeCode,
		TargetProvider:  "claude",
		EffectiveAction: ActionAllow,
	}, false)
	engA.recordDecision(AuditEvent{
		DetectedClient:  ClientCodex,
		TargetProvider:  "claude",
		EffectiveAction: ActionReject,
	}, false)
	engA.activeStore().flushStats()

	engB.recordDecision(AuditEvent{
		DetectedClient:  ClientCodex,
		TargetProvider:  "codex",
		EffectiveAction: ActionAllow,
	}, false)

	stB := engB.getStatus()
	if stB.Cluster == nil {
		t.Fatal("expected non-nil Cluster status summary")
	}
	if stB.Cluster.TotalNodes != 2 {
		t.Fatalf("expected 2 cluster nodes with stats (cpa-a + cpa-b), got %d (%+v)", stB.Cluster.TotalNodes, stB.Cluster.Nodes)
	}
	if stB.Cluster.Counters.Total != 3 || stB.Cluster.Counters.Allowed != 2 || stB.Cluster.Counters.Rejected != 1 {
		t.Fatalf("unexpected cluster counters: %+v", stB.Cluster.Counters)
	}
	if stB.Cluster.ByClient["codex"] != 2 || stB.Cluster.ByClient["claude-code"] != 1 {
		t.Fatalf("unexpected cluster by_client: %+v", stB.Cluster.ByClient)
	}
}
