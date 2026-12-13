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
