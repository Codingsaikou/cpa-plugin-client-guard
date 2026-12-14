package sqlstore

import (
	"strings"
	"testing"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
)

func TestBuildMySQLDSNAndMasking(t *testing.T) {
	t.Setenv("TEST_CG_MYSQL_PASS", "super-secret-pw")
	dsn, target, err := BuildMySQLDSN(config.MySQLStoreConfig{
		Host:        "100.64.0.10",
		Port:        3306,
		User:        "cpa_guard",
		PasswordEnv: "TEST_CG_MYSQL_PASS",
		Database:    "client_guard",
		Params:      "tls=skip-verify",
	})
	if err != nil {
		t.Fatalf("BuildMySQLDSN failed: %v", err)
	}
	if !strings.Contains(dsn, "super-secret-pw") || !strings.Contains(dsn, "charset=utf8mb4") || !strings.Contains(dsn, "tls=skip-verify") {
		t.Fatalf("unexpected dsn: %s", dsn)
	}
	if strings.Contains(target, "super-secret-pw") || target != "cpa_guard@100.64.0.10:3306/client_guard" {
		t.Fatalf("masked target leaked password or unexpected format: %q", target)
	}

	if _, errVal := config.ParseAndCompile([]byte("storage:\n  driver: mysql\n  mysql:\n    table_prefix: 'bad;drop--'\n")); errVal == nil {
		t.Fatal("expected invalid table_prefix to be rejected")
	}
}

func TestBuildPostgresDSNRebindAndAliases(t *testing.T) {
	t.Setenv("TEST_CG_PG_PASS", "pg-secret-pw")

	dsn, target, err := BuildPostgresDSN(config.PostgresStoreConfig{
		Host:        "100.111.106.46",
		Port:        5432,
		User:        "client_guard",
		PasswordEnv: "TEST_CG_PG_PASS",
		Database:    "client_guard",
		Schema:      "guard_schema",
		SSLMode:     "disable",
	})
	if err != nil {
		t.Fatalf("BuildPostgresDSN failed: %v", err)
	}
	if !strings.Contains(dsn, "pg-secret-pw") || !strings.Contains(dsn, "sslmode=disable") || !strings.Contains(dsn, "search_path=guard_schema") {
		t.Fatalf("unexpected postgres dsn: %s", dsn)
	}
	if strings.Contains(target, "pg-secret-pw") || target != "client_guard@100.111.106.46:5432/client_guard (guard_schema)" {
		t.Fatalf("masked target leaked password or unexpected format: %q", target)
	}

	uriDSN, uriTarget, errURI := BuildPostgresDSN(config.PostgresStoreConfig{
		DSN: "postgres://cg:${TEST_CG_PG_PASS}@127.0.0.1:5432/app?sslmode=require",
	})
	if errURI != nil {
		t.Fatalf("BuildPostgresDSN URI failed: %v", errURI)
	}
	if !strings.Contains(uriDSN, "pg-secret-pw") || !strings.Contains(uriDSN, "connect_timeout=5") {
		t.Fatalf("unexpected uri dsn: %s", uriDSN)
	}
	if strings.Contains(uriTarget, "pg-secret-pw") || uriTarget != "cg@127.0.0.1:5432/app" {
		t.Fatalf("unexpected uri target: %q", uriTarget)
	}

	pgStore := &PersistentStore{driver: config.StorageDriverPostgres}
	got := pgStore.Rebind("SELECT * FROM cg_audit_events WHERE node_id = ? AND created_at >= ? LIMIT ?")
	want := "SELECT * FROM cg_audit_events WHERE node_id = $1 AND created_at >= $2 LIMIT $3"
	if got != want {
		t.Fatalf("Rebind mismatch: got %q, want %q", got, want)
	}
	sqStore := &PersistentStore{driver: config.StorageDriverSQLite}
	if sqStore.Rebind("SELECT ?") != "SELECT ?" {
		t.Fatal("sqlite query should not be rebound")
	}

	for _, alias := range []string{"postgres", "postgresql", "pgsql", "pg"} {
		compiled, errCfg := config.ParseAndCompile([]byte("storage:\n  driver: " + alias + "\n  postgres:\n    host: 127.0.0.1\n    user: cg\n    database: client_guard\n"))
		if errCfg != nil {
			t.Fatalf("alias %q failed: %v", alias, errCfg)
		}
		if compiled.Raw.Storage.Driver != config.StorageDriverPostgres {
			t.Fatalf("alias %q normalized to %q, want postgres", alias, compiled.Raw.Storage.Driver)
		}
	}
	if _, errBad := config.ParseAndCompile([]byte("storage:\n  driver: postgres\n  postgres:\n    host: 127.0.0.1\n    user: cg\n    database: client_guard\n    schema: 'bad;drop'\n")); errBad == nil {
		t.Fatal("expected invalid postgres schema to be rejected")
	}
}
