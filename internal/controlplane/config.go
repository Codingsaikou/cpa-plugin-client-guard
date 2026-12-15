package controlplane

import (
	"os"
	"strings"
)

// ServerConfig holds runtime deployment settings for guard-control-plane.
type ServerConfig struct {
	ListenAddr       string // e.g. "127.0.0.1:9180" or "0.0.0.0:9180"
	PGDSN            string // Primary PostgreSQL DSN for client_guard database
	SQLitePath       string // Optional SQLite path (used when PGDSN is empty, e.g. tests/dev)
	AppPGDSN         string // Optional read-only PostgreSQL DSN for NewAPI app database (hermes_ro)
	AgentToken       string // Shared secret required by CPA agents on /api/v1/{ingest,runtime,nodes}/*
	AdminToken       string // Optional fallback bearer token for admin API access
	TrustProxyAuth   bool   // When true, trust X-Guard-Admin-Verified: 1 set by Nginx auth_request /_ops_cpa/auth
	NewAPIBaseURL    string // e.g. "http://127.0.0.1:3000"
	NewAPIAdminToken string // Optional NewAPI system access token for manual user disable/enable
	NewAPIAdminUser  string // Optional NewAPI admin user_id for New-Api-User header (e.g. "1")
	MetricsToken     string // Optional bearer token for /metrics (empty = allow internal scrape without auth)
}

// LoadServerConfigFromEnv loads ServerConfig from standard environment variables.
func LoadServerConfigFromEnv() ServerConfig {
	cfg := ServerConfig{
		ListenAddr:       envOrDefault("CG_LISTEN_ADDR", "127.0.0.1:9180"),
		PGDSN:            strings.TrimSpace(os.Getenv("CG_PG_DSN")),
		SQLitePath:       strings.TrimSpace(os.Getenv("CG_SQLITE_PATH")),
		AppPGDSN:         strings.TrimSpace(os.Getenv("CG_APP_PG_DSN")),
		AgentToken:       strings.TrimSpace(os.Getenv("CG_AGENT_TOKEN")),
		AdminToken:       strings.TrimSpace(os.Getenv("CG_ADMIN_TOKEN")),
		TrustProxyAuth:   strings.EqualFold(strings.TrimSpace(os.Getenv("CG_TRUST_PROXY_AUTH")), "true") || strings.TrimSpace(os.Getenv("CG_TRUST_PROXY_AUTH")) == "1",
		NewAPIBaseURL:    strings.TrimRight(strings.TrimSpace(os.Getenv("CG_NEWAPI_BASE_URL")), "/"),
		NewAPIAdminToken: strings.TrimSpace(os.Getenv("CG_NEWAPI_ADMIN_TOKEN")),
		NewAPIAdminUser:  envOrDefault("CG_NEWAPI_ADMIN_USER", "1"),
		MetricsToken:     strings.TrimSpace(os.Getenv("CG_METRICS_TOKEN")),
	}
	if cfg.PGDSN == "" && cfg.SQLitePath == "" {
		cfg.SQLitePath = "./data/control-plane.db"
	}
	return cfg
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
