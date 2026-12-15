# `client-guard` v3.0 — Decoupled Data Plane & Control Plane Risk Guard for CLIProxyAPI v8

> **Legacy v2.x standalone plugin**: The single-`.so` v2.5.0 monolith is permanently preserved on branch [`v2-standalone`](https://github.com/Codingsaikou/cpa-plugin-client-guard/tree/v2-standalone).

`client-guard` v3.0 separates **in-process request enforcement** from **cluster-wide risk analytics, storage, and UI** so CLIProxyAPI (`v8.0.80+`, `SchemaVersion = 10`) stays lean, fail-open, and sub-millisecond on the request hot path while multi-CPA clusters gain accurate cross-node anti-proxy, multi-IP overlap, passive anti-distillation, and upstream OAuth poison attribution.

## Architecture at a Glance

```text
Client ─▶ Nginx (UA whitelist / RPM / njs tk_<sha256_16> + X-Guard-Real-IP)
       ─▶ NewAPI (native header_override passthrough, zero code patch)
       ─▶ CLIProxyAPI Cluster (cpa-a / b / c / g / z)
            └─ client-guard-agent.so (~7 MB, zero SQL drivers, fail-open)
                 ├─ <0.1ms O(1) memory snapshot ban/degrade enforcement
                 ├─ Zero-copy Body spoof conflict + OAuth provider consistency
                 ├─ Per-OAuth-account in-flight concurrency lease + smooth fallback
                 ├─ 4,096 ring-buffer async gzip NDJSON telemetry (1s / 100 events)
                 └─ ~2 KB CPA Management Center menu bridge (/v0/resource/plugins/client-guard/ui)
                      │
                      ▼  (async HTTP + ETag/304 3s poll + 15s heartbeat)
          guard-control-plane (single static Go binary / container, :9180)
            ├─ Cross-node anti-proxy, multi-IP overlap, passive anti-distill, OAuth poison attribution
            ├─ PostgreSQL (client_guard) + read-only NewAPI app.tokens/users hash attribution
            ├─ Prometheus /metrics + Feishu/Webhook alerts
            ├─ Embedded 5-page Web Console (/guard/, unified Nginx /_ops_cpa/auth)
            └─ Strict manual-confirm NewAPI /api/user/manage linkage (confirm=true)
```

## Project Layout

```text
cpa-plugin-client-guard/
├── cmd/
│   ├── agent/                 # Thin C-ABI CPA plugin (~7 MB, zero SQL/web deps)
│   └── control-plane/         # Independent static control & analytics service
├── internal/
│   ├── protocol/              # Shared v3 wire DTOs (TelemetryEvent, RuntimeSnapshot, NodeHeartbeat)
│   ├── agent/                 # Thin CPA agent (O(1) snapshot cache, OAuth leases, async shipper, RPC, 2 KB UI bridge)
│   ├── controlplane/          # Control plane service (PG/SQLite store, NewAPI read-only enricher, analyzer, HTTP API, metrics)
│   ├── domain/                # Pure shared domain logic (config, identity, policy, behavior signals, upstream monitor, alert)
│   └── infra/
│       ├── cpa/               # CPA C-ABI host callback client
│       └── alert/webhook/     # Async Feishu/Webhook dispatcher
├── web/                       # Streamlined 5-page Vite + TypeScript Console (embedded ONLY in guard-control-plane)
├── Dockerfile.control-plane   # Multi-stage Alpine container image for guard-control-plane
└── docs/ARCHITECTURE.md       # Detailed v3.0 architecture & deployment reference
```

## Quick Start

### 1. Build Both Artifacts Locally
```bash
make ui                   # Typecheck & bundle 5-page Console into web/dist/index.html
make test                 # go vet + race-enabled tests across all packages
make build-agent          # Build lean client-guard-agent.{so,dylib}
make build-control-plane  # Build static guard-control-plane binary
```

### 2. Minimal CPA `config.yaml` (8 lines)
```yaml
plugins:
  enabled: true
  dir: ./plugins
  configs:
    client-guard:
      enabled: true
      priority: 20
      node_id: cpa-z
      control_plane_url: http://127.0.0.1:9180
      agent_token_env: GUARD_AGENT_TOKEN
      console_public_url: https://admin-api.alden007.com:8443/guard/
      fail_open: true
      local_fallback_mode: audit
```

### 3. Control Plane Environment Variables
| Variable | Purpose | Default |
|---|---|---|
| `CG_LISTEN_ADDR` | HTTP bind address | `127.0.0.1:9180` |
| `CG_PG_DSN` | PostgreSQL DSN for `client_guard` DB (falls back to SQLite if empty) | `""` |
| `CG_SQLITE_PATH` | SQLite file path when `CG_PG_DSN` is unset | `./guard-control-plane.db` |
| `CG_APP_PG_DSN` | Optional read-only PostgreSQL DSN to NewAPI `app` DB (`tokens`/`users` hash map) | `""` |
| `CG_AGENT_TOKEN` | Shared bearer token verified on `/api/v1/{ingest,runtime,nodes}` | `""` |
| `CG_ADMIN_TOKEN` | Optional direct bearer token for `/api/v1/admin/*` | `""` |
| `CG_TRUST_PROXY_AUTH` | Trust `X-Guard-Admin-Verified: 1` from Nginx `auth_request` | `false` |
| `CG_NEWAPI_BASE_URL` | NewAPI base URL for manual-confirm user disable/enable | `""` |
| `CG_NEWAPI_ADMIN_TOKEN` | NewAPI admin API token | `""` |
| `CG_NEWAPI_ADMIN_USER` | NewAPI admin user ID header (`New-Api-User`) | `"1"` |
