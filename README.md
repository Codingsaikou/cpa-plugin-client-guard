# `client-guard` — Client & Upstream Consistency Guard Plugin for CLIProxyAPI v8

A native C ABI plugin (`v2.4.0`) for CLIProxyAPI v8 (`v8.0.80+`, `SchemaVersion = 10`) that detects downstream client identity, enforces client-to-key and client-to-upstream consistency policies (such as Claude Code OAuth and Codex OAuth), provides behavioral risk control, real-time upstream OAuth poison/error attribution, Prometheus `/metrics`, multi-CPA cluster policy & ban sync over PostgreSQL/MySQL/SQLite, and an embedded 12-page management console with a dry-run rule simulator.

## Documentation

- 📖 **[Usage Guide (中文)](./docs/USAGE_GUIDE.md)** — Architecture overview, plain-language glossary, L1–L3 tiered guides, 12-page Web console walkthrough, and complete `v2.2.0` YAML configuration reference.
- 🚀 **[Deployment & Rollout Guide (中文)](./docs/DEPLOYMENT_GUIDE.md)** — Production installation, must-configure checklist, 3-phase progressive rollout (`audit` → `enforce` → cluster), single-node SQLite to multi-CPA MySQL migration, verification, and rollback SOP.
- 🔀 **[Proxy & Header Passthrough Guide (中文)](./docs/PROXY_PASSTHROUGH_GUIDE.md)** — Nginx & NewAPI header passthrough guide (real IP, caller ID, native client headers) with code-verified proof on outbound header isolation for Claude Code and Codex.

## Features

- **Dual-Phase Interception (`BeforeAuth` + `AfterAuth`)**:
  - **Rule A (`BeforeAuth`)**: Enforces per-API-key and prefix-group client bindings before credential selection.
  - **Rule B (`AfterAuth`)**: Enforces client-to-upstream consistency after CPA selects the target provider and credential (`oauth` vs `api_key`), using `request_interceptor_omit_body_after: true` so large request bodies are never copied twice across the C ABI.
- **Multi-Dimensional Client Detection**:
  - Built-in detectors for `claude-code`, `codex`, `gemini-cli`, and `generic`, plus configurable `custom_clients` and `custom_conflicts`.
  - Three strictness levels: `loose`, `standard` (aligned with CPA's native client detection including `/v1/messages/count_tokens` and Haiku helper requests), and `strict` (adds bounded 64 KB cross-client prompt/tool conflict scanning to catch spoofed headers).
- **Four Consistency Enforcement Actions**: `allow`, `audit` (observe-only logging), `reject` (protocol-adaptive HTTP `403`), and `fallback` (`TerminateScope: "credential"` to skip high-risk OAuth credentials without cooling them down).
- **v2 Behavioral Risk Control Engine (`behavior_guard`)**:
  - **Concurrency & Rate Limiting**: Per-caller in-flight concurrency slots, sliding RPM / 10s burst caps (HTTP `429` + `Retry-After`), and per-OAuth credential concurrency caps (`TerminateScope: "credential"` smooth fallback) with leak-safe lease reaping.
  - **Multi-IP Concurrent Sharing Detection**: Tracks overlapping `/24` (IPv4) and `/48` (IPv6) subnets within a sliding window so normal serial roaming is never false-positived while concurrent multi-user sharing is caught immediately.
  - **Sub-Proxy / Reselling Detection**: Detects `device_id` explosions (`metadata.user_id`), UA/client-type drift, downstream proxy headers (`Via`, `Forwarded`, `CF-Worker`, `X-New-Api-Channel`, `X-One-Api-Channel`, multi-hop public `X-Forwarded-For`), and configurable datacenter CIDRs.
  - **Passive Anti-Distillation Scoring via `UsagePlugin`**: Uses CPA's native `usage.handle` hook (zero stream parsing overhead) to score low prompt cache hit ratios, high single-turn ratios, low tool usage, robotic request cadence, and output/input token inversion into a unified 0–100 risk score with tiered `warn` / `degrade` (evict off OAuth) / `block` + auto-ban actions.
  - **Async Webhook Alerting**: Supports Feishu/Lark interactive cards (auto-detected) and generic JSON webhooks with per-caller cooldown deduplication.
- **Persistent Storage & Multi-CPA Cluster Sync (`storage`)**:
  - **Single-Node SQLite (Default)**: Zero-config WAL-mode persistence (`./logs/client-guard.db`) retaining audit logs, node counters, and active bans across restarts, with automatic retention cleanup (`retention_days: 30`).
  - **Multi-CPA Shared PostgreSQL & MySQL**: Zero-restart hot switching across SQLite, PostgreSQL (`postgres`), and MySQL (`mysql`), unified multi-node audit querying (`node_id`), incremental cross-node ban/unban sync (`sync_interval_seconds: 3`), **cluster-wide policy sync (`sync_policy: true`, `cg_shared_policy`)** ("edit on one node, hot-apply across all CPA nodes in 3 seconds"), and a **Cluster Aggregated Dashboard** (`全集群汇总` vs `当前节点`).
  - **Non-Blocking Resilience**: Async batched writes with automatic fallback to in-memory buffering (`memory`) if storage is temporarily unavailable, ensuring proxy forwarding is never blocked.
- **Upstream OAuth Poison / Error Attribution (`upstream_monitor`) & Prometheus `/metrics`**:
  - Correlates `AfterAuth` credential selection with `OnComplete` upstream failures (`4xx` / `5xx` / Thinking signature invalid / OAuth `revoked` / `401` / `403`) to pinpoint the exact victim OAuth credential + culprit caller + client + IP + TraceID.
  - Fires instant Feishu/Webhook attribution cards on suspected poisoning/revocation (`alert_on_poison: true`) and optionally auto-isolates repeat offenders cluster-wide (`auto_isolate_enabled`, default `false`).
  - Exposes standard Prometheus text exposition metrics at `GET /v0/management/plugins/client-guard/metrics` for direct integration with Prometheus + Grafana + Alertmanager.
- **Embedded 12-Page Management Console**:
  - Static UI shell served at `/v0/resource/plugins/client-guard/ui` organized into 4 sidebar groups and 12 pages (**Monitoring**: Cluster/Node Dashboard, Risk Callers; **Protection Policies**: Global Policy, Key Bindings, Upstream Protection + OAuth Poison Attribution, Behavior Guard; **Audit Tools**: Intercept Logs with CSV/JSONL export up to 5,000 rows, Rule Simulator; **System Settings**: Data Storage + Cluster Policy Sync, Alerting, Access & Recognition, Basic Settings + Prometheus `/metrics`) — zero secrets in unauthenticated HTML.
  - 17 authenticated runtime APIs under `/v0/management/plugins/client-guard/*`: `status`, `config`, `events`, `events/export`, `events/clear`, `credentials`, `simulate`, `risk/callers`, `risk/action`, `alert/test`, `storage/status`, `storage/test`, `storage/sync-bans`, `storage/push-policy`, `storage/pull-policy`, `upstream/incidents`, `metrics`.
  - Persists configuration directly to CPA's `config.yaml` via `PUT /v8/management/config/plugins/configs/client-guard` with instant hot reload.

## Build & Test

```bash
make test     # Run unit tests with race detector
make build    # Compile shared library to ./dist/client-guard.{dylib,so,dll}
make install CPA_PLUGINS_DIR=/path/to/CLIProxyAPI/plugins
```

## Multi-Platform Releases (GitHub Actions)

Tagging a release (e.g. `git tag v2.4.0 && git push origin v2.4.0`) automatically runs tests and publishes prebuilt shared libraries to GitHub Releases:

- `client-guard-linux-amd64.so`
- `client-guard-linux-arm64.so`
- `client-guard-darwin-arm64.dylib`
- `SHA256SUMS.txt`

Download the artifact matching your CPA server OS/architecture, rename it to `client-guard.so` (or `.dylib`), and place it inside CPA's `plugins/` directory.

## Example Configuration (`config.yaml`)

```yaml
plugins:
  enabled: true
  dir: "plugins"
  configs:
    client-guard:
      enabled: true                  # Required: CPA host defaults omitted plugins to false
      priority: 100
      global_mode: "audit"           # audit | enforce | bypass
      detection_level: "standard"    # loose | standard | strict
      error_detail_mode: "detailed"  # detailed | generic
      reject_status_code: 403
      audit_buffer_size: 500
      api_key_rules:
        - api_key: "sk-your-claude-key"
          label: "ClaudeCode-Only"
          allowed_clients: ["claude-code"]
          detection_level: "standard"
          action: "reject"
      upstream_rules:
        claude:
          credential_scope: "all"       # all | oauth_only | off
          allowed_clients: ["claude-code"]
          action: "reject"
        codex:
          credential_scope: "all"
          allowed_clients: ["codex"]
          action: "reject"
      upstream_monitor:
        enabled: true
        alert_on_poison: true
        auto_isolate_enabled: false
        isolate_threshold_400: 3
        isolate_window_minutes: 5
        isolate_duration_minutes: 10
      storage:
        driver: "postgres"              # sqlite | postgres | mysql | memory
        node_id: "cpa-a"
        retention_days: 30
        sync_interval_seconds: 3
        sync_policy: true               # true = edit once, hot-sync to all CPA nodes in 3s
        postgres:
          host: "100.111.106.46"
          port: 5432
          user: "client_guard"
          password_env: "CG_PG_PASSWORD"
          database: "client_guard"
          ssl_mode: "disable"
          table_prefix: "cg_"
```

For the full YAML configuration reference (including `behavior_guard`, `alerting`, and `storage`), see [docs/USAGE_GUIDE.md](./docs/USAGE_GUIDE.md).
