# `client-guard` — Client & Upstream Consistency Guard Plugin for CLIProxyAPI v8

A native C ABI plugin for CLIProxyAPI v8 (`SchemaVersion = 10`) that detects downstream client identity and enforces consistency policies across issued client API keys and upstream provider credentials (such as Claude Code OAuth and Codex OAuth), complete with an embedded management console UI and dry-run rule simulator.

## Features

- **Dual-Phase Interception (`BeforeAuth` + `AfterAuth`)**:
  - **Rule A (`BeforeAuth`)**: Enforces per-API-key and prefix-group client bindings before credential selection.
  - **Rule B (`AfterAuth`)**: Enforces client-to-upstream consistency after CPA selects the target provider and credential (`oauth` vs `api_key`), using `request_interceptor_omit_body_after: true` so large request bodies are never copied twice across the C ABI.
- **Multi-Dimensional Client Detection**:
  - Built-in detectors for `claude-code`, `codex`, `gemini-cli`, and `generic`, plus configurable `custom_clients`.
  - Three strictness levels: `loose`, `standard` (aligned with CPA's native client detection including `/v1/messages/count_tokens` and Haiku helper requests), and `strict` (adds bounded cross-client prompt/tool conflict scanning to catch spoofed headers).
- **Four Enforcement Actions**: `allow`, `audit` (observe-only logging), `reject` (protocol-adaptive HTTP `403`), and `fallback` (`TerminateScope: "credential"` to skip high-risk OAuth credentials without cooling them down).
- **v2 Behavioral Risk Control Engine (`behavior_guard`)**:
  - **Concurrency & Rate Limiting**: Per-caller in-flight concurrency slots, sliding RPM / 10s burst caps (HTTP `429` + `Retry-After`), and per-OAuth credential concurrency caps (`TerminateScope: "credential"` smooth fallback) with leak-safe lease reaping.
  - **Multi-IP Concurrent Sharing Detection**: Tracks overlapping `/24` (IPv4) and `/48` (IPv6) subnets within a sliding window so normal serial roaming is never false-positived while concurrent multi-user sharing is caught immediately.
  - **Sub-Proxy / Reselling Detection**: Detects `device_id` explosions (`metadata.user_id`), UA/client-type drift, downstream proxy headers (`Via`, `Forwarded`, `CF-Worker`, multi-hop public `X-Forwarded-For`), and configurable datacenter CIDRs.
  - **Passive Anti-Distillation Scoring via `UsagePlugin`**: Uses CPA's native `usage.handle` hook (zero stream parsing overhead) to score low prompt cache hit ratios, high single-turn ratios, low tool usage, robotic request cadence, and output/input token inversion into a unified 0–100 risk score with tiered `warn` / `degrade` (evict off OAuth) / `block` + auto-ban actions.
  - **Async Webhook Alerting**: Supports Feishu/Lark interactive cards (auto-detected) and generic JSON webhooks with per-caller cooldown deduplication.
- **Embedded 5-Tab Management Console**:
  - Static UI shell served at `/v0/resource/plugins/client-guard/ui` (zero secrets in unauthenticated HTML).
  - Authenticated runtime APIs under `/v0/management/plugins/client-guard/*` (`status`, `config`, `events`, `events/clear`, `credentials`, `simulate`, `risk/callers`, `risk/action`, `alert/test`).
  - Persists configuration directly to CPA's `config.yaml` via `/v8/management/config/plugins/configs/client-guard` with instant hot reload.

## Build & Test

```bash
make test     # Run unit tests with race detector
make build    # Compile shared library to ./dist/client-guard.{dylib,so,dll}
make install CPA_PLUGINS_DIR=/path/to/CLIProxyAPI/plugins
```

## Multi-Platform Releases (GitHub Actions)

Tagging a release (e.g. `git tag v1.0.0 && git push origin v1.0.0`) automatically runs tests and publishes prebuilt shared libraries to GitHub Releases:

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
      enabled: true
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
```
