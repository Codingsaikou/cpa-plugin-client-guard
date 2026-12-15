# Architecture Guide — `cpa-plugin-client-guard` v3.0

## 1. Core Principle: Complement Nginx & NewAPI, Decouple Data Plane from Control Plane

`client-guard` v3.0 eliminates overlapping responsibilities and shrinks the in-process CPA plugin to the minimum set of capabilities that **only the CPA process can see**:

| Layer | Owns | Does NOT Duplicate |
|---|---|---|
| **Nginx** | Strict UA whitelist, per-Key/per-IP RPM & burst rate limits, `njs` `tk_<sha256_16>` & `X-Guard-Real-IP` injection, unified `/_ops_cpa/auth` admin gate | Body spoof analysis, OAuth credential selection |
| **NewAPI** | Billing, user/token lifecycle, native `header_override` passthrough (`{client_header:X-Guard-*}`), manual-confirm permanent user disable | Real-time OAuth concurrency, cross-CPA telemetry |
| **CPA Thin Agent (`cmd/agent`)** | `<0.1ms` O(1) snapshot ban/degrade enforcement, Body spoof conflict + OAuth provider consistency, per-OAuth-account in-flight concurrency guard with smooth `credential` fallback, 4,096 ring-buffer async gzip NDJSON shipper, ~2 KB CPA menu bridge | SQL drivers, cluster risk scoring, multi-page SPA bundle |
| **Control Plane (`cmd/control-plane`)** | Cross-CPA multi-IP concurrent overlap, anti-proxy, passive anti-distillation, OAuth poison attribution, read-only NewAPI `app.tokens`/`app.users` person-level merging, PostgreSQL persistence, Prometheus `/metrics`, Feishu alerts, 5-page Web Console | Inline request blocking on hot path |

## 2. Dependency Boundaries (Enforced by CI)

`cmd/agent` is verified in `.github/workflows/ci.yml` to never import:
- `modernc.org/sqlite`, `github.com/lib/pq`, `github.com/go-sql-driver/mysql`
- `github.com/Codingsaikou/cpa-plugin-client-guard/web`
- `github.com/Codingsaikou/cpa-plugin-client-guard/internal/controlplane`

This keeps `client-guard-agent.{so,dylib}` around **6–8 MB** (down ~70% from v2.5.0) with strict Fail-Open isolation: if `guard-control-plane` restarts or becomes unreachable, CPA traffic continues uninterrupted using the last atomic snapshot.

## 3. Data Flow & Snapshot Expansion

1. **Identity Passthrough (Zero NewAPI Code Patch)**:
   - Nginx `guard-caller.js` strips optional `sk-` prefix from `x-api-key` / `Authorization: Bearer` and sets `X-Guard-Caller-Id: tk_<sha256_16>` alongside `X-Guard-Real-IP: $remote_addr`.
   - NewAPI channel `header_override` forwards both headers verbatim via `{client_header:X-Guard-Caller-Id}` and `{client_header:X-Guard-Real-IP}`.
   - CPA outbound executors never forward `X-Guard-*` headers to Anthropic/OpenAI upstream APIs.
2. **Person-Level Merging & Snapshot Expansion**:
   - `AppUserEnricher` reads `app.tokens` + `app.users` (read-only) every 60s, hashes each key immediately to `tk_<sha256_16>` (zero raw keys retained), and resolves multiple tokens of the same user into canonical key `user:<id>`.
   - When building `RuntimeSnapshot`, `ExpandDecisionKeys("user:<id>")` expands the decision back into every `tk_<sha256_16>` and `hdr:tk_<sha256_16>` owned by that user so thin CPA agents enforce bans/degrades in O(1) without needing database access.
3. **Tiered Enforcement**:
   - **Automatic (CPA side)**: Degrade (evict from OAuth pool via `TerminateScope: "credential"`) or temporary isolation (`403`), synced to all CPA nodes within 3 seconds via `ETag` / `304 Not Modified`.
   - **Manual Confirm Only (NewAPI source)**: Permanent account disable via `POST /api/v1/admin/newapi/user-action` requires explicit `confirm: true` from the administrator modal and invokes NewAPI `/api/user/manage`.
