# Architecture Guide — `cpa-plugin-client-guard` (v2.5.0+)

This document explains the layered Domain-Driven Design (DDD) backend architecture, the modular Vite + TypeScript frontend bundling pipeline, dependency rules, request lifecycles, and extension patterns for `cpa-plugin-client-guard`.

---

## 1. Design Goals

1. **Clear Bounded Contexts**: Separate pure security/risk domain logic from SQL drivers, HTTP webhooks, Prometheus rendering, and the C-ABI boundary so every domain can be reasoned about, refactored, and unit-tested in isolation.
2. **Strict Dependency Inversion**: High-level domain and application modules never import infrastructure packages (`database/sql`, PostgreSQL/MySQL/SQLite drivers, HTTP webhook clients, or `import "C"`).
3. **Zero Operational Breakage**: Keep 100% compatibility with CLIProxyAPI v8 (`SchemaVersion = 10`), existing `config.yaml` schemas, all 4 SQL tables (`cg_audit_events`, `cg_caller_bans`, `cg_node_stats`, `cg_shared_policy`), all 17 management routes, and the exact single-path UI resource route `/v0/resource/plugins/client-guard/ui`.
4. **Maintainable Frontend Without Infrastructure Overhead**: Author the 12-page console as modular TypeScript + CSS files under `web/src/`, then compile at build time via Vite + `vite-plugin-singlefile` into a single self-contained `web/dist/index.html` embedded in Go (`web/embed.go`).

---

## 2. Backend Four-Layer DDD Architecture

```text
cmd/plugin/                       # Composition Root + C-ABI Boundary (only package using CGO)
├── main.go                       #   PluginABIInit/Register/Invoke/Shutdown exports, wires infra -> app -> interfaces
└── host_bridge_cgo.go            #   CGO host_call bridge implementing infra/cpa.HostCaller

internal/interfaces/              # Inbound Delivery Adapters
├── rpc/
│   ├── dispatcher.go             #   JSON-RPC router for CPA lifecycle, intercept, usage & mgmt methods
│   └── integration_test.go       #   End-to-end RPC, policy, behavior, cluster & upstream monitor tests
└── management/
    ├── router.go                 #   HTTP route dispatch for /v0/management/plugins/client-guard/*
    ├── events_handler.go         #   /events, /events/export, /events/clear
    ├── risk_handler.go           #   /risk/callers, /risk/action
    ├── storage_handler.go        #   /storage/{status,test,sync-bans,push-policy,pull-policy}
    └── ops_handler.go            #   /status, /config, /credentials, /simulate, /alert/test, /upstream/incidents, /metrics

internal/app/                     # Application Layer (Use Cases & Orchestration)
├── ports.go                      #   Outbound ports: HostGateway, StoreOpener, StoreTester
├── engine.go                     #   Engine aggregate: lifecycle, hot reload, counters, ring buffers
├── intercept.go                  #   BeforeAuth / AfterAuth / OnComplete / Usage orchestration
├── cluster.go                    #   Background ban sync, node stats flush & shared policy polling loop
└── simulator.go                  #   Dry-run rule simulation using live or draft config

internal/domain/                  # Pure Domain Layer (Zero SQL / HTTP Client / CGO imports)
├── config/                       #   Schema, defaults, YAML decode, validation, regex compilation, metadata
├── identity/                     #   Client fingerprint detectors (Claude / Codex / Gemini / custom) & conflict scanner
├── policy/                       #   Rule A (key/group) & Rule B (upstream) policy evaluator + protocol-adaptive errors
├── behavior/                     #   Concurrency leases, sliding RPM/burst, multi-IP overlap, anti-proxy, anti-distill, risk scoring & bans
├── upstream/                     #   OAuth poison/error classification, caller attribution & incident ring buffer
├── audit/                        #   Audit event, counters, cluster stats, shared policy DTOs & Store port interface
└── alert/                        #   Alert event DTO & Notifier port interface

internal/infra/                   # Infrastructure Layer (Outbound Port Implementations)
├── persistence/sqlstore/         #   Unified SQLite / PostgreSQL / MySQL store, async batch worker, auto-DDL, CSV/JSONL export
├── alert/webhook/                #   Async Feishu/Lark interactive cards & generic JSON webhook dispatcher with cooldown
├── cpa/                          #   Host RPC client querying CPA auth summaries (HostGateway implementation)
└── metrics/                      #   Prometheus text exposition formatter

web/                              # Embedded Web Console Asset Package
└── embed.go                      #   //go:embed dist/index.html -> var ConsoleHTML []byte
```

### Dependency Direction Rules

Dependencies strictly point **inward** toward `internal/domain`:

```text
                ┌─────────────────────────┐
                │       cmd/plugin        │  (Composition Root + CGO)
                └──────┬──────────┬───────┘
                       │          │
          ┌────────────▼───┐  ┌───▼────────────┐
          │   interfaces   │  │     infra      │
          │ (rpc, mgmt)    │  │ (sql, webhook, │
          └───────┬────────┘  │  cpa, metrics) │
                  │           └───────┬────────┘
                  ▼                   │ implements ports
          ┌───────────────┐           │
          │ internal/app  │◄──────────┘ (wired by cmd/plugin)
          └───────┬───────┘
                  │ orchestrates
                  ▼
          ┌────────────────────────────────────┐
          │         internal/domain/*          │
          │ config ← identity, policy, audit,  │
          │ alert, upstream, behavior          │
          └────────────────────────────────────┘
```

Invariants verified via `go list`:
- `internal/domain/*` NEVER imports `internal/app`, `internal/infra`, `internal/interfaces`, `database/sql`, or `C`.
- `internal/app` ONLY imports `internal/domain/*` and depends on outbound ports (`HostGateway`, `audit.Store`, `alert.Notifier`, `StoreOpener`, `StoreTester`) injected at startup by `cmd/plugin` (or mocked cleanly in tests).
- `internal/infra/*` ONLY imports `internal/domain/*` (never `internal/app` or `internal/interfaces`).
- JSON and regular expressions across the entire repository use `github.com/MoeForge/moego/json`, `ojson`, and `regexp` (zero stdlib `encoding/json` or `regexp`).

---

## 3. Request & Background Execution Flow

### Hot Path (Per API Request)

1. **`BeforeAuth` (`rpc.Dispatcher` → `app.Engine.HandleBeforeAuth`)**:
   - Extracts client IP & caller identity, runs `identity.DetectClient` (headers + body).
   - Evaluates **Rule A** (`policy.EvaluateBeforeAuth`: exact key → prefix group → default key policy).
   - Evaluates behavioral risk & concurrency/RPM leases (`behavior.Tracker.CheckBeforeAuth`).
   - Caches lightweight `RequestContext` by `RequestID` (TTL-bounded) so `AfterAuth` and `OnComplete` never re-parse large request bodies (`request_interceptor_omit_body_after: true`).
2. **`AfterAuth` (`app.Engine.HandleAfterAuth`)**:
   - Looks up cached `RequestContext`, infers credential type (`oauth` vs `api_key`).
   - Evaluates **Rule B** (`policy.EvaluateAfterAuth`: bypass/override → provider rule → default upstream policy) and OAuth credential concurrency / degrade eviction (`behavior.Tracker.CheckAfterAuth`).
   - Records selected `(provider, auth_id, auth_type)` on the request context for post-response attribution.
3. **`OnComplete` (`app.Engine.HandleOnComplete`)**:
   - Always releases concurrency leases (preventing slot leaks on errors/disconnects).
   - Feeds non-local upstream failures (`4xx`/`5xx`) into `upstream.Monitor.Record` for victim-credential + culprit-caller attribution, instant Feishu/Webhook poison alerts, and optional cluster-wide auto-isolation.
4. **`Usage.Handle` (`app.Engine.HandleUsage`)**:
   - Passively feeds CPA token billing metrics (input/output/cache-read tokens) into `behavior.Tracker.RecordUsage` for zero-overhead anti-distillation scoring.

### Background Cluster Loop (`internal/app/cluster.go`)

When SQLite, PostgreSQL, or MySQL persistence is active, a single background goroutine ticks every `sync_interval_seconds` (default `3s`):
- Pulls active bans/unbans from `cg_caller_bans` into the local `behavior.Tracker` and pushes locally created bans back.
- Publishes local node counters & per-client stats to `cg_node_stats` and refreshes the `ClusterStatusSummary` for the dashboard.
- If `sync_policy: true`, polls `cg_shared_policy` for newer revisions and hot-applies shared policy fields while preserving node-local `storage` and `node_id`.

---

## 4. Modular Frontend Architecture (`web/`)

### Why `Vite + TypeScript + vite-plugin-singlefile`?

CLIProxyAPI serves plugin UI resources at an exact path (`/v0/resource/plugins/client-guard/ui`), and production reverse proxies (e.g. Nginx) typically allowlist that single exact route without serving arbitrary sub-paths (`/assets/*.js`).

To achieve modern modular maintainability **without** changing CPA host routing or Nginx configs:
- Developers edit clean, strongly typed modules under `web/src/`.
- `vite-plugin-singlefile` compiles and inlines all TypeScript + CSS into a single self-contained `web/dist/index.html` (~175 KB uncompressed / ~46 KB gzip, zero external `<script src>` or `<link href>`).
- `web/embed.go` embeds `dist/index.html` directly into the Go C-ABI shared library.
- `web/dist/index.html` is committed to Git so Go-only builds (`go build ./cmd/plugin`) work without Node.js, while GitHub Actions always runs `npm ci && npm run typecheck && npm run build` to guarantee parity.

### Frontend Directory Map

```text
web/
├── embed.go                      # Go //go:embed dist/index.html
├── index.html                    # Lean app shell (Auth Gate, Sidebar, Topbar, #pagesRoot, Save Bar, Drawer/Modal/Toast)
├── package.json / tsconfig.json / vite.config.ts
├── dist/index.html               # Single-file production bundle
└── src/
    ├── main.ts                   # Entrypoint: CSS imports, shell bindings, delegated events, auth gate
    ├── styles/
    │   ├── tokens.css            #   Design tokens, CSS variables, typography, utility classes
    │   ├── layout.css            #   Auth gate, sidebar, topbar, content grid, responsive breakpoints
    │   ├── components.css        #   Cards, KPIs, tables, forms, chips, tag editor, tooltips, simulator
    │   └── overlays.css          #   Slide-over drawer, modal, floating save bar, toast stack
    ├── types/guard.ts            # Strict TypeScript interfaces mirroring Go JSON DTOs
    ├── utils/
    │   ├── dom.ts                #   Typed DOM selectors ($el, $input, $select, $button, esc, deepClone)
    │   └── format.ts             #   Labels, key masking, timestamps, badge classes, page metadata
    ├── api/client.ts             # Dynamic pluginID path resolution, auth headers, typed fetchers
    ├── store/state.ts            # Central state store, config normalization, API loaders, save/discard
    ├── components/               # Reusable UI primitives (toast, drawer, modal, tagEditor, clientChips)
    └── pages/                    # 12 self-contained page modules (template + bind + render)
        ├── index.ts              #   Mounts all 12 pages and wires page lifecycle
        ├── dashboard.ts          #   安全大盘 (cluster/node toggle, KPIs, distributions, cluster table)
        ├── risk.ts               #   风险用户 (table, filters, caller detail drawer, ban/unban/reset)
        ├── global.ts             #   全局策略 (mode selector cards, default policies)
        ├── keys.ts               #   密钥绑定 (exact, group, quick-bind sub-tabs + drawers)
        ├── upstreams.ts          #   上游保护 (provider rules + OAuth poison attribution + monitor drawer)
        ├── behavior.ts           #   行为风控 (5 module cards + 5 config drawers)
        ├── logs.ts               #   拦截日志 (filters, pagination, CSV/JSONL export, event detail drawer)
        ├── simulator.ts          #   规则模拟 (4 presets, draft toggle, dry-run step cards)
        ├── storage.ts            #   数据存储 (SQLite/PG/MySQL/Memory switcher, connection test, cluster sync)
        ├── alerts.ts             #   通知告警 (Webhook auto-detection & test push)
        ├── access.ts             #   接入识别 (header/whitelist tag editors, custom clients & conflicts)
        └── settings.ts           #   基础设置 (reject status, session key rotation, Prometheus preview)
```

---

## 5. Developer Extension Guide

| Task | Where to Edit |
| :--- | :--- |
| Add a new built-in client detector | Add detector file under `internal/domain/identity/`, register in `detector.go`, add unit tests in `detector_test.go`. |
| Add a new behavioral risk signal | Add signal extractor in `internal/domain/behavior/signals.go`, scoring weight in `scorer.go`, config fields in `internal/domain/config/`. |
| Add a new management API route | Add handler method in `internal/interfaces/management/*_handler.go`, register route in `router.go` and `internal/domain/config/metadata.go`. |
| Add a new Prometheus metric | Add series emission in `internal/infra/metrics/prometheus.go`. |
| Add a new SQL dialect or table | Update `internal/infra/persistence/sqlstore/{drivers,schema}.go` and add a dedicated `*_repo.go`. |
| Add or modify a Console UI page | Edit or create `web/src/pages/<page>.ts`, register in `web/src/pages/index.ts`, then run `make ui && make test`. |
