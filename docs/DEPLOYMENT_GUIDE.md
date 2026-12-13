# `client-guard` v2.2.0 生产环境部署与首次分阶段上线指南

> **适用范围**：`cpa-plugin-client-guard` **v2.2.0**（C ABI `SchemaVersion = 10`）+ **CLIProxyAPI v8**（`v8.0.80` 及以上，支持 `v8.1.x`）  
> **目标场景**：使用 OAuth 订阅池（Claude Code / Codex / Gemini CLI）的生产网关，从**单节点 CPA（本地 SQLite）**平滑演进至**多台 CPA 集群（共享 MySQL）**，架构位于 `Nginx + NewAPI + Tailscale 内网 + 1:1 住宅 SOCKS5 出口` 之后。  
> **配套文档**：
> - 功能原理、核心名词与 Web 控制台导览：[`USAGE_GUIDE.md`](./USAGE_GUIDE.md)
> - 前置代理（Nginx / NewAPI）请求头透传改造与安全性验证：[`PROXY_PASSTHROUGH_GUIDE.md`](./PROXY_PASSTHROUGH_GUIDE.md)

---

## 目录

1. [生产拓扑演进与前置依赖](#1-生产拓扑演进与前置依赖)
2. [首次部署分阶段上线策略（强烈推荐）](#2-首次部署分阶段上线策略强烈推荐)
3. [首次部署「必配 vs 保持默认 vs 建议先仅观察」清单](#3-首次部署必配-vs-保持默认-vs-建议先仅观察清单)
4. [安装与部署实操](#4-安装与部署实操)
5. [单机 SQLite → 多台 CPA MySQL 集群平滑切换指南](#5-单机-sqlite--多台-cpa-mysql-集群平滑切换指南)
6. [上线验收 Checklist 与紧急回滚止血方案](#6-上线验收-checklist-与紧急回滚止血方案)

---

## 1. 生产拓扑演进与前置依赖

生产环境建议采用「**先单机观察跑通 → 再切硬拦截 → 最后多机集群化**」的演进路径，避免首次接入即因代理头缺失或阈值过严导致大面积误杀。

```mermaid
flowchart LR
    C["终端客户端 (Claude Code / Codex / Gemini CLI)"] --> EDGE["Nginx 入口代理"]
    EDGE --> NEWAPI["NewAPI (鉴权 / 计费 / 路由分发)"]

    subgraph TS["Tailscale 内网"]
        NEWAPI --> CPA1["CPA-1 + client-guard (v2.2.0)"]
        NEWAPI -.->|"扩容后"| CPA2["CPA-2 + client-guard (v2.2.0)"]
        NEWAPI -.->|"扩容后"| CPA3["CPA-3 + client-guard (v2.2.0)"]
        CPA1 --- DB1["Phase 1-2: 本地 SQLite (./logs/client-guard.db)"]
        CPA1 -.->|"Phase 3 热切换"| MYSQL["共享 MySQL (cg_* 表 / 3秒封禁同步)"]
        CPA2 -.-> MYSQL
        CPA3 -.-> MYSQL
    end

    CPA1 --> EXIT["1:1 住宅 SOCKS5 出口"]
    CPA2 -.-> EXIT
    CPA3 -.-> EXIT
    EXIT --> UP["Anthropic / OpenAI / Google OAuth 上游"]
```

> [!IMPORTANT]
> **上线前必须先确认前置代理透传（关键避坑）**  
> 如果你的 CPA 部署在 `Nginx + NewAPI` 之后，请务必先阅读 [`PROXY_PASSTHROUGH_GUIDE.md`](./PROXY_PASSTHROUGH_GUIDE.md) 确认以下两件事：
> 1. **客户端指纹头不能被清洗**：`User-Agent`、`X-App`、`Anthropic-Beta`、`Anthropic-Version`、`Originator`、`X-Codex-*`、`Session-Id` / `session_id` 必须原样透传到 CPA，否则合法的 Claude Code / Codex 会被识别为 `generic`。
> 2. **多用户共用同一 NewAPI 渠道 Key 时的调用方隔离**：如果 NewAPI 只用 1 个固定渠道 API Key 转发给 CPA，且**未注入 `X-Guard-Caller-Id` 请求头**（或未按用户/分组拆分 Key），`client-guard` 会把所有终端用户聚合成同一个 `caller_id`，导致行为风控触发误报（并发超限、多 IP 重叠、24h 设备数爆炸）。  
>    - 若暂时无法改造 NewAPI 注入 `X-Guard-Caller-Id`，**Phase 1 仍可安全上线**（因为 `behavior_guard.mode: "audit"` 不会拦截），后续阶段可仅启用一致性拦截 + `oauth_auth_max_concurrency`，或将共用渠道 Key 加入 `behavior_guard.whitelist_callers`。

---

## 2. 首次部署分阶段上线策略（强烈推荐）

`client-guard` v2.2.0 内置两层模式开关（见 `behavior.go` 中的 `resolveEffectiveBehaviorMode`）：
- **全局总开关 `global_mode`**：`audit`（仅观察） / `enforce`（硬拦截） / `bypass`（直通暂停）
- **行为风控开关 `behavior_guard.mode`**：`audit`（仅观察） / `enforce`（硬拦截） / `off`（关闭）

> **核心联动规律**：只有当 **`global_mode: "enforce"` 且 `behavior_guard.mode: "enforce"`** 时，行为风控才会真正执行限流（429）、高分驱离 OAuth（`fallback`）和自动临时封禁（403）；任意一方为 `audit`，行为风控都只记录不拦截。

基于此机制，强烈推荐按以下 **3 个阶段、共 7 天**渐进式上线：

```mermaid
flowchart LR
    P1["Phase 1: 仅观察基线期 (第 1~3 天)"] --> G1{"核验门禁 1: 正常用户零误报 + 透传正常"}
    G1 -->|"通过"| P2A["Phase 2.1: 一致性硬拦截 (第 4~5 天)"]
    G1 -->|"发现误判"| FIX1["修复 Nginx/NewAPI 透传或加白名单"] --> P1
    P2A --> P2B["Phase 2.2: 并发限流 + 降级避让 (第 5~7 天)"]
    P2B --> G2{"核验门禁 2: 阈值校准完成 + 连续 3 天零误杀"}
    G2 -->|"通过"| P3["Phase 3: 全量强防 + 告警 + MySQL 集群化"]
    G2 -->|"出现误杀"| RB["秒级回滚至 audit 模式"] --> P2A
```

### Phase 1（第 1~3 天 · 仅观察基线期）

**目标**：零风险接入真实生产流量，摸清客户端指纹透传情况与正常用户的行为基线分布，绝不阻断任何业务请求。

- **必配项**：
  1. CPA 开启插件宿主 `plugins.enabled: true` 与 `plugins.configs.client-guard.enabled: true`。
  2. `global_mode: "audit"` — 全局仅记录，所有违例均转为 `audit` 放行。
  3. `detection_level: "strict"` — **强烈建议在观察期即设为 `strict`**。因为 `global_mode: "audit"` 下不会误杀，开启 `strict` 能第一时间暴露是否存在伪造请求头、跨客户端 System Prompt / 工具集混用，以及代理是否改写了请求头。
  4. `upstream_rules` — 显式配全 `claude` / `codex` / `gemini` / `openai-compatibility` 保护策略（注意：只要 YAML 写了 `upstream_rules`，就会整块覆盖默认值，见第 3 节说明）。
  5. `behavior_guard.enabled: true` 且 `behavior_guard.mode: "audit"` — 静默采集真实用户的并发数、RPM、10 分钟重叠 `/24` 子网数、24 小时 `device_id` 数、Prompt 缓存命中率与单轮占比。
  6. `storage.driver: "sqlite"`（默认 `./logs/client-guard.db`）— 持久化保存 3 天完整观察期事件供复盘。
  7. `alerting.enabled: false` — 基线校准期先关闭告警推送，避免群聊刷屏。

- **每天必查的 4 项基线数据**（登录控制台 `/v0/resource/plugins/client-guard/ui`）：
  1. **「审计工具 → 拦截日志」**筛选 `动作 = 仅记录 (audit)`：确认是否有**正常付费用户**的 Claude Code / Codex / Gemini CLI 被识别为 `generic` 或报 `conflict`。若有，优先排查 Nginx/NewAPI 是否丢失了指纹头。  
     > **说明**：完全合规放行（`allow`）的请求不会写入 `/events`（拦截日志仅记录违例、审计或风控触发事件）；要确认正常流量的客户端识别率与来源归属，请结合下方的「安全大盘」客户端分布计数与「风险用户」实时画像核验。
  2. **「监控概览 → 风险用户」**：抽查排名前 20 的真实活跃用户，核对 `last_client_type`、`last_ip`、`caller_id` 是否符合预期，并记录其正常峰值：
     - 在途并发（`in_flight`）与 RPM（`rpm`）是否经常超过默认 `8 / 60`
     - 10 分钟重叠网段数（`overlap_subnets_10m`）是否因多用户共用 Key 或频繁切换机场节点而偏高
     - 24 小时设备数（`device_ids_24h`）与缓存命中率（`cache_hit_ratio`）是否触发了 `low_cache_hit` / `high_single_turn`
  3. **「监控概览 → 安全大盘」**：核对各渠道 `OAuth` 与 `API Key` 凭证统计数是否与实际 `auths/` 目录一致。
  4. **导出基线样本**：在「拦截日志」页面点击导出 CSV/JSONL 留档，作为调参依据。

- **Phase 1 → Phase 2 准出条件**：连续 24~72 小时正常官方客户端无误判为 `generic`，内部测试/健康检查 Key 已加入白名单，且已知晓是否具备按终端用户区分的 `caller_id`。

---

### Phase 2（第 4~7 天 · 软约束切硬拦截）

**目标**：确认观察期零误杀后，分两小步从「客户端一致性硬拦截」过渡到「并发安全阀 + 高分降级避让」，**暂不开自动封禁**，确保阈值完全贴合线上曲线。

#### Step 2.1（第 4~5 天）：先放开客户端一致性硬拦截 + 上游 OAuth 安全阀

只需修改一个核心字段，即可让 Rule A（密钥绑定）和 Rule B（上游保护）正式生效，同时保持行为风控继续观察：

```yaml
global_mode: "enforce"          # 切为硬拦截（Rule A / Rule B 正式生效）
detection_level: "strict"       # 保持严格检测
behavior_guard:
  enabled: true
  mode: "audit"                 # 行为风控暂保持 audit，不因行为分阻断
```

**上游 OAuth 安全阀动作选择建议**：
- **你的 CPA 同时配置了「OAuth 订阅号 + 官方/中转 API Key 备用池」**：建议将 `upstream_rules.claude.action` 与 `upstream_rules.codex.action` 设为 `"fallback"`，且 `credential_scope: "oauth_only"`。这样非官方客户端命中 OAuth 时会自动返回 `TerminateScope: "credential"`，**无感跳过 OAuth 凭证（且不触发 OAuth 冷却）**，改走 API Key 备用池。
- **你的 CPA 是纯 OAuth 订阅池（无 API Key 备用）**：设为 `credential_scope: "oauth_only"`（或 `"all"`）+ `action: "reject"`，直接返回协议自适应的 HTTP `403` 阻断异常客户端保护 OAuth 账号不被上游封控。

#### Step 2.2（第 5~7 天）：开启并发限流与高分降级，暂缓自动封禁

根据 Phase 1 的真实数据调准并发和风控阈值后，开启 `behavior_guard.mode: "enforce"`，但通过以下**软护栏**防止调参期误封用户：

```yaml
behavior_guard:
  enabled: true
  mode: "enforce"               # 并发限流 + 每 OAuth 并发上限 + 高分降级生效
  concurrency:
    enabled: true
    caller_max_concurrency: 8   # 按 Phase 1 正常用户峰值调整（0 表示不限）
    degraded_max_concurrency: 2 # 触发降级后收紧并发
    caller_max_rpm: 60          # 按业务调整（0 表示不限）
    caller_max_burst_10s: 20    # 10 秒突发上限（0 表示不限）
    oauth_auth_max_concurrency: 4  # 单个 OAuth 账号同时在途上限，超限自动 fallback 换号
  thresholds:
    warn_score: 40
    degrade_score: 65           # >= 65 分：并发压至 2，并驱离 OAuth 凭证（fallback）
    block_score: 95             # Phase 2 临时拉高（如 95 或 100），避免边界用户直接 403
    auto_ban_minutes: 0         # Phase 2 强烈建议先设为 0：关闭自动临时封禁！
    score_decay_minutes: 60
```

> [!TIP]
> **源码级原理提示**：在 v2.2.0 中，`concurrency`、`multi_ip`、`anti_proxy`、`anti_distill` 共享同一个 `behavior_guard.mode`，但**每个子模块都有独立的 `enabled` 布尔开关**，且 `auto_ban_minutes: 0` 可单独关闭自动封禁（见 `behavior.go:465`）。  
> 如果你在 Phase 1 发现某类业务（例如纯文本问答/短翻译）尚未校准好反蒸馏指标，可以在 Step 2.2 临时将 `anti_distill.enabled: false`，仅让 `concurrency` + `multi_ip` + `anti_proxy` 先跑硬防护，等数据稳定后再打开 `anti_distill`。

- **Phase 2 → Phase 3 准出条件**：连续 3 天无正常用户误杀投诉，并发限流（429）与 OAuth 驱离（`fallback`）符合预期，且已在「规则模拟」页面验证过核心边界用例。

---

### Phase 3（稳定期 · 全量强防 + 告警 + 集群化）

**目标**：开启完整自动封禁闭环、飞书/Webhook 实时告警，并在扩展至多台 CPA 时热切 MySQL 共享存储。

1. **恢复完整风控封禁阈值**：
   - `behavior_guard.thresholds.block_score: 85`
   - `behavior_guard.thresholds.auto_ban_minutes: 30`（触发 `block` 级自动临时封禁 30 分钟；如为集群模式会 3 秒内广播至全部 CPA 节点）
   - 若此前关闭了 `anti_distill.enabled`，此时按校准后的参数重新开启。
2. **收紧报错信息防探测（可选）**：
   - 将 `error_detail_mode` 从 `"detailed"` 切为 `"generic"`，对外仅返回通用策略提示，不再向攻击者暴露具体命中的规则或特征词（内部审计日志仍完整记录 `reason`）。
3. **开启飞书 / Webhook 告警**：
   ```yaml
   alerting:
     enabled: true
     webhook_url: "https://open.feishu.cn/open-apis/bot/v2/hook/<YOUR_FEISHU_WEBHOOK_TOKEN>"
     min_level: "degrade"       # 推荐 degrade（降级与封禁均告警，避免 warn 刷屏）
     cooldown_seconds: 300      # 同一 caller + 同一等级 5 分钟内只发 1 次
   ```
   > 填入 `open.feishu.cn` 或 `open.larksuite.com` 地址时插件自动发送彩色交互卡片；其他地址发送标准 JSON。配置后务必调用 `/alert/test` 或在「系统设置 → 通知告警」点击「发送测试通知」验收。
4. **单机 SQLite 热切多机 MySQL 集群**：
   - 详见 [第 5 节：单机 SQLite → 多台 CPA MySQL 集群平滑切换指南](#5-单机-sqlite--多台-cpa-mysql-集群平滑切换指南)。

---

## 3. 首次部署「必配 vs 保持默认 vs 建议先仅观察」清单

以下每一个配置路径与默认值均已按 `cpa-plugin-client-guard` v2.2.0（`config.go`、`storage.go`）及 CPA v8 源码逐项核对：

### 3.1 首次部署必配项（上线前必须确认）

| 配置路径 | 源码默认值 | 首次推荐初值 | 为什么必配 |
| :--- | :--- | :--- | :--- |
| `plugins.enabled`（CPA 宿主） | `false` | `true` | CPA v8 默认关闭动态库插件宿主，不开启则不会加载 `plugins/` 下任何 `.so`/`.dylib`。 |
| `plugins.dir`（CPA 宿主） | `"plugins"` | `"plugins"`（或绝对路径） | 指定插件二进制目录，systemd/Docker 下建议确认工作目录与挂载路径一致。 |
| `management.secret-key`（CPA 宿主） | `""` | `<强随机 32+ 位密钥>` | 留空会直接禁用 CPA 全部管理 API（返回 404），导致无法访问插件控制台与热重载配置。 |
| `management.allow-remote`（CPA 宿主） | `false` | 单机保持 `false`；Tailscale 集群按需 `true` | 生产安全关键开关：为 `false` 时仅允许 `127.0.0.1`/`::1` 访问管理接口（配合 SSH 隧道最安全）。 |
| `plugins.configs.client-guard.enabled` | CPA 宿主侧默认 `false` | `true` | **双开关避坑**：CPA 要求全局 `plugins.enabled` 与单插件 `enabled` 同时为 `true` 才会启用插件。 |
| `...client-guard.global_mode` | `"audit"` | `"audit"`（Phase 1） | 首次上线必须先以仅观察模式跑 1~3 天基线，确认无误杀后再切 `"enforce"`。 |
| `...client-guard.detection_level` | `"standard"` | `"strict"` | 在 `audit` 模式下直接开 `strict` 无误杀风险，还能提前捕捉伪造请求头和跨客户端 Prompt 冲突。 |
| `...client-guard.upstream_rules` | 内置 4 渠道默认（见下注） | 按实际渠道显式配置 | **源码注意**：一旦 YAML 中出现 `upstream_rules` 键就会替换整个默认映射而非合并；若只需保护 OAuth 订阅号，务必把 `claude` / `codex` / `gemini` / `openai-compatibility` 写全，避免漏配回落到 `defaults.upstream_policy`。 |
| `...client-guard.behavior_guard.caller_id_headers` | `["X-Guard-Caller-Id"]` | 与 NewAPI 透传头对齐 | 多用户共用 NewAPI 渠道 Key 时，这是区分终端用户的唯一依据（未传则回退为按 API Key 指纹聚合）。 |
| `...client-guard.behavior_guard.trusted_ip_headers` | `["X-Guard-Real-IP", "CF-Connecting-IP", "X-Real-IP", "X-Forwarded-For"]` | 按代理链顺序确认 | 决定多 IP 并发检测与机房 IP 识别取哪一层的真实客户端 IP（优先取最靠前的非空合法 IP 头）。 |
| `...client-guard.behavior_guard.whitelist_callers` | `[]` | 填入内部监控/测试 Key 或调用方 ID | 避免运维探活脚本、内部自动化测试触发风控告警或并发限流（支持填原始 Key、`key:<fp>`、头值或 `hdr:<val>`）。 |

> [!NOTE]
> **当完全省略 `upstream_rules` 时的 v2.2.0 内置默认值**（`config.go:379-400`）：
> - `claude`: `credential_scope: "all"`, `allowed_clients: ["claude-code"]`, `action: "reject"`
> - `codex`: `credential_scope: "all"`, `allowed_clients: ["codex"]`, `action: "reject"`
> - `gemini`: `credential_scope: "oauth_only"`, `allowed_clients: ["gemini-cli"]`, `action: "audit"`
> - `openai-compatibility`: `credential_scope: "off"`, `allowed_clients: []`, `action: "allow"`

### 3.2 建议保持默认项（首次无需折腾）

| 配置路径 | 源码默认值 | 为什么先保持默认 |
| :--- | :--- | :--- |
| `priority` | `100` | 常规单拦截插件场景无需调整优先级。 |
| `reject_status_code` | `403` | 符合各协议标准权限拒绝语义（可选范围 400–599）。 |
| `error_detail_mode` | `"detailed"` | Phase 1–2 保留详细原因方便排障；Phase 3 稳定后可按需切 `"generic"` 防信息泄露。 |
| `audit_buffer_size` | `500` | SQLite/MySQL 持久化开启后，内存环仅作兜底缓存（范围 10–5000），500 足够。 |
| `defaults.key_policy` | `allowed_clients: []`, `action: "allow"` | 未单独绑定的 Key 默认放行，由 `upstream_rules` 在出门关兜底保护 OAuth 凭证。 |
| `defaults.upstream_policy` | `credential_scope: "oauth_only"`, `allowed_clients: []`, `action: "audit"` | 未知新渠道默认仅记录不误杀。 |
| `behavior_guard.max_tracked_callers` | `5000` | 单节点追踪 5000 活跃用户内存占用极低（上限 100000），空闲 24h 自动 GC。 |
| `behavior_guard.concurrency.lease_ttl_seconds` | `900` | 15 分钟防泄漏租约超时，兼容长思考流式输出，请求结束时会立即通过 `OnComplete` 释放。 |
| `behavior_guard.concurrency.retry_after_seconds` | `5` | 触发 429 时下发 `Retry-After: 5`，避免客户端疯狂重试打爆网关。 |
| `behavior_guard.thresholds.score_decay_minutes` | `60` | 静默 60 分钟后风险分按半衰期自然衰减，避免一次性偶发波动永久挂高分。 |
| `storage.driver` & `sqlite_path` | `"sqlite"` / `"./logs/client-guard.db"` | 单机零配置、WAL 模式持久化，重启不丢日志与封禁记录，扩容多机时再热切 MySQL。 |
| `storage.retention_days` | `30` | 自动清理 30 天前审计日志（每 6 小时清理一次），防止磁盘膨胀。 |
| `storage.sync_interval_seconds` | `3` | MySQL 集群封禁同步间隔（范围 1–300 秒），3 秒兼顾实时性与数据库负载。 |
| `storage.mysql.table_prefix` / 连接池 | `"cg_"` / `10` open / `4` idle / `300s` | 表前缀 `cg_` 隔离清晰，默认连接池对每台 CPA 节点完全够用。 |

### 3.3 建议先仅观察、校准后再切硬拦截项

| 配置路径 | 源码默认值 | Phase 1 推荐值 | Phase 2–3 演进建议与原因 |
| :--- | :--- | :--- | :--- |
| `behavior_guard.mode` | `"audit"` | `"audit"` | 先收集 1~3 天真实画像；Phase 2.2 切 `"enforce"`（配 `auto_ban_minutes: 0`）；Phase 3 开启完整封禁。 |
| `api_key_rules` / `key_groups` | `[]` | 先仅配明确专用 Key（如 `sk-cc-*`）或留空 | 未摸清用户是否混用 Key 前，贸然全量强绑易引发工单；可先靠 `upstream_rules` 保护 OAuth。 |
| `behavior_guard.concurrency` | `caller_max_concurrency: 8`, `degraded_max_concurrency: 2`, `caller_max_rpm: 60`, `caller_max_burst_10s: 20`, `oauth_auth_max_concurrency: 4` | `enabled: true`（随 `behavior_guard.mode: "audit"` 仅观察） | 多 Agent/子任务重度用户并发可能短时达 6~10；先观察 P95 峰值后再决定放宽还是收紧。 |
| `behavior_guard.multi_ip` | `window_minutes: 10`, `overlap_seconds: 60`, `warn_concurrent_subnets: 2`, `abuse_concurrent_subnets: 3` | `enabled: true`（仅观察） | 重叠窗口算法已自动排除「串行漫游」误报，但需先确认代理链没有把所有用户映射成同一 Key 或多跳公网 XFF。 |
| `behavior_guard.anti_proxy` | `max_device_ids_24h: 3`, `max_ua_variants_10m: 3`, `detect_proxy_headers: true`, `datacenter_cidrs: []` | `enabled: true`（仅观察）；`datacenter_cidrs` 先留空 | 若 NewAPI 转发时保留了 `X-New-Api-Channel` / `X-One-Api-Channel` 或 `Via` 头，会命中 `proxy_header_leak`（+25 分），需在观察期核实并在上游清理或评估！ |
| `behavior_guard.anti_distill` | `min_samples: 20`, `window_size: 50`, `low_cache_hit_ratio: 0.10`, `high_single_turn_ratio: 0.75`, `low_tool_usage_ratio: 0.15`, `low_interval_cv: 0.25`, `max_active_hours_24h: 18`, `high_output_input_ratio: 0.60` | `enabled: true`（仅观察） | 反蒸馏依赖真实业务分布（例如纯问答用户天然低工具率），需满 20 样本观察几天后再微调阈值。 |
| `behavior_guard.thresholds` | `warn_score: 40`, `degrade_score: 65`, `block_score: 85`, `auto_ban_minutes: 30` | 保持默认用于观察分布 | Phase 2.2 先设 `auto_ban_minutes: 0` + `block_score: 95`；Phase 3 恢复 `block_score: 85` + `auto_ban_minutes: 30`。 |
| `alerting` | `enabled: false`, `min_level: "degrade"`, `cooldown_seconds: 300` | `enabled: false` | 等基线稳定、消除误报后再在 Phase 3 开启飞书/Webhook 告警，避免告警疲劳。 |

---

## 4. 安装与部署实操

### 4.1 兼容性与产物选型

| 服务端 OS / CPU 架构 | GitHub Release 产物文件名 | 放入 `plugins/` 后必须重命名为 | 运行环境依赖说明 |
| :--- | :--- | :--- | :--- |
| Linux `x86_64` (`amd64`) | `client-guard-linux-amd64.so` | `client-guard.so` | 需 glibc 环境（Debian/Ubuntu/Rocky/官方 CPA Docker `debian:bookworm`） |
| Linux `aarch64` (`arm64`) | `client-guard-linux-arm64.so` | `client-guard.so` | 需 glibc 环境 |
| macOS Apple Silicon (`arm64`) | `client-guard-darwin-arm64.dylib` | `client-guard.dylib` | macOS ARM64 |

> [!WARNING]
> **必须重命名！不要保留平台后缀**  
> CPA 宿主（`internal/pluginhost/platform.go`）直接从文件名提取 `pluginID`：
> - `client-guard.so` → `pluginID = "client-guard"`（支持 `client-guard-v2.2.0.so` 版本化命名，也会解析为 `"client-guard"`）
> - 如果直接把 `client-guard-linux-amd64.so` 放进 `plugins/` 目录，CPA 会把它识别成 ID 为 `client-guard-linux-amd64` 的插件，**无法匹配 `plugins.configs.client-guard` 下的配置！**
>
> **Docker 基础镜像提醒**：Linux 预编译 `.so` 由 `CGO_ENABLED=1 go build -buildmode=c-shared` 在 Ubuntu/glibc 环境构建。官方 CPA 镜像基于 `debian:bookworm`（glibc）可直接加载；若你自建了 Alpine（musl）镜像将无法 `dlopen`，请改用 Debian 基镜像或在目标容器内自行编译。

### 4.2 下载 Release 二进制并完成 SHA256 校验

以 Linux `amd64` 节点部署到 `/opt/cliproxyapi` 为例（ARM64 / macOS 仅需替换文件名与扩展名）：

```bash
VERSION="v2.2.0"
ARCH_ARTIFACT="client-guard-linux-amd64.so"
CPA_DIR="/opt/cliproxyapi"

mkdir -p "${CPA_DIR}/plugins" "${CPA_DIR}/logs" /tmp/cg-download
cd /tmp/cg-download

# 1. 下载插件二进制与官方校验和文件
curl -fsSLO "https://github.com/Codingsaikou/cpa-plugin-client-guard/releases/download/${VERSION}/${ARCH_ARTIFACT}"
curl -fsSLO "https://github.com/Codingsaikou/cpa-plugin-client-guard/releases/download/${VERSION}/SHA256SUMS.txt"

# 2. 校验 SHA256（只校验当前下载的文件；macOS 请使用 shasum -a 256 -c）
grep "  ${ARCH_ARTIFACT}$" SHA256SUMS.txt | sha256sum -c -

# 3. 重命名为标准插件 ID 并安装到 CPA plugins 目录
install -m 0755 "${ARCH_ARTIFACT}" "${CPA_DIR}/plugins/client-guard.so"
rm -rf /tmp/cg-download
```

> **备选：在目标机直接源码编译**（适用于 glibc 版本较老的发行版或自定义环境，需 Go 1.26+ 与 gcc）：
> ```bash
> git clone https://github.com/Codingsaikou/cpa-plugin-client-guard.git
> cd cpa-plugin-client-guard
> make test && make install CPA_PLUGINS_DIR=/opt/cliproxyapi/plugins
> ```

### 4.3 CPA `config.yaml` 最小可运行配置（Phase 1 基线观察期模板）

以下为 **CLIProxyAPI v8** 标准配置结构（`config-version: 8`），包含可直接落地的 Phase 1 完整 `plugins.configs.client-guard` 配置模板。请将所有 `<...>` 和 `sk-placeholder-...` 替换为你的实际占位符值：

```yaml
config-version: 8

server:
  # 单机建议先绑定 127.0.0.1（本机有 Nginx/NewAPI）或仅绑定 Tailscale 内网 IP
  host: "127.0.0.1"
  port: 8317
  shutdown-timeout: 15

management:
  # 单机强烈建议保持 false，通过 SSH 隧道访问管理台；Tailscale 集群内网直连时再改 true
  allow-remote: false
  # 必填：建议用 openssl rand -hex 32 生成；启动后 CPA 会自动哈希化存储
  secret-key: "<YOUR_MANAGEMENT_SECRET_KEY>"

access:
  api-keys:
    - "sk-placeholder-newapi-claude-channel"
    - "sk-placeholder-newapi-codex-channel"
    - "sk-placeholder-internal-healthcheck"

# 如 CPA 通过 1:1 住宅 SOCKS5 出口访问上游，可配置全局或单凭证 proxy-url
# requests:
#   proxy-url: "socks5h://<PROXY_USER>:<PROXY_PASS>@<RESIDENTIAL_SOCKS5_HOST>:<PORT>"

plugins:
  enabled: true
  dir: "plugins"
  configs:
    client-guard:
      enabled: true
      priority: 100

      # === 阶段控制（Phase 1: audit -> Phase 2/3: enforce；紧急止血可改 audit 或 bypass）===
      global_mode: "audit"           # audit | enforce | bypass
      detection_level: "strict"      # loose | standard | strict（观察期即开 strict 摸底伪装）
      error_detail_mode: "detailed"  # detailed | generic（Phase 3 可切 generic）
      reject_status_code: 403
      audit_buffer_size: 500

      # === 兜底默认策略 ===
      defaults:
        key_policy:
          allowed_clients: []        # 空数组表示未单独绑定的 Key 默认放行
          action: "allow"            # allow | audit | reject
        upstream_policy:
          credential_scope: "oauth_only"  # all | oauth_only | off
          allowed_clients: []
          action: "audit"            # allow | audit | reject | fallback

      # === 进门关：按前缀分组绑定（按需启用）===
      key_groups:
        - name: "claude-only-prefix"
          prefixes: ["sk-cc-"]
          allowed_clients: ["claude-code"]
          detection_level: "strict"
          action: "reject"
        - name: "codex-only-prefix"
          prefixes: ["sk-cx-"]
          allowed_clients: ["codex"]
          detection_level: "strict"
          action: "reject"

      # === 进门关：单密钥精确绑定（含内部运维白名单示例）===
      api_key_rules:
        - api_key: "sk-placeholder-internal-healthcheck"
          label: "内部探活白名单"
          allowed_clients: []
          detection_level: "loose"
          action: "allow"
          bypass_upstream_check: true

      # === 出门关：上游渠道保护（注意：显式写了 upstream_rules 就会整块替换内置默认值，请写全）===
      upstream_rules:
        claude:
          credential_scope: "oauth_only"  # 仅保护 OAuth 订阅号；如无 API Key 备用可设 all + reject
          allowed_clients: ["claude-code"]
          detection_level: "strict"
          action: "fallback"              # 有 API Key 备用池用 fallback；纯 OAuth 池改为 reject
        codex:
          credential_scope: "oauth_only"
          allowed_clients: ["codex"]
          detection_level: "strict"
          action: "fallback"              # 纯 OAuth 池改为 reject
        gemini:
          credential_scope: "oauth_only"
          allowed_clients: ["gemini-cli"]
          detection_level: "standard"
          action: "audit"
        openai-compatibility:
          credential_scope: "off"
          allowed_clients: []
          action: "allow"

      # === 行为风控引擎（v2）===
      behavior_guard:
        enabled: true
        mode: "audit"                # Phase 1 & 2.1: audit；Phase 2.2 & 3: enforce；关闭: off
        caller_id_headers:
          - "X-Guard-Caller-Id"
        trusted_ip_headers:
          - "X-Guard-Real-IP"
          - "CF-Connecting-IP"
          - "X-Real-IP"
          - "X-Forwarded-For"
        whitelist_callers:
          - "sk-placeholder-internal-healthcheck"
        max_tracked_callers: 5000

        concurrency:
          enabled: true
          caller_max_concurrency: 8
          degraded_max_concurrency: 2
          caller_max_rpm: 60
          caller_max_burst_10s: 20
          oauth_auth_max_concurrency: 4
          lease_ttl_seconds: 900
          retry_after_seconds: 5

        multi_ip:
          enabled: true
          window_minutes: 10
          overlap_seconds: 60
          warn_concurrent_subnets: 2
          abuse_concurrent_subnets: 3

        anti_proxy:
          enabled: true
          max_device_ids_24h: 3
          max_ua_variants_10m: 3
          detect_proxy_headers: true
          datacenter_cidrs: []

        anti_distill:
          enabled: true
          min_samples: 20
          window_size: 50
          low_cache_hit_ratio: 0.10
          high_single_turn_ratio: 0.75
          low_tool_usage_ratio: 0.15
          low_interval_cv: 0.25
          max_active_hours_24h: 18
          high_output_input_ratio: 0.60

        thresholds:
          warn_score: 40
          degrade_score: 65
          block_score: 85            # Phase 2.2 切 enforce 时可暂调至 95
          auto_ban_minutes: 30       # Phase 2.2 切 enforce 时强烈建议先设为 0，Phase 3 恢复 30
          score_decay_minutes: 60

      # === 异步 Webhook 告警（Phase 3 启用）===
      alerting:
        enabled: false
        webhook_url: ""
        min_level: "degrade"         # warn | degrade | block
        cooldown_seconds: 300

      # === 持久化存储（单机默认 SQLite；多机集群热切 MySQL）===
      storage:
        driver: "sqlite"             # sqlite | mysql | memory
        node_id: "cpa-1"             # 建议从第一天起就填清晰节点名
        sqlite_path: "./logs/client-guard.db"
        retention_days: 30
        sync_interval_seconds: 3
```

### 4.4 systemd 生产部署要点

1. **目录与权限准备**：确保专用运行用户（如 `cliproxy`）对 `logs/`（SQLite 写库及 WAL 文件 `-wal`/`-shm`）和 `config.yaml`（Web 控制台热保存会原子回写 `config.yaml`）具备读写权限，对 `plugins/client-guard.so` 具备读与执行权限。
2. **环境变量文件**（供 Phase 3 MySQL 密码使用，避免明文进 `config.yaml`）：
   ```bash
   sudo install -o cliproxy -g cliproxy -m 0600 /dev/null /opt/cliproxyapi/.env
   # 后续写入：CG_MYSQL_PASSWORD=<STRONG_RANDOM_PASSWORD>
   ```
3. **参考 systemd Unit (`/etc/systemd/system/cliproxyapi.service`)**：
   ```ini
   [Unit]
   Description=CLIProxyAPI v8 Server with client-guard
   After=network-online.target tailscaled.service
   Wants=network-online.target

   [Service]
   Type=simple
   User=cliproxy
   Group=cliproxy
   WorkingDirectory=/opt/cliproxyapi
   EnvironmentFile=-/opt/cliproxyapi/.env
   ExecStart=/opt/cliproxyapi/cli-proxy-api --config /opt/cliproxyapi/config.yaml
   Restart=on-failure
   RestartSec=3
   LimitNOFILE=65535
   # 给 CPA 优雅排空连接与 client-guard 刷盘留足时间
   TimeoutStopSec=30

   [Install]
   WantedBy=multi-user.target
   ```
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now cliproxyapi
   sudo journalctl -u cliproxyapi -n 50 --no-pager
   ```

### 4.5 Docker / Docker Compose 部署要点

官方镜像 `eceasy/cli-proxy-api:latest` 基于 `debian:bookworm`（glibc），可直接加载 `client-guard-linux-{amd64,arm64}.so`。生产 `docker-compose.yml` 要点如下：

```yaml
services:
  cli-proxy-api:
    image: eceasy/cli-proxy-api:latest
    container_name: cpa-1
    restart: unless-stopped
    environment:
      TZ: Asia/Shanghai
      # Phase 3 切换 MySQL 时启用，对应 storage.mysql.password_env: "CG_MYSQL_PASSWORD"
      CG_MYSQL_PASSWORD: "${CG_MYSQL_PASSWORD:-}"
    ports:
      # 严禁写成 "8317:8317" 暴露到 0.0.0.0 公网！
      # 仅监听回环或 Tailscale 内网 IP（如 "100.64.0.11:8317:8317"）
      - "127.0.0.1:8317:8317"
    volumes:
      - ./config.yaml:/CLIProxyAPI/config.yaml
      - ./auths:/root/.cli-proxy-api
      # 必挂！确保 SQLite 文件 ./logs/client-guard.db 在容器重建后不丢失
      - ./logs:/CLIProxyAPI/logs
      # 必挂！放入已重命名为 client-guard.so 的对应架构二进制
      - ./plugins:/CLIProxyAPI/plugins
```

**Docker 必查避坑项**：
- **切勿省略 `./logs` 卷挂载**：否则容器重建后 `./logs/client-guard.db` 丢失，历史审计日志与封禁记录会清空。
- **单文件挂载 `config.yaml` 说明**：CPA v8 的 `WriteConfig` 会保留挂载文件的 inode，Web 控制台保存配置可直接写回宿主机 `./config.yaml`；请确保宿主机 `./config.yaml` 已预先存在（不要让 Docker 自动建出一个同名目录）。
- **架构匹配检查**：在宿主机执行 `uname -m`，`x86_64` 对应 `client-guard-linux-amd64.so`，`aarch64` 对应 `client-guard-linux-arm64.so`。

### 4.6 管理台安全暴露方式（严禁裸露公网！）

> [!CAUTION]
> **为什么绝不能将 CPA 8317 端口或管理路径暴露在公网？**  
> 1. 插件管理台前端页面 `GET /v0/resource/plugins/client-guard/ui` 属于无鉴权静态外壳（虽然不含任何密钥，但暴露给公网会泄露服务指纹与版本信息）；  
> 2. 管理 API（`/v0/management/*`、`/v8/management/*`）虽有 `secret-key` 校验及「连续失败 5 次封 IP 30 分钟」保护，但持有该密钥即可读写完整 `config.yaml` 与策略规则。

生产环境请从以下 **3 种安全接入方式**中选择（推荐优先级从高到低）：

1. **方案 A（最安全 · 单机首选）：`allow-remote: false` + SSH 本地端口转发**
   - CPA 保持 `server.host: "127.0.0.1"`（或内网 IP）且 `management.allow-remote: false`。
   - 运维人员在本地终端建立临时隧道：
     ```bash
     ssh -N -L 18317:127.0.0.1:8317 ops@<CPA_HOST>
     ```
   - 本地浏览器访问：`http://127.0.0.1:18317/v0/resource/plugins/client-guard/ui`，输入 `secret-key` 即可操作；关闭终端即切断入口，零暴露面。

2. **方案 B（多机集群推荐）：Tailscale 私有内网直连 + ACL 最小放通**
   - CPA 仅绑定 Tailscale 网卡地址（`server.host: "<CPA_TAILSCALE_IP>"`），宿主机防火墙（ufw/iptables/安全组）完全禁止公网入站访问 8317。
   - 开启 `management.allow-remote: true` + 32 字节以上强随机 `secret-key`。
   - 在 Tailscale ACL 中限制仅 `tag:admin`（运维设备）和 `tag:newapi` 可访问 `tag:cpa:8317`。
   - 运维设备接入 Tailscale 后，直接访问 `http://<CPA_TAILSCALE_IP>:8317/v0/resource/plugins/client-guard/ui`。

3. **方案 C（必须经 Nginx 反代时）：业务域名硬阻断管理路径**
   - 如果你的公网 Nginx 直接反代 CPA（不推荐，一般公网只反代 NewAPI），必须在公网 `server` 块中强制封死全部管理路由：
     ```nginx
     location ~* ^/(v0|v8)/management|^/v0/resource/plugins|^/management\.html$ {
         return 403;
     }
     ```
   - 如需通过内网 Nginx 访问控制台，单独开一个仅监听内网/Tailscale IP 的 `server` 块，并叠加 `allow 100.64.0.0/10; deny all;` 与 HTTPS。

---

## 5. 单机 SQLite → 多台 CPA MySQL 集群平滑切换指南

当单台 CPA 升级为 2~N 台 CPA 集群（例如 `cpa-1` / `cpa-2` / `cpa-3`）共同承接 NewAPI 流量时，建议将 `storage.driver` 从 `sqlite` 切换为 `mysql`，获得：
- **全集群统一审计视图**：任意一台 CPA 的控制台「拦截日志」均可按 `node_id` 筛选或汇总全集群事件并导出 CSV/JSONL。
- **3 秒全集群封禁同步**：在 `cpa-1` 触发自动封禁或手动封禁某个滥用 `caller_id` 后，`cpa-2` / `cpa-3` 默认每 `sync_interval_seconds: 3` 秒自动拉取 `cg_caller_bans` 表增量更新，全集群拦截。

```mermaid
sequenceDiagram
    participant U as 滥用调用方
    participant C1 as CPA-1 (node_id=cpa-1)
    participant DB as 共享 MySQL (cg_caller_bans)
    participant C2 as CPA-2 (node_id=cpa-2)

    U->>C1: 触发高危封禁 (block_score >= 85)
    C1->>DB: 立即 Upsert 写入 cg_caller_bans
    C1-->>U: HTTP 403 阻断
    loop 每 3 秒 (sync_interval_seconds)
        C2->>DB: 增量拉取 updated_at > lastBanMS
        DB-->>C2: 返回新封禁/解封记录
    end
    U->>C2: 切到 CPA-2 继续请求
    C2-->>U: HTTP 403 立即阻断
```

### 5.1 准备独立 MySQL 库与最小权限账号

> [!IMPORTANT]
> 插件启动/热切时会自动执行 `CREATE TABLE IF NOT EXISTS` 创建 `cg_audit_events`、`cg_caller_bans`、`cg_node_stats` 三张表及索引，但**不会自动创建数据库**，因此必须先建空库。切勿与 NewAPI 共用同一个高权限账号或 `root`！

在共享 MySQL（建议通过 Tailscale 内网 `100.64.0.0/10` 暴露，绝不裸露公网）中执行：

```sql
-- 1. 创建独立数据库（强制 utf8mb4）
CREATE DATABASE IF NOT EXISTS client_guard
  DEFAULT CHARACTER SET utf8mb4
  DEFAULT COLLATE utf8mb4_unicode_ci;

-- 2. 创建专用最小权限账号（使用 MySQL 合法的 IP/掩码语法匹配完整 Tailscale CGNAT 100.64.0.0/10，范围 100.64.0.0–100.127.255.255）
CREATE USER IF NOT EXISTS 'client_guard'@'100.64.0.0/255.192.0.0'
  IDENTIFIED BY '<STRONG_RANDOM_MYSQL_PASSWORD>';

-- 3. 授予精确最小权限（匹配 storage.go 实际 SQL：建表/索引 + 增删改查；不给 DROP / ALTER / SUPER）
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX
  ON client_guard.*
  TO 'client_guard'@'100.64.0.0/255.192.0.0';

FLUSH PRIVILEGES;
```

> **安全加固提示**：如果首次建表并验证通过后需要极致最小权限，可以进一步 `REVOKE CREATE, INDEX ON client_guard.* FROM 'client_guard'@'100.64.0.0/255.192.0.0';`（后续插件大版本升级若涉及新表结构时再临时放开即可）。切勿写成 `'100.64.%'`（仅覆盖 `/16`，会导致 `100.65.x.x`–`100.127.x.x` 的 Tailscale 节点被 MySQL 拒绝连接）。

### 5.2 不重启热切换步骤（零中断迁移）

#### Step 1：注入 MySQL 密码环境变量（避免密码明文入 `config.yaml`）

在每台 CPA 节点的 `.env`（systemd `EnvironmentFile`）或 Docker Compose `environment` 中设置：

```bash
CG_MYSQL_PASSWORD="<STRONG_RANDOM_MYSQL_PASSWORD>"
```

> **注意**：环境变量仅在进程启动时读取。如果现有单机 CPA 启动时**尚未**加载过 `CG_MYSQL_PASSWORD`，建议提前在维护窗口为 CPA 注入该环境变量（或临时先在测试阶段用控制台的 `password` 字段热切，待下次例行重启时再迁移到 `password_env: "CG_MYSQL_PASSWORD"`）。

#### Step 2：热切换前先调用连接测试接口（不改线上配置）

通过 API（或在控制台「系统设置 → 数据存储」填好 MySQL 参数后点击 **「测试连接」**）验证连通性、账号权限和建表：

```bash
MGMT_BASE="http://127.0.0.1:8317"
MGMT_KEY="<YOUR_MANAGEMENT_SECRET_KEY>"

curl -sS -X POST "${MGMT_BASE}/v0/management/plugins/client-guard/storage/test" \
  -H "Authorization: Bearer ${MGMT_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "driver": "mysql",
    "node_id": "cpa-1",
    "retention_days": 30,
    "sync_interval_seconds": 3,
    "mysql": {
      "host": "<MYSQL_TAILSCALE_IP>",
      "port": 3306,
      "user": "client_guard",
      "password_env": "CG_MYSQL_PASSWORD",
      "database": "client_guard",
      "table_prefix": "cg_",
      "max_open_conns": 10,
      "max_idle_conns": 4,
      "conn_max_life_seconds": 300,
      "params": ""
    }
  }' | jq .
```

确认返回 `{"ok": true, "driver": "mysql", "target": "client_guard@<MYSQL_TAILSCALE_IP>:3306/client_guard", "latency_ms": ..., "existing_events": 0}` 后再进入下一步。

> 若 MySQL 开启了 TLS，可在 `params` 中填 `"tls=true"` 或 `"tls=skip-verify"`；插件会自动补齐 `charset=utf8mb4` 与 `5s/10s/10s` 连接/读写超时。也支持直接用 `dsn` 字段，且 `dsn` 支持 `${ENV_VAR}` 占位符自动展开（如 `client_guard:${CG_MYSQL_PASSWORD}@tcp(<MYSQL_TAILSCALE_IP>:3306)/client_guard?charset=utf8mb4`）。

#### Step 3：提交 MySQL 配置触发不重启热切换

可在 Web 控制台「系统设置 → 数据存储」选择 **MySQL 数据库** 并点击底部 **「保存生效」**，或通过 CPA v8 API 局部热更新：

```bash
curl -sS -X PATCH "${MGMT_BASE}/v8/management/config/plugins/configs/client-guard" \
  -H "Authorization: Bearer ${MGMT_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "storage": {
      "driver": "mysql",
      "node_id": "cpa-1",
      "retention_days": 30,
      "sync_interval_seconds": 3,
      "mysql": {
        "host": "<MYSQL_TAILSCALE_IP>",
        "port": 3306,
        "user": "client_guard",
        "password_env": "CG_MYSQL_PASSWORD",
        "database": "client_guard",
        "table_prefix": "cg_",
        "max_open_conns": 10,
        "max_idle_conns": 4,
        "conn_max_life_seconds": 300
      }
    }
  }' | jq .
```

**内部热切机制（`state.go:294-352`）**：CPA 写入 `config.yaml` 并自动触发 `plugin.reconfigure` → 插件优雅排空并关闭旧 SQLite 写队列（确保无事件丢失）→ 连接 MySQL 并建表/加载已有生效封禁 → 立即切换生效，**全过程无需重启 CPA、不中断正在进行的 SSE 流式响应**。

#### Step 4：同步当前内存中的生效封禁到 MySQL

SQLite → MySQL 热切换后，旧内存中的封禁状态不会自动反写到空库，建议立即执行一次手动同步（或在控制台点击 **「同步当前封禁到库」**）：

```bash
curl -sS -X POST "${MGMT_BASE}/v0/management/plugins/client-guard/storage/sync-bans" \
  -H "Authorization: Bearer ${MGMT_KEY}" | jq .
# 预期返回：{"ok": true, "pushed": <N>, "pulled": <M>}
```

#### Step 5：验证存储健康状态并扩容 CPA-2 / CPA-3

```bash
curl -sS "${MGMT_BASE}/v0/management/plugins/client-guard/storage/status" \
  -H "Authorization: Bearer ${MGMT_KEY}" | jq .
```

确认以下字段正常：
- `"configured_driver": "mysql"`
- `"active_driver": "mysql"`
- `"connected": true`
- `"degraded": false`
- `"last_error": ""`（或字段省略）

随后在 `cpa-2`、`cpa-3` 上采用相同的 `client-guard` 配置，**唯一必须区别的字段是 `storage.node_id`**（分别设为 `"cpa-2"`、`"cpa-3"`，不可重复，否则会互相覆盖 `cg_node_stats` 中的节点统计行）。启动或热重载后，在任意一台节点查询 `/storage/status`，`cluster_nodes` 将自动列出 `["cpa-1", "cpa-2", "cpa-3"]`。

### 5.3 集群部署关键注意事项

1. **旧 SQLite 数据保留与导出**：热切到 MySQL 不会删除或覆盖原有 `./logs/client-guard.db`，但历史 SQLite 记录不会自动导入 MySQL。如需留存切换前的完整历史，可在切换前通过 `GET /v0/management/plugins/client-guard/events/export?format=jsonl` 导出归档。
2. **明确哪些状态跨节点共享、哪些为单节点内存态**（避免架构误判）：
   - **全集群共享（MySQL 同步）**：审计日志（`cg_audit_events`）、手动/自动封禁与解封名单（`cg_caller_bans`，每 `sync_interval_seconds` 秒同步）、各节点统计快照（`cg_node_stats`，每 5 秒刷盘）。
   - **单节点进程内存态**：在途并发槽位（`in_flight`）、滑动 RPM / 10s 突发窗口、10 分钟子网/UA 窗口与反蒸馏实时评分画像均保存在各自 CPA 进程内存中。因此当 3 台 CPA 轮询承载同一用户流量时，如果希望行为评分与并发限额精准生效，建议在 NewAPI / 负载均衡层按用户做一致性黏性路由，或结合节点数合理调低单节点并发/RPM 上限。
3. **MySQL 故障降级（Fail-Open 保转发）与恢复方式区分**（见 `state.go:322-328` 与 `storage.go:516-520`）：
   - **运行中已建连后的短暂抖动/重启**：底层 `sql.DB` 连接池维持已打开实例，故障期间插件将存储状态标为 `degraded: true` 并继续放行代理流量（**绝不阻塞业务转发**）；MySQL 恢复后连接池自动重连，`degraded` 自动恢复为 `false` 并继续写库与封禁同步。
   - **CPA 启动瞬间（或热切瞬间）MySQL 不可达**：初始化建连失败时插件不会阻塞 CPA 启动，而是自动退回纯内存运行（`/storage/status` 返回 `active_driver: "memory"`、`degraded: true` 及 `last_error`）。此场景下待 MySQL 恢复后，**需在控制台重新保存/触发配置热重载（或重启 CPA）**，才会重新建立 MySQL 连接。
4. **时钟同步（NTP）**：跨节点封禁同步按 `updated_at` 毫秒时间戳递增拉取，且 `banned_until` 按 UTC 时间判断过期，请务必在所有 CPA 节点与 MySQL 宿主机开启 `chrony` / `systemd-timesyncd` 保持时钟同步。

---

## 6. 上线验收 Checklist 与紧急回滚止血方案

### 6.1 核心验收命令集

在每台 CPA 节点上（通过本地回环或 Tailscale 内网）执行以下验收命令：

```bash
export MGMT_BASE="http://127.0.0.1:8317"
export MGMT_KEY="<YOUR_MANAGEMENT_SECRET_KEY>"
```

#### ① 确认 CPA 宿主已正确加载插件

```bash
curl -sS "${MGMT_BASE}/v8/management/plugins" \
  -H "Authorization: Bearer ${MGMT_KEY}" | jq '.plugins[] | select(.id=="client-guard") | {id, configured, registered, enabled, effective_enabled}'
```
预期：`id == "client-guard"`、`configured == true`、`registered == true`、`effective_enabled == true`。

#### ② 检查插件运行状态、版本与生效模式（`status`）

```bash
curl -sS "${MGMT_BASE}/v0/management/plugins/client-guard/status" \
  -H "Authorization: Bearer ${MGMT_KEY}" | jq '{
    plugin_id, version, global_mode, detection_level,
    behavior_guard_enabled, behavior_guard_mode,
    key_rule_count, key_group_count, upstream_rule_count,
    in_flight_calls, tracked_callers, banned_callers,
    counters
  }'
```
预期：`version == "2.2.0"`，且 `global_mode`、`detection_level`、`behavior_guard_mode` 与当前上线阶段（Phase 1 / 2 / 3）完全一致。

#### ③ 检查持久化存储与集群健康（`storage/status`）

```bash
curl -sS "${MGMT_BASE}/v0/management/plugins/client-guard/storage/status" \
  -H "Authorization: Bearer ${MGMT_KEY}" | jq .
```
预期：
- 单机阶段：`active_driver == "sqlite"`, `connected == true`, `degraded == false`, `target == "./logs/client-guard.db"`
- 集群阶段：`active_driver == "mysql"`, `connected == true`, `degraded == false`, `cluster_nodes` 包含全部 CPA 节点 ID

#### ④ 核对上游凭证分类（`credentials`）

```bash
curl -sS "${MGMT_BASE}/v0/management/plugins/client-guard/credentials" \
  -H "Authorization: Bearer ${MGMT_KEY}" | jq '.summary'
```
预期：`claude` / `codex` / `gemini` 下的 `oauth` 与 `api_key` 数量与 CPA 实际加载凭证一致。

#### ⑤ Dry-Run 规则模拟验收（`simulate`，不污染真实统计与并发槽位）

**用例 A：模拟正常 Claude Code 请求访问 Claude OAuth（预期放行）**

```bash
curl -sS -X POST "${MGMT_BASE}/v0/management/plugins/client-guard/simulate" \
  -H "Authorization: Bearer ${MGMT_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "api_key": "sk-placeholder-newapi-claude-channel",
    "caller_id": "verify-user-01",
    "client_ip": "203.0.113.10",
    "source_format": "claude",
    "request_path": "/v1/messages",
    "requested_model": "claude-sonnet-4-6",
    "headers": {
      "User-Agent": "claude-cli/2.1.196 (external, cli)",
      "X-App": "cli",
      "Anthropic-Version": "2023-06-01",
      "Anthropic-Beta": "claude-code-20250219,oauth-2025-04-20"
    },
    "body": "{\"model\":\"claude-sonnet-4-6\",\"metadata\":{\"user_id\":\"{\\\"device_id\\\":\\\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\\",\\\"account_uuid\\\":\\\"11111111-2222-3333-4444-555555555555\\\",\\\"session_id\\\":\\\"66666666-7777-8888-9999-aaaaaaaaaaaa\\\"}\"},\"messages\":[{\"role\":\"user\",\"content\":\"hello\"}]}",
    "target_provider": "claude",
    "target_auth_type": "oauth"
  }' | jq '{final_action, terminated, status_code, client_profile}'
```
预期：`client_profile.client_type == "claude-code"`、`client_profile.confidence == "high"`、`final_action == "allow"`、`terminated == false`。

**用例 B：模拟伪造 Claude Code 请求头但夹带 Codex Prompt 冲突（验证 `strict` 识破伪装）**

```bash
curl -sS -X POST "${MGMT_BASE}/v0/management/plugins/client-guard/simulate" \
  -H "Authorization: Bearer ${MGMT_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "api_key": "sk-placeholder-newapi-claude-channel",
    "caller_id": "verify-spoof-01",
    "client_ip": "198.51.100.42",
    "source_format": "claude",
    "request_path": "/v1/messages",
    "requested_model": "claude-sonnet-4-6",
    "headers": {
      "User-Agent": "claude-cli/2.1.196 (external, cli)",
      "X-App": "cli",
      "Anthropic-Version": "2023-06-01",
      "Anthropic-Beta": "claude-code-20250219"
    },
    "body": "{\"model\":\"claude-sonnet-4-6\",\"metadata\":{\"user_id\":\"{\\\"device_id\\\":\\\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\\",\\\"session_id\\\":\\\"66666666-7777-8888-9999-aaaaaaaaaaaa\\\"}\"},\"system\":[{\"type\":\"text\",\"text\":\"You are Codex, based on GPT-5.\"}],\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}",
    "target_provider": "claude",
    "target_auth_type": "oauth"
  }' | jq '{final_action, terminated, terminate_scope, status_code, client_profile}'
```
预期：
- `client_profile.client_type == "generic"`、`claimed_client == "claude-code"`、`confidence == "conflict"`、`conflict_signals` 包含 `"conflict:codex_prompt_marker"`；
- **Phase 1 (`audit`)**：`final_action == "audit"`、`terminated == false`；
- **Phase 2/3 (`enforce`)**：若 `upstream_rules.claude.action` 为 `reject` 则 `final_action == "reject"`、`terminated == true`、`status_code == 403`；若为 `fallback` 则 `final_action == "fallback"`、`terminate_scope == "credential"`。

#### ⑥ Phase 3 专项验收：告警测试与跨节点 3 秒封禁同步

```bash
# 1. 发送 Webhook 测试消息（确认飞书群收到蓝色测试卡片）
curl -sS -X POST "${MGMT_BASE}/v0/management/plugins/client-guard/alert/test" \
  -H "Authorization: Bearer ${MGMT_KEY}" \
  -H "Content-Type: application/json" \
  -d '{}' | jq .

# 2. 在 CPA-1 手动封禁一个虚拟测试调用方 5 分钟
curl -sS -X POST "http://<CPA1_TAILSCALE_IP>:8317/v0/management/plugins/client-guard/risk/action" \
  -H "Authorization: Bearer ${MGMT_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"caller_id":"hdr:smoke-test-ban","action":"ban","duration_minutes":5,"reason":"cluster sync check"}' | jq .

# 3. 等待 4 秒后在 CPA-2 查询是否已同步生效
sleep 4
curl -sS "http://<CPA2_TAILSCALE_IP>:8317/v0/management/plugins/client-guard/risk/callers?level=banned&search=smoke-test-ban" \
  -H "Authorization: Bearer ${MGMT_KEY}" | jq .

# 4. 验收通过后立即清理测试记录
curl -sS -X POST "http://<CPA1_TAILSCALE_IP>:8317/v0/management/plugins/client-guard/risk/action" \
  -H "Authorization: Bearer ${MGMT_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"caller_id":"hdr:smoke-test-ban","action":"reset"}' | jq .
```

---

### 6.2 上线验收总 Checklist

| 阶段 | 验收项 | 通过标准 |
| :--- | :--- | :--- |
| **上线前** | 二进制校验与命名 | `SHA256SUMS.txt` 校验通过，已重命名为 `client-guard.so`（或 `.dylib`） |
| **上线前** | 管理台网络隔离 | 公网无法访问 CPA 8317 及 `/v0/management/*`、`/v8/management/*`、`/v0/resource/plugins/*` |
| **上线前** | 前置代理透传 | 已按 [`PROXY_PASSTHROUGH_GUIDE.md`](./PROXY_PASSTHROUGH_GUIDE.md) 核实指纹头、真实 IP 头与调用方隔离策略 |
| **Phase 1** | 插件加载与运行态 | `/status` 返回 `version: "2.2.0"`, `global_mode: "audit"`, `detection_level: "strict"`, `behavior_guard_mode: "audit"` |
| **Phase 1** | 存储落盘健康 | `/storage/status` 返回 `active_driver: "sqlite"`, `connected: true`, `degraded: false` |
| **Phase 1** | 模拟与真实零误报 | `/simulate` 用例 A/B 通过；观察 1~3 天正常官方客户端无误判为 `generic` |
| **Phase 2** | 软切硬拦截平滑 | 先切 `global_mode: "enforce"` 观察 24~48h，再切 `behavior_guard.mode: "enforce"` + `auto_ban_minutes: 0` |
| **Phase 2** | 内部白名单有效 | 探活脚本与管理员测试 Key 不会触发 403/429 |
| **Phase 3** | 全量封禁与告警 | 恢复 `block_score: 85` + `auto_ban_minutes: 30`；`/alert/test` 群聊正常收到卡片 |
| **Phase 3** | 集群 MySQL 同步 | 每台 CPA 拥有唯一 `node_id`；`cluster_nodes` 齐全；测试封禁 3~4 秒内跨节点同步 |

---

### 6.3 紧急止血与分级回滚方案（免重启，秒级生效）

> [!WARNING]
> **枚举值精准提醒（避免紧急时刻写错参数）**  
> `client-guard` v2.2.0 中 **`global_mode` 仅支持 `"audit"`、`"enforce"`、`"bypass"`，不存在 `"disabled"`**！  
> 如果需要彻底停用（disable）插件本身，对应字段是 CPA 宿主级的 `plugins.configs.client-guard.enabled: false`。

线上若发生意外误杀或性能异常，请按影响面从小到大选择对应的一键止血命令（**所有 `/v8/management/config/*` 写操作都会自动落盘 `config.yaml` 并秒级热重载，无需重启 CPA**）：

| 止血级别 | 适用场景 | 生效效果 | 一键热切命令（CPA v8 API） |
| :--- | :--- | :--- | :--- |
| **L1：仅暂停行为风控** | 客户端一致性正常，仅并发/风险分误杀 | 保留 Rule A/B 拦截，行为风控退回仅观察（或填 `"off"` 完全关闭） | `curl -sS -X PATCH "$MGMT_BASE/v8/management/config/plugins/configs/client-guard" -H "Authorization: Bearer $MGMT_KEY" -H "Content-Type: application/json" -d '{"behavior_guard":{"mode":"audit"}}'` |
| **L2：全局切仅观察 `audit`（首选止血）** | 出现未知误杀，希望立刻放行全部流量但保留审计日志查因 | 全部规则停止阻断/限流/封禁，所有请求放行，日志继续记录 | `curl -sS -X PUT "$MGMT_BASE/v8/management/config/plugins/configs/client-guard/global_mode" -H "Authorization: Bearer $MGMT_KEY" -H "Content-Type: application/json" -d '"audit"'` |
| **L3：全局直通暂停 `bypass`** | 希望彻底跳过检测与行为评分逻辑（零计算开销），但保留控制台页面 | 插件直接放行所有请求，不做指纹解析与风控计算 | `curl -sS -X PUT "$MGMT_BASE/v8/management/config/plugins/configs/client-guard/global_mode" -H "Authorization: Bearer $MGMT_KEY" -H "Content-Type: application/json" -d '"bypass"'` |
| **L4：彻底停用/卸载插件（`enabled: false`）** | 怀疑插件本身异常，需从 CPA 热卸载插件（等价于 disabled） | CPA 宿主立即卸载 `client-guard`，释放全部拦截与 Usage 钩子（控制台也将暂时下线） | `curl -sS -X PUT "$MGMT_BASE/v8/management/config/plugins/configs/client-guard/enabled" -H "Authorization: Bearer $MGMT_KEY" -H "Content-Type: application/json" -d 'false'` |

**Web 控制台可视化一键止血**：
- 点击控制台顶部状态胶囊（或进入 **「防护策略 → 全局策略」**）→ 选择 **「仅观察」**（`audit`）或 **「已暂停」**（`bypass`）→ 点击底部悬浮条 **「保存生效」**。

**多台 CPA 集群批量一键降级脚本（示例：全集群切回 `audit`）**：

```bash
MGMT_KEY="<YOUR_MANAGEMENT_SECRET_KEY>"
NODES=("100.64.0.11:8317" "100.64.0.12:8317" "100.64.0.13:8317")

for node in "${NODES[@]}"; do
  echo ">>> Switching ${node} to global_mode=audit ..."
  curl -fsS -X PUT "http://${node}/v8/management/config/plugins/configs/client-guard/global_mode" \
    -H "Authorization: Bearer ${MGMT_KEY}" \
    -H "Content-Type: application/json" \
    -d '"audit"'
  echo ""
done
```

**物理兜底回滚（管理 API 不可用时）**：
1. 直接编辑宿主机 `config.yaml`，将 `plugins.configs.client-guard.global_mode` 改为 `"audit"`（或将 `plugins.configs.client-guard.enabled` 改为 `false`），等待 CPA 文件监听自动热重载；
2. 若需回退插件二进制版本，替换 `plugins/client-guard.so` 为上一稳定版本后执行 `systemctl restart cliproxyapi`（或 `docker compose restart cli-proxy-api`）。
