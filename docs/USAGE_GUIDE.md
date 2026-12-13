# `client-guard` 使用指南（v2.2.0）

> 面向 **CLIProxyAPI v8**（`v8.0.80+`，`SchemaVersion = 10`）的客户端一致性守卫与行为风控原生插件。  
> 本文档以「先看懂概念 → 再按需分级落地 → 随手查界面与配置」的方式组织，所有字段名、默认值、路由与界面均基于 `v2.2.0` 源码核对。

**配套文档导航：**
- 📖 本文（功能与日常使用）：`USAGE_GUIDE.md`
- 🚀 首次部署与三阶段安全上线：[DEPLOYMENT_GUIDE.md](./DEPLOYMENT_GUIDE.md)
- 🔀 前置 Nginx / NewAPI 请求头透传与上游影响分析：[PROXY_PASSTHROUGH_GUIDE.md](./PROXY_PASSTHROUGH_GUIDE.md)

---

## 目录

- [1. 项目定位与 30 秒看懂架构](#1-项目定位与-30-秒看懂架构)
- [2. 核心名词速查表](#2-核心名词速查表)
- [3. 分级使用指南（L1 → L2 → L3）](#3-分级使用指南l1--l2--l3)
  - [L1 快速入门：5 分钟跑通单机防护](#l1-快速入门5-分钟跑通单机防护)
  - [L2 进阶防护：防伪造、护订阅与行为风控调优](#l2-进阶防护防伪造护订阅与行为风控调优)
  - [L3 多机集群与运维：MySQL 同步、模拟验证与日志排障](#l3-多机集群与运维mysql-同步模拟验证与日志排障)
- [4. Web 管理台 12 个页面功能导览](#4-web-管理台-12-个页面功能导览)
- [5. 完整 YAML 配置参考速查](#5-完整-yaml-配置参考速查)

---

## 1. 项目定位与 30 秒看懂架构

### 为什么需要 `client-guard`？

当你用 CLIProxyAPI（下称 **CPA**）托管 Claude Code、Codex、Gemini CLI 等官方 **OAuth 订阅账号**，或对外分发多个 API Key 时，最容易遇到三类风险：

1. **客户端串号导致封号**：用普通脚本、通用聊天客户端，甚至拿 Codex 客户端去打 Claude OAuth 订阅号（或反过来），容易触发上游风控。
2. **伪造请求头绕过**：有人手动伪造 `User-Agent: claude-cli/...` 等请求头，但请求体里依然夹带别的工具的提示词或工具列表。
3. **滥用与倒卖耗尽额度**：同一把密钥被多人拼车同时用、被二道贩子套壳反代转售，或被脚本批量并发刷语料（模型蒸馏）。

### 30 秒看懂核心架构：「进门关 + 出门关 + 行为风控闭环」

`client-guard` 以原生 C ABI 共享库方式嵌入 CPA 内部，围绕一次请求的完整生命周期，构建了**双关口拦截 + 行为风控闭环**：

- **第一关 · 进门关（`BeforeAuth` / 密钥绑定）**：在 CPA 挑选上游账号之前，先核验「这把 API Key 允许什么客户端用」，同时运行**行为风控**（检查是否已被封禁、计算 0~100 风险分、校验单人并发/RPM/10秒突发）。
- **第二关 · 出门关（`AfterAuth` / 上游保护）**：在 CPA 选定具体上游渠道与凭证（OAuth 订阅号或 API Key）之后、真正发出上游请求前的最后一刻，校验「高危降级避让 + 单 OAuth 并发上限 + 客户端与上游渠道是否匹配」。利用 `request_interceptor_omit_body_after: true`，超大请求体不会跨 ABI 重复拷贝。
- **事后闭环（`OnComplete` + `UsagePlugin`）**：请求结束后自动释放并发名额；同时通过 CPA 原生 `usage.handle` 回调异步读取 Token 与缓存命中数据，**零侵入、不改写任何回复内容**地反哺反蒸馏风险评分，并异步写入存储与触发 Webhook 告警。

```mermaid
flowchart TD
    Req["下游请求进入 CPA（Claude Code / Codex / Gemini CLI / 通用客户端）"] --> GateMode{"全局模式 global_mode"}
    GateMode -- "bypass（已暂停）" --> Forward["直接放行转发上游"]
    GateMode -- "audit / enforce" --> Detect["多维指纹识别（协议 + 请求头 + Body + 严格模式冲突扫描）"]

    Detect --> RuleA["进门关 BeforeAuth · 规则 A（单密钥 > 分组显式密钥 > 分组前缀 > 默认兜底）"]
    RuleA -- "违例且生效动作 = reject" --> Reject403["返回 403 拒绝（跳过并发占坑）"]
    RuleA -- "放行 / 仅记录" --> BehBefore["行为风控 BeforeAuth（封禁检查 → 多IP/反代/反蒸馏打分 → 并发/RPM/10s突发）"]

    BehBefore -- "已封禁 / 风险分达到封禁线" --> Reject403
    BehBefore -- "超并发 / 超 RPM / 超 10s 突发" --> Limit429["返回 429 + Retry-After"]
    BehBefore -- "正常 / 关注 / 降级" --> SelectAuth["CPA 选择上游渠道与凭证（OAuth 订阅号 或 API Key）"]

    SelectAuth --> BehAfter["行为风控 AfterAuth（降级用户避开 OAuth / 单 OAuth 并发上限）"]
    BehAfter -- "触发避让（credential scope）" --> FallbackCred["切备用凭证重试（不触发 OAuth 冷却）"]
    BehAfter -- "通过" --> RuleB["出门关 AfterAuth · 规则 B（单密钥免检/覆盖 > 渠道专属 > 全局上游默认）"]

    RuleB -- "违例且生效动作 = fallback" --> FallbackCred
    RuleB -- "违例且生效动作 = reject" --> Reject403
    RuleB -- "放行 / 仅记录" --> Forward

    Forward --> Complete["请求结束 OnComplete（释放调用方与 OAuth 并发名额）"]
    Forward --> Usage["异步账单回调 UsagePlugin（回填缓存命中率与输出输入比 → 更新风险分）"]
    Usage --> Alert["异步告警 Webhook & 存储落盘（飞书卡片 / 通用 JSON + SQLite/MySQL）"]
```

---

## 2. 核心名词速查表

读懂下面 8 组概念，就能无障碍操作全部配置项和 Web 控制台。

### 2.1 全局总开关与两道关口

| 名词 | 配置字段 / 阶段 | 大白话解释 |
|---|---|---|
| **全局运行模式** | `global_mode` | 整套插件的总闸门，共三档：<br>• `audit`（**仅观察**，默认）：所有规则照常检测、打分、记日志，但**绝不拦任何请求**（同时强制行为风控也只观察）。<br>• `enforce`（**拦截生效**）：按各层规则真正执行拒绝、限流、降级、切备用与封禁。<br>• `bypass`（**已暂停**）：跳过全部一致性检测与行为风控，紧急排障一键止血用。 |
| **进门关（密钥绑定）** | `api_key_rules` / `key_groups` (`BeforeAuth`) | 管**「拿这把 API Key 的人，只能用哪款客户端」**。在选上游账号前就拦下不合规请求，省去选号与并发占坑开销。 |
| **出门关（上游保护）** | `upstream_rules` (`AfterAuth`) | 管**「发往这个上游渠道前，来访者必须是对应的官方客户端」**。是保护珍贵 OAuth 订阅号的最后一道保险丝——即便某把 Key 忘了配绑定，或者你发了一把「全能 Key」让用户同时用 Claude Code 和 Codex，出门关也能确保不串号。 |

### 2.2 保护范围与违例动作

| 类别 | 可选枚举值 | 大白话解释 |
|---|---|---|
| **保护范围**<br>`credential_scope` | `oauth_only`（仅 OAuth）<br>`all`（全部凭证）<br>`off`（关闭） | • **`oauth_only`**：只保护 CPA 里的 OAuth 订阅账号（如文件型 `.json` OAuth 凭证）；按量付费的官方 API Key 或中转 Key 直接放行不拦。*（`defaults.upstream_policy` 默认值）*<br>• **`all`**：不管后面选到 OAuth 订阅号还是 API Key，一律校验客户端一致性。*（内置 `claude`、`codex` 默认值）*<br>• **`off`**：该渠道关闭出门关校验。*（内置 `openai-compatibility` 默认值）* |
| **违例动作**<br>`action` | `allow`（放行）<br>`audit`（仅记录）<br>`reject`（拒绝）<br>`fallback`（切备用）<br>`rate_limit`（限流）<br>`degrade`（降级） | • **`allow`**：直接放行，不记录违例。<br>• **`audit`**：放行但写入审计日志，供观察调优。<br>• **`reject`**：终止请求，返回按入口协议自适应格式的 `reject_status_code`（默认 HTTP `403`）。<br>• **`fallback`**（仅出门关可用）：通知 CPA「当前这个凭证不合适，跳过它换下一个兼容凭证」（`TerminateScope: "credential"`），**不会把被跳过的 OAuth 号打入冷却**；若没有其他兼容凭证则最终返回拒绝。<br>• **`rate_limit`**（行为风控并发限流触发）：返回 HTTP `429` 并附带 `Retry-After` 头。<br>• **`degrade`**（行为风控降级触发）：压低并发上限并在出门关主动避开 OAuth 凭证。 |

### 2.3 三档检测强度：`loose` / `standard` / `strict` 各自查什么？

内置识别四类客户端：`claude-code`、`codex`、`gemini-cli`、`generic`（未匹配任何已知/自定义客户端时归为 `generic`）。

| 检测强度 | 适用场景 | Claude Code 查什么 | Codex 查什么 | Gemini CLI 查什么 |
|---|---|---|---|---|
| **`loose`（宽松）** | 兼容魔改/老版本客户端或复杂中转链路 | 满足其一即可：<br>1. `User-Agent` 以 `claude-cli/<x.y.z>` 开头<br>2. 同时带 `X-App: cli/cli-bg` 且 `Anthropic-Beta` 含 `claude-code-20250219` | 满足其一即可：<br>1. `User-Agent` 匹配 Codex 特征<br>2. `Originator` 以 `codex` 开头<br>3. 带 `>= 2` 个 Codex 辅助头/路径（如 `X-Codex-*`、`Session-Id`、`/backend-api/codex`） | `User-Agent` 含 `geminicli/` 或 `gemini-cli/` |
| **`standard`（标准，默认）** | 生产日常基准，与 CPA 原生识别口径对齐 | **多维强一致**：<br>1. 完整 UA 格式 `claude-cli/<x.y.z> (external, <入口>)` 且入口为原生入口（`cli` / `sdk-cli` / `sdk-ts` / `claude-vscode`）<br>2. `X-App` 为 `cli` 或 `cli-bg`<br>3. `Anthropic-Beta` 含 `claude-code-20250219`（或命中官方 Haiku 辅助请求特征）<br>4. 路径为 `count_tokens` 或 Body 中 `metadata.user_id` 符合官方 JSON/旧版格式 | UA 与 `Originator` 同时命中，或命中其一且有辅助头 / Responses 请求体（含 `input` 或 `previous_response_id`）佐证 | 满足 `loose` 且（当 Body 非空时）需具备 `contents`/`input` 字段或 `X-Goog-Api-Client` 请求头 |
| **`strict`（严格）** | 防止改 Header 伪装套壳，强烈推荐核心 OAuth 渠道开启 | 在 `standard` 基础上，扫描前 **64 KB** 的 `system`、`messages[0]`、`tools`：<br>• 若夹带 Codex 提示词（如 `you are codex`、`*** begin patch`）或 Codex 工具集（`apply_patch` + `shell_command`/`update_plan`/`exec_command` 且无 `bash`），或命中自定义冲突词 → **立刻识破伪造**，降级为 `generic`（`confidence: conflict`）并追加 +35 风险分 | 在 `standard` 基础上，扫描前 **64 KB** 的 `instructions`、`input[0]`、`tools`：<br>• 若夹带 Claude Code 提示词（如 `you are claude code`、`x-anthropic-billing-header:`）或自定义冲突词 → 降级为 `generic` 并记冲突 | 在 `standard` 基础上，扫描前 **64 KB** 的 `systemInstruction` / `system_instruction` 是否夹带 Claude 或 Codex 提示词或自定义冲突词 |

### 2.4 生效优先级与三个「特权开关」

规则从高到低**层层覆盖**，精确的覆盖宽泛的：

1. **全局总控最高**：`global_mode: bypass` 跳过全部；`global_mode: audit` 会把所有下层的 `reject` / `fallback` / `rate_limit` / `degrade` 全部压成「仅观察记日志」。
2. **进门关（密钥绑定）匹配顺序**：
   `api_key_rules`（单密钥精确匹配） **>** `key_groups.keys`（分组内显式密钥） **>** `key_groups.prefixes`（分组前缀，按配置先后首个命中） **>** `defaults.key_policy`（全局默认兜底）。
3. **出门关（上游保护）匹配顺序**：
   单密钥/分组的「免检上游 / 上游单独动作」 **>** `upstream_rules.<provider>`（渠道专属规则） **>** `defaults.upstream_policy`（未配置渠道默认策略）。
4. **检测强度覆盖顺序**：
   进门关使用 `命中的密钥/分组规则.detection_level` > 全局 `detection_level`；出门关使用 `命中的上游规则.detection_level` > 全局 `detection_level`。

三个高频「特权开关」的区别（容易混淆，务必分清）：

| 开关 | 配置位置 | 作用范围与典型场景 |
|---|---|---|
| **免检上游** | `bypass_upstream_check: true`（单密钥/分组规则的高级选项） | 跳过**出门关的客户端一致性校验（规则 B）**。适合内部监控脚本、管理员调试 Key。*（注意：不会跳过行为风控，如需一并免除行为风控请加白名单。）* |
| **上游单独动作** | `upstream_action_override`（单密钥/分组规则的高级选项） | 不跳过出门关检测，但覆盖该渠道原本的违例动作。例如 `claude` 渠道默认违例直接 `reject`，但给某 VIP 客户的 Key 设为 `fallback`，违规时帮他切备用 API Key 而不是直接报错。 |
| **风控免检白名单** | `behavior_guard.whitelist_callers`（接入识别页） | 跳过**全部行为风控（并发、多 IP、反代、反蒸馏、封禁）**。支持填调用方头值、原始 API Key 或 Key 指纹。适合可信内部压测机或企业出口网关。 |

### 2.5 行为风控 5 个维度与 0~100 风险分三档线

行为风控（`behavior_guard`）独立于客户端一致性，专门抓**刷并发、拼车共享、套壳反代、批量蒸馏**四类滥用行为，共 5 个配置模块：

| 模块 | 配置键 | 大白话说明与默认扣分规则 |
|---|---|---|
| **① 并发限流** | `concurrency` | **硬闸门（不计入分数，超限直接触发）**：限制单人在途并发（默认 `8`，降级后压到 `2`）、每分钟 RPM（`60`）、10 秒突发（`20`），超限返回 **HTTP 429** + `Retry-After`；同时限制单个 OAuth 凭证在途并发（默认 `4`），超限在出门关平滑 `fallback` 换号，不把号打穿。 |
| **② 多 IP 共享** | `multi_ip` | 按 IPv4 `/24`（IPv6 `/48`）统计滑动窗口（默认 10 分钟）内**并发重叠**（默认 60 秒内同时活跃）的网段数：<br>• 重叠 `>= 2` 个网段：`+35` 分（`multi_ip_overlap`）<br>• 重叠 `>= 3` 个网段：`+60` 分（`multi_ip_abuse`）<br>*单人早晚在家和公司先后切换网络不重叠，计为 1 个网段，不会误杀。* |
| **③ 反代识别** | `anti_proxy` | 专门识别二道贩子把一把 Key 套壳转卖给多人：<br>• 24h 不同 `device_id` 数 `>= 3`：`+55` 分（`device_id_explosion`）；若 1h 内即达到上限再追加 `+25` 分（`device_id_burst_1h`）<br>• 10m 内 UA 变体 `>= 3` 种或客户端类型 `>= 2` 种：`+30` 分（`ua_drift`）<br>• 携带代理透传头（`Via` / `Forwarded` / `CF-Worker` / `X-New-Api-Channel` / `X-One-Api-Channel` 或 `X-Forwarded-For` 含 `>= 2` 个公网 IP）：`+25` 分（`proxy_header_leak`）<br>• 命中自配的云机房 CIDR：10m 内命中加 `+15` 分（命中 `>= 3` 次或设备数 `>= 2` 时加 `+30` 分，`datacenter_ip`）<br>• *额外联动*：10m 内若被严格模式抓到客户端伪造冲突，额外 `+35` 分（`spoofed_client`）。 |
| **④ 反蒸馏检测** | `anti_distill` | **纯被动打分，绝不篡改模型回复**。需累计满起评样本（默认 `20` 次；Token 类指标需满 `min(15, min_samples)` 次）才开始计分：<br>• 提示词缓存命中率 `< 10%`：`+30` 分（`low_cache_hit`）<br>• 单轮无上下文占比 `> 75%`：`+25` 分（`high_single_turn`）<br>• 工具调用占比 `< 15%`：`+20` 分（`low_tool_usage`）<br>• 机械节奏（平均间隔 `< 30s` 且变异系数 CV `< 0.25`）或 24h 活跃小时 `>= 18`：`+25` 分（`mechanical_cadence`）<br>• 输出/输入 Token 比 `> 0.60` 且平均输出 `> 800` tokens：`+15` 分（`output_input_inversion`） |
| **⑤ 处置阈值** | `thresholds` | 各项分数累加并封顶 **100 分**，对应**三档线**：<br>• **关注线 `warn_score`（默认 `40`）**：写审计日志、可触发告警，放行请求。<br>• **降级线 `degrade_score`（默认 `65`）**：把该调用方并发上限压到 `degraded_max_concurrency`（默认 `2`），并在出门关自动把请求从 OAuth 凭证平滑切走。<br>• **封禁线 `block_score`（默认 `85`）**：在 `enforce` 模式下直接返回 `403`，并自动封禁 `auto_ban_minutes`（默认 `30` 分钟）。<br>• **自然衰减**：调用方静默超过 `score_decay_minutes`（默认 `60` 分钟）后，分数按半衰期指数衰减，停止异常后会自动洗白。 |

### 2.6 数据存储：`sqlite` vs `mysql` vs `memory` 与 `node_id`

| 存储引擎 | 适用规模 | 核心特点 |
|---|---|---|
| **`sqlite`**（默认） | 单台 CPA | **零配置开箱即用**，默认落盘到 `./logs/client-guard.db`（WAL 模式）。重启后自动恢复历史日志、累计统计计数与未过期的封禁名单。 |
| **`mysql`** | 多台 CPA 集群 | 多台 CPA 连接同一 MySQL，自动建 3 张表（`<prefix>audit_events`、`<prefix>caller_bans`、`<prefix>node_stats`）。实现**全集群日志统一查询/按节点筛选**、以及**默认每 3 秒一次的跨节点封禁/解封同步**。 |
| **`memory`** | 无盘容器 / 极简测试 | 仅保留内存中最近 `audit_buffer_size`（默认 500）条日志，重启后清空。 |

- **`node_id`（节点标识）**：给每台 CPA 起的名字（如 `cpa-us-1`、`cpa-us-2`），留空则自动读取服务器主机名。多机接入同一 MySQL 时，用于区分每条拦截日志出自哪台节点、独立上报各节点统计，以及标记封禁操作的发起节点。
- **高可用兜底**：所有日志写入采用异步批量队列（缓冲 `4096` 条，每 `50` 条或 `1` 秒刷盘一次）。即使 MySQL 临时断网或宕机，插件也会自动降级到内存缓冲继续工作，**绝不阻塞正常代理转发**。

---

## 3. 分级使用指南（L1 → L2 → L3）

按你的实际运维阶段逐级开启即可，不必一开始把所有开关拧到最紧。

> [!TIP]
> **首次上线强烈建议先走「渐进式三阶段上线」**（先 `audit` 观察 1~3 天确认零误杀 → 再切 `enforce` → 最后开行为风控强防与 MySQL 集群），完整生产部署与回滚 SOP 请参阅 [DEPLOYMENT_GUIDE.md](./DEPLOYMENT_GUIDE.md)。

---

### L1 快速入门：5 分钟跑通单机防护

**目标**：装好插件、零配置启动 SQLite、登录管理台、绑定第一把 API Key。

#### 第 1 步：放置插件并在 `config.yaml` 中启用

1. 从 Release 下载对应系统架构的共享库（如 `client-guard-linux-amd64.so` 或 `client-guard-darwin-arm64.dylib`），重命名为 `client-guard.so`（macOS 为 `client-guard.dylib`），放入 CPA 的 `plugins/` 目录。
2. 在 CPA 的 `config.yaml` 中加入最小配置（首次运行默认即为安全观察模式 `audit` + 本地 `sqlite`）：

```yaml
plugins:
  enabled: true
  dir: "plugins"
  configs:
    client-guard:
      enabled: true                  # CPA 宿主侧默认 false，必须显式设为 true
      priority: 100
      global_mode: "audit"           # 先安全观察，确认无误杀再切 enforce
      detection_level: "standard"    # 默认 standard；首次观察期（global_mode: audit）推荐直接设 strict 提前摸底透传与伪装
      storage:
        driver: "sqlite"
        sqlite_path: "./logs/client-guard.db"
```

3. 启动或重载 CPA，验证插件已就绪（将 `<YOUR_MGMT_KEY>` 替换为 CPA 的管理 `secret-key`）：

```bash
curl -sS -H "Authorization: Bearer <YOUR_MGMT_KEY>" \
  http://127.0.0.1:8317/v0/management/plugins/client-guard/status
```

看到 `"version": "2.2.0"` 且 `"storage.connected": true` 即表示就绪。

#### 第 2 步：登录 Web 管理控制台

浏览器打开（建议仅通过内网、SSH 隧道或 Tailscale 访问，**切勿直接把管理端口裸露在公网**）：

```text
http://<YOUR_CPA_HOST>:8317/v0/resource/plugins/client-guard/ui
```

在登录页输入 CPA 的管理密钥（`secret-key`），点击**「进入控制台」**。密钥仅暂存在当前浏览器标签页的 `sessionStorage` 中，不会明文写死在静态页面里。

#### 第 3 步：绑定你的第一把 API Key

1. 左侧菜单点击 **防护策略 → 密钥绑定**。
2. 切换到顶部第三个子页签 **「快速绑定 CPA 密钥」**，页面会自动列出 CPA 已下发的访问密钥。
3. 找到要限制的密钥，直接点击右侧一键按钮：
   - **「限 Claude Code」**：自动生成规则（仅允许 `claude-code`，检测强度 `strict`，违例动作 `reject`）。
   - **「限 Codex」**：自动生成规则（仅允许 `codex`，检测强度 `strict`，违例动作 `reject`）。
   - **「设为白名单」**：自动生成白名单规则（不限客户端、`loose`、`allow`、免检上游）。
4. 页面底部会自动弹出黑色保存条，点击 **「保存生效」**——配置立即写回 CPA 的 `config.yaml` 并热生效，**无需重启服务**。

#### 第 4 步：观察日志并正式切为拦截

1. 正常使用 Claude Code / Codex 发几条请求，打开 **审计工具 → 拦截日志** 确认合法请求没有被误记为违例。
2. 确认无误后，进入 **防护策略 → 全局策略**，将「全局运行模式」卡片从 **仅观察** 切为 **拦截生效**（`enforce`），点击底部 **「保存生效」**。

---

### L2 进阶防护：防伪造、护订阅与行为风控调优

当你完成 L1 后，可以按需开启以下 5 项进阶能力：

#### 2.1 开启严格模式（`strict`）防请求头伪造

如果你担心有人在通用客户端或自写脚本里伪造 `User-Agent: claude-cli/...`、`X-App: cli` 等头部来蹭 OAuth 订阅号：

- 在 **防护策略 → 全局策略** 将「默认检测强度」设为 **严格（`strict`）**；
- 或只针对关键渠道（如 **上游保护 → 编辑 `claude` / `codex`**）或单把密钥的「高级选项」中单独覆盖为 **严格（`strict`）**。

`strict` 模式会自动扫描请求体前 64 KB 的系统提示词与工具列表，一旦发现「挂羊头卖狗肉」（例如声称自己是 Claude Code，却带着 Codex 的 `apply_patch` 工具或提示词），会立刻将其降级为 `generic` 并标红为「伪造」，同时给行为风控追加 `+35` 分。

#### 2.2 添加自定义客户端与自定义冲突词

**场景 A：想放行团队内部自研或第三方专用客户端（如 Cursor / 内部 IDE）**  
前往 **系统设置 → 接入识别 → 自定义客户端 → + 新增**（或在 YAML 中配置 `custom_clients`，支持额外的 `required_headers` 校验）：

```yaml
custom_clients:
  - client_type: "my-ide"
    user_agent_pattern: "(?i)^my-ide/"
    required_headers:
      X-My-IDE-Token: "v2"      # 留空 "" 表示仅检查头存在；非空表示包含/等于该值（不区分大小写）
    entry_protocols: ["claude", "openai"]
```

添加后，`my-ide` 会自动出现在「密钥绑定」和「上游保护」的允许客户端标签里，可直接勾选。

**场景 B：发现某种新型伪造工具绕过了内置冲突词**  
前往 **系统设置 → 接入识别 → 自定义伪造冲突词 → + 新增**（仅在 `strict` 模式生效）：

```yaml
custom_conflicts:
  - claimed_client: "claude-code"          # 留空 "" 表示对所有声称客户端生效
    contains_any:
      - "you are roo code"
      - "you are cline"
    reason: "conflict:third_party_agent_prompt"
```

#### 2.3 配置上游 OAuth 安全阀（出门关精细化）

前往 **防护策略 → 上游保护**，根据你的上游凭证结构选择最适合的策略：

| 上游渠道 | 凭证池结构 | 推荐 `credential_scope` | 推荐 `action` | 原因说明 |
|---|---|---|---|---|
| `claude` | 全部是 Claude OAuth 订阅号 | `all` 或 `oauth_only`（效果等价） | `reject` | 非 Claude Code 请求直接拒绝，严防串号封号 |
| `claude` | 混放了 **OAuth 订阅号 + 官方/中转 API Key** | `oauth_only` | `fallback` | Claude Code 可用订阅号；普通客户端命中 OAuth 时自动无感切走，落到 API Key 渠道继续服务 |
| `codex` | 全部是 Codex OAuth 订阅号 | `all` 或 `oauth_only` | `reject` | 仅允许原生 `codex` 客户端使用 |
| `gemini` | Gemini CLI OAuth | `oauth_only` | `audit` → 确认无误后改 `reject` | 内置默认先观察，稳定后收紧 |
| `openai-compatibility` | 第三方兼容中转站 | `off` | `allow` | 中转渠道通常不限制客户端，关闭校验减少开销 |

> [!WARNING]
> **YAML 配置易踩坑提醒**：如果你在 `config.yaml` 中**完全省略** `upstream_rules`，插件会自动加载内置的 4 条默认规则（`claude`、`codex`、`gemini`、`openai-compatibility`）；但只要你在 YAML 中**显式写出了 `upstream_rules:` 块**，它会**整体替换**默认表而不会自动合并！因此在手写 YAML 时，请把需要保护的渠道全部列全（或直接通过 Web 管理台修改保存，UI 会自动保存完整映射）。

#### 2.4 行为风控 5 维度调优（含网关前置透传要点）

前往 **防护策略 → 行为风控**。插件默认已开启 `behavior_guard` 且处于 `mode: audit`（仅观察），建议：

1. **先确保「调用方身份」与「真实 IP」准确（极其重要！）**  
   如果 CPA 前面挂了 **Nginx、Cloudflare 或 NewAPI**：
   - **真实 IP**：插件默认按 `X-Guard-Real-IP` → `CF-Connecting-IP` → `X-Real-IP` → `X-Forwarded-For` 顺序提取真实客户端 IP（可在 **系统设置 → 接入识别** 修改 `trusted_ip_headers`）。
   - **真实调用方 ID**：若前端有 NewAPI，所有终端用户经过同一渠道到 CPA 时会共用同一把渠道 API Key！如果不配置透传头，所有用户会被当成「同一个人」触发多 IP 共享与并发限流。需由前置网关注入终端用户标识头（默认读取 `X-Guard-Caller-Id`，可在 `caller_id_headers` 自定义）。
   - 完整 Nginx / NewAPI 改造方案与 Header 安全性验证，请务必阅读 [PROXY_PASSTHROUGH_GUIDE.md](./PROXY_PASSTHROUGH_GUIDE.md)。

2. **根据业务场景微调阈值**：
   - **个人/小团队自用**：默认值即可（单人并发 `8`、RPM `60`、单 OAuth 并发 `4`、关注 `40` / 降级 `65` / 封禁 `85`）。
   - **高频 Agent / 多子任务并发用户**：若正常用户经常同时开 10+ 并发或短时高频工具调用，可把 `caller_max_concurrency` 调高到 `12~16`、`caller_max_rpm` 调高到 `120`，避免误触发 429。
   - **严打云机房套壳反代**：在 **行为风控 → 反代识别 → 配置参数** 中，将常见云厂商机房网段（CIDR，如 `203.0.113.0/24`）加入 `datacenter_cidrs`。
   - **开启硬拦截**：在 **监控概览 → 风险用户** 连续观察 1~3 天确认正常用户分数都在 `40` 以下后，将行为风控顶部模式从 **仅观察** 切为 **拦截生效**（`enforce`），点击「保存生效」。

#### 2.5 配置飞书 / Lark 彩色卡片与通用 Webhook 告警

1. 前往 **系统设置 → 通知告警**。
2. 填入 **Webhook 地址**：
   - 当地址包含 `open.feishu.cn` 或 `open.larksuite.com` 时，页面自动显示 **「飞书 / Lark 卡片模式」** 徽章，推送带风险分颜色（关注=黄、降级=橙、封禁=红、测试=蓝）与实时画像的交互卡片。
   - 其他地址（如企业微信转发服务、Slack 中继、自建接收端）自动以 **通用 JSON** 格式 `POST` 推送。
3. 设置 **最低触发等级**（推荐 `degrade`：降级及以上）与 **通知冷却**（默认 `300` 秒，同一用户同一等级在冷却期内不重复刷屏）。
4. 先点 **「发送测试通知」** 确认群聊收到蓝色测试卡片，再打开 **「启用通知」** 并点击底部 **「保存生效」**。

---

### L3 多机集群与运维：MySQL 同步、模拟验证与日志排障

#### 3.1 切换到 MySQL 集群存储（支持免重启热切换）

当你部署了多台 CPA（例如 `cpa-1`、`cpa-2`、`cpa-3`），希望它们共享审计日志并同步封禁名单时：

1. **在 MySQL 中预先创建空数据库**（插件启动时会自动创建 3 张 InnoDB 表：`cg_audit_events`、`cg_caller_bans`、`cg_node_stats`，不会自动 `CREATE DATABASE`）：
   ```sql
   CREATE DATABASE client_guard CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
   CREATE USER 'cg_user'@'%' IDENTIFIED BY '<YOUR_STRONG_PASSWORD>';
   GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX ON client_guard.* TO 'cg_user'@'%';
   FLUSH PRIVILEGES;
   ```
2. **避免明文密码（推荐）**：在每台 CPA 宿主机/容器环境中注入环境变量 `CG_MYSQL_PASSWORD=<YOUR_STRONG_PASSWORD>`，配置中只写 `password_env: "CG_MYSQL_PASSWORD"`（若使用完整 `dsn`，也支持 `${CG_MYSQL_PASSWORD}` 环境变量展开）。
3. **在 Web 控制台或 `config.yaml` 中切换**：
   - 进入 **系统设置 → 数据存储**，选择 **MySQL 数据库**。
   - **为每台 CPA 填写唯一的 `node_id`**（如 `cpa-1`、`cpa-2`、`cpa-3`）。
   - 填写主机、端口（默认 `3306`）、库名、用户名、密码环境变量名、表前缀（默认 `cg_`）、封禁同步间隔（默认 `3` 秒）。
   - 点击右上角 **「测试连接」**，确认返回延迟毫秒数与建表检测通过。
   - 点击底部 **「保存生效」**——立即免重启热切换到 MySQL，原有 SQLite 文件安全保留在原路径不会被覆盖。

#### 3.2 跨节点封禁同步机制

- **自动同步**：开启 MySQL 后，任意节点触发自动封禁（分数达到 `block_score`）或在 UI 点击人工「封禁 / 解封」，都会立即写入 `cg_caller_bans` 表；其余所有节点每隔 `sync_interval_seconds`（默认 **3 秒**）增量拉取变更并合并到本地内存，全集群秒级生效。
- **手动强制全量同步**：在 **系统设置 → 数据存储** 点击 **「同步当前封禁到库」**（或调用 `POST /v0/management/plugins/client-guard/storage/sync-bans`），会立刻把本机内存中的所有生效封禁推入库，并从库中拉取全集群有效封禁（适合刚切入集群的新节点）。

#### 3.3 规则模拟工具实战（上线前先验真）

每次修改策略后，先别急着切生产，去 **审计工具 → 规则模拟** 演练一遍：

1. 勾选右上角 **「按未保存草稿测试」**（默认开启），即使还没点「保存生效」，也能直接拿当前修改中的草稿做模拟，且**绝不会污染真实统计、日志或并发占坑**。
2. 点击顶部 4 个内置场景模板快速填充报文：
   - **正常 Claude Code**：标准 UA + `X-App` + `Anthropic-Beta` + 合法 `metadata.user_id`
   - **Codex 越权调 Claude**：Codex 协议与请求头，目标却指向 `claude` OAuth
   - **伪造请求头**：带 Claude 请求头 + `Via: 1.1 reseller` 代理头，但 Body 里夹带 `You are Codex` 和 `apply_patch` 工具
   - **正常 Codex**：标准 Codex 请求打向 `codex` OAuth
3. 点击 **「运行模拟」**，右侧分 3 步卡片清晰展示「① 指纹识别与冲突特征 → ② 进门关与行为评分 → ③ 出门关判定结果」，展开底部可看完整 JSON。

也可以在 CI/运维脚本中通过 API 自动化回归测试：

```bash
curl -sS -X POST \
  -H "Authorization: Bearer <YOUR_MGMT_KEY>" \
  -H "Content-Type: application/json" \
  http://127.0.0.1:8317/v0/management/plugins/client-guard/simulate \
  -d '{
    "api_key": "sk-example-claude-only",
    "client_ip": "203.0.113.10",
    "source_format": "claude",
    "request_path": "/v1/messages",
    "target_provider": "claude",
    "target_auth_type": "oauth",
    "headers": {
      "User-Agent": "claude-cli/2.1.196 (external, cli)",
      "X-App": "cli",
      "Anthropic-Beta": "claude-code-20250219"
    },
    "body": "{\"model\":\"claude-sonnet-4-6\",\"system\":\"You are Codex, based on GPT-5.\",\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}"
  }'
```

#### 3.4 拦截日志排查与 CSV / JSONL 导出

在 **审计工具 → 拦截日志** 进行日常巡检与客诉排查：

> [!NOTE]
> **完全合规放行（`allow`）的请求不会写入拦截日志（`/events`）**，仅计入 **安全大盘** 统计并更新 **风险用户** 画像；拦截日志仅记录命中一致性违例或行为风控（`reject` / `rate_limit` / `degrade` / `fallback` / `audit`）的事件。

1. **组合筛选**：支持按时间范围（近 24 小时 / 7 天 / 30 天）、来源节点（集群多节点）、生效动作（`reject` / `rate_limit` / `degrade` / `fallback` / `audit`）、识别客户端、目标渠道、以及关键词（模糊匹配密钥指纹、密钥备注、掩码、调用方 ID 和判定原因）。
2. **定位根因**：点击任意一条日志，右侧滑出「事件详情」抽屉：
   - 看 **触发阶段**（准入 `before_auth` 还是上游出口 `after_auth`）与 **命中规则**，立刻知道是进门关、行为风控还是出门关拦的；
   - 看 **识别特征（`matched_signals`）** 核对收到了哪些头/字段（如果缺 `header:x-app=cli` 或 `body:metadata.user_id`，通常是前置代理剥离了请求头或改写了请求体）；
   - 看 **伪造冲突证据（`conflict_signals`）** 确认触发了哪条冲突关键词。
3. **导出审计留档**：
   - 点击 **「导出 CSV」**：保留当前全部筛选条件，自带 UTF-8 BOM（Excel 直接打开中文不乱码），单次最多导出 **5000 条**。
   - 点击 **「导出 JSONL」**：每行一条完整 JSON 事件（含信号数组与风险标签），方便导入脚本或日志分析平台，单次最多 **5000 条**。

#### 3.5 日常排障 FAQ

<details>
<summary><b>Q1：我已经给密钥配了 <code>action: reject</code>，为什么请求还是放行了？</b></summary>

按下面 3 项依次排查：
1. 检查 **防护策略 → 全局策略** 的 `global_mode`：如果是 `audit`（默认）或 `bypass`，全局闸门会把所有拦截动作降级为仅记录或跳过。
2. 检查规则改动后是否点击了页面底部的 **「保存生效」**。
3. 检查是不是命中了更高优先级的规则（例如单密钥规则覆盖了分组规则，或者该密钥勾选了 `bypass_upstream_check`）。用 **规则模拟** 跑一遍最直观。
</details>

<details>
<summary><b>Q2：正常用户的 Claude Code 为什么在 <code>standard</code> / <code>strict</code> 下被识别成 <code>generic</code>？</b></summary>

打开 **拦截日志 → 点击对应事件**，查看「识别特征」：
- 如果缺少 `ua:claude-cli/...`、`header:x-app=cli` 或 `header:beta=claude-code`：大概率是前置 Nginx / NewAPI 改写了 `User-Agent` 或没有透传 `X-App` / `Anthropic-Beta` 请求头，参见 [PROXY_PASSTHROUGH_GUIDE.md](./PROXY_PASSTHROUGH_GUIDE.md)。
- 如果缺少 `body:metadata.user_id`：中转层可能清理了请求体的 `metadata.user_id` 字段，或用户使用了非官方旧魔改客户端。
- 如果出现红色「伪造冲突证据」：用户在对话的首条消息或系统提示词里直接粘贴了 Codex 提示词/工具定义触发了 `strict` 扫描。
</details>

<details>
<summary><b>Q3：CPA 前面挂了 NewAPI，为什么「风险用户」里所有人都合并成了同一个账号并疯狂触发多 IP / 并发限流？</b></summary>

因为 NewAPI 转发给 CPA 时携带的是**渠道级固定 API Key**，插件默认只能按 API Key 区分调用方。解决方法：让 NewAPI / 前置网关在转发请求时为每个终端用户注入独立身份头（默认 `X-Guard-Caller-Id`），并在 **系统设置 → 接入识别** 确认该头名已加入 `caller_id_headers`。详见 [PROXY_PASSTHROUGH_GUIDE.md](./PROXY_PASSTHROUGH_GUIDE.md)。
</details>

<details>
<summary><b>Q4：我自己在家里和公司切换 Wi-Fi / 代理节点，会被「多 IP 共享」误封吗？</b></summary>

不会。`multi_ip` 使用的是**时间区间并发重叠算法**（默认 `overlap_seconds: 60`）：单人先后切换网络，前一个网段的活跃区间与后一个网段没有同时重叠，统计为 1 个并发网段（0 分）。只有多个不同 `/24`（IPv6 `/48`）网段在 60 秒内**同时持续发请求**（典型的多人拼车）才会加分。
</details>

<details>
<summary><b>Q5：反蒸馏检测会不会篡改模型的输出内容、加水印或者拖慢流式响应？</b></summary>

完全不会。`anti_distill` 是**纯被动遥测打分**，通过 CPA 的 `usage.handle` 异步回调读取统计指标，不解析、不修改、不延迟任何 SSE 流式响应内容；且必须满 `min_samples`（默认 `20` 次请求）才会起评，避免新用户偶发单轮提问误报。
</details>

<details>
<summary><b>Q6：我手写了 <code>upstream_rules</code> 只改了 <code>claude</code>，为什么 <code>codex</code> 的默认保护不见了？</b></summary>

源码为了避免「用户想清空规则却被隐式合并回来」的歧义，只要 YAML 中显式出现了 `upstream_rules` 键，就会覆盖整张内置默认表。如果手动编辑 YAML，请把 `claude`、`codex`、`gemini`、`openai-compatibility` 按需写全；或在 Web 管理台修改保存。
</details>

<details>
<summary><b>Q7：MySQL 临时断网或维护重启，会导致 CPA 代理转发卡死或报错吗？</b></summary>

不会。存储写入全部走异步缓冲队列，任何数据库异常都不会阻塞核心拦截与代理转发链路；具体恢复行为分两种情况：
- **运行中已建连后的短暂断网或 MySQL 重启**：期间写库失败会记录错误并标记降级告警，数据库恢复后连接池会自动重连恢复落盘。
- **CPA 启动瞬间 MySQL 不可达**：初始化建连失败会退回 `active_driver: "memory"` 纯内存模式运行（**数据存储** 页面会显示红色「已降级内存」提示与错误详情）；待 MySQL 恢复后，需触发配置重载、在控制台重新保存配置或重启 CPA 才会重新建立 MySQL 连接。
</details>

<details>
<summary><b>Q8：遇到紧急误杀需要 5 秒内止血怎么办？</b></summary>

最快方式：进入 Web 管理台右上角点击当前模式胶囊 → 进入 **全局策略** → 切换为 **仅观察（`audit`）** 或 **已暂停（`bypass`）** → 点击底部 **「保存生效」**。若无法访问 UI，可直接修改 `config.yaml` 中 `global_mode: "audit"`（或 `bypass`）触发热重载，或调用 `PUT /v8/management/config/plugins/configs/client-guard`。
</details>

---

## 4. Web 管理台 12 个页面功能导览

访问地址：`GET /v0/resource/plugins/client-guard/ui`  
控制台左侧导航分为 **4 大分组、共 12 个页面**，顶部常驻全局运行模式状态胶囊（点击直达「全局策略」），任何策略改动都会在底部弹出 **「保存生效 / 放弃」** 浮动条，统一通过 CPA v8 接口持久化并热重载。

### 分组一：监控概览（2 页）

| 页面 | 页面标识 | 核心功能与高频操作 |
|---|---|---|
| **安全大盘** | `dashboard` | • **4 张可下钻 KPI 卡片**：请求总数（含放行/在途并发/已追踪人数）、拦截阻断 403（含仅观察/切备用）、并发限流 429（含风险封禁拦截）、封禁用户（含当前高危用户），点击卡片直接带着对应筛选条件跳到「拦截日志」或「风险用户」。<br>• **客户端来源分布**：实时柱状图展示各客户端请求占比。<br>• **上游凭证池**：自动汇总 CPA 各渠道的 OAuth 与 API Key 数量及当前生效的保护范围。<br>• **近期风险用户**：展示风险分最高的 Top 5 调用方，点击即可滑出详情抽屉。 |
| **风险用户** | `risk` | • 侧边栏自带红色数字角标（高危 + 封禁总数）。<br>• 支持按 **全部 / 已封禁 / 阻断级 / 降级 / 关注 / 正常** 分段筛选与关键词搜索（用户 / IP / 标签）。<br>• 一览并发/RPM、活跃与并发重叠 IP 网段、24h 设备/10m UA 变体、缓存命中/单轮占比及风险分进度条。<br>• 行内一键 **「封禁 / 解封」**（默认人工封禁 60 分钟）；点击 **「详情」** 查看 6 项指标与逐项扣分明细，支持 **「清零记录」**。 |

### 分组二：防护策略（4 页）

> 当全局模式非 `enforce` 时，本分组 4 个页面顶部均会显示醒目提醒横幅，并附带一键「切为拦截」快捷按钮。

| 页面 | 页面标识 | 核心功能与高频操作 |
|---|---|---|
| **全局策略** | `global` | • 顶部展示「生效优先级」导航条。<br>• 三张模式卡片切换全局 `audit`（仅观察）/ `enforce`（拦截生效）/ `bypass`（已暂停）。<br>• 配置全局默认检测强度（`detection_level`）、未绑定密钥默认策略（`defaults.key_policy`）、未配置渠道默认上游策略（`defaults.upstream_policy`）。 |
| **密钥绑定** | `keys` | • 顶部展示「匹配顺序」导航条（单密钥 → 前缀分组 → 全局兜底），内含 **3 个子页签**：<br>  1. **单密钥规则**：增删改指定 API Key 的允许客户端与动作；编辑抽屉支持明文/密文切换及折叠「高级选项」（检测强度覆盖、上游单独动作、免检上游）。<br>  2. **分组规则**：按前缀（如 `sk-cc-`）批量绑定一类密钥。<br>  3. **快速绑定 CPA 密钥**：同步读取 CPA 已下发密钥列表，提供「限 Claude Code」「限 Codex」「设为白名单」一键模板。 |
| **上游保护** | `upstreams` | • 展示各上游渠道的凭证池统计（OAuth / Key）、保护范围、允许客户端、检测强度与违例动作，支持新增/编辑/删除渠道规则。<br>• 底部内置「术语速查」折叠说明（进门关 vs 出门关、仅 OAuth vs 全部凭证、免检上游/单独动作）。 |
| **行为风控** | `behavior` | • 顶部总控开关（`behavior_guard.enabled`）+ 模式分段切换（仅观察 / 拦截生效 / 关闭）。<br>• **5 张模块化卡片**：并发限流、多 IP 共享、反代识别、反蒸馏检测、处置阈值；前 4 项支持独立启停开关，5 张卡片均可在右侧抽屉中调参。<br>• 底部附 5 维度通俗说明卡片。 |

### 分组三：审计工具（2 页）

| 页面 | 页面标识 | 核心功能与高频操作 |
|---|---|---|
| **拦截日志** | `logs` | • 多维筛选：时间范围（全部 / 近 24h / 7 天 / 30 天）、节点（多机集群）、动作、客户端、目标渠道、关键词；每页 50 条分页浏览。<br>• 右上角显示当前生效存储引擎徽章（本地 SQLite / MySQL 集群 / 纯内存），支持 **导出 CSV**（Excel 友好 UTF-8 BOM）、**导出 JSONL**、开启每 10 秒自动刷新、一键清空日志与本节点统计（不影响生效中的封禁名单）。<br>• 点击任意行打开「事件详情」抽屉，查看正向特征、伪造冲突证据与风险评分。 |
| **规则模拟** | `simulator` | • 零副作用 Dry-Run 测试台；提供 4 套一键场景模板（正常 Claude Code、Codex 越权调 Claude、伪造请求头、正常 Codex）。<br>• 支持 **「按未保存草稿测试」**，保存前即可验真。<br>• 右侧分三步可视化呈现指纹识别、进门关/行为评分、出门关结果，并可展开原始 JSON。 |

### 分组四：系统设置（4 页）

| 页面 | 页面标识 | 核心功能与高频操作 |
|---|---|---|
| **数据存储** | `storage` | • 4 张实时状态 KPI：当前生效引擎（含已连接/已降级状态）、当前节点标识与集群节点列表、已持久化日志数与保留天数、共享生效封禁数与最近同步时间。<br>• 三张卡片热切换 **本地 SQLite / MySQL 数据库 / 纯内存**，配置 `node_id`、保留天数、SQLite 路径或 MySQL 全部连接项（含 `password_env` 与高级 `params` / `dsn`）。<br>• 提供 **「测试连接」** 与 **「同步当前封禁到库」** 运维按钮。 |
| **通知告警** | `alerts` | • 配置告警总开关、Webhook 地址（自动识别飞书/Lark 卡片或通用 JSON 徽章）、最低触发等级与冷却秒数。<br>• 提供 **「发送测试通知」** 按钮即时验证连通性。 |
| **接入识别** | `access` | • Tag 编辑器配置 `caller_id_headers`（用户身份头）、`trusted_ip_headers`（可信真实 IP 头）、`whitelist_callers`（风控免检白名单），以及 `max_tracked_callers`。<br>• 下半部分管理 **自定义客户端**（类型名、UA 正则、限定协议）与 **自定义伪造冲突词**。 |
| **基础设置** | `settings` | • 调整拒绝状态码（`403` / `400` / `429`）、报错信息详略（`detailed` / `generic`）、内存日志条数上限（`10`~`5000`）。<br>• 管理当前登录会话（更换管理密钥、退出登录）及一键 **「恢复默认配置」**（需再点击保存生效）。 |

### 附：管理 API 端点速查

所有管理接口均需在请求头携带 CPA 管理密钥（`Authorization: Bearer <secret-key>` 或 `X-Management-Key: <secret-key>`）：

| 方法与路径 | 用途 |
|---|---|
| `GET /v0/resource/plugins/client-guard/ui` | Web 管理控制台静态壳（无密钥信息） |
| `GET /v0/management/plugins/client-guard/status` | 运行态状态、累计计数、客户端/渠道分布、存储健康 |
| `GET /v0/management/plugins/client-guard/config` | 读取当前生效配置 |
| `PUT /v8/management/config/plugins/configs/client-guard` | 写入 CPA `config.yaml` 并热重载生效 |
| `GET /v0/management/plugins/client-guard/events` | 分页查询审计/拦截日志（支持 `action`/`client`/`provider`/`node_id`/`key_fp`/`since`/`until`/`offset`/`limit`） |
| `GET /v0/management/plugins/client-guard/events/export` | 导出日志（`format=csv` 或 `jsonl`，单次最多 5000 条） |
| `POST /v0/management/plugins/client-guard/events/clear` | 清空日志与本节点统计计数（不清除生效封禁） |
| `GET /v0/management/plugins/client-guard/credentials` | 获取脱敏后的上游凭证池列表与汇总 |
| `POST /v0/management/plugins/client-guard/simulate` | Dry-Run 模拟测试（支持 `draft_config` 草稿验证） |
| `GET /v0/management/plugins/client-guard/risk/callers` | 风险用户排行榜（支持 `level`/`search`/`limit`） |
| `POST /v0/management/plugins/client-guard/risk/action` | 对单个调用方执行 `ban` / `unban` / `reset` |
| `POST /v0/management/plugins/client-guard/alert/test` | 同步发送一条测试告警验证 Webhook |
| `GET /v0/management/plugins/client-guard/storage/status` | 查询存储引擎状态、持久化日志数、活跃封禁与集群节点 |
| `POST /v0/management/plugins/client-guard/storage/test` | 测试草稿或当前存储配置连通性与建表权限 |
| `POST /v0/management/plugins/client-guard/storage/sync-bans` | 立即双向同步本节点与共享库的生效封禁名单 |

---

## 5. 完整 YAML 配置参考速查

以下为 CPA `config.yaml` 中 `plugins.configs.client-guard` 的**全量字段参考模板**。每项注释均标出了 `v2.2.0` 的**真实默认值**与合法范围，所有密钥、地址与密码均为占位符。

```yaml
plugins:
  enabled: true
  dir: "plugins"
  configs:
    client-guard:
      # ==================== 1. 全局基础设置 ====================
      enabled: true                    # CPA 宿主侧默认: false（必须显式设为 true 才启用插件）
      priority: 100                    # 默认: 100   | 插件链执行优先级
      global_mode: "audit"             # 默认: audit | 全局模式: audit (仅观察) | enforce (拦截生效) | bypass (已暂停)
      detection_level: "standard"      # 默认: standard | 全局默认检测强度: loose | standard | strict
      error_detail_mode: "detailed"    # 默认: detailed | 报错详略: detailed (含具体原因) | generic (通用提示)
      reject_status_code: 403          # 默认: 403   | 拒绝时返回的 HTTP 状态码 (合法范围 400-599)
      audit_buffer_size: 500           # 默认: 500   | 内存环形日志上限 (合法范围 10-5000)

      # ==================== 2. 全局默认兜底策略 ====================
      defaults:
        key_policy:                    # 未命中任何单密钥或分组规则时的进门关兜底
          allowed_clients: []          # 默认: [] (空数组表示不限客户端)
          action: "allow"              # 默认: allow | 可选: allow | audit | reject
        upstream_policy:               # 未在 upstream_rules 中显式配置的渠道兜底
          credential_scope: "oauth_only" # 默认: oauth_only | 可选: oauth_only | all | off
          allowed_clients: []          # 默认: []
          action: "audit"              # 默认: audit | 可选: allow | audit | reject | fallback

      # ==================== 3. 进门关：密钥绑定 ====================
      # 优先级: api_key_rules (精确) > key_groups.keys (显式) > key_groups.prefixes (前缀) > defaults.key_policy
      api_key_rules:                   # 默认: []
        - api_key: "sk-your-claude-code-key"
          label: "研发组-ClaudeCode专用"  # 可选备注
          allowed_clients: ["claude-code"]
          detection_level: "strict"    # 可选，留空 "" 继承全局 detection_level
          action: "reject"             # 规则内省略时默认: reject | 可选: allow | audit | reject
          upstream_action_override: "" # 可选，覆盖出门关动作: "" | allow | audit | reject | fallback
          bypass_upstream_check: false # 默认: false | true 表示跳过出门关客户端一致性校验

      key_groups:                      # 默认: []
        - name: "codex-group"          # 留空自动命名为 group-<N>
          prefixes: ["sk-cdx-"]        # 按前缀匹配
          keys: []                     # 也可列显式密钥（优先级低于 api_key_rules）
          allowed_clients: ["codex"]
          detection_level: ""          # 留空继承全局
          action: "reject"             # 规则内省略时默认: reject
          upstream_action_override: ""
          bypass_upstream_check: false

      # ==================== 4. 出门关：上游渠道保护 ====================
      # 注意: 省略整个 upstream_rules 块时自动使用以下 4 条内置默认规则；
      # 一旦显式写出 upstream_rules，则会整体替换默认表，请按需列全。
      # 新增自定义渠道若省略子字段，默认 credential_scope: "oauth_only"、action: "reject"。
      # 渠道别名自动归一化: anthropic→claude, openai-response/codex-ws→codex,
      # gemini-cli/gemini-interactions/interactions→gemini, openai-compat*→openai-compatibility
      upstream_rules:
        claude:
          credential_scope: "all"      # 内置默认: all | 混放 API Key 时建议改为 oauth_only
          allowed_clients: ["claude-code"]
          detection_level: ""          # 留空继承全局 detection_level
          action: "reject"             # 内置默认: reject | 可选: allow | audit | reject | fallback
        codex:
          credential_scope: "all"      # 内置默认: all
          allowed_clients: ["codex"]
          detection_level: ""
          action: "reject"             # 内置默认: reject
        gemini:
          credential_scope: "oauth_only" # 内置默认: oauth_only
          allowed_clients: ["gemini-cli"]
          detection_level: ""
          action: "audit"              # 内置默认: audit
        openai-compatibility:
          credential_scope: "off"      # 内置默认: off
          allowed_clients: []
          detection_level: ""
          action: "allow"              # 内置默认: allow

      # ==================== 5. 自定义客户端与伪造冲突词 ====================
      custom_clients: []               # 默认: [] | user_agent_pattern 与 required_headers 至少填一项
        # - client_type: "my-ide"
        #   user_agent_pattern: "(?i)^my-ide/"
        #   required_headers:
        #     X-My-IDE-Client: "1"
        #   entry_protocols: ["claude", "openai"]

      custom_conflicts: []             # 默认: [] | 仅在 strict 检测强度下生效
        # - claimed_client: "claude-code"
        #   contains_any: ["you are cline", "you are roo code"]
        #   reason: "conflict:third_party_agent"

      # ==================== 6. 行为风控引擎 (5 维度) ====================
      behavior_guard:
        enabled: true                  # 默认: true
        mode: "audit"                  # 默认: audit | 可选: audit (仅观察) | enforce (生效) | off (关闭)
        caller_id_headers:             # 默认: ["X-Guard-Caller-Id"] | 识别终端用户 ID 的请求头（按序优先）
          - "X-Guard-Caller-Id"
        trusted_ip_headers:            # 默认: 如下 4 项 | 提取真实客户端 IP 的请求头（按序优先）
          - "X-Guard-Real-IP"
          - "CF-Connecting-IP"
          - "X-Real-IP"
          - "X-Forwarded-For"
        whitelist_callers: []          # 默认: [] | 免检白名单（支持 caller header 值 / 原始 API Key / Key 指纹）
        max_tracked_callers: 5000      # 默认: 5000 | 内存最大追踪用户数 (上限 100000，静默 24h 自动回收)

        # 维度 ①：并发与频率限流
        concurrency:
          enabled: true                # 默认: true
          caller_max_concurrency: 8    # 默认: 8   | 单调用方最大在途并发 (0 表示不限)
          degraded_max_concurrency: 2  # 默认: 2   | 风险分达到降级线后的并发上限
          caller_max_rpm: 60           # 默认: 60  | 单调用方 60 秒滑动窗口请求上限 (0 表示不限)
          caller_max_burst_10s: 20     # 默认: 20  | 单调用方 10 秒突发请求上限 (0 表示不限)
          oauth_auth_max_concurrency: 4 # 默认: 4  | 单个 OAuth 凭证最大在途并发，超限平滑切备用 (0 表示不限)
          lease_ttl_seconds: 900       # 默认: 900 | 异常断连时自动回收并发占坑的兜底超时 (秒)
          retry_after_seconds: 5       # 默认: 5   | 429 响应的 Retry-After 等待秒数

        # 维度 ②：多 IP 并发共享检测
        multi_ip:
          enabled: true                # 默认: true
          window_minutes: 10           # 默认: 10  | 统计时间窗口 (分钟)
          overlap_seconds: 60          # 默认: 60  | 判定多网段并发重叠的容差秒数 (串行切网不误杀)
          warn_concurrent_subnets: 2   # 默认: 2   | 并发重叠网段达到此值 +35 分
          abuse_concurrent_subnets: 3  # 默认: 3   | 并发重叠网段达到此值 +60 分 (自动保证 >= warn)

        # 维度 ③：反代与转售识别
        anti_proxy:
          enabled: true                # 默认: true
          max_device_ids_24h: 3        # 默认: 3   | 24h 设备数达到此值 +55 分 (1h 内达到再 +25 分)
          max_ua_variants_10m: 3       # 默认: 3   | 10m 内 UA 变体数达到此值 (或客户端类型 >=2) +30 分
          detect_proxy_headers: true   # 默认: true | 检测 Via/Forwarded/CF-Worker/多跳公网 XFF (+25 分)
          datacenter_cidrs: []         # 默认: []  | 云机房 IP/CIDR 列表，命中 +15/+30 分 (如 "203.0.113.0/24")

        # 维度 ④：被动反蒸馏检测 (依赖 UsagePlugin，绝不改写回复)
        anti_distill:
          enabled: true                # 默认: true
          min_samples: 20              # 默认: 20  | 起评最小请求样本数
          window_size: 50              # 默认: 50  | 滚动样本窗口大小 (最大 500，自动 >= min_samples)
          low_cache_hit_ratio: 0.10    # 默认: 0.10 | 缓存命中率低于 10% (+30 分)
          high_single_turn_ratio: 0.75 # 默认: 0.75 | 单轮请求占比高于 75% (+25 分)
          low_tool_usage_ratio: 0.15   # 默认: 0.15 | 工具调用占比低于 15% (+20 分)
          low_interval_cv: 0.25        # 默认: 0.25 | 请求间隔变异系数低于 0.25 且均值 <30s (+25 分)
          max_active_hours_24h: 18     # 默认: 18   | 24h 活跃小时数 >= 18 (+25 分，与机械节奏共用)
          high_output_input_ratio: 0.60 # 默认: 0.60 | 输出/输入 Token 比 > 0.60 且平均输出 > 800 (+15 分)

        # 维度 ⑤：风险分级与自动封禁阈值 (必须满足 0 < warn < degrade < block <= 100)
        thresholds:
          warn_score: 40               # 默认: 40  | 关注线：记日志 + 可发告警
          degrade_score: 65            # 默认: 65  | 降级线：压低并发 + 避开 OAuth 凭证
          block_score: 85              # 默认: 85  | 封禁线：返回拒绝状态码 + 触发自动封禁
          auto_ban_minutes: 30         # 默认: 30  | 达到封禁线后的自动封禁时长 (分钟，0 表示不自动封禁)
          score_decay_minutes: 60      # 默认: 60  | 调用方静默超过该分钟数后，风险分按半衰期自然衰减

      # ==================== 7. 异步 Webhook 告警 ====================
      alerting:
        enabled: false                 # 默认: false
        webhook_url: ""                # 默认: ""  | 飞书/Lark 地址自动发彩色交互卡片，其他发通用 JSON
        min_level: "degrade"           # 默认: degrade | 最低触发等级: warn | degrade | block
        cooldown_seconds: 300          # 默认: 300 | 同调用方同等级通知冷却秒数

      # ==================== 8. 持久化与多机集群存储 ====================
      storage:
        driver: "sqlite"               # 默认: sqlite | 可选: sqlite (单机) | mysql (多机集群) | memory (纯内存)
        node_id: ""                    # 默认: "" (留空自动取主机名，多机集群强烈建议显式命名如 cpa-1)
        sqlite_path: "./logs/client-guard.db" # 默认: ./logs/client-guard.db | 仅 sqlite 模式使用
        retention_days: 30             # 默认: 30  | 审计日志保留天数，后台每 6h 自动清理 (0 表示永久保留)
        sync_interval_seconds: 3       # 默认: 3   | 集群跨节点封禁同步间隔秒数 (合法范围 1-300)
        mysql:                         # 仅 driver: mysql 时生效
          dsn: ""                      # 可选完整 DSN (支持 ${ENV_VAR} 展开)；填了则忽略下方分散字段
          host: ""                     # 如 "198.51.100.10" 或内网主机名
          port: 3306                   # 默认: 3306
          user: ""                     # 如 "cg_user"
          password: ""                 # 建议留空改用 password_env，避免明文密码落盘
          password_env: ""             # 推荐: 如 "CG_MYSQL_PASSWORD"
          database: ""                 # 需提前建好空库，如 "client_guard"
          table_prefix: "cg_"          # 默认: cg_ | 表前缀 (仅字母/数字/下划线，最长 24 字符)
          max_open_conns: 10           # 默认: 10
          max_idle_conns: 4            # 默认: 4
          conn_max_life_seconds: 300   # 默认: 300
          params: ""                   # 可选附加参数，如 "tls=skip-verify" (默认已自动附带 charset=utf8mb4)
```
