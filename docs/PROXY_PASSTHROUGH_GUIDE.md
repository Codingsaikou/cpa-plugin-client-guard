# 上线前置准备：Nginx 与 NewAPI 透传改造及 Claude Code 影响深度排查指南

> 适用版本：`cpa-plugin-client-guard v2.2.0` + `CLIProxyAPI (CPA) v8`
> 配套文档：[使用指南（USAGE_GUIDE.md）](./USAGE_GUIDE.md) · [生产部署与首次上线指南（DEPLOYMENT_GUIDE.md）](./DEPLOYMENT_GUIDE.md)

本文面向**多层反向代理 + 商业计费网关（NewAPI）+ 多节点 CPA 集群**的生产架构，直接回答上线 `client-guard` 前最关键的两个问题：

1. **我们的拓扑架构里，Nginx 和 NewAPI 有没有必须做的透传改造？**
2. **在 Nginx / NewAPI 透传自定义 Header 与代理 Header，会不会泄漏给 Anthropic / OpenAI，或对 Claude Code / Codex 请求造成风控或指纹影响？**

文中全部结论均已对照 `cpa-plugin-client-guard` 与 `CLIProxyAPI` 真实源码逐行核验，不凭经验猜测。

---

## 一、30 秒核心结论（先看答案）

| 核心问题 | 明确结论 | 一句话原因（源码实证） |
| :--- | :--- | :--- |
| **VPS-A / VPS-B Nginx 需要改造吗？** | **需要（必做）** | ① 必须开启 `underscores_in_headers on;`（否则 Codex 的 `session_id` 会被 Nginx 静默丢弃）；② 必须在边缘按线路统一写入防伪造的 `X-Guard-Real-IP`；③ **必须重置单跳 `X-Forwarded-For` 并剥离 `Via` / `Forwarded` / `CF-Worker`**，否则 Cloudflare 橙云公网 IP + 客户端 IP 会触发插件 `xff_multi_hop(2)`，让所有海外正常用户白挨 `+25` 风险分！ |
| **NewAPI 需要改造/排查吗？** | **强烈需要（最关键瓶颈）** | 存在**两大高危陷阱**：① NewAPI 发往 CPA 的是**渠道共享 API Key**，若不注入 `X-Guard-Caller-Id`（或按用户拆 Key），全站用户会被合并成同一个 Caller，并发限流 / 多 IP / 设备数爆炸会瞬间误封整个渠道；② NewAPI 默认转发可能改写 `User-Agent` 或丢弃 `X-App` / `Originator` / `X-Codex-*` / `X-Guard-Real-IP`，导致 `client-guard` 把正版客户端判为 `generic` 而 `403` 误杀。 |
| **透传 `X-Guard-*` / 代理 IP 头会影响 Claude Code / Codex 上游请求吗？** | **零泄漏、零负面影响** | CPA 向 Anthropic（`claude`）和 OpenAI（`codex`）发出的每一笔 HTTP / WebSocket 请求都是**新建空白请求头再按严格白名单重建**，`X-Guard-Caller-Id`、`X-Guard-Real-IP`、`CF-Connecting-IP`、`X-Real-IP`、`X-Forwarded-For` 等**永远不会流出 CPA**（前提：不要在 CPA 凭证的自定义 `headers:` 属性里手动用 `$` 变量把它们映射出去）。 |
| **透传客户端原生头（`User-Agent`、`X-App`、`Anthropic-Beta` 等）对 Claude Code 有什么影响？** | **纯正向收益（不透传反而有害）** | 透传原生头不仅让 `client-guard` 精准识别放行，还会让 CPA 内置识别器 `DetectClaudeCodeRequest` 确认原生身份（`Confirmed = true`），从而跳过不必要的伪装改写（`policy.Cloak = false`），**保护原生 Prompt Cache 命中率与子 Agent 行为一致性**。 |

---

## 二、生产拓扑与 Header 生命周期全景

结合你的生产架构（海外 Cloudflare 橙云 + 国内 Cloudflare 灰云 `:8443` 经 VPS-A 中转 + VPS-B Nginx + NewAPI + Tailscale 内网 + 3 台 CPA + 1:1 美国家宽 SOCKS5），Header 在整条链路上的生死边界如下：

```mermaid
flowchart LR
    subgraph Overseas["海外入口 (Cloudflare 橙云代理)"]
        OC["海外客户端 (Claude Code / Codex)"] --> CF1["Cloudflare 橙云 · 注入 CF-Connecting-IP"]
    end

    subgraph Mainland["国内入口 (Cloudflare 灰云直连 :8443)"]
        MC["国内客户端 (Claude Code / Codex)"] --> CF2["Cloudflare 灰云 (DNS-only)"]
        CF2 --> VPSA["VPS-A Nginx (:8443) · 写 X-Guard-Real-IP=$remote_addr · 开 underscores_in_headers · 清空 CF/Via"]
    end

    CF1 -->|"公网 :443"| VPSB_PUB["VPS-B Nginx (公网 :443) · 信任 CF CIDR 还原真实 IP · 单跳 XFF · 剥离伪造 Caller ID"]
    VPSA -->|"Tailscale 内网"| VPSB_TS["VPS-B Nginx (Tailscale 监听) · 仅信任 VPS-A IP · 透传 X-Guard-Real-IP · 剥离伪造 Caller ID"]

    VPSB_PUB --> NEWAPI["NewAPI 计费与分发网关 · 必查透传原生头与真实 IP · 必改注入 X-Guard-Caller-Id"]
    VPSB_TS --> NEWAPI

    NEWAPI -->|"Tailscale 内网"| CPA_IN["CPA x3 入站 + client-guard v2.2.0 · 读取指纹头 + Caller ID + 真实 IP"]
    CPA_IN --> CPA_OUT["CPA Executor 出站白名单重建 · 新建空 Header Map · 彻底剥离 X-Guard-* 与代理 IP 头"]
    CPA_OUT -->|"1:1 美国家宽 SOCKS5"| UP["Anthropic / OpenAI 上游 · 仅见纯净原生客户端指纹头"]
```

> [!IMPORTANT]
> **核心边界线在 CPA 内部**：
> - **CPA 之前（Nginx → NewAPI → CPA 入站）**：要让 `client-guard` 看得清「谁发的（Caller）」「从哪来（真实 IP）」「用什么客户端（原生指纹头 + Body）」，必须**完整透传、防止伪造、避免多跳污染**。
> - **CPA 之后（CPA 出站 → 住宅代理 → Anthropic / OpenAI）**：CPA 执行器会做**白名单隔离墙**，所有风控/代理头都在 CPA 内部终结，不会发往上游。

---

## 三、`client-guard` v2.2.0 源码级 Header 与 Body 读取清单

下面列出插件源码（`detector.go`、`policy.go`、`behavior.go`、`config.go`）中读取的**每一个** HTTP Header 与 Request Body 字段，便于逐项对照 Nginx 和 NewAPI 的透传策略。

### 3.1 认证与身份识别头（进门关 & 行为风控）

| 类别 | Header 名称（大小写不敏感） | 优先级 / 默认值 | 源码位置 | 丢失或错误透传的后果 |
| :--- | :--- | :--- | :--- | :--- |
| **API Key 提取** | `Authorization` (`Bearer ...`) → `X-Api-Key` → `X-Goog-Api-Key` | 按左到右顺序取首个非空 | `policy.go:671-688` | 无法匹配 `api_key_rules` / `key_groups`，回退到 `defaults.key_policy` |
| **调用者身份** | `X-Guard-Caller-Id`（`behavior_guard.caller_id_headers` 默认值） | 优先于 API Key；超过 48 字节自动哈希为 `hdr:<sha256前8字节>` | `config.go:298`、`behavior.go:1606-1647` | **致命（NewAPI 场景）**：缺失则回退为渠道共享 Key（`key:<fp>`），全站用户合并为一个 Caller 导致集体限流/误封 |
| **客户端真实 IP** | `X-Guard-Real-IP` → `CF-Connecting-IP` → `X-Real-IP` → `X-Forwarded-For` | 按 `behavior_guard.trusted_ip_headers` 顺序取首个可解析 IP（逗号列表取最左侧首个有效 IP） | `config.go:299`、`behavior.go:1649-1677` | 缺失或被覆盖为内网/Cloudflare IP 后，多 IP 并发检测与机房 CIDR 检测全部失真或误杀 |

> [!NOTE]
> 请核对精确头名：插件默认读取的是 **`X-Guard-Real-IP`** 和 **`X-Guard-Caller-Id`**（不是 `X-Guard-Client-IP`）。如果你希望自定义头名，可在 `behavior_guard.trusted_ip_headers` 和 `behavior_guard.caller_id_headers` 中修改。

### 3.2 客户端指纹头与 Body 字段（v1 一致性检测）

#### A. Claude Code (`claude-code`) — `detector.go:129-223`, `432-535`

| 字段位置 | 精确名称 | 校验规则（`standard` / `strict`） | 丢失或被改写的后果 |
| :--- | :--- | :--- | :--- |
| Header | `User-Agent` | 必须匹配 `^claude-cli/(\d+\.\d+\.\d+) (external, <entrypoint>...)`，且 `<entrypoint>` 必须属于原生白名单：`cli`、`sdk-cli`、`sdk-ts`、`claude-vscode` | **必遭误杀**：判为 `generic`，`enforce` 下返回 `403` |
| Header | `X-App` | 必须精确为 `cli` 或 `cli-bg` | **必遭误杀**：判为 `generic` |
| Header | `Anthropic-Beta` | 常规请求必须包含 `claude-code-20250219`；官方 Haiku 辅助/标题探测请求允许省略它，但必须同时包含 `interleaved-thinking-2025-05-14`、`context-management-2025-06-27`、`prompt-caching-scope-2026-01-05` | **必遭误杀**：常规或 Haiku 辅助请求被判为 `generic` |
| Header | `Anthropic-Version` | Haiku 辅助请求必须等于 `2023-06-01` | Haiku 标题/探测请求误杀 |
| Body | `metadata.user_id` | 非 `count_tokens` 请求**强制要求**：JSON 格式 `{"device_id":"<64位hex>","account_uuid":"<可选UUID>","session_id":"<UUID>"}` 或旧版 `user_<64位hex>_account_<...>_session_<UUID>` | **必遭误杀**，且导致行为风控无法提取 `device_id` |
| Body | `model` | Haiku 辅助请求需包含 `haiku` | 辅助请求降级误判 |
| Body (`strict`) | `system`、`tools`、`messages.0` | 仅 `strict` 模式扫描前 64KB，检测跨客户端冲突词（如 Codex 的 `apply_patch` 工具集或系统提示词） | 正常 Claude Code 不会命中；伪造请求会被降级为 `generic` |

> [!TIP]
> 除了上述插件检测头之外，**CPA 自身执行器**还会使用 Claude Code 原生携带的增强头以维持最佳原生保真度，建议一并原样透传：`X-Claude-Code-Session-Id`、`X-Claude-Code-Agent-Id`、`X-Claude-Code-Parent-Agent-Id`、`X-Claude-Remote-Container-Id`、`X-Claude-Remote-Session-Id`、`X-Claude-Code-Request-Class`、`X-Claude-Code-Agent-Type`、`X-Claude-Code-Prev-Tool-Durations`、`X-Claude-Code-Compaction`、`X-Claude-Code-Context-Compacted`、`X-Client-App`、`X-Client-Request-Id`、`X-Anthropic-Additional-Protection`、`Anthropic-Dangerous-Direct-Browser-Access`、`X-Stainless-*`。

#### B. Codex (`codex`) — `detector.go:225-330`, `537-553`

| 字段位置 | 精确名称 | 校验规则（`standard` / `strict`） | 丢失或被改写的后果 |
| :--- | :--- | :--- | :--- |
| Header | `User-Agent` | 匹配 `(?i)(^codex[-_/ ]\|codex-tui/\|codex_cli_rs/\|codex_vscode/\|codex-cli/\|chatgpt-codex/)` | 若与 `Originator` 同时丢失则判为 `generic`（`403`） |
| Header | `Originator` | 匹配 `(?i)^codex([-_].*)?$`（如 `codex-tui`、`codex_cli_rs`、`codex_vscode`） | 同上，且影响多端识别 |
| Header（9 个辅助特征头） | `X-Codex-Beta-Features`、`X-Codex-Turn-Metadata`、`X-Codex-Turn-State`、`X-Codex-Window-Id`、`X-Openai-Internal-Codex-Responses-Lite`、`Version`、`Session-Id`、**`session_id`**、`Thread-Id` | 与主身份头交叉印证；其中 **`session_id` 含下划线** | Nginx 默认丢弃 `session_id`，不仅削弱 Codex 辅助信号，还会破坏会话粘性与行为风控会话关联 |
| Body | `input`、`previous_response_id`、`instructions`、`tools` | 校验 Responses 协议形态；`strict` 模式扫前 64KB 冲突词（防 Claude Code 伪造） | 仅在走错协议（如改写成 Chat Completions）时失效 |

#### C. Gemini CLI (`gemini-cli`) — `detector.go:332-381`

- Header：`User-Agent`（匹配 `(?i)(geminicli/|gemini-cli/)`）、`X-Goog-Api-Client`。
- Body：`contents` / `input`（`strict` 模式扫描 `systemInstruction` / `system_instruction`）。

### 3.3 行为风控（v2）额外读取的信号与「红线代理头」

以下信号在 `behavior.go:1649-1829` 中提取，**极易在多层反代拓扑中踩坑**：

1. **红线代理追踪头（触发 `proxy_header_leak` 立刻 +25 分！）** — `behavior.go:1748-1755`：
   - 只要入站请求携带以下 5 个头中任意一个（非空）：
     - **`Via`**
     - **`Forwarded`**
     - **`CF-Worker`**
     - **`X-New-Api-Channel`**
     - **`X-One-Api-Channel`**
   - **或者 `X-Forwarded-For` 中包含 `>= 2` 个不同的公网 IP**（`behavior.go:1654-1663, 1753-1755`，即使你配置了 `X-Guard-Real-IP`，插件依然会独立扫描 `X-Forwarded-For` 统计公网 IP 数量！）。
   - 好消息：`isPublicIP()`（`behavior.go:1692-1706`）已内置排除了私网段（`10/8`、`172.16/12`、`192.168/16`）、回环地址以及 **Tailscale / CGNAT 网段 `100.64.0.0/10`**！也就是说，**Tailscale 内网 IP 出现在 `X-Forwarded-For` 里不会计入公网跳数，但 Cloudflare 边缘节点的公网 IP 或 VPS 公网 IP 会被计入！**
2. **会话与设备信号** — `behavior.go:1739-1794`：
   - `User-Agent`（前 64 字符小写，用于 10 分钟 UA 漂移统计 `max_ua_variants_10m`，默认 `3`）。
   - 会话 ID 头（按序取首个非空）：`X-Claude-Code-Session-Id`、`X-OpenCode-Session-Id`、`Session_id`、`X-Session-Id`。
   - 设备 ID 头：`X-Claude-Code-Device-Id`（若 Body 含 `metadata.user_id`，优先提取其中的 `device_id`）。
3. **反蒸馏 Body 信号** — `behavior.go:1797-1826`：
   - 读取 `messages.#` / `input.#` / `contents.#` 计算单轮占比，读取 `tools.#` / `functions.#` 与前 128KB 的工具结果关键词计算工具使用率，再结合 CPA 异步 `UsageRecord`（`CacheReadTokens` / `CachedTokens`）计算 Prompt Cache 命中率。

---

## 四、核心疑问源码级证明：透传 Header 会不会影响 Claude Code / Codex 上游请求？

> **结论先行**：在 CPA v8 默认架构下，Nginx 与 NewAPI 向 CPA 透传 `X-Guard-Caller-Id`、`X-Guard-Real-IP`、`CF-Connecting-IP`、`X-Real-IP`、`X-Forwarded-For` 等风控与代理头，**100% 不会泄漏给 Anthropic 或 OpenAI，也不会破坏 Claude Code / Codex 的 TLS 或 HTTP 头部指纹**。

下面给出 `CLIProxyAPI` 源码的逐路径证明（全部可按文件与行号直接复核）：

### 4.1 Claude 执行器（`api.anthropic.com`）出站构建铁证

1. **每一次上游请求都从空白 Header Map 起步**：
   - 非流式 Messages：`internal/runtime/executor/claude_executor_execute.go:278` — `http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(bodyForUpstream))`
   - 流式 Messages：`internal/runtime/executor/claude_executor_stream.go:272` — `http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(bodyForUpstream))`
   - CountTokens：`internal/runtime/executor/claude_executor_tokens.go:275` — `http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))`
   - 三条路径随后统一调用 `applyClaudeHeadersWithNativeProfile(...)`（`internal/runtime/executor/claude_executor_request.go:1190-1672`）。

2. **双分支全白名单过滤，未知入站头一律丢弃**：
   - **分支 A：OAuth 订阅号 / 启用 CLI 指纹 / 已确认原生 Claude Code**（`preserveCallerFingerprint == false`，涵盖全部真实 Claude OAuth 凭证，见 `claude_fingerprint_policy.go:97-120` 与 `claude_executor_request.go:1230-1231`）：
     - 仅逐项写入固定白名单头（`claude_executor_request.go:1234-1246, 1448, 1517-1651`）：`Authorization`（或 API Key 模式的 `x-api-key`）、`Content-Type`、`Anthropic-Beta`、`Anthropic-Version`、`Anthropic-Dangerous-Direct-Browser-Access`、`X-App`、`X-Stainless-*`、`X-Claude-Code-Session-Id`、6 个原生环境/子 Agent 头（`lines 1566-1577`）、5 个仅对已确认原生客户端放行的网关提示头（`lines 1580-1592`）、`x-client-request-id`、`Connection`、`Accept`、`Accept-Encoding`、`User-Agent`。
     - **完全不存在任何遍历 `incomingHeaders` 全量拷贝的代码**！
   - **分支 B：普通第三方 API Key 透传分支**（`preserveCallerFingerprint == true`，`claude_executor_request.go:1452-1515`）：
     - 调用 `copyClaudeCallerFingerprintHeaders()`（`claude_executor_request.go:1133-1172`）。
     - 即使在该分支下，第 `1139-1148` 行依然执行严格白名单：仅允许 `accept`、`accept-encoding`、`user-agent`、`x-app`、`x-client-request-id`、`anthropic-*`、`x-stainless-*`、`x-claude-code-*`、`x-claude-remote-*`、`x-client-app`、`x-anthropic-additional-protection`；**其它所有头（含 `X-Guard-*`、`X-Forwarded-For`、`X-Real-IP`、`CF-Connecting-IP`、`CF-Ray`、`Via`、`Forwarded`）全部命中 `continue` 丢弃**。

3. **自定义头逃生口（唯一可控例外）**：
   - `claude_executor_request.go:1490, 1656` 调用 `util.ApplyCustomHeadersFromAttrs(r, attrs, incomingHeaders)`（实现见 `internal/util/header_helpers.go:72-82, 147-204`）。
   - 该函数**只处理**管理员在 CPA 凭证配置中显式声明了 `header:<Name>` 的条目；只要你不手动配置诸如 `header:X-Guard-Real-IP: $X-Guard-Real-IP` 之类的映射，它什么都不会注入。

4. **发送前还原真实 Claude Code HTTP/1.1 线序与大小写**：
   - `doClaudeUpstreamRequest()`（`claude_executor_request.go:1678-1727`）在 `client.Do(req)` 前最后一步执行 `applyClaudeWireHeaderCasing(req)`，将直连 `api.anthropic.com` 的头部键名精确还原为 `anthropic-beta`、`anthropic-version`、`x-app`、`x-client-request-id`、`X-Stainless-OS`、`anthropic-dangerous-direct-browser-access`，保持与官方 Claude Code 客户端一致。

5. **反面印证：为什么「不透传原生头」反而会伤害 Claude Code？**
   - `claude_executor_execute.go:68-70` 和 `claude_executor_stream.go:73-75` 在每次请求入口都会调用 `DetectClaudeCodeRequest()`（`internal/runtime/executor/helps/claude_client_detection.go:168-198`），要求同时满足：`X-App`（`cli`/`cli-bg`）+ 合法原生 `User-Agent` + `Anthropic-Beta` 含 `claude-code-20250219`（或精确 Haiku 辅助组合）+ 有效 `metadata.user_id`。
   - 只有通过确认（`Confirmed = true`），`resolveClaudeWirePolicy()`（`claude_executor_cloaking.go:2625-2630`）才会关闭伪装（`policy.Cloak = false`），完整保留客户端自带的 `cache_control` 断点、采样参数与子 Agent 标头；如果 NewAPI 把这些原生头抹掉了，CPA 会被迫降级成「伪装模式」，**反而导致 Prompt Cache 失效和请求形态偏移**！

### 4.2 Codex 执行器（HTTP & WebSocket）与 Gemini 执行器出站铁证

- **Codex HTTP（`/responses`、`/responses/compact`、`/images/*`）**：
  - `internal/runtime/executor/codex_executor_request.go:219`（`cacheHelperDoc`）新建空白 `*http.Request`，随后由 `applyCodexHeadersWithSIWC()`（`codex_executor_request.go:516-586`）仅按白名单提取 `X-Codex-Beta-Features`、`Version`、`X-Codex-Turn-Metadata`、`X-Codex-Turn-State`、`X-Client-Request-Id`、`X-Codex-Window-Id`、`Thread-Id`、`Session-Id`、`X-Openai-Internal-Codex-Responses-Lite`、`User-Agent`、`Originator`。
  - 未关闭 Codex 伪装时，`applyCodexCloakingHeaders()`（`codex_executor_request.go:660-666`）还会将 `User-Agent` 与 `Originator` 标准化为官方 CLI 值。
- **Codex WebSocket**：
  - `internal/runtime/executor/codex_websockets_request.go:52` 新建空白 `http.Header{}`，经 `applyCodexWebsocketHeaders()`（`lines 93-201`）严格白名单填充。即便显式开启 `disable-codex-cloaking`，第 `166-176` 行也仅用 `switch` 放行 6 个指定 Codex 协议头（`session-id`、`session_id`、`conversation_id`、`thread-id`、`x-codex-routing-hint`、`x-codex-window-id`）。
- **Gemini**：
  - `internal/runtime/executor/gemini_executor.go:204, 370, 757, 849, 1047` 与 `applyGeminiHeaders`（`lines 1279-1285`）同样从零创建请求，仅写入协议必需头及管理员显式配置的 `header:*` 属性。
- **额外澄清 CPA 的 `passthrough-headers` 配置**：
  - `internal/config/sdk_config.go:102-104` 明确注明：`passthrough-headers` 控制的是**上游响应头（Response Headers）是否回传给客户端**，与入站请求头是否发给 Anthropic / OpenAI 无关，无需为此担心或改动。

### 4.3 总结：3 条必须遵守的安全红线

1. **自定义风控头一律使用 `X-Guard-*` 前缀**（如 `X-Guard-Caller-Id`、`X-Guard-Real-IP`），绝不要把风控信息塞进 `Anthropic-*`、`X-Claude-Code-*` 或 `X-Codex-*` 头中（后者属于上游协议白名单范围）。
2. **不要在 CPA 凭证的自定义 `headers:` 属性中引用 `$X-Guard-*` 或 `$X-Forwarded-For`**。
3. **原生协议头（特别是 `Anthropic-Beta`、`User-Agent`、`X-App`、`Originator`）必须「原样透传」，绝不拼接杂项字符**。

---

## 五、Nginx 透传改造方案（VPS-A + VPS-B 完整落地配置）

针对你的双入口拓扑（海外 CF 橙云 + 国内 CF 灰云 `:8443` 经 VPS-A Tailscale 转发到 VPS-B），Nginx 改造要同时达成 **5 个目标**：

1. **开启 `underscores_in_headers on;`**（让 Codex 的 `session_id` 顺利穿过 VPS-A 与 VPS-B）。
2. **保留全部客户端原生指纹头**（`proxy_pass_request_headers on;`）。
3. **防 IP 伪造**：只在最外层可信边界写入 `X-Guard-Real-IP`，丢弃外部客户端自己伪造的 `X-Guard-Real-IP` 和 `X-Guard-Caller-Id`。
4. **根治 `xff_multi_hop` 误报**：强制将 `X-Forwarded-For` 重写为**单一真实客户端 IP**，并清空 `Via`、`Forwarded`、`CF-Worker`。
5. **同时兼容 SSE 长流式输出与 Codex WebSocket 升级**。

> [!WARNING]
> **为什么不能照抄网上常见的 `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`？**
> 海外用户经过 Cloudflare 橙云到达 VPS-B Nginx 时，请求里已经带有 `X-Forwarded-For: <客户端公网IP>`；如果 VPS-B Nginx 再用 `$proxy_add_x_forwarded_for`，就会把 Cloudflare 边缘节点公网 IP 拼在后面变成 `<客户端公网IP>, <CF边缘公网IP>`。到达 CPA 后，`behavior.go:1654-1663, 1753` 统计到 `2` 个公网 IP，立刻触发 `proxy_header_leak` (`xff_multi_hop(2)`) 并 `+25` 风险分！
> **正确做法**：先通过 `set_real_ip_from` 还原真实客户端 IP 到 `$remote_addr`，再直接覆盖写入 `proxy_set_header X-Forwarded-For $remote_addr;`！

### 5.1 VPS-A Nginx 配置（国内灰云直连 `:8443` → Tailscale → VPS-B）

国内客户端直接 TLS 连接到 VPS-A `:8443`（Cloudflare 灰云仅做 DNS 解析，不经过 CF 代理），因此 `$remote_addr` 就是国内用户的真实公网 IP。

```nginx
# /etc/nginx/conf.d/cn-edge-8443.conf (VPS-A)

# WebSocket Connection 头自适应（支持 Codex /v1/responses WebSocket 与普通 HTTP/SSE）
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      '';
}

server {
    listen 8443 ssl http2;
    server_name cn-edge.example.com;

    ssl_certificate     /etc/nginx/ssl/cn-edge.example.com.crt;
    ssl_certificate_key /etc/nginx/ssl/cn-edge.example.com.key;

    # 【必配】允许含下划线的请求头（如 Codex 的 session_id）透传
    underscores_in_headers on;

    # 允许大上下文请求体（Claude Code / Codex 多轮会话常达数 MB）
    client_max_body_size 50m;

    location / {
        # 指向 VPS-B 的 Tailscale 内网专用入口
        proxy_pass http://<VPS_B_TAILSCALE_IP>:18443;
        proxy_http_version 1.1;

        # 【必配】透传客户端全部原生请求头（User-Agent, X-App, Anthropic-Beta, Originator, X-Codex-* 等）
        proxy_pass_request_headers on;

        # 保持 Host（按 NewAPI 实际绑定域名或 $host 填写）
        proxy_set_header Host $host;

        # 【必配·防伪造】国内直连以 TCP $remote_addr 为准，强制覆盖客户端可能伪造的 IP 头
        proxy_set_header X-Guard-Real-IP   $remote_addr;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $remote_addr;
        proxy_set_header X-Forwarded-Proto https;

        # 【必配·防伪造】国内灰云线路不经过 Cloudflare，清空客户端伪造的 CF 头与代理红线头
        proxy_set_header CF-Connecting-IP  "";
        proxy_set_header CF-Worker         "";
        proxy_set_header Via               "";
        proxy_set_header Forwarded         "";

        # 【必配·防伪造】禁止外部客户端冒充内部调用者身份
        proxy_set_header X-Guard-Caller-Id "";

        # WebSocket & SSE 流式保活优化
        proxy_set_header Upgrade    $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_buffering             off;
        proxy_request_buffering     off;
        proxy_cache                 off;
        proxy_read_timeout          600s;
        proxy_send_timeout          600s;
    }
}
```

### 5.2 VPS-B Nginx 配置（双监听隔离：公网 CF 橙云 `:443` + Tailscale 内网 `:18443` → NewAPI）

**强烈推荐在 VPS-B 上将「海外公网 `:443`」与「来自 VPS-A 的 Tailscale 内网 `:18443`」分成两个独立 `server` 块**，这样两条线的 IP 信任边界完全物理隔离，绝不会出现公网用户伪造 `X-Guard-Real-IP` 绕过检测的漏洞！

```nginx
# /etc/nginx/conf.d/newapi-gateway.conf (VPS-B)

map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      '';
}

# ==============================================================================
# 入口 1：海外线路（Cloudflare 橙云代理 -> VPS-B 公网 :443）
# ==============================================================================
server {
    listen 443 ssl http2;
    server_name api.example.com;

    ssl_certificate     /etc/nginx/ssl/api.example.com.crt;
    ssl_certificate_key /etc/nginx/ssl/api.example.com.key;

    # 【必配】允许 session_id 等下划线请求头
    underscores_in_headers on;
    client_max_body_size 50m;

    # 【必配】仅信任 Cloudflare 官方回源 IP 段，自动把 CF-Connecting-IP 还原为 $remote_addr
    # 生产环境建议通过定时脚本从 https://www.cloudflare.com/ips-v4 与 ips-v6 生成 include 文件
    include /etc/nginx/snippets/cloudflare-real-ip.conf;
    real_ip_header CF-Connecting-IP;
    # （强烈建议配合防火墙/安全组仅放行 Cloudflare 回源 IP 访问 VPS-B 443，或启用 CF Authenticated Origin Pulls）

    location / {
        proxy_pass http://127.0.0.1:<NEWAPI_PORT>;
        proxy_http_version 1.1;
        proxy_pass_request_headers on;

        proxy_set_header Host              $host;
        # $remote_addr 已被 real_ip 模块还原为海外真实客户端 IP
        # 强制覆盖为单一 IP，彻底杜绝 xff_multi_hop(2) 误报！
        proxy_set_header X-Guard-Real-IP   $remote_addr;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;

        # 剥离红线代理头与外部伪造头（已统一由 X-Guard-Real-IP 承载真实 IP，纵深防御非 CF 直连伪造 CF-Connecting-IP）
        proxy_set_header CF-Connecting-IP  "";
        proxy_set_header Via               "";
        proxy_set_header Forwarded         "";
        proxy_set_header CF-Worker         "";
        proxy_set_header X-Guard-Caller-Id "";

        proxy_set_header Upgrade    $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_buffering             off;
        proxy_request_buffering     off;
        proxy_cache                 off;
        proxy_read_timeout          600s;
        proxy_send_timeout          600s;
    }
}

# ==============================================================================
# 入口 2：国内线路（VPS-A Nginx -> Tailscale 内网 -> VPS-B :18443）
# ==============================================================================
server {
    # 仅绑定在 VPS-B 的 Tailscale 网卡地址，严禁暴露到公网！
    listen <VPS_B_TAILSCALE_IP>:18443;
    server_name cn-edge.example.com api.example.com;

    # 网络层二次锁死：只允许 VPS-A 的 Tailscale IP 访问
    allow <VPS_A_TAILSCALE_IP>;
    deny all;

    underscores_in_headers on;
    client_max_body_size 50m;

    # 仅信任 VPS-A 发来的 X-Guard-Real-IP，将其还原为 $remote_addr
    set_real_ip_from <VPS_A_TAILSCALE_IP>;
    real_ip_header   X-Guard-Real-IP;

    location / {
        proxy_pass http://127.0.0.1:<NEWAPI_PORT>;
        proxy_http_version 1.1;
        proxy_pass_request_headers on;

        proxy_set_header Host              $host;
        proxy_set_header X-Guard-Real-IP   $remote_addr;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $remote_addr;
        proxy_set_header X-Forwarded-Proto https;

        proxy_set_header CF-Connecting-IP  "";
        proxy_set_header Via               "";
        proxy_set_header Forwarded         "";
        proxy_set_header CF-Worker         "";
        proxy_set_header X-Guard-Caller-Id "";

        proxy_set_header Upgrade    $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_buffering             off;
        proxy_request_buffering     off;
        proxy_cache                 off;
        proxy_read_timeout          600s;
        proxy_send_timeout          600s;
    }
}
```

> [!TIP]
> `/etc/nginx/snippets/cloudflare-real-ip.conf` 的内容形如多行 `set_real_ip_from <CF_CIDR>;`（IPv4 与 IPv6 均需包含）。若你的 VPS-B Nginx 尚未编译 `ngx_http_realip_module`（运行 `nginx -V 2>&1 | grep realip` 可确认），官方标准版 Nginx 均默认内置该模块。

---

## 六、NewAPI → CPA 关键瓶颈与改造方案（最核心避坑章节）

相比 Nginx，**NewAPI 才是决定 `client-guard` 能否正常落地的最关键一环**。原因在于 NewAPI 不是透明的 TCP/HTTP 反向代理，而是**应用层协议重打包网关**：它会先验签计费，再使用自己的 Go `http.Client` 构造一条全新的上游请求发往 CPA。

### 6.1 必须直面的 3 个现实风险

#### 风险 1：渠道单 Key 汇聚 → 行为风控雪崩误封（高危！）
- **现象**：100 个终端用户在 NewAPI 各有自己的 `sk-newapi-user-xxx`，但 NewAPI 路由到 CPA 渠道时，发给 CPA 的全部是同一个渠道密钥 `sk-cpa-channel-claude`。
- **源码触发机制**：`behavior.go:1606-1647` 在未收到 `X-Guard-Caller-Id` 时，会以 `key:<channel_key_fp>` 作为唯一 `caller_id`。这会导致：
  - 并发/频率限制（默认 `caller_max_concurrency: 8`、`caller_max_rpm: 60`、`caller_max_burst_10s: 20`）被全站共享，正常高峰期直接触发大量 `429`；
  - 多 IP 并发共享（默认 `abuse_concurrent_subnets: 3` → `+60` 分）和 24h 设备数爆炸（默认 `max_device_ids_24h: 3` → `+55` 分 + 1h 突发 `+25` 分）瞬间叠加到 `100` 分（超过 `block_score: 85`）；
  - 一旦 `behavior_guard.mode` 切为 `enforce`，**整个 NewAPI 渠道密钥会被自动封禁 `auto_ban_minutes: 30` 分钟**，全站停摆！

#### 风险 2：客户端原生指纹头被 NewAPI 重写或丢弃 → v1 一致性误杀 + CPA 伪装降级
- **现象**：NewAPI 的 Claude / OpenAI 渠道适配器（`relay/channel/*/adaptor.go` 的 `SetupRequestHeader`）默认只设置协议必需头（`Authorization` / `x-api-key`、`anthropic-version`、`anthropic-beta` 等），**通常不会自动透传 `User-Agent`、`X-App`、`Originator`、`X-Codex-*`、`Session-Id` / `session_id`、`X-Claude-Code-*`、`X-Guard-Real-IP`**，且 Go HTTP Client 未显式设置 `User-Agent` 时会自动发送 `Go-http-client/1.1`！
- **后果**：
  - `client-guard` 在 `standard` / `strict` 模式下要求 Claude Code 同时具备 `User-Agent: claude-cli/...` + `X-App: cli` + `Anthropic-Beta` + Body `metadata.user_id`；只要 `User-Agent` 或 `X-App` 被丢弃，**100% 合法 Claude Code 请求会被降级为 `generic` 并触发 `403` 拦截**！
  - Codex 同理：若 `User-Agent` 和 `Originator` 均未透传，同样判为 `generic` 拦截。
  - 若你在 NewAPI 里把 Claude Code 请求走「OpenAI 兼容格式转 Claude」或未开启原始 Body 透传，导致 Body 里的 `metadata.user_id` 被裁剪，同样会触发误杀。

#### 风险 3：NewAPI 额外头污染 → 误触发 `proxy_header_leak`
- 若 NewAPI（或其魔改分支）向下游附带 `X-New-Api-Channel`、`X-One-Api-Channel`、`Via`、`Forwarded`，会直接命中 `behavior.go:1748-1752`，给每个请求叠加 `+25` 风险分。

### 6.2 三档落地改造方案对比（按推荐度排序）

| 方案 | 改造范围 | v1 一致性防护 | v2 单用户行为风控 | 适用阶段与建议 |
| :--- | :--- | :--- | :--- | :--- |
| **方案 A（强烈推荐·完整能力）** | NewAPI 渠道原生协议 + 轻量源码补丁（透传指纹头/真实 IP + 注入 `X-Guard-Caller-Id`） | 完整可用（`strict` 零误杀） | 完整可用（精确到每个终端用户/令牌） | **生产长期推荐方案**，完全释放 `client-guard v2.2.0` 全部防护能力 |
| **方案 B（零改 NewAPI 代码·快速上线）** | 不改 NewAPI 源码；按客户端类型分渠道 Key + 仅依靠 NewAPI 现有透传能力 + 渠道 Key 进风控白名单 | 取决于 NewAPI 当前版本是否透传 `User-Agent`/`X-App`/`Originator`（**须先实测！**） | 仅保 OAuth 并发安全阀，**无法做单用户级多 IP/设备/反蒸馏** | 仅作临时过渡或验证期方案；若实测原生头被丢弃则必须升级方案 A 或 C |
| **方案 C（免改 NewAPI 主干·独立专线分流）** | 在 VPS-B Nginx 按路径/域名或专属中转层隔离（或为大户/团队在 NewAPI 拆独立渠道 Key） | 完整可用 | 单 Key = 单客户时完整可用；共享渠道时需配合方案 A | 适合不方便维护 NewAPI 自编译镜像、但有独立客户池的团队 |

### 6.3 方案 A 实操：NewAPI 配置与轻量透传改造要点

#### 步骤 1：NewAPI 渠道配置必查项（控制台即可完成）
1. **协议严格对齐，严禁跨协议互转**：
   - Claude Code 流量走 **Anthropic / Claude 原生通道**（`/v1/messages`、`/v1/messages/count_tokens`），直接指向 CPA 的 `http://<CPA_TAILSCALE_IP>:<CPA_PORT>`。
   - Codex 流量走 **OpenAI Responses 原生通道**（`/v1/responses`），直接指向 CPA。
2. **开启原始 Body 透传**：
   - 在对应 CPA 渠道的高级设置中开启原始请求体透传（如 `pass_through_body_enabled` / 透传模式），确保 Claude 的 `metadata.user_id`、`system`、`tools` 与 Codex 的 `input`、`instructions` 保持原貌不被裁剪。
3. **不要用静态 `header_override` 伪造 `User-Agent` / `X-App`**：
   - 切勿在 NewAPI 渠道的 `header_override` 里写死 `{"User-Agent": "claude-cli/...", "X-App": "cli"}`——那会把所有第三方脚本都伪装成正版 Claude Code，直接废掉 `client-guard` 的客户端一致性校验！正确的做法是**动态透传下游客户端真实发来的头**。

#### 步骤 2：NewAPI 轻量透传补丁设计（仅对 CPA 渠道生效）
在 NewAPI 源码中（通常位于 `relay/channel/claude/adaptor.go`、`relay/channel/openai/adaptor.go` 的 `SetupRequestHeader` 或通用 `SetupCommonRequestHeader`），增加一个**仅针对 CPA 渠道启用**的透传函数（例如通过渠道自定义 Setting 开关或特定标记判断，避免把 `X-Guard-*` 发给直连第三方官方上游的普通渠道）：

1. **注入稳定且不可伪造的终端调用者身份**：
   - `req.Header.Set("X-Guard-Caller-Id", fmt.Sprintf("u%d_t%d", meta.UserId, meta.TokenId))`
   - 优点：短小（< 48 字节，插件直接保留可读标识 `hdr:u1024_t88`），精确到「用户 + 令牌」粒度，一个用户泄露某张令牌时可在插件管理台一键封禁该令牌而不波及他人！
2. **透传真实客户端 IP（来自 VPS-B Nginx 已清洗的单跳头）**：
   - 读取入站 `c.Request.Header.Get("X-Guard-Real-IP")`（若空则回退 `c.ClientIP()`），写入 `req.Header.Set("X-Guard-Real-IP", realIP)`。
   - **不要**把多跳的 `X-Forwarded-For` 原样拼接后再发给 CPA；要么只写单跳 `realIP`，要么不发送 `X-Forwarded-For`（`X-Guard-Real-IP` 在插件里优先级最高）。
3. **白名单动态透传客户端原生指纹头（不伪造、不覆盖空值）**：
   - **Claude 通道建议透传**：`User-Agent`、`X-App`、`Anthropic-Beta`、`Anthropic-Version`、`Anthropic-Dangerous-Direct-Browser-Access`、`X-Client-Request-Id`、`X-Client-App`、`X-Anthropic-Additional-Protection`，以及 `X-Claude-Code-*`、`X-Claude-Remote-*`、`X-Stainless-*` 前缀头。
   - **Codex 通道建议透传**：`User-Agent`、`Originator`、`Version`、`OpenAI-Beta`、`Session-Id`、`session_id`、`Thread-Id`、`X-Client-Request-Id`、`X-Codex-Beta-Features`、`X-Codex-Turn-Metadata`、`X-Codex-Turn-State`、`X-Codex-Window-Id`、`X-Openai-Internal-Codex-Responses-Lite`。
   - **Gemini 通道建议透传**：`User-Agent`、`X-Goog-Api-Client`。
4. **确保不发送红线代理头**：
   - 显式删除或避免向 CPA 注入 `Via`、`Forwarded`、`CF-Worker`、`X-New-Api-Channel`、`X-One-Api-Channel`。

> [!CAUTION]
> **切记隔离作用域**：上述透传逻辑（尤其是 `X-Guard-Caller-Id` 和 `X-Guard-Real-IP`）应**仅对指向 CPA 的渠道启用**。虽然发给 CPA 时 CPA 绝对会剥离它们，但如果你在 NewAPI 里同时挂了直连 Anthropic/OpenAI 官方或第三方中转的普通渠道，不要把内部 `X-Guard-*` 头直接发往外部不可信上游。

### 6.4 方案 B 临时过渡配置（如果短期内无法改动 NewAPI）

如果你需要先上线 `client-guard` 观察，且短期内还没来得及给 NewAPI 打透传补丁：

1. **先用 `global_mode: audit` + `behavior_guard.mode: audit` 跑 1~3 天**，通过管理台「安全大盘 / 风险用户 / 拦截日志」（对应 `/status`、`/risk/callers`、`/events` 三个接口）实测 NewAPI 当前版本到底透传了哪些头（详见第七节验收命令）。
2. **如果 `User-Agent` / `X-App` / `Originator` 确实已被 NewAPI 正常透传**，只是还没注入 `X-Guard-Caller-Id`：
   - **推荐过渡写法**：保持 `behavior_guard.mode: enforce`，但将 NewAPI 共享渠道 Key 加入 `behavior_guard.whitelist_callers`。根据 `behavior.go:279-285` 与 `behavior.go:543-565`，白名单会跳过 `BeforeAuth` 阶段的 Caller 级并发/多 IP/设备/反蒸馏评分与封禁，**但仍保留 `AfterAuth` 阶段的单个 OAuth 凭证并发上限（`oauth_auth_max_concurrency`，默认 `4`）**，避免单个 OAuth 账号被打爆；
   - 若连 OAuth 凭证并发上限也暂不启用，可将 `behavior_guard.mode` 保持为 `audit` 或 `off`；
   - 同时可放心开启 **v1 客户端一致性拦截**（`global_mode: enforce` + `upstream_rules.claude / codex` 设为 `action: reject`），先保住 OAuth 账号不被第三方非官方客户端混用。
3. **如果实测发现 NewAPI 改写了 `User-Agent` 或丢掉了 `X-App` / `Originator`**：
   - **严禁将 `global_mode` 切到 `enforce`**（会直接 100% 误杀正常用户），请先完成方案 A 的原生头透传改造后再切 `enforce`！

---

## 七、上线前实测验收 Checklist（逐条跑通再切 `enforce`）

> 以下所有命令均使用占位符，请替换为你的内网 CPA 地址与管理密钥，**切勿将 CPA 管理接口暴露到公网**。

### 验收 1：确认 CPA 与插件处于安全观察模式

上线透传验证前，先确保 CPA 配置为仅观察不拦截（具体配置模板见 [DEPLOYMENT_GUIDE.md](./DEPLOYMENT_GUIDE.md)）：

```yaml
plugins:
  configs:
    client-guard:
      enabled: true                  # CPA 宿主侧默认 false，必须显式设为 true 才启用
      global_mode: "audit"           # 观察期只记录不拦截
      detection_level: "strict"      # 用最高精度采集真实客户端指纹
      behavior_guard:
        enabled: true
        mode: "audit"                # 行为风控仅打分不封禁
        caller_id_headers:
          - "X-Guard-Caller-Id"
        trusted_ip_headers:
          - "X-Guard-Real-IP"
          - "CF-Connecting-IP"
          - "X-Real-IP"
          - "X-Forwarded-For"
```

### 验收 2：双线路真机实测 + 三接口联合验收（`/status` + `/risk/callers` + `/events`）

> [!NOTE]
> **源码机制提示**（`policy.go:246, 269-270, 454-456`、`state.go:545-602`）：`recordDecision(evt, storeEvent)` 仅在触发规则违例或行为风控（`storeEvent == true`）时才会写入 `/events` 拦截日志；**完全合规放行（`allow`）的请求不会写入 `/events`**，而是实时更新 `/status` 汇总计数与 `/risk/callers` 风险画像。因此验收必须三接口联动核对：

分别从**海外节点（CF 橙云）**与**国内节点（CF 灰云 `:8443` → VPS-A → VPS-B）**，用真实 Claude Code 和 Codex CLI 各发 1 次对话请求，然后依次执行以下 3 条命令：

**① 查询 `/status`：确认识别分类与放行计数递增**

```bash
curl -sS "http://<CPA_TAILSCALE_IP>:<CPA_PORT>/v0/management/plugins/client-guard/status" \
  -H "Authorization: Bearer <CPA_MANAGEMENT_KEY>" | jq '{
    global_mode,
    detection_level,
    behavior_guard_mode,
    counters,
    by_client,
    by_provider
  }'
```

**② 查询 `/risk/callers`：确认真实 IP、Caller 拆分、设备数与零误报风险分**

```bash
curl -sS "http://<CPA_TAILSCALE_IP>:<CPA_PORT>/v0/management/plugins/client-guard/risk/callers?limit=20" \
  -H "Authorization: Bearer <CPA_MANAGEMENT_KEY>" | jq '.callers[] | {
    caller_id,
    caller_display,
    last_client_type,
    last_ip,
    active_subnets_10m,
    device_ids_24h,
    risk_score,
    risk_level,
    risk_tags,
    breakdown
  }'
```

**③ 查询 `/events`：确认无新增违例记录（若发生误判则用此接口定位缺失信号）**

```bash
curl -sS "http://<CPA_TAILSCALE_IP>:<CPA_PORT>/v0/management/plugins/client-guard/events?limit=10" \
  -H "Authorization: Bearer <CPA_MANAGEMENT_KEY>" | jq '.events[] | {
    phase,
    detected_client,
    confidence,
    matched_signals,
    conflict_signals,
    caller_id,
    client_ip,
    device_id,
    risk_score,
    risk_tags,
    effective_action,
    reason
  }'
```

**逐项核对 6 条黄金通过标准**：

| 验收接口与字段 | 合格表现 | 异常表现与对应根因 |
| :--- | :--- | :--- |
| `/status`：`counters.allowed` & `by_client` | 每次实测后 `counters.allowed` 递增，且 `by_client["claude-code"]` / `by_client["codex"]` 同步递增；`counters.audited` 与 `by_client["generic"]` **不新增** | `by_client["generic"]` 递增且 `counters.audited` 递增 → NewAPI 改写了 `User-Agent` 或丢弃了 `X-App` / `Anthropic-Beta` / `Originator` / `metadata.user_id` |
| `/risk/callers`：`last_client_type` & `device_ids_24h` | Claude Code 显示 `claude-code` 且 `device_ids_24h >= 1`；Codex 显示 `codex` | `last_client_type` 为 `generic` 或 Claude 请求 `device_ids_24h == 0` → 检查 NewAPI 是否丢失指纹头或裁剪了 Body `metadata.user_id` |
| `/risk/callers`：`last_ip` | 等于测试终端的**真实公网 IP**（海外线与国内线均正确） | 显示 `127.0.0.1`、Cloudflare IP 或 VPS Tailscale IP → 检查 Nginx `set_real_ip_from` 与 NewAPI 是否透传 `X-Guard-Real-IP` |
| `/risk/callers`：`caller_id` | 不同测试用户显示不同 `hdr:u<id>_t<id>` | 多个用户合并为同一个 `key:<fp>` → NewAPI 未注入 `X-Guard-Caller-Id`，**切忌开启 `behavior_guard.mode: enforce`** |
| `/risk/callers`：`risk_score` & `risk_tags` | 正常单人测试 `risk_score == 0`，`risk_tags` 不含 `proxy_header_leak` | 出现 `proxy_header_leak`（+25 分）→ 查看 `breakdown` 明细，多半是 `xff_multi_hop(2)`（VPS-B Nginx 误用了 `$proxy_add_x_forwarded_for`）或残留了 `Via`/`Forwarded`/`X-New-Api-Channel` |
| `/events`：违例/异常排障日志 | 透传完全正常时**预期无新增违例记录**（放行态查看完整 `matched_signals` 请用下方「验收 3」的 `simulate`） | 若出现新增 `audit` 记录，直接核对其中 `matched_signals`（如 Codex 缺少 `header:session_id` 说明 Nginx 漏配 `underscores_in_headers on;`）与 `conflict_signals`（排查是否跨协议改写） |

### 验收 3：用内置 `simulate` 接口做干跑回归（不发上游、零状态污染）

验证带完整风控头 + Claude Code 原生头的请求在当前规则下的评估结果：

```bash
curl -sS -X POST "http://<CPA_TAILSCALE_IP>:<CPA_PORT>/v0/management/plugins/client-guard/simulate" \
  -H "Authorization: Bearer <CPA_MANAGEMENT_KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "api_key": "sk-cpa-channel-placeholder",
    "source_format": "claude",
    "request_path": "/v1/messages",
    "requested_model": "claude-sonnet-4-5",
    "target_provider": "claude",
    "target_auth_type": "oauth",
    "headers": {
      "User-Agent": "claude-cli/2.1.321 (external, cli)",
      "X-App": "cli",
      "Anthropic-Beta": "claude-code-20250219,interleaved-thinking-2025-05-14",
      "Anthropic-Version": "2023-06-01",
      "X-Guard-Caller-Id": "u1001_t42",
      "X-Guard-Real-IP": "203.0.113.10",
      "X-Forwarded-For": "203.0.113.10"
    },
    "body": "{\"model\":\"claude-sonnet-4-5\",\"metadata\":{\"user_id\":\"{\\\"device_id\\\":\\\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\\\",\\\"session_id\\\":\\\"11111111-2222-4333-8444-555555555555\\\"}\"},\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}"
  }' | jq '{final_action, terminated, client_profile, behavior: {caller_id: .behavior.caller_id, client_ip: .behavior.client_ip, proxy_headers: .behavior.proxy_headers, risk_score: .behavior.risk_score, risk_tags: .behavior.risk_tags}}'
```

预期返回：`client_profile.client_type == "claude-code"`、`client_profile.confidence == "high"`、`behavior.caller_id == "hdr:u1001_t42"`、`behavior.client_ip == "203.0.113.10"`、`behavior.proxy_headers == null`、`behavior.risk_score == 0`。

### 验收 4：实证 CPA 出站头零泄漏（给团队吃定心丸）

若需在线上灰度节点亲眼确认发往 `api.anthropic.com` / `chatgpt.com` 的真实出站头不含任何 `X-Guard-*` 或代理头：

1. 在单台测试/灰度 CPA 节点的 `config.yaml` 中临时开启 `observability.logs.request-log: true`（兼容旧版顶层 `request-log: true`），发送一笔 Claude Code 和一笔 Codex 测试请求；
2. 打开 CPA 生成的请求日志文件，定位其中的 `=== API REQUEST 1 ===` 段落（由 `helps/logging_helpers.go:272` 格式化，记录 `claude_executor_stream.go:297-307` 与 `codex_executor_stream.go:159-169` 的出站 `httpReq.Header`）；
3. 核验其中**绝不出现** `X-Guard-Caller-Id`、`X-Guard-Real-IP`、`CF-Connecting-IP`、`X-Real-IP`、`X-Forwarded-For`；同时确认 Claude 出站头保持纯净的原生 `User-Agent`、`X-App`、`Anthropic-Beta`、`Anthropic-Version`、`X-Stainless-*`（注：`helps.RecordAPIRequest` 记录时机位于 `doClaudeUpstreamRequest` 调用 `applyClaudeWireHeaderCasing`（`claude_executor_stream.go:311`）之前，因此日志中显示的是 Go 规范化大小写，实际发往 `api.anthropic.com` 的 HTTP/1.1 线上报文会被还原为 `x-app`、`anthropic-beta`、`anthropic-version`、`X-Stainless-OS` 等精确大小写）；
4. 验证通过后，将 `observability.logs.request-log` 改回 `false` 并清理测试日志。

---

## 八、常见排障速查（FAQ）

1. **Q：为什么海外用户全部莫名其妙多了 `25` 分，标签是 `proxy_header_leak`？**
   - **A**：99% 是 VPS-B Nginx 对 Cloudflare 橙云流量写了 `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`，导致 `X-Forwarded-For` 出现 `<客户端IP>, <Cloudflare边缘IP>` 两个公网 IP（命中 `behavior.go:1753` 的 `xff_multi_hop(2)`），或未清空 `Via` / `Forwarded` / `CF-Worker`。按第五节改为先用 `set_real_ip_from` 还原 `$remote_addr` 再单值覆盖 `X-Forwarded-For $remote_addr` 即可立即消除。
2. **Q：Tailscale 内网转发（VPS-A → VPS-B → CPA）的 `100.64.x.x` IP 会触发 `xff_multi_hop` 吗？**
   - **A**：不会。`behavior.go:1699-1704` 已专门排除 CGNAT / Tailscale `100.64.0.0/10` 网段，不计为公网 IP。但仍建议统一用 `X-Guard-Real-IP` + 单跳 `X-Forwarded-For` 保持整洁。
3. **Q：如果外部恶意用户自己伪造 `X-Guard-Real-IP` 或 `X-Guard-Caller-Id` 怎么办？**
   - **A**：只要严格按照第五节在 VPS-A 与 VPS-B 的公网入口处强制执行 `proxy_set_header X-Guard-Real-IP $remote_addr;` 和 `proxy_set_header X-Guard-Caller-Id "";`，客户端自带的任何同名头都会在边缘被直接覆盖/清除，无法穿透到 NewAPI 和 CPA。
4. **Q：三台 CPA 做集群部署时，Nginx / NewAPI 还需要额外改透传吗？**
   - **A**：透传配置与单台 CPA 完全一致，无需改动。多台 CPA 只需把 `client-guard` 的 `storage.driver` 切到共享 `mysql`（详见 [DEPLOYMENT_GUIDE.md](./DEPLOYMENT_GUIDE.md)），即可在默认 `sync_interval_seconds: 3` 秒内全集群同步封禁名单。
