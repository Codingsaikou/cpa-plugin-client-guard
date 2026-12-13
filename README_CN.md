# `client-guard` — CLIProxyAPI 客户端与服务一致性检测插件

面向 CLIProxyAPI v8（`SchemaVersion = 10`）的原生 C ABI 动态库插件，用于检测下游客户端真实画像并校验其与**下发 API Key** 及**上游渠道/凭证（如 Claude Code OAuth / Codex OAuth）**之间的一致性，内置后台可视化管理界面、实时审计日志与在线规则模拟器。

## 核心能力

- **双阶段拦截（`BeforeAuth` + `AfterAuth`）**：
  - **规则 A（入口 Key 绑定）**：支持按单个下发 API Key 或前缀分组（如 `sk-cc-*`、`sk-cx-*`）绑定允许接入的客户端类型，不匹配时在选凭证前直接拒绝。
  - **规则 B（出口上游一致性）**：在 CPA 选定目标 Provider 与具体凭证后，结合 `host.auth.get_runtime` 区分 `oauth` 订阅号与 `api_key` 渠道；开启 `request_interceptor_omit_body_after: true`，长上下文仅在 `BeforeAuth` 解析一次 Body，避免二次跨 C ABI 拷贝。
- **多维客户端指纹识别与三档严格度**：
  - 内置识别 `claude-code`、`codex`、`gemini-cli` 与兜底 `generic`，支持配置 `custom_clients` 扩展第三方工具。
  - 支持 `loose` / `standard`（兼容 `count_tokens` 与官方 Haiku helper 请求防误杀）/ `strict`（叠加 Body 异构提示词与工具集冲突扫描，识破伪造 UA/Header）。
- **四档处置动作与全局总开关**：
  - 全局模式一键切换：`audit`（仅审计观察，默认）/ `enforce`（强制执行）/ `bypass`（紧急全放行）。
  - 规则动作支持：`allow`（放行）、`audit`（审计告警）、`reject`（按入站协议返回原生 403 JSON）、`fallback`（返回 `TerminateScope: "credential"` 仅跳过当前不匹配的 OAuth 凭证且不触发冷却，让 CPA 自动换池内兼容渠道）。
- **v2 全维度行为风控引擎（`behavior_guard`）**：
  - **并发与频率控制**：单调用方在途并发槽位、滑窗 RPM / 10 秒突发限制（协议自适应 `429` + `Retry-After`）以及单 OAuth 凭证并发上限（超限自动 `fallback` 换空闲凭证），支持 `OnComplete` 释放与超时僵尸租约清理。
  - **多 IP 并发共用检测**：按 `/24`（IPv4）/ `/48`（IPv6）网段识别时间重叠的并发共享，精准放行正常串行漫游、拦截拼车共用。
  - **二次反代 / 分销识别**：检测 24h `device_id` 爆炸、10m UA/客户端漂移、`Via`/`Forwarded`/`CF-Worker`/多跳 `X-Forwarded-For` 反代头与自定义云机房 CIDR。
  - **接入 `UsagePlugin` 的被动反蒸馏评分**：零流式解析开销实时回填 Prompt Cache 命中率、Output/Input Token 比，联合单轮占比、无工具占比与请求间隔机械节律计算 0–100 风险分，自动执行 `warn` / `degrade`（避开 OAuth 凭证） / `block`（拦截与临时封禁）。
  - **飞书 / Webhook 异步告警**：自动适配飞书/Lark 互动卡片与通用 JSON Webhook，内置冷却去重与后台一键测试。
- **内嵌 5 页后台管理控制台**：
  - 静态页面路由：`/v0/resource/plugins/client-guard/ui`（含总览、API Key 绑定、上游保护、审计与模拟器、以及新增的第 5 页「行为风控与风险大盘」支持一键封禁/解封/重置）。
  - 所有配置直接通过 `/v8/management/config/plugins/configs/client-guard` 写入 `config.yaml` 并秒级热重载，且固定注册 `SchemaVersion = 10`，**兼容 CPA `v8.0.80` 至 `v8.1.23+` 全版本**。

## 编译与测试

```bash
make test     # 运行带竞态检测的单元测试
make build    # 编译输出动态库到 ./dist/client-guard.{dylib,so,dll}
make install CPA_PLUGINS_DIR=/path/to/CLIProxyAPI/plugins
```

## 跨平台发布（GitHub Actions）

推送版本标签（例如 `git tag v1.0.0 && git push origin v1.0.0`）或在 Actions 页面手动触发 `Release`，即可自动编译并发布以下全平台产物：

- `client-guard-linux-amd64.so`（Linux x86_64 服务器 / Docker）
- `client-guard-linux-arm64.so`（Linux ARM64 服务器 / Docker）
- `client-guard-darwin-arm64.dylib`（macOS Apple Silicon）
- `SHA256SUMS.txt`

部署时下载对应平台的产物并重命名为 `client-guard.so`（或 `.dylib`），放入 CPA 网关的 `plugins/` 目录重启即可加载。

## 启用配置示例（`config.yaml`）

```yaml
plugins:
  enabled: true
  dir: "plugins"
  configs:
    client-guard:
      enabled: true
      priority: 100
      global_mode: "audit"          # 上线建议先 audit 观察，确认无误杀后在后台切 enforce
      detection_level: "standard"   # loose | standard | strict
      error_detail_mode: "detailed" # detailed | generic
      reject_status_code: 403
      audit_buffer_size: 500
      upstream_rules:
        claude:
          credential_scope: "all"   # all | oauth_only | off
          allowed_clients: ["claude-code"]
          action: "reject"          # 也可设为 fallback 自动避让 OAuth 凭证
        codex:
          credential_scope: "all"
          allowed_clients: ["codex"]
          action: "reject"
```
