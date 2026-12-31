package webhook

import (
	"fmt"
	"strings"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/alert"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/MoeForge/moego/json"
)

func BuildPayload(evt alert.Event) ([]byte, error) {
	urlLower := strings.ToLower(evt.WebhookURL)
	isFeishu := strings.Contains(urlLower, "open.feishu.cn") || strings.Contains(urlLower, "open.larksuite.com")

	if isFeishu {
		templateColor := "yellow"
		titlePrefix := "风控观察告警"
		switch evt.RiskLevel {
		case config.RiskLevelBlock:
			templateColor = "red"
			titlePrefix = "高危封禁/拦截告警"
		case config.RiskLevelDegrade:
			templateColor = "orange"
			titlePrefix = "高危降级避让告警"
		}
		var md string
		if evt.Action == "test_alert" {
			templateColor = "blue"
			titlePrefix = "Webhook 连通性测试"
			md = fmt.Sprintf(
				"**状态**: Webhook 连通性正常\n**版本**: `v%s`\n**说明**: %s\n**时间 (UTC)**: `%s`",
				config.PluginVersion,
				config.FallbackText(evt.Reason, "Client Guard 告警通知测试消息"),
				evt.Timestamp.Format(time.RFC3339),
			)
		} else if evt.Action == "node_offline" || evt.Action == "node_recovered" {
			if evt.Action == "node_offline" {
				templateColor = "red"
				titlePrefix = "CPA 节点失联离线告警"
			} else {
				templateColor = "green"
				titlePrefix = "CPA 节点恢复在线通知"
			}
			md = fmt.Sprintf(
				"**节点名称**: `%s`\n**详情**: %s\n**时间 (UTC)**: `%s`",
				config.FallbackText(evt.NodeID, "-"),
				config.FallbackText(evt.Reason, "-"),
				evt.Timestamp.Format(time.RFC3339),
			)
		} else if evt.Action == "newapi_channel_paused" || evt.Action == "newapi_channel_dead_paused" || evt.Action == "newapi_channel_resumed" || evt.Action == "newapi_channel_resume_blocked" {
			switch evt.Action {
			case "newapi_channel_resumed":
				templateColor = "green"
				titlePrefix = "New API 渠道已自动恢复启用"
			case "newapi_channel_resume_blocked":
				templateColor = "red"
				titlePrefix = "New API 渠道取消自动恢复（账号失效）"
			case "newapi_channel_dead_paused":
				templateColor = "red"
				titlePrefix = "New API 渠道已熔断停用（账号失效/凭证归零，需人工换号）"
			default:
				templateColor = "red"
				titlePrefix = "New API 渠道已自动暂停（触及额度/算力保护）"
			}
			md = fmt.Sprintf(
				"**New API 渠道**: `%s`\n**关联节点 / 渠道**: `%s` (`%s`)\n**关联 OAuth 凭证**: `%s`\n**触发说明**: %s\n**自动处置**: %s\n**时间 (UTC)**: `%s`",
				config.FallbackText(evt.CallerDisplay, "-"),
				config.FallbackText(evt.NodeID, "-"),
				config.FallbackText(evt.TargetProvider, "-"),
				config.FallbackText(evt.TargetAuthID, "-"),
				config.FallbackText(evt.Reason, "-"),
				config.FallbackText(evt.QuotaActionSummary, "-"),
				evt.Timestamp.Format(time.RFC3339),
			)
		} else if evt.Action == "upstream_auth_overlap_warn" {
			templateColor = "orange"
			titlePrefix = "OAuth 账号多人高频撞车预警（仅提醒，未拦截）"
			md = fmt.Sprintf(
				"**节点**: `%s`\n**上游凭证**: `%s` (`%s`)\n**交错撞车详情**: %s\n**近 1h 活跃 Top 用户**: %s\n**处理建议**: %s\n**时间 (UTC)**: `%s`",
				config.FallbackText(evt.NodeID, "-"),
				config.FallbackText(evt.TargetAuthID, "-"),
				config.FallbackText(evt.TargetProvider, "-"),
				config.FallbackText(evt.Reason, "-"),
				config.FallbackText(evt.TopCallersSummary, "-"),
				config.FallbackText(evt.QuotaActionSummary, "仅告警"),
				evt.Timestamp.Format(time.RFC3339),
			)
		} else if evt.Action == "upstream_daily_budget_warn" || evt.Action == "upstream_daily_budget_protect" {
			if evt.Action == "upstream_daily_budget_protect" {
				templateColor = "red"
				titlePrefix = "OAuth 账号触及单日等效算力封顶"
			} else {
				templateColor = "yellow"
				titlePrefix = "OAuth 账号单日等效算力预警（85%，仅提醒）"
			}
			pct := 0.0
			if evt.DailyLimitUSD > 0 {
				pct = (evt.DailyCostUSD / evt.DailyLimitUSD) * 100.0
			}
			budgetLine := fmt.Sprintf("`$%.2f / $%.0f` (`%.0f%%`)",
				evt.DailyCostUSD, evt.DailyLimitUSD, pct)
			md = fmt.Sprintf(
				"**节点**: `%s`\n**上游凭证**: `%s` (`%s`)\n**今日等效算力**: %s\n**触发说明**: %s\n**近 1h 活跃 Top 用户**: %s\n**当前处置**: %s\n**时间 (UTC)**: `%s`",
				config.FallbackText(evt.NodeID, "-"),
				config.FallbackText(evt.TargetAuthID, "-"),
				config.FallbackText(evt.TargetProvider, "-"),
				budgetLine,
				config.FallbackText(evt.Reason, "-"),
				config.FallbackText(evt.TopCallersSummary, "暂无近 1h 用户分布"),
				config.FallbackText(evt.QuotaActionSummary, "仅告警"),
				evt.Timestamp.Format(time.RFC3339),
			)
		} else if evt.Action == "upstream_quota_warn" || evt.Action == "upstream_quota_protect" {
			if evt.Action == "upstream_quota_protect" {
				templateColor = "red"
				titlePrefix = "OAuth 账号触及官方水位保护线"
			} else {
				templateColor = "yellow"
				titlePrefix = "OAuth 账号官方水位预警（仅报警，未限流）"
			}
			quotaParts := make([]string, 0, 3)
			if evt.Quota5hPct != nil {
				part := fmt.Sprintf("5h: `%.1f%%`", *evt.Quota5hPct)
				if evt.Quota5hResetAt != nil && evt.Quota5hResetAt.After(evt.Timestamp) {
					part += fmt.Sprintf("（约 %s 后重置）", formatQuotaRemain(evt.Quota5hResetAt.Sub(evt.Timestamp)))
				}
				quotaParts = append(quotaParts, part)
			}
			if evt.Quota7dPct != nil {
				part := fmt.Sprintf("7d: `%.1f%%`", *evt.Quota7dPct)
				if evt.Quota7dResetAt != nil && evt.Quota7dResetAt.After(evt.Timestamp) {
					part += fmt.Sprintf("（约 %s 后重置）", formatQuotaRemain(evt.Quota7dResetAt.Sub(evt.Timestamp)))
				}
				quotaParts = append(quotaParts, part)
			}
			if evt.Quota1hBurnPct != nil {
				quotaParts = append(quotaParts, fmt.Sprintf("近 1h 增速: `+%.1f%%/h`", *evt.Quota1hBurnPct))
			}
			quotaLine := strings.Join(quotaParts, " · ")
			if quotaLine == "" {
				quotaLine = "-"
			}
			md = fmt.Sprintf(
				"**节点**: `%s`\n**上游凭证**: `%s` (`%s`)\n**官方实时水位**: %s\n**触发原因**: %s\n**近 1h 活跃 Top 用户**: %s\n**当前处置**: %s\n**时间 (UTC)**: `%s`",
				config.FallbackText(evt.NodeID, "-"),
				config.FallbackText(evt.TargetAuthID, "-"),
				config.FallbackText(evt.TargetProvider, "-"),
				quotaLine,
				config.FallbackText(evt.Reason, "-"),
				config.FallbackText(evt.TopCallersSummary, "暂无近 1h 用户分布"),
				config.FallbackText(evt.QuotaActionSummary, "仅告警"),
				evt.Timestamp.Format(time.RFC3339),
			)
		} else if evt.Action == "upstream_poison" || evt.Action == "upstream_poison_isolated" || evt.Action == "upstream_proxy_error" || evt.Action == "upstream_error" || evt.Action == "upstream_content_filter" || evt.Action == "upstream_content_filter_banned" {
			switch evt.Action {
			case "upstream_proxy_error":
				templateColor = "red"
				titlePrefix = "上游代理/链路故障告警"
			case "upstream_content_filter_banned":
				templateColor = "red"
				titlePrefix = "高危内容安全拒答 · 已自动封禁账号"
			case "upstream_content_filter":
				templateColor = "red"
				titlePrefix = "上游内容安全 / Usage Policy 审查告警"
			case "upstream_error":
				templateColor = "orange"
				titlePrefix = "上游渠道异常告警"
			default:
				templateColor = "red"
				titlePrefix = "上游 OAuth 账号失效/异常溯源告警"
			}
			isoText := "仅告警（未自动封禁）"
			if strings.TrimSpace(evt.AutoBanStatus) != "" {
				isoText = strings.TrimSpace(evt.AutoBanStatus)
			} else if evt.AutoIsolated {
				isoText = "已触发自动临时隔离并全集群广播"
			}
			queryLine := ""
			if q := formatFeishuTriggerQuery(evt.TriggerQuery, 220); q != "" {
				queryLine = fmt.Sprintf("\n**触发提问摘录**: %s", q)
			}
			md = fmt.Sprintf(
				"**节点**: `%s`\n**上游凭证**: `%s` (`%s` / `%s`)\n**触发用户**: `%s` (`%s`)\n**客户端与来源 IP**: `%s` · `%s`\n**模型 / HTTP 状态 / TraceID**: `%s` · `HTTP %d` · `%s`\n**自动处置结果**: %s\n**上游报错摘要**: %s%s\n**时间 (UTC)**: `%s`",
				config.FallbackText(evt.NodeID, "-"),
				config.FallbackText(evt.TargetAuthID, "-"),
				config.FallbackText(evt.TargetProvider, "-"),
				config.FallbackText(evt.TargetAuthType, "-"),
				config.FallbackText(evt.CallerDisplay, "-"),
				config.FallbackText(evt.CallerID, "-"),
				config.FallbackText(evt.DetectedClient, "-"),
				config.FallbackText(evt.ClientIP, "-"),
				config.FallbackText(evt.UpstreamModel, "-"),
				evt.StatusCode,
				config.FallbackText(evt.TraceID, "-"),
				isoText,
				config.FallbackText(evt.Reason, "-"),
				queryLine,
				evt.Timestamp.Format(time.RFC3339),
			)
		} else if evt.Action == "caller_inspection_alert" {
			templateColor = "orange"
			titlePrefix = "用户异常巡检提醒（仅提醒，未自动封禁）"
			tagsStr := "-"
			if len(evt.RiskTags) > 0 {
				tagsStr = strings.Join(evt.RiskTags, ", ")
			}
			md = fmt.Sprintf(
				"**用户 / 调用方**: `%s` (`%s`)\n**触发巡检项**: `%s`\n**实测特征**: 10m 网段 `%d` · 24h 设备 `%d` · 缓存命中 `%.1f%%`\n**来源 IP**: `%s`\n**说明**: %s\n**建议操作**: 系统未自动封禁，请到控制台查看该用户日志确认后再决定是否手动封禁。\n**时间 (UTC)**: `%s`",
				config.FallbackText(evt.CallerDisplay, "-"),
				config.FallbackText(evt.CallerID, "-"),
				tagsStr,
				evt.ActiveSubnets, evt.DeviceIDs24h, evt.CacheHitRatio*100,
				config.FallbackText(evt.ClientIP, "-"),
				config.FallbackText(evt.Reason, "-"),
				evt.Timestamp.Format(time.RFC3339),
			)
		} else {
			tagsStr := "-"
			if len(evt.RiskTags) > 0 {
				tagsStr = strings.Join(evt.RiskTags, ", ")
			}
			md = fmt.Sprintf(
				"**调用方**: `%s`\n**风险评分**: `%d / 100`（级别: **%s** | 处置: `%s`）\n**触发特征**: `%s`\n**实时画像**: 并发 `%d` · RPM `%d` · 10m子网 `%d` · 24h设备 `%d` · Cache `%.0f%%` · 单轮 `%.0f%%`\n**来源 IP**: `%s`\n**原因详情**: %s\n**时间 (UTC)**: `%s`",
				evt.CallerDisplay,
				evt.RiskScore, evt.RiskLevel, evt.Action,
				tagsStr,
				evt.InFlight, evt.RPM, evt.ActiveSubnets, evt.DeviceIDs24h,
				evt.CacheHitRatio*100, evt.SingleTurnRate*100,
				config.FallbackText(evt.ClientIP, "-"),
				config.FallbackText(evt.Reason, "-"),
				evt.Timestamp.Format(time.RFC3339),
			)
		}
		card := map[string]any{
			"msg_type": "interactive",
			"card": map[string]any{
				"header": map[string]any{
					"template": templateColor,
					"title": map[string]any{
						"tag":     "plain_text",
						"content": fmt.Sprintf("[Client Guard · %s] %s", config.FallbackText(evt.PluginID, config.PluginDisplayName), titlePrefix),
					},
				},
				"elements": []any{
					map[string]any{
						"tag": "div",
						"text": map[string]any{
							"tag":     "lark_md",
							"content": md,
						},
					},
				},
			},
		}
		return json.Marshal(card)
	}

	generic := map[string]any{
		"source":           "client-guard",
		"version":          config.PluginVersion,
		"plugin_id":        evt.PluginID,
		"node_id":          evt.NodeID,
		"timestamp":        evt.Timestamp.Format(time.RFC3339),
		"caller_id":        evt.CallerID,
		"caller_display":   evt.CallerDisplay,
		"client_ip":        evt.ClientIP,
		"risk_score":       evt.RiskScore,
		"risk_level":       evt.RiskLevel,
		"action":           evt.Action,
		"risk_tags":        evt.RiskTags,
		"reason":           evt.Reason,
		"in_flight":        evt.InFlight,
		"rpm":              evt.RPM,
		"active_subnets":   evt.ActiveSubnets,
		"device_ids_24h":   evt.DeviceIDs24h,
		"cache_hit_ratio":  evt.CacheHitRatio,
		"single_turn_rate": evt.SingleTurnRate,
	}
	if evt.TargetProvider != "" {
		generic["target_provider"] = evt.TargetProvider
	}
	if evt.TargetAuthID != "" {
		generic["target_auth_id"] = evt.TargetAuthID
	}
	if evt.TargetAuthType != "" {
		generic["target_auth_type"] = evt.TargetAuthType
	}
	if evt.TraceID != "" {
		generic["trace_id"] = evt.TraceID
	}
	if evt.StatusCode > 0 {
		generic["status_code"] = evt.StatusCode
	}
	if evt.DetectedClient != "" {
		generic["detected_client"] = evt.DetectedClient
	}
	if evt.UpstreamModel != "" {
		generic["upstream_model"] = evt.UpstreamModel
	}
	if evt.AutoIsolated {
		generic["auto_isolated"] = true
	}
	if strings.TrimSpace(evt.AutoBanStatus) != "" {
		generic["auto_ban_status"] = strings.TrimSpace(evt.AutoBanStatus)
	}
	if strings.TrimSpace(evt.TriggerQuery) != "" {
		generic["trigger_query"] = strings.TrimSpace(evt.TriggerQuery)
	}
	if evt.Quota5hPct != nil {
		generic["quota_5h_pct"] = *evt.Quota5hPct
	}
	if evt.Quota5hResetAt != nil {
		generic["quota_5h_reset_at"] = evt.Quota5hResetAt.Format(time.RFC3339)
	}
	if evt.Quota7dPct != nil {
		generic["quota_7d_pct"] = *evt.Quota7dPct
	}
	if evt.Quota7dResetAt != nil {
		generic["quota_7d_reset_at"] = evt.Quota7dResetAt.Format(time.RFC3339)
	}
	if evt.Quota1hBurnPct != nil {
		generic["quota_1h_burn_pct"] = *evt.Quota1hBurnPct
	}
	if strings.TrimSpace(evt.TopCallersSummary) != "" {
		generic["top_callers_1h"] = strings.TrimSpace(evt.TopCallersSummary)
	}
	if strings.TrimSpace(evt.QuotaActionSummary) != "" {
		generic["quota_action_summary"] = strings.TrimSpace(evt.QuotaActionSummary)
	}
	return json.Marshal(generic)
}

func formatQuotaRemain(d time.Duration) string {
	if d <= 0 {
		return "即将重置"
	}
	totalMin := int(d.Minutes())
	if totalMin < 60 {
		if totalMin < 1 {
			return "<1m"
		}
		return fmt.Sprintf("%dm", totalMin)
	}
	hours := totalMin / 60
	mins := totalMin % 60
	if hours >= 24 {
		days := hours / 24
		remH := hours % 24
		if remH == 0 {
			return fmt.Sprintf("%dd", days)
		}
		return fmt.Sprintf("%dd%dh", days, remH)
	}
	if mins == 0 {
		return fmt.Sprintf("%dh", hours)
	}
	return fmt.Sprintf("%dh%dm", hours, mins)
}

func formatFeishuTriggerQuery(raw string, maxRunes int) string {
	s := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(raw, "\r", " "), "\n", " "))
	if s == "" {
		return ""
	}
	// Neutralize inline code ticks so user text never breaks lark_md card formatting.
	s = strings.ReplaceAll(s, "`", "'")
	runes := []rune(s)
	if len(runes) > maxRunes {
		s = strings.TrimSpace(string(runes[:maxRunes])) + "..."
	}
	return s
}
