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
				titlePrefix = "上游 OAuth 异常/投毒溯源告警"
			}
			isoText := "仅告警（未自动封禁）"
			if strings.TrimSpace(evt.AutoBanStatus) != "" {
				isoText = strings.TrimSpace(evt.AutoBanStatus)
			} else if evt.AutoIsolated {
				isoText = "已触发自动临时隔离并全集群广播"
			}
			md = fmt.Sprintf(
				"**节点**: `%s`\n**上游凭证**: `%s` (`%s` / `%s`)\n**触发用户**: `%s` (`%s`)\n**客户端与来源 IP**: `%s` · `%s`\n**模型 / HTTP 状态 / TraceID**: `%s` · `HTTP %d` · `%s`\n**自动处置结果**: %s\n**上游报错摘要**: %s\n**时间 (UTC)**: `%s`",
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
	return json.Marshal(generic)
}
