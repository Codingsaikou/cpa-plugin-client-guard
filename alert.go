package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
)

const (
	alertQueueCapacity = 64
	alertHTTPTimeout   = 5 * time.Second
)

type alertEvent struct {
	WebhookURL     string
	Timestamp      time.Time
	PluginID       string
	NodeID         string
	CallerID       string
	CallerDisplay  string
	ClientIP       string
	RiskScore      int
	RiskLevel      string
	Action         string
	RiskTags       []string
	Reason         string
	InFlight       int
	RPM            int
	ActiveSubnets  int
	DeviceIDs24h   int
	CacheHitRatio  float64
	SingleTurnRate float64
	TargetProvider string
	TargetAuthID   string
	TargetAuthType string
	TraceID        string
	StatusCode     int
	DetectedClient string
	UpstreamModel  string
	AutoIsolated   bool
}

type alertDispatcher struct {
	mu           sync.Mutex
	lastSent     map[string]time.Time
	queue        chan alertEvent
	stopOnce     sync.Once
	stopCh       chan struct{}
	wg           sync.WaitGroup
	httpClient   *http.Client
	nowFunc      func() time.Time
	sendOverride func(ctx context.Context, webhookURL string, payload []byte) (int, error)
}

func newAlertDispatcher(nowFunc func() time.Time) *alertDispatcher {
	if nowFunc == nil {
		nowFunc = time.Now
	}
	d := &alertDispatcher{
		lastSent:   make(map[string]time.Time),
		queue:      make(chan alertEvent, alertQueueCapacity),
		stopCh:     make(chan struct{}),
		httpClient: &http.Client{Timeout: alertHTTPTimeout},
		nowFunc:    nowFunc,
	}
	d.wg.Add(1)
	go d.loop()
	return d
}

func (d *alertDispatcher) Shutdown() {
	if d == nil {
		return
	}
	d.stopOnce.Do(func() {
		close(d.stopCh)
	})
	d.wg.Wait()
}

func (d *alertDispatcher) loop() {
	defer d.wg.Done()
	for {
		select {
		case <-d.stopCh:
			return
		case evt := <-d.queue:
			_, _ = d.deliver(context.Background(), evt)
		}
	}
}

// Enqueue schedules an alert if alerting is enabled, meets min_level, and is outside cooldown.
func (d *alertDispatcher) Enqueue(cfg AlertingConfig, evt alertEvent) bool {
	if d == nil || !cfg.Enabled || strings.TrimSpace(cfg.WebhookURL) == "" {
		return false
	}
	if riskLevelRank(evt.RiskLevel) < riskLevelRank(cfg.MinLevel) {
		return false
	}
	evt.WebhookURL = strings.TrimSpace(cfg.WebhookURL)
	if evt.Timestamp.IsZero() {
		evt.Timestamp = d.nowFunc().UTC()
	}

	cooldown := time.Duration(cfg.CooldownSeconds) * time.Second
	if cooldown <= 0 {
		cooldown = 5 * time.Minute
	}
	dedupKey := evt.CallerID + "|" + evt.RiskLevel
	if evt.Action == "upstream_poison" || evt.Action == "upstream_poison_isolated" {
		dedupKey = evt.Action + "|" + evt.CallerID + "|" + evt.TargetAuthID
	}
	now := d.nowFunc()

	d.mu.Lock()
	if prev, ok := d.lastSent[dedupKey]; ok && now.Sub(prev) < cooldown {
		d.mu.Unlock()
		return false
	}
	if len(d.lastSent) > 4096 {
		for k, ts := range d.lastSent {
			if now.Sub(ts) >= cooldown {
				delete(d.lastSent, k)
			}
		}
	}
	d.lastSent[dedupKey] = now
	d.mu.Unlock()

	select {
	case d.queue <- evt:
		return true
	default:
		// Never block the request hot path when alert queue is saturated.
		return false
	}
}

// SendTest synchronously delivers a test alert so the console UI can verify webhook connectivity.
func (d *alertDispatcher) SendTest(webhookURL, pluginID string) (int, error) {
	webhookURL = strings.TrimSpace(webhookURL)
	if webhookURL == "" {
		return 0, fmt.Errorf("webhook_url is required")
	}
	evt := alertEvent{
		WebhookURL:     webhookURL,
		Timestamp:      d.nowFunc().UTC(),
		PluginID:       pluginID,
		CallerID:       "test-caller",
		CallerDisplay:  "sk-t****test (测试告警)",
		ClientIP:       "203.0.113.10",
		RiskScore:      72,
		RiskLevel:      RiskLevelDegrade,
		Action:         "test_alert",
		RiskTags:       []string{"multi_ip_overlap", "low_cache_hit"},
		Reason:         "This is a Client Guard v2 webhook connectivity test message.",
		InFlight:       3,
		RPM:            28,
		ActiveSubnets:  2,
		DeviceIDs24h:   1,
		CacheHitRatio:  0.08,
		SingleTurnRate: 0.80,
	}
	return d.deliver(context.Background(), evt)
}

func (d *alertDispatcher) deliver(ctx context.Context, evt alertEvent) (int, error) {
	payload, errBuild := buildAlertPayload(evt)
	if errBuild != nil {
		return 0, errBuild
	}
	if d.sendOverride != nil {
		return d.sendOverride(ctx, evt.WebhookURL, payload)
	}
	reqCtx, cancel := context.WithTimeout(ctx, alertHTTPTimeout)
	defer cancel()

	req, errReq := http.NewRequestWithContext(reqCtx, http.MethodPost, evt.WebhookURL, bytes.NewReader(payload))
	if errReq != nil {
		return 0, fmt.Errorf("build webhook request: %w", errReq)
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", "client-guard/"+pluginVersion)

	resp, errDo := d.httpClient.Do(req)
	if errDo != nil {
		return 0, fmt.Errorf("send webhook request: %w", errDo)
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	bodySnippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("webhook returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(bodySnippet)))
	}
	return resp.StatusCode, nil
}

func buildAlertPayload(evt alertEvent) ([]byte, error) {
	urlLower := strings.ToLower(evt.WebhookURL)
	isFeishu := strings.Contains(urlLower, "open.feishu.cn") || strings.Contains(urlLower, "open.larksuite.com")

	if isFeishu {
		templateColor := "yellow"
		titlePrefix := "风控观察告警"
		switch evt.RiskLevel {
		case RiskLevelBlock:
			templateColor = "red"
			titlePrefix = "高危封禁/拦截告警"
		case RiskLevelDegrade:
			templateColor = "orange"
			titlePrefix = "高危降级避让告警"
		}
		if evt.Action == "test_alert" {
			templateColor = "blue"
			titlePrefix = "Webhook 连通性测试"
		}
		var md string
		if evt.Action == "upstream_poison" || evt.Action == "upstream_poison_isolated" {
			templateColor = "red"
			titlePrefix = "上游 OAuth 异常/投毒溯源告警"
			isoText := "仅告警（未自动封禁）"
			if evt.AutoIsolated {
				isoText = "已触发自动临时隔离并全集群广播"
			}
			md = fmt.Sprintf(
				"**节点**: `%s`\n**受害上游凭证**: `%s` (`%s` / `%s`)\n**肇事调用方**: `%s` (`%s`)\n**客户端与来源 IP**: `%s` · `%s`\n**模型 / HTTP 状态 / TraceID**: `%s` · `HTTP %d` · `%s`\n**自动隔离状态**: %s\n**上游报错摘要**: %s\n**时间 (UTC)**: `%s`",
				fallbackText(evt.NodeID, "-"),
				fallbackText(evt.TargetAuthID, "-"),
				fallbackText(evt.TargetProvider, "-"),
				fallbackText(evt.TargetAuthType, "-"),
				fallbackText(evt.CallerDisplay, "-"),
				fallbackText(evt.CallerID, "-"),
				fallbackText(evt.DetectedClient, "-"),
				fallbackText(evt.ClientIP, "-"),
				fallbackText(evt.UpstreamModel, "-"),
				evt.StatusCode,
				fallbackText(evt.TraceID, "-"),
				isoText,
				fallbackText(evt.Reason, "-"),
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
				fallbackText(evt.ClientIP, "-"),
				fallbackText(evt.Reason, "-"),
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
						"content": fmt.Sprintf("[Client Guard · %s] %s", fallbackText(evt.PluginID, pluginDisplayName), titlePrefix),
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
		"version":          pluginVersion,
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
	return json.Marshal(generic)
}

func fallbackText(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}
