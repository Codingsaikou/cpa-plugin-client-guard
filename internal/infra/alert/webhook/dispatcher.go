package webhook

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/alert"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
)

const (
	alertQueueCapacity = 64
	alertHTTPTimeout   = 5 * time.Second
)

// Dispatcher asynchronously delivers Feishu/Lark cards or generic JSON webhook alerts with cooldown deduplication.
type Dispatcher struct {
	mu           sync.Mutex
	lastSent     map[string]time.Time
	queue        chan alert.Event
	stopOnce     sync.Once
	stopCh       chan struct{}
	wg           sync.WaitGroup
	httpClient   *http.Client
	nowFunc      func() time.Time
	SendOverride func(ctx context.Context, webhookURL string, payload []byte) (int, error)
}

func NewDispatcher(nowFunc func() time.Time) *Dispatcher {
	if nowFunc == nil {
		nowFunc = time.Now
	}
	d := &Dispatcher{
		lastSent:   make(map[string]time.Time),
		queue:      make(chan alert.Event, alertQueueCapacity),
		stopCh:     make(chan struct{}),
		httpClient: &http.Client{Timeout: alertHTTPTimeout},
		nowFunc:    nowFunc,
	}
	d.wg.Add(1)
	go d.loop()
	return d
}

func (d *Dispatcher) Shutdown() {
	if d == nil {
		return
	}
	d.stopOnce.Do(func() {
		close(d.stopCh)
	})
	d.wg.Wait()
}

func (d *Dispatcher) loop() {
	defer d.wg.Done()
	for {
		select {
		case <-d.stopCh:
			return
		case evt := <-d.queue:
			if status, err := d.deliver(context.Background(), evt); err != nil {
				log.Printf("WARN client-guard webhook delivery failed action=%s node=%s caller=%s status=%d err=%v",
					evt.Action, evt.NodeID, evt.CallerID, status, err)
			}
		}
	}
}

func (d *Dispatcher) Enqueue(cfg config.AlertingConfig, evt alert.Event) bool {
	if d == nil || !cfg.Enabled || strings.TrimSpace(cfg.WebhookURL) == "" {
		return false
	}
	isUpstreamAlert := strings.HasPrefix(evt.Action, "upstream_")
	isNodeAlert := evt.Action == "node_offline" || evt.Action == "node_recovered"
	isChannelSyncAlert := strings.HasPrefix(evt.Action, "newapi_channel_")
	isInspectionAlert := evt.Action == "caller_inspection_alert"
	if !isUpstreamAlert && !isNodeAlert && !isChannelSyncAlert && !isInspectionAlert && config.RiskLevelRank(evt.RiskLevel) < config.RiskLevelRank(cfg.MinLevel) {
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
	if isNodeAlert {
		dedupKey = evt.Action + "|" + evt.NodeID
		if evt.Action == "node_recovered" {
			cooldown = 15 * time.Second
		}
	} else if isChannelSyncAlert {
		dedupKey = evt.Action + "|" + evt.NodeID + "|" + evt.CallerID
		cooldown = 60 * time.Second
	} else if isInspectionAlert {
		tag := ""
		if len(evt.RiskTags) > 0 {
			tag = strings.Join(evt.RiskTags, ",")
		}
		dedupKey = evt.Action + "|" + evt.CallerID + "|" + tag
	} else if isUpstreamAlert {
		tag := ""
		if len(evt.RiskTags) > 0 {
			tag = evt.RiskTags[0]
		}
		if evt.Action == "upstream_quota_warn" || evt.Action == "upstream_quota_protect" {
			dedupKey = evt.Action + "|" + evt.NodeID + "|" + evt.TargetAuthID
			if cooldown < 30*time.Minute {
				cooldown = 30 * time.Minute
			}
		} else if evt.Action == "upstream_poison" || evt.Action == "upstream_poison_isolated" || evt.Action == "upstream_content_filter" || evt.Action == "upstream_content_filter_banned" {
			dedupKey = evt.Action + "|" + evt.CallerID + "|" + evt.TargetAuthID
		} else {
			authOrProv := evt.TargetAuthID
			if authOrProv == "" {
				authOrProv = evt.TargetProvider
			}
			dedupKey = evt.Action + "|" + evt.NodeID + "|" + authOrProv + "|" + tag
		}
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
		return false
	}
}

func (d *Dispatcher) SendTest(webhookURL, pluginID string) (int, error) {
	webhookURL = strings.TrimSpace(webhookURL)
	if webhookURL == "" {
		return 0, fmt.Errorf("webhook_url is required")
	}
	evt := alert.Event{
		WebhookURL:     webhookURL,
		Timestamp:      d.nowFunc().UTC(),
		PluginID:       pluginID,
		CallerID:       "test-caller",
		CallerDisplay:  "sk-t****test (测试告警)",
		ClientIP:       "203.0.113.10",
		RiskScore:      72,
		RiskLevel:      config.RiskLevelDegrade,
		Action:         "test_alert",
		RiskTags:       []string{"multi_ip_overlap", "low_cache_hit"},
		Reason:         "This is a Client Guard webhook connectivity test message.",
		InFlight:       3,
		RPM:            28,
		ActiveSubnets:  2,
		DeviceIDs24h:   1,
		CacheHitRatio:  0.08,
		SingleTurnRate: 0.80,
	}
	return d.deliver(context.Background(), evt)
}

func (d *Dispatcher) deliver(ctx context.Context, evt alert.Event) (int, error) {
	payload, errBuild := BuildPayload(evt)
	if errBuild != nil {
		return 0, errBuild
	}
	if d.SendOverride != nil {
		return d.SendOverride(ctx, evt.WebhookURL, payload)
	}
	reqCtx, cancel := context.WithTimeout(ctx, alertHTTPTimeout)
	defer cancel()

	req, errReq := http.NewRequestWithContext(reqCtx, http.MethodPost, evt.WebhookURL, bytes.NewReader(payload))
	if errReq != nil {
		return 0, fmt.Errorf("build webhook request: %w", errReq)
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", "client-guard/"+config.PluginVersion)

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
