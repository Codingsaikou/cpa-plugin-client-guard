package webhook_test

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/alert"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/infra/alert/webhook"
)

func TestAlertDispatcherFeishuCardAndCooldown(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	d := webhook.NewDispatcher(func() time.Time { return now })
	defer d.Shutdown()

	var mu sync.Mutex
	var sentBodies [][]byte
	doneCh := make(chan struct{}, 4)
	d.SendOverride = func(_ context.Context, _ string, payload []byte) (int, error) {
		mu.Lock()
		sentBodies = append(sentBodies, append([]byte(nil), payload...))
		mu.Unlock()
		doneCh <- struct{}{}
		return http.StatusOK, nil
	}

	cfg := config.AlertingConfig{
		Enabled:         true,
		WebhookURL:      "https://open.feishu.cn/open-apis/bot/v2/hook/test-token",
		MinLevel:        config.RiskLevelDegrade,
		CooldownSeconds: 300,
	}
	evt := alert.Event{
		PluginID:      "client-guard",
		CallerID:      "key:abc123",
		CallerDisplay: "sk-a****1234",
		RiskScore:     78,
		RiskLevel:     config.RiskLevelDegrade,
		Action:        config.ActionDegrade,
		RiskTags:      []string{"device_id_explosion"},
		Reason:        "3 distinct devices",
	}

	if !d.Enqueue(cfg, evt) {
		t.Fatal("first alert should be enqueued")
	}
	if d.Enqueue(cfg, evt) {
		t.Fatal("second alert within cooldown should be suppressed")
	}

	select {
	case <-doneCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for async alert delivery")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(sentBodies) != 1 || !strings.Contains(string(sentBodies[0]), `"msg_type":"interactive"`) {
		t.Fatalf("expected Feishu interactive card payload, got %d payloads: %s", len(sentBodies), string(sentBodies[0]))
	}
}

func TestBuildPayloadContentFilterTriggerQuery(t *testing.T) {
	evt := alert.Event{
		WebhookURL:     "https://open.feishu.cn/open-apis/bot/v2/hook/test-token",
		Timestamp:      time.Date(2026, 12, 25, 1, 0, 0, 0, time.UTC),
		PluginID:       "client-guard",
		NodeID:         "cpa-j",
		CallerID:       "user:33",
		CallerDisplay:  "heige_internal",
		Action:         "upstream_content_filter_banned",
		RiskLevel:      config.RiskLevelBlock,
		TargetProvider: "claude",
		TargetAuthID:   "claude-j.json",
		TargetAuthType: "oauth",
		StatusCode:     400,
		Reason:         "claude refusal (cyber): Cyber safeguards flagged this message.",
		TriggerQuery:   "run `exploit`\nline two",
	}
	raw, err := webhook.BuildPayload(evt)
	if err != nil {
		t.Fatalf("BuildPayload failed: %v", err)
	}
	body := string(raw)
	if !strings.Contains(body, "触发提问摘录") || !strings.Contains(body, "run 'exploit' line two") {
		t.Fatalf("expected sanitized trigger_query line in Feishu card, got: %s", body)
	}
}
