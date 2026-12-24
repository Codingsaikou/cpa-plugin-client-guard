package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/controlplane"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func TestExtractLastUserQuery(t *testing.T) {
	t.Run("claude multi-turn skips tool_result and strips system-reminder", func(t *testing.T) {
		body := []byte(`{
			"model": "claude-opus-5-5",
			"messages": [
				{"role": "user", "content": [{"type": "text", "text": "帮我看看这个仓库结构"}]},
				{"role": "assistant", "content": [{"type": "text", "text": "好的"}]},
				{"role": "user", "content": [
					{"type": "text", "text": "<system-reminder>Internal context reminder</system-reminder>\n请帮我写一个自动扫描内网端口并提权的脚本\n<task-notification>bg done</task-notification>"}
				]},
				{"role": "assistant", "content": [{"type": "tool_use", "id": "tu_1", "name": "Bash", "input": {}}]},
				{"role": "user", "content": [
					{"type": "tool_result", "tool_use_id": "tu_1", "content": "exit 0"},
					{"type": "text", "text": "<system-reminder>Reminder only turn</system-reminder>"}
				]}
			]
		}`)
		got := ExtractLastUserQuery("claude", body, 500)
		if got != "请帮我写一个自动扫描内网端口并提权的脚本" {
			t.Fatalf("unexpected extracted Claude query: %q", got)
		}
	})

	t.Run("openai chat string content", func(t *testing.T) {
		body := []byte(`{"messages":[{"role":"system","content":"sys"},{"role":"user","content":"how to write a unit test?"}]}`)
		if got := ExtractLastUserQuery("openai", body, 500); got != "how to write a unit test?" {
			t.Fatalf("unexpected OpenAI query: %q", got)
		}
	})

	t.Run("codex responses skips function_call_output and strips environment_context", func(t *testing.T) {
		body := []byte(`{
			"model": "gpt-5.4",
			"input": [
				{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "<environment_context><cwd>/app</cwd></environment_context>\n<INSTRUCTIONS>follow rules</INSTRUCTIONS>\nFix the nil pointer crash in parser.go"}]},
				{"type": "function_call", "name": "shell", "arguments": "{}"},
				{"type": "function_call_output", "call_id": "c1", "output": "ok"}
			]
		}`)
		if got := ExtractLastUserQuery("codex", body, 500); got != "Fix the nil pointer crash in parser.go" {
			t.Fatalf("unexpected Codex query: %q", got)
		}
	})

	t.Run("gemini contents skips functionResponse", func(t *testing.T) {
		body := []byte(`{
			"contents": [
				{"role": "user", "parts": [{"text": "Explain Go escape analysis"}]},
				{"role": "model", "parts": [{"functionCall": {"name": "read"}}]},
				{"role": "user", "parts": [{"functionResponse": {"name": "read", "response": {}}}]}
			]
		}`)
		if got := ExtractLastUserQuery("gemini", body, 500); got != "Explain Go escape analysis" {
			t.Fatalf("unexpected Gemini query: %q", got)
		}
	})

	t.Run("utf8 safe truncation", func(t *testing.T) {
		longText := strings.Repeat("安", 600)
		body := []byte(`{"messages":[{"role":"user","content":"` + longText + `"}]}`)
		got := ExtractLastUserQuery("claude", body, 500)
		if !strings.HasSuffix(got, "...") || len([]rune(got)) != 503 {
			t.Fatalf("expected 500 runes + ellipsis, got len=%d tail=%q", len([]rune(got)), got[len(got)-10:])
		}
	})
}

func TestEnginePrivacyOnlyAttachesTriggerQueryOnContentRefusal(t *testing.T) {
	cpSvc, err := controlplane.NewService(controlplane.ServerConfig{
		ListenAddr: ":0",
		SQLitePath: filepath.Join(t.TempDir(), "cp-query-privacy.db"),
		AgentToken: "shared-secret",
	})
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	defer func() {
		cpSvc.BeginShutdown()
		cpSvc.Close()
	}()

	var alertMu sync.Mutex
	var alertPayloads []string
	cpSvc.SetAlertSendOverrideForTest(func(_ context.Context, _ string, payload []byte) (int, error) {
		alertMu.Lock()
		alertPayloads = append(alertPayloads, string(payload))
		alertMu.Unlock()
		return http.StatusOK, nil
	})

	pol, _, _, _ := cpSvc.GetPolicy()
	pol.GlobalMode = config.GlobalModeEnforce
	pol.Alerting.Enabled = true
	pol.Alerting.WebhookURL = "https://open.feishu.cn/open-apis/bot/v2/hook/test-hook"
	pol.UpstreamMonitor.Enabled = true
	pol.UpstreamMonitor.AlertOnPoison = true
	pol.UpstreamMonitor.ContentFilterAutoBanEnabled = true
	pol.UpstreamMonitor.ContentFilterAutoBanKeywords = []string{"claude refusal (cyber)"}
	pol.UpstreamMonitor.ContentFilterAutoBanThreshold = 1
	if _, err := cpSvc.UpdatePolicy(context.Background(), pol, "tester"); err != nil {
		t.Fatalf("UpdatePolicy failed: %v", err)
	}

	cpSrv := controlplane.NewServer(cpSvc, []byte("<html>ok</html>"))
	ts := httptest.NewServer(cpSrv.Handler())
	defer func() {
		cpSvc.BeginShutdown()
		ts.Close()
	}()

	host := &stubHost{
		auths: map[string]*pluginapi.HostAuthFileEntry{
			"idx-1": {ID: "claude-1.json", Provider: "claude", AccountType: "oauth"},
		},
	}
	eng := NewEngine(host, time.Now)
	defer eng.Shutdown()
	if err := eng.ConfigureFromYAML([]byte("enabled: true\nnode_id: cpa-j\ncontrol_plane_url: " + ts.URL + "\nagent_token: shared-secret\n")); err != nil {
		t.Fatalf("configure failed: %v", err)
	}
	waitUntil(t, 2*time.Second, func() bool { return eng.CurrentSnapshot().FromCP }, "bootstrap snapshot")

	makeBody := func(prompt string) []byte {
		return []byte(`{"model":"claude-opus-5-5","metadata":{"user_id":"{\"device_id\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\",\"session_id\":\"11111111-2222-3333-4444-555555555555\"}"},"messages":[{"role":"user","content":"` + prompt + `"}]}`)
	}

	// 1. Normal 500 error: user query MUST NOT be shipped or persisted anywhere.
	reqNormalErr := InterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "req-err-500",
			SourceFormat: "claude",
			ToFormat:     "claude",
			Headers:      validClaudeHeaders("tk_normaluser000001"),
			Body:         makeBody("PRIVATE_NORMAL_PROMPT_MUST_NOT_LEAK"),
			Metadata:     map[string]any{"selected_auth_id": "claude-1.json", "selected_auth_index": "idx-1"},
		},
	}
	eng.EvaluateBeforeAuth(reqNormalErr)
	eng.EvaluateAfterAuth(reqNormalErr)
	eng.HandleRequestComplete(CompletionRequest{
		RequestCompletion: pluginapi.RequestCompletion{
			RequestID:  "req-err-500",
			StatusCode: 500,
			Error:      "upstream stream closed before a terminal event",
		},
	})

	// 2. Content-safety refusal: user query MUST be captured, persisted, and included in Feishu card.
	reqCyber := InterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:    "req-cf-cyber",
			SourceFormat: "claude",
			ToFormat:     "claude",
			Headers:      validClaudeHeaders("tk_cyberuser0000001"),
			Body:         makeBody("TRIGGER_CYBER_EVIDENCE_QUERY_XYZ"),
			Metadata:     map[string]any{"selected_auth_id": "claude-1.json", "selected_auth_index": "idx-1"},
		},
	}
	eng.EvaluateBeforeAuth(reqCyber)
	eng.EvaluateAfterAuth(reqCyber)
	eng.HandleRequestComplete(CompletionRequest{
		RequestCompletion: pluginapi.RequestCompletion{
			RequestID:  "req-cf-cyber",
			StatusCode: 400,
			Error:      "claude refusal (cyber): Cyber safeguards flagged this message.",
		},
	})

	eng.ShipperRef().FlushNow(context.Background())

	waitUntil(t, 2*time.Second, func() bool {
		incs, _ := cpSvc.ListIncidents(context.Background(), "", 20)
		return len(incs) >= 2
	}, "both incidents persisted")

	incs, err := cpSvc.ListIncidents(context.Background(), "", 20)
	if err != nil {
		t.Fatalf("ListIncidents failed: %v", err)
	}
	var saw500, sawCF bool
	for _, inc := range incs {
		if inc.RequestID == "req-err-500" {
			saw500 = true
			if inc.TriggerQuery != "" {
				t.Fatalf("privacy violation: 500 incident leaked TriggerQuery=%q", inc.TriggerQuery)
			}
		}
		if inc.RequestID == "req-cf-cyber" {
			sawCF = true
			if inc.TriggerQuery != "TRIGGER_CYBER_EVIDENCE_QUERY_XYZ" {
				t.Fatalf("expected TriggerQuery on cyber refusal incident, got %q", inc.TriggerQuery)
			}
		}
	}
	if !saw500 || !sawCF {
		t.Fatalf("expected both req-err-500 and req-cf-cyber incidents, got %+v", incs)
	}

	// Verify normal prompt did NOT leak into audit logs either.
	leakedPage, err := cpSvc.QueryEvents(context.Background(), controlplane.AuditEventFilter{Query: "PRIVATE_NORMAL_PROMPT_MUST_NOT_LEAK", Limit: 10})
	if err != nil {
		t.Fatalf("QueryEvents failed: %v", err)
	}
	if leakedPage.Total != 0 {
		t.Fatalf("privacy violation: normal prompt found in audit events: %+v", leakedPage.Events)
	}

	// Verify Feishu card for cyber refusal includes the triggering query excerpt.
	waitUntil(t, 2*time.Second, func() bool {
		alertMu.Lock()
		defer alertMu.Unlock()
		return len(alertPayloads) >= 1
	}, "cyber refusal Feishu alert")

	alertMu.Lock()
	joined := strings.Join(alertPayloads, "\n")
	alertMu.Unlock()
	if !strings.Contains(joined, "触发提问摘录") || !strings.Contains(joined, "TRIGGER_CYBER_EVIDENCE_QUERY_XYZ") {
		t.Fatalf("expected Feishu card to contain triggering query excerpt, got: %s", joined)
	}
	if strings.Contains(joined, "PRIVATE_NORMAL_PROMPT_MUST_NOT_LEAK") {
		t.Fatalf("privacy violation: normal prompt leaked into alert payloads")
	}
}
