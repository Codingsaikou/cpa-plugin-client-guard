package upstream

import (
	"strings"
	"testing"
	"time"
)

func TestSanitizeErrorSummary(t *testing.T) {
	tests := []struct {
		name      string
		in        string
		wantParts []string
		banParts  []string
	}{
		{
			name:      "plain JSON untouched",
			in:        `{"type":"error","error":{"type":"invalid_request_error","message":"Output blocked by content filtering policy"}}`,
			wantParts: []string{`"invalid_request_error"`, `Output blocked by content filtering policy`},
		},
		{
			name:      "plain text with angle brackets untouched",
			in:        `Post "https://api.anthropic.com/v1/messages": socks connect tcp 1.2.3.4:9004->api.anthropic.com:443: retry < 3`,
			wantParts: []string{`socks connect tcp`, `retry < 3`},
		},
		{
			name: "raw cloudflare 504 html",
			in: "<html>\r\n<head><title>504 Gateway Time-out</title></head>\r\n<body>\r\n" +
				"<center><h1>504 Gateway Time-out</h1></center>\r\n<hr><center>cloudflare</center>\r\n</body>\r\n</html>",
			wantParts: []string{"504 Gateway Time-out", "(Cloudflare)"},
			banParts:  []string{"<html>", "<head>", "<center>", "<h1>"},
		},
		{
			name: "stylized cloudflare 502 with css and ray id",
			in: `<!DOCTYPE html><html lang="en-US"><head><title>chatgpt.com | 502: Bad gateway</title>` +
				`<style>body{margin:0;padding:0;font-family:sans-serif;}</style></head>` +
				`<body><h1>Bad gateway</h1><div>Cloudflare Ray ID: <strong class="font-semibold">9a1b2c3d4e5f6789</strong></div></body></html>`,
			wantParts: []string{"chatgpt.com | 502: Bad gateway", "Cloudflare Ray ID: 9a1b2c3d4e5f6789"},
			banParts:  []string{"<!DOCTYPE", "<style>", "font-family", "<body>"},
		},
		{
			name: "auth_unavailable wrapping truncated cloudflare html",
			in: `auth_unavailable: no auth available (providers=codex, model=gpt-5.4; last upstream error: ` +
				`<!DOCTYPE html><html><head><title>504 Gateway Time-out</title><style>body{color:#333;background:#fff;`,
			wantParts: []string{
				"auth_unavailable: no auth available (providers=codex, model=gpt-5.4; last upstream error: 504 Gateway Time-out)",
			},
			banParts: []string{"<!DOCTYPE", "<style>", "background:#fff"},
		},
		{
			name: "auth_unavailable wrapping complete html",
			in: `auth_unavailable: no auth available (providers=codex, model=gpt-5.4; last upstream error: ` +
				`<html><head><title>502 Bad Gateway</title></head><body><center>cloudflare</center></body></html>)`,
			wantParts: []string{
				"auth_unavailable: no auth available (providers=codex, model=gpt-5.4; last upstream error: 502 Bad Gateway (Cloudflare))",
			},
			banParts: []string{"<html>", "<head>", "<center>"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := SanitizeErrorSummary(tc.in)
			for _, p := range tc.wantParts {
				if !strings.Contains(got, p) {
					t.Fatalf("expected sanitized summary to contain %q, got %q", p, got)
				}
			}
			for _, b := range tc.banParts {
				if strings.Contains(got, b) {
					t.Fatalf("expected sanitized summary NOT to contain %q, got %q", b, got)
				}
			}
			if again := SanitizeErrorSummary(got); again != got {
				t.Fatalf("SanitizeErrorSummary must be idempotent: first=%q second=%q", got, again)
			}
		})
	}
}

func TestMonitorRecordSanitizesHTMLAndRestrictsTriggerQuery(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	m := NewMonitor(func() time.Time { return now })

	// 1. Non-content-filter 504 HTML error: HTML is sanitized AND TriggerQuery MUST be stripped.
	inc504, _ := m.Record(nil, "cpa-a", CompletionInput{
		StatusCode:     504,
		TargetProvider: "codex",
		TargetAuthID:   "codex-1.json",
		TargetAuthType: "oauth",
		Error:          `<!DOCTYPE html><html><head><title>504 Gateway Time-out</title><style>body{}</style></head><body>cloudflare</body></html>`,
		TriggerQuery:   "secret normal prompt that must never persist",
	})
	if strings.Contains(inc504.ErrorSummary, "<style>") || !strings.Contains(inc504.ErrorSummary, "504 Gateway Time-out") {
		t.Fatalf("expected clean sanitized 504 summary, got %q", inc504.ErrorSummary)
	}
	if inc504.TriggerQuery != "" {
		t.Fatalf("TriggerQuery must be empty on non-content-filter incident, got %q", inc504.TriggerQuery)
	}

	// 2. Poison 401 error: TriggerQuery MUST be stripped.
	inc401, _ := m.Record(nil, "cpa-a", CompletionInput{
		StatusCode:     401,
		TargetProvider: "claude",
		TargetAuthType: "oauth",
		Error:          "authentication_error",
		TriggerQuery:   "should not persist on 401",
	})
	if inc401.Category != CategoryPoison || inc401.TriggerQuery != "" {
		t.Fatalf("expected poison with empty TriggerQuery, got cat=%q query=%q", inc401.Category, inc401.TriggerQuery)
	}

	// 3. Content-safety refusal: TriggerQuery is preserved and safely truncated to <=500 runes.
	longPrompt := strings.Repeat("测试提问", 200) // 800 runes
	incCF, _ := m.Record(nil, "cpa-j", CompletionInput{
		StatusCode:     400,
		TargetProvider: "claude",
		TargetAuthType: "oauth",
		Error:          "claude refusal (cyber): Cyber safeguards flagged this message.",
		TriggerQuery:   longPrompt,
	})
	if incCF.Category != CategoryContentFilter {
		t.Fatalf("expected CategoryContentFilter, got %q", incCF.Category)
	}
	if incCF.TriggerQuery == "" || !strings.HasSuffix(incCF.TriggerQuery, "...") {
		t.Fatalf("expected truncated TriggerQuery on content_filter, got %q", incCF.TriggerQuery)
	}
	if runeLen := len([]rune(incCF.TriggerQuery)); runeLen > maxTriggerQueryRunes+3 {
		t.Fatalf("expected TriggerQuery <= %d runes, got %d", maxTriggerQueryRunes+3, runeLen)
	}
}
