package protocol

import (
	"net/http"
	"testing"
	"time"
)

func TestParseQuotaHeadersClaude(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	reset5h := now.Add(2 * time.Hour).Unix()
	reset7d := now.Add(48 * time.Hour).Unix()

	h := http.Header{
		"anthropic-ratelimit-unified-5h-utilization": []string{"0.742"},
		"anthropic-ratelimit-unified-5h-reset":       []string{"1798120800"},
		"anthropic-ratelimit-unified-5h-status":      []string{"allowed_warning"},
		"anthropic-ratelimit-unified-7d-utilization": []string{"0.41"},
		"anthropic-ratelimit-unified-7d-reset":       []string{"1798286400"},
		"anthropic-ratelimit-unified-7d-status":      []string{"allowed"},
	}
	obs := ParseQuotaHeaders(h, now)
	if obs == nil {
		t.Fatalf("expected non-nil Claude quota observation")
	}
	if obs.Source != "claude" || !obs.Has5h || !obs.Has7d {
		t.Fatalf("unexpected observation metadata: %+v", obs)
	}
	if obs.Used5hPct != 74.2 || obs.Used7dPct != 41.0 {
		t.Fatalf("expected 74.2 / 41.0, got %.1f / %.1f", obs.Used5hPct, obs.Used7dPct)
	}
	if obs.Status5h != "allowed_warning" || obs.Status7d != "allowed" {
		t.Fatalf("unexpected statuses: %+v", obs)
	}
	if obs.Reset5hAt == nil || obs.Reset5hAt.Unix() != reset5h {
		t.Fatalf("expected 5h reset %d, got %v", reset5h, obs.Reset5hAt)
	}
	if obs.Reset7dAt == nil || obs.Reset7dAt.Unix() != reset7d {
		t.Fatalf("expected 7d reset %d, got %v", reset7d, obs.Reset7dAt)
	}

	// Rejected status without explicit utilization header implies 100%.
	rej := ParseQuotaHeaders(http.Header{
		"Anthropic-Ratelimit-Unified-5h-Status": []string{"rejected"},
	}, now)
	if rej == nil || !rej.Has5h || rej.Used5hPct != 100 {
		t.Fatalf("expected 100%% on rejected 5h status, got %+v", rej)
	}
}

func TestParseQuotaHeadersCodex(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	h := http.Header{
		"X-Codex-Primary-Used-Percent":          []string{"68.5"},
		"X-Codex-Primary-Window-Minutes":        []string{"300"},
		"X-Codex-Primary-Reset-After-Seconds":   []string{"7200"},
		"X-Codex-Secondary-Used-Percent":        []string{"82"},
		"X-Codex-Secondary-Window-Minutes":      []string{"10080"},
		"X-Codex-Secondary-Reset-After-Seconds": []string{"172800"},
	}
	obs := ParseQuotaHeaders(h, now)
	if obs == nil || obs.Source != "codex" {
		t.Fatalf("expected codex observation, got %+v", obs)
	}
	if !obs.Has5h || obs.Used5hPct != 68.5 || !obs.Has7d || obs.Used7dPct != 82.0 {
		t.Fatalf("unexpected codex percentages: %+v", obs)
	}
	if obs.Reset5hAt == nil || !obs.Reset5hAt.Equal(now.Add(2*time.Hour)) {
		t.Fatalf("unexpected codex 5h reset: %v", obs.Reset5hAt)
	}

	// Primary-only 7d window maps cleanly to 7d.
	only7d := ParseQuotaHeaders(http.Header{
		"X-Codex-Primary-Used-Percent":   []string{"55"},
		"X-Codex-Primary-Window-Minutes": []string{"10080"},
	}, now)
	if only7d == nil || only7d.Has5h || !only7d.Has7d || only7d.Used7dPct != 55 {
		t.Fatalf("expected 7d-only mapping, got %+v", only7d)
	}
}
