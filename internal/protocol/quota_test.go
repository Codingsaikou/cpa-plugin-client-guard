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

func TestOAuthQuotaGuardNodeOverrides(t *testing.T) {
	intPtr := func(v int) *int { return &v }
	boolPtr := func(v bool) *bool { return &v }

	raw := OAuthQuotaGuardConfig{
		Enabled:              true,
		Warn5hPercent:        85,
		Warn7dPercent:        85,
		Warn1hBurnPercent:    35,
		Protect5hPercent:     95,
		Protect7dPercent:     95,
		BlockSingleOnProtect: false,
		NodeOverrides: map[string]OAuthQuotaNodeOverride{
			"cpa-pro": {
				Warn5hPercent:        intPtr(70),
				Protect5hPercent:     intPtr(80),
				BlockSingleOnProtect: boolPtr(true),
				MaxConcurrency:       intPtr(3),
			},
			"cpa-vip": {
				Protect5hPercent: intPtr(99),
				Protect7dPercent: intPtr(0), // explicit disable
				MaxConcurrency:   intPtr(0), // explicit unlimited
			},
			"cpa-off": {
				Enabled:        boolPtr(false),
				MaxConcurrency: intPtr(12),
			},
			"cpa-empty": {}, // must be pruned by NormalizeOAuthQuotaGuard
		},
	}

	norm := NormalizeOAuthQuotaGuard(raw)
	if _, exists := norm.NodeOverrides["cpa-empty"]; exists {
		t.Fatalf("expected empty node override to be pruned")
	}

	// Default node inherits globals.
	def := norm.EffectiveForNode("cpa-default")
	if !def.Enabled || def.Protect5hPercent != 95 || def.BlockSingleOnProtect {
		t.Fatalf("unexpected default effective quota config: %+v", def)
	}
	if got := norm.EffectiveMaxConcurrencyForNode("cpa-default", 8); got != 8 {
		t.Fatalf("expected default max concurrency 8, got %d", got)
	}

	// Tighter node override replaces global thresholds.
	pro := norm.EffectiveForNode("cpa-pro")
	if pro.Warn5hPercent != 70 || pro.Protect5hPercent != 80 || pro.Protect7dPercent != 95 || !pro.BlockSingleOnProtect {
		t.Fatalf("unexpected cpa-pro effective quota config: %+v", pro)
	}
	if got := norm.EffectiveMaxConcurrencyForNode("cpa-pro", 8); got != 3 {
		t.Fatalf("expected cpa-pro max concurrency 3, got %d", got)
	}

	// Looser node override + explicit 0 disables replace global without stacking.
	vip := norm.EffectiveForNode("CPA-VIP") // case-insensitive lookup
	if vip.Protect5hPercent != 99 || vip.Protect7dPercent != 0 || vip.Warn5hPercent != 85 {
		t.Fatalf("unexpected cpa-vip effective quota config: %+v", vip)
	}
	if got := norm.EffectiveMaxConcurrencyForNode("cpa-vip", 8); got != 0 {
		t.Fatalf("expected cpa-vip explicit 0 max concurrency, got %d", got)
	}

	// Disabled quota monitoring still honors explicit MaxConcurrency override.
	off := norm.EffectiveForNode("cpa-off")
	if off.Enabled {
		t.Fatalf("expected cpa-off quota monitoring disabled")
	}
	if got := norm.EffectiveMaxConcurrencyForNode("cpa-off", 8); got != 12 {
		t.Fatalf("expected cpa-off max concurrency 12 even with quota disabled, got %d", got)
	}
}
