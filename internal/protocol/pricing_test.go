package protocol

import (
	"math"
	"testing"
	"time"
)

func TestEstimateUsageCostUSD(t *testing.T) {
	// Claude Opus 4.6 / 5.5: $5/MTok input, $25/MTok output, $0.50 cache read, $6.25 5m write, $10 1h write.
	cost := EstimateUsageCostUSD("claude-opus-5-5", "claude", 1_000_000, 100_000, 2_000_000, 500_000, 200_000, 300_000, false)
	if math.Abs(cost-12.75) > 1e-6 {
		t.Fatalf("opus cost = %.6f, want 12.75", cost)
	}

	// Legacy v3.8 agent without 5m/1h split bills CacheCreation at 5m rate.
	legacy := EstimateUsageCostUSD("claude-sonnet-4-6", "claude", 1_000_000, 1_000_000, 0, 1_000_000, 0, 0, false)
	if math.Abs(legacy-21.75) > 1e-6 {
		t.Fatalf("sonnet legacy cost = %.6f, want 21.75", legacy)
	}

	// OpenAI/Codex cacheInclusive subtracts cached tokens from input tokens so they are not double-counted.
	codex := EstimateUsageCostUSD("gpt-5-codex", "codex", 1_000_000, 100_000, 800_000, 0, 0, 0, true)
	if math.Abs(codex-1.35) > 1e-6 {
		t.Fatalf("codex cost = %.6f, want 1.35", codex)
	}
}

func TestNextCSTDayResumeAt(t *testing.T) {
	now := time.Date(2026, 12, 31, 15, 30, 0, 0, CSTLocation)
	got := NextCSTDayResumeAt(now)
	want := time.Date(2027, 1, 1, 0, 1, 0, 0, CSTLocation).UTC()
	if !got.Equal(want) {
		t.Fatalf("NextCSTDayResumeAt = %v, want %v", got, want)
	}
	if DayKeyCST(now) != "2026-12-31" {
		t.Fatalf("DayKeyCST = %q, want 2026-12-31", DayKeyCST(now))
	}
}

func TestEffectiveOverlapAlertDefaults(t *testing.T) {
	cfg := DefaultOAuthQuotaGuardConfig()
	en, mins, reqs := cfg.EffectiveOverlapAlert()
	if !en || mins != 20 || reqs != 180 {
		t.Fatalf("defaults = (%v, %d, %d), want (true, 20, 180)", en, mins, reqs)
	}
	off := false
	cfg.OverlapAlertEnabled = &off
	en2, _, _ := cfg.EffectiveOverlapAlert()
	if en2 {
		t.Fatalf("expected disabled when OverlapAlertEnabled=false")
	}
}
