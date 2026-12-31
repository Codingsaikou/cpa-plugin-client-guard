package protocol

import (
	"math"
	"testing"
	"time"
)

func TestEstimateUsageCostUSD(t *testing.T) {
	// Claude Opus 4.6 / 5.5: $5/MTok input, $25/MTok output, $0.50 cache read, $6.25 5m write, $10 1h write.
	cost := EstimateUsageCostUSD("claude-opus-5-5", "claude", 1_000_000, 100_000, 2_000_000, 500_000, 200_000, 300_000, false)
	// 5.0 + 2.5 + 1.0 + (0.2*6.25=1.25) + (0.3*10=3.0) = 12.75
	if math.Abs(cost-12.75) > 1e-6 {
		t.Fatalf("opus cost = %.6f, want 12.75", cost)
	}

	// Legacy v3.8 agent without 5m/1h split bills CacheCreation at 5m rate.
	legacy := EstimateUsageCostUSD("claude-sonnet-4-6", "claude", 1_000_000, 1_000_000, 0, 1_000_000, 0, 0, false)
	// 3.0 + 15.0 + 3.75 = 21.75
	if math.Abs(legacy-21.75) > 1e-6 {
		t.Fatalf("sonnet legacy cost = %.6f, want 21.75", legacy)
	}

	// OpenAI/Codex cacheInclusive subtracts cached tokens from input tokens so they are not double-counted.
	codex := EstimateUsageCostUSD("gpt-5-codex", "codex", 1_000_000, 100_000, 800_000, 0, 0, 0, true)
	// (0.2 * 1.25 = 0.25) + (0.1 * 10 = 1.0) + (0.8 * 0.125 = 0.10) = 1.35
	if math.Abs(codex-1.35) > 1e-6 {
		t.Fatalf("codex cost = %.6f, want 1.35", codex)
	}
}

func TestResolveDailyBudgetRampAndMidpoints(t *testing.T) {
	day1 := time.Date(2026, 12, 1, 10, 0, 0, 0, CSTLocation)

	proOv := OAuthQuotaNodeOverride{
		DailyBudgetMode: DailyBudgetModeRamp,
		AccountTier:     AccountTierPro,
		PoolType:        PoolTypeShared,
	}

	// Day 1-2: warmup ($38)
	r1 := ResolveDailyBudget(proOv, "auth-a", day1, day1.Add(6*time.Hour), false)
	if !r1.Active || r1.Stage != RampStageWarmup || r1.LimitUSD != 38 {
		t.Fatalf("day1 = %+v, want warmup $38", r1)
	}
	r2 := ResolveDailyBudget(proOv, "auth-a", day1, day1.AddDate(0, 0, 1), false)
	if !r2.Active || r2.Stage != RampStageWarmup || r2.LimitUSD != 38 {
		t.Fatalf("day2 = %+v, want warmup $38", r2)
	}

	// Day 3-4: half ($65)
	r3 := ResolveDailyBudget(proOv, "auth-a", day1, day1.AddDate(0, 0, 2), false)
	if !r3.Active || r3.Stage != RampStageHalf || r3.LimitUSD != 65 {
		t.Fatalf("day3 = %+v, want half $65", r3)
	}
	r4 := ResolveDailyBudget(proOv, "auth-a", day1, day1.AddDate(0, 0, 3), false)
	if !r4.Active || r4.Stage != RampStageHalf || r4.LimitUSD != 65 {
		t.Fatalf("day4 = %+v, want half $65", r4)
	}

	// Day 5+: steady shared ($70)
	r5 := ResolveDailyBudget(proOv, "auth-a", day1, day1.AddDate(0, 0, 4), false)
	if !r5.Active || r5.Stage != RampStageSteady || r5.LimitUSD != 70 {
		t.Fatalf("day5 = %+v, want steady $70", r5)
	}

	// Dedicated steady ($100)
	proDed := proOv
	proDed.PoolType = PoolTypeDedicated
	rDed := ResolveDailyBudget(proDed, "auth-a", day1, day1.AddDate(0, 0, 5), false)
	if rDed.Stage != RampStageSteady || rDed.LimitUSD != 100 {
		t.Fatalf("pro dedicated = %+v, want steady $100", rDed)
	}

	// Dormant mature account (>7d old, prior 4d < $15/day) -> wakeup Day 1 ($55)
	rWake := ResolveDailyBudget(proOv, "auth-a", day1, day1.AddDate(0, 0, 10), true)
	if rWake.Stage != RampStageWakeup || rWake.LimitUSD != 55 {
		t.Fatalf("pro wakeup = %+v, want wakeup $55", rWake)
	}

	// MatureAuthID skips 4-day ramp for that specific auth, but a swapped new auth starts at Day 1.
	matureOv := proOv
	matureOv.MatureAuthID = "auth-old"
	rMature := ResolveDailyBudget(matureOv, "auth-old", day1, day1, false)
	if rMature.Stage != RampStageSteady || rMature.LimitUSD != 70 {
		t.Fatalf("mature auth = %+v, want steady $70", rMature)
	}
	rSwapped := ResolveDailyBudget(matureOv, "auth-brand-new", day1, day1, false)
	if rSwapped.Stage != RampStageWarmup || rSwapped.LimitUSD != 38 {
		t.Fatalf("swapped new auth = %+v, want warmup $38", rSwapped)
	}

	// Verify Max 5x and Max 20x midpoints.
	max5, ok5 := LookupRampProfile(AccountTierMax5x)
	if !ok5 || max5.WarmupUSD != 100 || max5.HalfUSD != 190 || max5.SteadySharedUSD != 200 || max5.SteadyDedicatedUSD != 315 || max5.WakeupUSD != 160 {
		t.Fatalf("unexpected max_5x profile: %+v", max5)
	}
	max20, ok20 := LookupRampProfile(AccountTierMax20x)
	if !ok20 || max20.WarmupUSD != 215 || max20.HalfUSD != 475 || max20.SteadySharedUSD != 400 || max20.SteadyDedicatedUSD != 800 || max20.WakeupUSD != 400 {
		t.Fatalf("unexpected max_20x profile: %+v", max20)
	}
}

func TestNextCSTDayResumeAt(t *testing.T) {
	// 2026-12-31 15:30 CST -> 2027-01-01 00:01 CST (2026-12-31 16:01 UTC)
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
