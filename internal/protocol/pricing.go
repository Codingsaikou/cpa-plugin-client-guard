package protocol

import (
	"math"
	"strings"
	"time"
)

const (
	DailyBudgetModeOff   = ""
	DailyBudgetModeFixed = "fixed"
	DailyBudgetModeRamp  = "ramp"

	AccountTierPro    = "pro"
	AccountTierMax5x  = "max_5x"
	AccountTierMax20x = "max_20x"

	PoolTypeShared    = "shared"
	PoolTypeDedicated = "dedicated"

	RampStageOff    = ""
	RampStageFixed  = "fixed"
	RampStageWarmup = "warmup"
	RampStageHalf   = "half"
	RampStageSteady = "steady"
	RampStageWakeup = "wakeup"

	DailyBudgetWarnRatio   = 0.85
	DormantMinAgeDays      = 7
	DormantConsecutiveDays = 4
	DormantDailyMaxUSD     = 15.0
)

// ModelPricing holds official upstream API list prices in USD per 1M tokens.
type ModelPricing struct {
	InputPerMTok        float64
	OutputPerMTok       float64
	CacheReadPerMTok    float64
	CacheWrite5mPerMTok float64
	CacheWrite1hPerMTok float64
}

func makeClaudePricing(inputPerMTok, outputPerMTok float64) ModelPricing {
	return ModelPricing{
		InputPerMTok:        inputPerMTok,
		OutputPerMTok:       outputPerMTok,
		CacheReadPerMTok:    inputPerMTok * 0.10,
		CacheWrite5mPerMTok: inputPerMTok * 1.25,
		CacheWrite1hPerMTok: inputPerMTok * 2.00,
	}
}

func makeOpenAIPricing(inputPerMTok, outputPerMTok, cacheReadMultiplier float64) ModelPricing {
	return ModelPricing{
		InputPerMTok:        inputPerMTok,
		OutputPerMTok:       outputPerMTok,
		CacheReadPerMTok:    inputPerMTok * cacheReadMultiplier,
		CacheWrite5mPerMTok: inputPerMTok,
		CacheWrite1hPerMTok: inputPerMTok,
	}
}

// LookupModelPricing resolves official list prices (USD per 1M tokens) for a model/provider pair.
// Matches Anthropic and OpenAI official pricing tiers so estimated equivalent USD aligns with billing.
func LookupModelPricing(model, provider string) (ModelPricing, bool) {
	m := strings.ToLower(strings.TrimSpace(model))
	p := strings.ToLower(strings.TrimSpace(provider))

	// Claude models
	if strings.Contains(m, "claude") || strings.Contains(m, "opus") || strings.Contains(m, "sonnet") || strings.Contains(m, "haiku") || strings.Contains(m, "fable") || p == "claude" {
		switch {
		case strings.Contains(m, "opus-4-1") || strings.Contains(m, "opus-4-2025") || strings.Contains(m, "3-opus"):
			return makeClaudePricing(15.0, 75.0), true
		case strings.Contains(m, "opus") || strings.Contains(m, "fable"):
			// Opus 4.5 / 4.6 / 4.7 / 4.8 / 5.x / Fable 5.x ($5 / $25 per MTok)
			return makeClaudePricing(5.0, 25.0), true
		case strings.Contains(m, "sonnet"):
			return makeClaudePricing(3.0, 15.0), true
		case strings.Contains(m, "haiku-4") || strings.Contains(m, "4-5-haiku"):
			return makeClaudePricing(1.0, 5.0), true
		case strings.Contains(m, "3-5-haiku") || strings.Contains(m, "3.5-haiku"):
			return makeClaudePricing(0.80, 4.0), true
		case strings.Contains(m, "haiku"):
			return makeClaudePricing(0.25, 1.25), true
		default:
			// Safe default for unrecognized Claude models (Sonnet tier)
			return makeClaudePricing(3.0, 15.0), true
		}
	}

	// OpenAI / Codex models
	if strings.Contains(m, "gpt-") || strings.Contains(m, "codex") || strings.HasPrefix(m, "o1") || strings.HasPrefix(m, "o3") || strings.HasPrefix(m, "o4") || p == "codex" || p == "openai" {
		switch {
		case strings.Contains(m, "gpt-5-nano"):
			return makeOpenAIPricing(0.05, 0.40, 0.10), true
		case strings.Contains(m, "gpt-5-mini"):
			return makeOpenAIPricing(0.25, 2.00, 0.10), true
		case strings.Contains(m, "gpt-5") || strings.Contains(m, "codex"):
			return makeOpenAIPricing(1.25, 10.00, 0.10), true
		case strings.HasPrefix(m, "o4-mini") || strings.HasPrefix(m, "o3-mini") || strings.HasPrefix(m, "o1-mini"):
			return makeOpenAIPricing(1.10, 4.40, 0.25), true
		case strings.HasPrefix(m, "o3"):
			return makeOpenAIPricing(2.00, 8.00, 0.25), true
		case strings.HasPrefix(m, "o1"):
			return makeOpenAIPricing(15.0, 60.0, 0.50), true
		default:
			return makeOpenAIPricing(2.50, 10.00, 0.50), true
		}
	}

	return ModelPricing{}, false
}

// EstimateUsageCostUSD calculates official API-equivalent spend in USD for a single request.
func EstimateUsageCostUSD(
	model, provider string,
	inputTokens, outputTokens, cacheRead, cacheCreation, cacheCreate5m, cacheCreate1h int64,
	cacheInclusive bool,
) float64 {
	pricing, ok := LookupModelPricing(model, provider)
	if !ok {
		return 0
	}
	if inputTokens < 0 {
		inputTokens = 0
	}
	if outputTokens < 0 {
		outputTokens = 0
	}
	if cacheRead < 0 {
		cacheRead = 0
	}
	if cacheCreation < 0 {
		cacheCreation = 0
	}
	if cacheCreate5m < 0 {
		cacheCreate5m = 0
	}
	if cacheCreate1h < 0 {
		cacheCreate1h = 0
	}

	uncachedInput := inputTokens
	if cacheInclusive {
		uncachedInput = inputTokens - cacheRead
		if uncachedInput < 0 {
			uncachedInput = 0
		}
	}

	var cacheWriteUSD float64
	if cacheCreate5m > 0 || cacheCreate1h > 0 {
		cacheWriteUSD += float64(cacheCreate5m) * pricing.CacheWrite5mPerMTok / 1_000_000.0
		cacheWriteUSD += float64(cacheCreate1h) * pricing.CacheWrite1hPerMTok / 1_000_000.0
		rem := cacheCreation - cacheCreate5m - cacheCreate1h
		if rem > 0 {
			cacheWriteUSD += float64(rem) * pricing.CacheWrite5mPerMTok / 1_000_000.0
		}
	} else if cacheCreation > 0 {
		cacheWriteUSD += float64(cacheCreation) * pricing.CacheWrite5mPerMTok / 1_000_000.0
	}

	cost := float64(uncachedInput)*pricing.InputPerMTok/1_000_000.0 +
		float64(outputTokens)*pricing.OutputPerMTok/1_000_000.0 +
		float64(cacheRead)*pricing.CacheReadPerMTok/1_000_000.0 +
		cacheWriteUSD
	if math.IsNaN(cost) || math.IsInf(cost, 0) || cost < 0 {
		return 0
	}
	return cost
}

// RampProfile defines the midpoint daily equivalent USD limits for one subscription tier.
type RampProfile struct {
	WarmupUSD          float64 // Day 1 - Day 2
	HalfUSD            float64 // Day 3 - Day 4
	SteadySharedUSD    float64 // Day 5+ multi-user / cross-region pool
	SteadyDedicatedUSD float64 // Day 5+ aligned low-sharing mature account
	WakeupUSD          float64 // Dormant mature account (>7d old, >=4d idle <$15/d) Day 1 cap
}

// LookupRampProfile returns the midpoint ramp-up limits for Pro, Max 5x, or Max 20x tiers.
func LookupRampProfile(tier string) (RampProfile, bool) {
	switch NormalizeAccountTier(tier) {
	case AccountTierPro:
		return RampProfile{
			WarmupUSD:          38,
			HalfUSD:            65,
			SteadySharedUSD:    70,
			SteadyDedicatedUSD: 100,
			WakeupUSD:          55,
		}, true
	case AccountTierMax5x:
		return RampProfile{
			WarmupUSD:          100,
			HalfUSD:            190,
			SteadySharedUSD:    200,
			SteadyDedicatedUSD: 315,
			WakeupUSD:          160,
		}, true
	case AccountTierMax20x:
		return RampProfile{
			WarmupUSD:          215,
			HalfUSD:            475,
			SteadySharedUSD:    400,
			SteadyDedicatedUSD: 800,
			WakeupUSD:          400,
		}, true
	default:
		return RampProfile{}, false
	}
}

// NormalizeDailyBudgetMode normalizes daily_budget_mode into "", "fixed", or "ramp".
func NormalizeDailyBudgetMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case DailyBudgetModeFixed:
		return DailyBudgetModeFixed
	case DailyBudgetModeRamp:
		return DailyBudgetModeRamp
	default:
		return DailyBudgetModeOff
	}
}

// NormalizeAccountTier normalizes account_tier into "pro", "max_5x", "max_20x", or "".
func NormalizeAccountTier(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "pro", "claude_pro":
		return AccountTierPro
	case "max_5x", "max5x", "5x":
		return AccountTierMax5x
	case "max_20x", "max20x", "20x":
		return AccountTierMax20x
	default:
		return ""
	}
}

// NormalizePoolType normalizes pool_type into "shared" or "dedicated".
func NormalizePoolType(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), PoolTypeDedicated) {
		return PoolTypeDedicated
	}
	return PoolTypeShared
}

// DailyBudgetResolution holds the resolved daily spend cap and human-readable ramp-up stage.
type DailyBudgetResolution struct {
	Active     bool
	LimitUSD   float64
	Stage      string // fixed | warmup | half | steady | wakeup
	StageLabel string
	AgeDays    int
}

// CSTLocation is Asia/Shanghai (UTC+8), used as the natural-day boundary for daily budget accounting.
var CSTLocation = time.FixedZone("CST", 8*3600)

// DayKeyCST returns YYYY-MM-DD in CST (UTC+8).
func DayKeyCST(t time.Time) string {
	return t.In(CSTLocation).Format("2006-01-02")
}

// NextCSTDayResumeAt returns the next CST 00:01:00 timestamp in UTC for daily budget auto-resume.
func NextCSTDayResumeAt(now time.Time) time.Time {
	inCST := now.In(CSTLocation)
	nextMidnight := time.Date(inCST.Year(), inCST.Month(), inCST.Day()+1, 0, 1, 0, 0, CSTLocation)
	return nextMidnight.UTC()
}

// CalendarDaySpanCST returns the 1-based day number (Day 1 = same CST calendar day as firstSeen).
func CalendarDaySpanCST(firstSeen, now time.Time) int {
	if firstSeen.IsZero() {
		return 1
	}
	a := firstSeen.In(CSTLocation)
	b := now.In(CSTLocation)
	aStart := time.Date(a.Year(), a.Month(), a.Day(), 0, 0, 0, 0, CSTLocation)
	bStart := time.Date(b.Year(), b.Month(), b.Day(), 0, 0, 0, 0, CSTLocation)
	days := int(bStart.Sub(aStart)/(24*time.Hour)) + 1
	if days < 1 {
		return 1
	}
	return days
}

// ResolveDailyBudget computes the effective daily equivalent USD cap for an auth given a node override,
// the credential's first-seen age, and whether the immediately preceding 4 days were dormant (<$15/day).
func ResolveDailyBudget(ov OAuthQuotaNodeOverride, authID string, firstSeen, now time.Time, prior4DaysDormant bool) DailyBudgetResolution {
	mode := NormalizeDailyBudgetMode(ov.DailyBudgetMode)
	ageDays := CalendarDaySpanCST(firstSeen, now)

	switch mode {
	case DailyBudgetModeFixed:
		if ov.DailyBudgetUSD == nil || *ov.DailyBudgetUSD <= 0 {
			return DailyBudgetResolution{AgeDays: ageDays}
		}
		return DailyBudgetResolution{
			Active:     true,
			LimitUSD:   *ov.DailyBudgetUSD,
			Stage:      RampStageFixed,
			StageLabel: "固定上限",
			AgeDays:    ageDays,
		}

	case DailyBudgetModeRamp:
		prof, ok := LookupRampProfile(ov.AccountTier)
		if !ok {
			return DailyBudgetResolution{AgeDays: ageDays}
		}
		pool := NormalizePoolType(ov.PoolType)
		steady := prof.SteadySharedUSD
		if pool == PoolTypeDedicated {
			steady = prof.SteadyDedicatedUSD
		}

		isMarkedMature := strings.TrimSpace(ov.MatureAuthID) != "" &&
			strings.EqualFold(strings.TrimSpace(ov.MatureAuthID), strings.TrimSpace(authID))
		effectiveAge := ageDays
		if isMarkedMature && effectiveAge < 8 {
			effectiveAge = 8
		}

		// Dormant mature account wake-up: account older than 7 days that stayed <$15/day
		// for 4+ consecutive prior days gets capped at Day-1 half-load wake-up limit today.
		if effectiveAge > DormantMinAgeDays && prior4DaysDormant {
			return DailyBudgetResolution{
				Active:     true,
				LimitUSD:   prof.WakeupUSD,
				Stage:      RampStageWakeup,
				StageLabel: "静默唤醒 Day 1",
				AgeDays:    ageDays,
			}
		}
		if effectiveAge <= 2 {
			return DailyBudgetResolution{
				Active:     true,
				LimitUSD:   prof.WarmupUSD,
				Stage:      RampStageWarmup,
				StageLabel: "冷启动 Day " + formatSmallInt(effectiveAge),
				AgeDays:    ageDays,
			}
		}
		if effectiveAge <= 4 {
			return DailyBudgetResolution{
				Active:     true,
				LimitUSD:   prof.HalfUSD,
				Stage:      RampStageHalf,
				StageLabel: "爬坡半载 Day " + formatSmallInt(effectiveAge),
				AgeDays:    ageDays,
			}
		}
		steadyLabel := "稳态·多人池"
		if pool == PoolTypeDedicated {
			steadyLabel = "稳态·熟号"
		}
		return DailyBudgetResolution{
			Active:     true,
			LimitUSD:   steady,
			Stage:      RampStageSteady,
			StageLabel: steadyLabel,
			AgeDays:    ageDays,
		}

	default:
		return DailyBudgetResolution{AgeDays: ageDays}
	}
}

func formatSmallInt(n int) string {
	if n <= 0 {
		return "1"
	}
	digits := make([]byte, 0, 4)
	for n > 0 {
		digits = append(digits, byte('0'+n%10))
		n /= 10
	}
	for i, j := 0, len(digits)-1; i < j; i, j = i+1, j-1 {
		digits[i], digits[j] = digits[j], digits[i]
	}
	return string(digits)
}
