package protocol

import (
	"math"
	"strings"
	"time"
)

const (
	DailyBudgetWarnRatio = 0.85

	DefaultAuthOverlapWarnMins = 20
	DefaultAuthOverlapWarnReqs = 180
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

// CSTLocation is Asia/Shanghai (UTC+8), used as the natural-day boundary for daily spend accounting.
var CSTLocation = time.FixedZone("CST", 8*3600)

// DayKeyCST returns YYYY-MM-DD in CST (UTC+8).
func DayKeyCST(t time.Time) string {
	return t.In(CSTLocation).Format("2006-01-02")
}

// NextCSTDayResumeAt returns the next CST 00:01:00 timestamp in UTC for daily cap auto-resume.
func NextCSTDayResumeAt(now time.Time) time.Time {
	inCST := now.In(CSTLocation)
	nextMidnight := time.Date(inCST.Year(), inCST.Month(), inCST.Day()+1, 0, 1, 0, 0, CSTLocation)
	return nextMidnight.UTC()
}
