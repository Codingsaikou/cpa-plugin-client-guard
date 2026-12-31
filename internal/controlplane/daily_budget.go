package controlplane

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/alert"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/protocol"
)

const dailyUsageHistoryKeepDays = 16

type authDayBucket struct {
	dayCST        string
	costUSD       float64
	inputTokens   int64
	outputTokens  int64
	cacheRead     int64
	cacheCreate   int64
	reqCount      int64
	warned        bool
	protected     bool
	dirty         bool
	lastUpdatedAt time.Time
}

type authDailyHistory struct {
	nodeID          string
	provider        string
	authID          string
	firstSeen       time.Time
	manualBypassDay string // set when admin manually resumes a daily-budget-paused channel today
	days            map[string]*authDayBucket
}

type dailyBudgetEval struct {
	configured bool
	limitUSD   float64
	todayUSD   float64
	todayReqs  int64
	pct        float64
	stage      string
	stageLabel string
	ageDays    int
	level      string // normal | warn | protect
	reason     string
}

func (a *Analyzer) getOrCreateAuthDailyLocked(nodeID, provider, authID string, firstSeenHint time.Time) *authDailyHistory {
	key := nodeID + "|" + authID
	h, ok := a.authDaily[key]
	if !ok {
		h = &authDailyHistory{
			nodeID:   nodeID,
			provider: provider,
			authID:   authID,
			days:     make(map[string]*authDayBucket, 8),
		}
		a.authDaily[key] = h
	}
	if provider != "" && h.provider == "" {
		h.provider = provider
	}
	if !firstSeenHint.IsZero() && (h.firstSeen.IsZero() || firstSeenHint.Before(h.firstSeen)) {
		h.firstSeen = firstSeenHint
	}
	return h
}

func (h *authDailyHistory) getOrCreateDayLocked(dayCST string, now time.Time) *authDayBucket {
	b, ok := h.days[dayCST]
	if !ok {
		b = &authDayBucket{dayCST: dayCST, lastUpdatedAt: now}
		h.days[dayCST] = b
		// Keep bounded history to prevent unbounded memory growth.
		if len(h.days) > dailyUsageHistoryKeepDays+4 {
			cutoff := protocol.DayKeyCST(now.AddDate(0, 0, -dailyUsageHistoryKeepDays))
			for dk := range h.days {
				if dk < cutoff {
					delete(h.days, dk)
				}
			}
		}
	}
	return b
}

// isPrior4DaysDormant reports whether the 4 immediately preceding CST days all stayed below $15/day.
func (h *authDailyHistory) isPrior4DaysDormant(now time.Time) bool {
	inCST := now.In(protocol.CSTLocation)
	for offset := 1; offset <= protocol.DormantConsecutiveDays; offset++ {
		day := time.Date(inCST.Year(), inCST.Month(), inCST.Day()-offset, 12, 0, 0, 0, protocol.CSTLocation)
		dk := day.Format("2006-01-02")
		if b, ok := h.days[dk]; ok && b != nil && b.costUSD >= protocol.DormantDailyMaxUSD {
			return false
		}
	}
	return true
}

func evaluateDailyBudgetLocked(h *authDailyHistory, qCfg protocol.OAuthQuotaGuardConfig, now time.Time) dailyBudgetEval {
	if h == nil {
		return dailyBudgetEval{}
	}
	todayKey := protocol.DayKeyCST(now)
	var todayUSD float64
	var todayReqs int64
	if b := h.days[todayKey]; b != nil {
		todayUSD = b.costUSD
		todayReqs = b.reqCount
	}
	ov, hasOv := qCfg.NodeOverrideFor(h.nodeID)
	ageDays := protocol.CalendarDaySpanCST(h.firstSeen, now)
	if !hasOv {
		return dailyBudgetEval{
			todayUSD:  todayUSD,
			todayReqs: todayReqs,
			ageDays:   ageDays,
			level:     protocol.QuotaLevelNormal,
		}
	}

	res := protocol.ResolveDailyBudget(ov, h.authID, h.firstSeen, now, h.isPrior4DaysDormant(now))
	if !res.Active || res.LimitUSD <= 0 {
		return dailyBudgetEval{
			todayUSD:  todayUSD,
			todayReqs: todayReqs,
			ageDays:   res.AgeDays,
			level:     protocol.QuotaLevelNormal,
		}
	}

	pct := (todayUSD / res.LimitUSD) * 100.0
	eval := dailyBudgetEval{
		configured: true,
		limitUSD:   res.LimitUSD,
		todayUSD:   todayUSD,
		todayReqs:  todayReqs,
		pct:        pct,
		stage:      res.Stage,
		stageLabel: res.StageLabel,
		ageDays:    res.AgeDays,
		level:      protocol.QuotaLevelNormal,
	}
	if h.manualBypassDay == todayKey {
		return eval
	}
	if todayUSD >= res.LimitUSD {
		eval.level = protocol.QuotaLevelProtect
		eval.reason = fmt.Sprintf("今日官方等效算力已达 $%.2f / $%.0f（%.0f%% · %s），触发单日保护休眠至明日 00:01",
			todayUSD, res.LimitUSD, pct, res.StageLabel)
	} else if todayUSD >= res.LimitUSD*protocol.DailyBudgetWarnRatio {
		eval.level = protocol.QuotaLevelWarn
		eval.reason = fmt.Sprintf("今日官方等效算力已达 $%.2f / $%.0f（%.0f%% · %s），接近单日上限",
			todayUSD, res.LimitUSD, pct, res.StageLabel)
	}
	return eval
}

// recordAuthDailyUsageLocked accumulates passive official API-equivalent USD spend for an OAuth credential
// across all callers (including whitelisted callers) and evaluates per-channel daily budget / ramp-up thresholds.
func (a *Analyzer) recordAuthDailyUsageLocked(ev protocol.TelemetryEvent, pol protocol.PolicyConfig, now time.Time) (*alert.Event, *QuotaProtectSignal, bool) {
	if !isOAuthAuthRef(ev.TargetAuthID, ev.TargetAuthType) {
		return nil, nil, false
	}
	hasTokens := ev.InputTokens > 0 || ev.OutputTokens > 0 || ev.CacheRead > 0 || ev.CacheCreation > 0 || ev.CacheCreation5m > 0 || ev.CacheCreation1h > 0
	if !hasTokens {
		return nil, nil, false
	}

	provider := strings.ToLower(strings.TrimSpace(ev.TargetProvider))
	model := nonEmpty(ev.UpstreamModel, ev.RequestedModel)
	cacheInclusive := ev.CacheInclusive || provider == "codex" || provider == "gemini"
	cost := protocol.EstimateUsageCostUSD(
		model, provider,
		ev.InputTokens, ev.OutputTokens, ev.CacheRead, ev.CacheCreation, ev.CacheCreation5m, ev.CacheCreation1h,
		cacheInclusive,
	)

	firstHint := now
	if ev.AuthCreatedAtMs > 0 {
		created := time.UnixMilli(ev.AuthCreatedAtMs).UTC()
		if !created.IsZero() && created.Before(firstHint) {
			firstHint = created
		}
	}

	st := a.getOrCreateAuthHealthLocked(ev.NodeID, provider, ev.TargetAuthID, now)
	h := a.getOrCreateAuthDailyLocked(ev.NodeID, nonEmpty(provider, st.provider), ev.TargetAuthID, firstHint)

	todayKey := protocol.DayKeyCST(now)
	b := h.getOrCreateDayLocked(todayKey, now)
	b.costUSD += cost
	b.inputTokens += max64(0, ev.InputTokens)
	b.outputTokens += max64(0, ev.OutputTokens)
	b.cacheRead += max64(0, ev.CacheRead)
	cacheWriteTotal := ev.CacheCreation
	if cacheWriteTotal <= 0 {
		cacheWriteTotal = ev.CacheCreation5m + ev.CacheCreation1h
	}
	b.cacheCreate += max64(0, cacheWriteTotal)
	b.reqCount++
	b.dirty = true
	b.lastUpdatedAt = now

	eval := evaluateDailyBudgetLocked(h, pol.OAuthQuotaGuard, now)
	if !eval.configured || eval.level == protocol.QuotaLevelNormal {
		return nil, nil, false
	}

	topCallers := computeTopCallers1h(st.callers, now, 3)
	topSummary := formatTopCallersSummary(topCallers)
	effNodeQ := pol.OAuthQuotaGuard.EffectiveForNode(ev.NodeID)
	resumeAt := protocol.NextCSTDayResumeAt(now)

	if eval.level == protocol.QuotaLevelProtect {
		newlyProtected := !b.protected
		b.protected = true
		protectSig := &QuotaProtectSignal{
			NodeID:     ev.NodeID,
			Provider:   nonEmpty(provider, st.provider),
			AuthID:     ev.TargetAuthID,
			Reason:     eval.reason,
			ObservedAt: now,
			ResetAt:    &resumeAt,
		}
		if !newlyProtected {
			return nil, protectSig, false
		}
		actionSummary := "多号节点自动切备用号；单号节点当前为「仅报警不拦截」"
		riskLevel := config.RiskLevelDegrade
		if effNodeQ.BlockSingleOnProtect {
			riskLevel = config.RiskLevelBlock
			actionSummary = "多号节点自动切备用号；单号节点已触发单日保护暂停至明日 00:01"
		}
		al := &alert.Event{
			Timestamp:          now.UTC(),
			PluginID:           config.PluginDisplayName,
			NodeID:             ev.NodeID,
			CallerID:           "auth:" + ev.TargetAuthID,
			CallerDisplay:      ev.TargetAuthID,
			RiskLevel:          riskLevel,
			RiskTags:           []string{"daily_budget_protect", eval.stage},
			Action:             "upstream_daily_budget_protect",
			TargetProvider:     nonEmpty(provider, st.provider),
			TargetAuthID:       ev.TargetAuthID,
			TargetAuthType:     "oauth",
			Reason:             eval.reason,
			DailyCostUSD:       math.Round(eval.todayUSD*100) / 100,
			DailyLimitUSD:      eval.limitUSD,
			DailyBudgetStage:   eval.stageLabel,
			Quota5hResetAt:     &resumeAt,
			TopCallersSummary:  topSummary,
			QuotaActionSummary: actionSummary,
		}
		return al, protectSig, true
	}

	if eval.level == protocol.QuotaLevelWarn && !b.warned {
		b.warned = true
		al := &alert.Event{
			Timestamp:          now.UTC(),
			PluginID:           config.PluginDisplayName,
			NodeID:             ev.NodeID,
			CallerID:           "auth:" + ev.TargetAuthID,
			CallerDisplay:      ev.TargetAuthID,
			RiskLevel:          config.RiskLevelWarn,
			RiskTags:           []string{"daily_budget_warn", eval.stage},
			Action:             "upstream_daily_budget_warn",
			TargetProvider:     nonEmpty(provider, st.provider),
			TargetAuthID:       ev.TargetAuthID,
			TargetAuthType:     "oauth",
			Reason:             eval.reason,
			DailyCostUSD:       math.Round(eval.todayUSD*100) / 100,
			DailyLimitUSD:      eval.limitUSD,
			DailyBudgetStage:   eval.stageLabel,
			TopCallersSummary:  topSummary,
			QuotaActionSummary: "仅发飞书预警提醒，未拦截流量",
		}
		return al, nil, false
	}
	return nil, nil, false
}

// ExportDirtyDailyUsage returns modified daily usage rollup rows for periodic / graceful-shutdown persistence.
func (a *Analyzer) ExportDirtyDailyUsage() []AuthDailyUsageRow {
	a.mu.Lock()
	defer a.mu.Unlock()

	var out []AuthDailyUsageRow
	for _, h := range a.authDaily {
		var firstMs int64
		if !h.firstSeen.IsZero() {
			firstMs = h.firstSeen.UnixMilli()
		}
		for _, b := range h.days {
			if !b.dirty {
				continue
			}
			updMs := b.lastUpdatedAt.UnixMilli()
			if updMs <= 0 {
				updMs = a.nowFunc().UnixMilli()
			}
			out = append(out, AuthDailyUsageRow{
				DayCST:            b.dayCST,
				NodeID:            h.nodeID,
				AuthID:            h.authID,
				Provider:          h.provider,
				CostUSD:           math.Round(b.costUSD*10000) / 10000,
				InputTokens:       b.inputTokens,
				OutputTokens:      b.outputTokens,
				CacheReadTokens:   b.cacheRead,
				CacheCreateTokens: b.cacheCreate,
				ReqCount:          b.reqCount,
				FirstSeenMs:       firstMs,
				UpdatedAtMs:       updMs,
			})
			b.dirty = false
		}
	}
	return out
}

// HydrateDailyUsage restores persisted multi-day spend rollups from cg_auth_daily_usage on startup.
func (a *Analyzer) HydrateDailyUsage(rows []AuthDailyUsageRow) {
	if len(rows) == 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	now := a.nowFunc()
	todayKey := protocol.DayKeyCST(now)
	for _, r := range rows {
		if strings.TrimSpace(r.NodeID) == "" || strings.TrimSpace(r.AuthID) == "" || strings.TrimSpace(r.DayCST) == "" {
			continue
		}
		var firstHint time.Time
		if r.FirstSeenMs > 0 {
			firstHint = time.UnixMilli(r.FirstSeenMs).UTC()
		} else if parsed, errParse := time.ParseInLocation("2006-01-02", r.DayCST, protocol.CSTLocation); errParse == nil {
			firstHint = parsed.UTC()
		}
		h := a.getOrCreateAuthDailyLocked(r.NodeID, r.Provider, r.AuthID, firstHint)
		upd := now
		if r.UpdatedAtMs > 0 {
			upd = time.UnixMilli(r.UpdatedAtMs).UTC()
		}
		b := &authDayBucket{
			dayCST:        r.DayCST,
			costUSD:       r.CostUSD,
			inputTokens:   r.InputTokens,
			outputTokens:  r.OutputTokens,
			cacheRead:     r.CacheReadTokens,
			cacheCreate:   r.CacheCreateTokens,
			reqCount:      r.ReqCount,
			dirty:         false,
			lastUpdatedAt: upd,
		}
		h.days[r.DayCST] = b

		// Restore today's active OAuth credentials into authHealth so dashboard spend stays visible across restarts.
		if r.DayCST == todayKey {
			eval := evaluateDailyBudgetLocked(h, a.quotaGuardCfg, now)
			if eval.level == protocol.QuotaLevelWarn {
				b.warned = true
			} else if eval.level == protocol.QuotaLevelProtect {
				b.warned = true
				b.protected = true
			}
			_ = a.getOrCreateAuthHealthLocked(r.NodeID, r.Provider, r.AuthID, upd)
		}
	}
}

// ActiveDailyBudgetPausedAuths returns all auth IDs currently above their effective daily USD limit,
// mapped to the next CST 00:01 resume timestamp for fast thin-agent local enforcement.
func (a *Analyzer) ActiveDailyBudgetPausedAuths(qCfg protocol.OAuthQuotaGuardConfig, now time.Time) map[string]time.Time {
	a.mu.RLock()
	defer a.mu.RUnlock()

	resumeAt := protocol.NextCSTDayResumeAt(now)
	var out map[string]time.Time
	for _, h := range a.authDaily {
		eval := evaluateDailyBudgetLocked(h, qCfg, now)
		if eval.configured && eval.level == protocol.QuotaLevelProtect {
			if out == nil {
				out = make(map[string]time.Time)
			}
			out[h.authID] = resumeAt
		}
	}
	return out
}

// IsAuthDailyBudgetProtected reports whether the given auth (or any active auth on node/provider)
// is currently at or above its CST daily equivalent USD cap and not manually bypassed today.
func (a *Analyzer) IsAuthDailyBudgetProtected(nodeID, provider, authID string, qCfg protocol.OAuthQuotaGuardConfig, now time.Time) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if authID != "" {
		h := a.authDaily[nodeID+"|"+authID]
		if h == nil {
			return false
		}
		eval := evaluateDailyBudgetLocked(h, qCfg, now)
		return eval.configured && eval.level == protocol.QuotaLevelProtect
	}
	for _, h := range a.authDaily {
		if h.nodeID != nodeID || (provider != "" && !strings.EqualFold(h.provider, provider)) {
			continue
		}
		eval := evaluateDailyBudgetLocked(h, qCfg, now)
		if eval.configured && eval.level == protocol.QuotaLevelProtect {
			return true
		}
	}
	return false
}

// MarkDailyBudgetManualBypass allows an admin-resumed channel to keep serving for the rest of the current CST day
// without immediately re-triggering the daily budget pause on the next request.
func (a *Analyzer) MarkDailyBudgetManualBypass(nodeID, provider, authID string, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	todayKey := protocol.DayKeyCST(now)
	for _, h := range a.authDaily {
		if h.nodeID != nodeID {
			continue
		}
		if authID != "" && h.authID != authID {
			continue
		}
		if authID == "" && provider != "" && !strings.EqualFold(h.provider, provider) {
			continue
		}
		h.manualBypassDay = todayKey
	}
}

// DismissAuthDailyUsage removes cached daily spend history for a retired OAuth credential.
func (a *Analyzer) DismissAuthDailyUsage(nodeID, authID string) {
	key := strings.TrimSpace(nodeID) + "|" + strings.TrimSpace(authID)
	a.mu.Lock()
	delete(a.authDaily, key)
	a.mu.Unlock()
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
