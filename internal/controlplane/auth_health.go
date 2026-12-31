package controlplane

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/alert"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/upstream"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/protocol"
)

const (
	AuthHealthHealthy    = "healthy"
	AuthHealthCrowded    = "crowded"
	AuthHealthOverloaded = "overloaded"
	AuthHealthPoisoned   = "poisoned"

	quotaHistoryRetention = 65 * time.Minute
	quotaHistoryMaxPoints = 200
)

// AuthCallerUsage1h summarizes one caller's 1-hour request volume on a specific OAuth credential.
type AuthCallerUsage1h struct {
	CallerID string `json:"caller_id"`
	Display  string `json:"display"`
	Reqs1h   int    `json:"reqs_1h"`
}

// OAuthAuthHealthView summarizes 24h crowding, official 5h/7d quota, rate-limit, error, and poison pressure
// for one upstream OAuth credential on one CPA node.
type OAuthAuthHealthView struct {
	NodeID           string              `json:"node_id"`
	Provider         string              `json:"provider"`
	AuthID           string              `json:"auth_id"`
	HealthStatus     string              `json:"health_status"` // healthy | crowded | overloaded | poisoned
	Reqs1m           int                 `json:"reqs_1m"`
	Reqs1h           int                 `json:"reqs_1h"`
	Reqs24h          int                 `json:"reqs_24h"`
	ActiveCallers24h int                 `json:"active_callers_24h"`
	CallerNames      []string            `json:"caller_names,omitempty"`
	TopCallers1h     []AuthCallerUsage1h `json:"top_callers_1h,omitempty"`
	CapHits24h       int                 `json:"cap_hits_24h"`
	RateLimit42924h  int                 `json:"rate_limit_429_24h"`
	Error5xx24h      int                 `json:"error_5xx_24h"`
	ContentFilter24h int                 `json:"content_filter_24h"`
	PoisonCount24h   int                 `json:"poison_count_24h"`
	LastError        string              `json:"last_error,omitempty"`
	LastErrorAt      *time.Time          `json:"last_error_at,omitempty"`
	LastSeen         time.Time           `json:"last_seen"`

	// Passive official subscription quota telemetry parsed from upstream response headers (0 extra calls).
	QuotaSource      string     `json:"quota_source,omitempty"`
	Quota5hPct       *float64   `json:"quota_5h_pct,omitempty"`
	Quota5hResetAt   *time.Time `json:"quota_5h_reset_at,omitempty"`
	Quota5hStatus    string     `json:"quota_5h_status,omitempty"`
	Quota7dPct       *float64   `json:"quota_7d_pct,omitempty"`
	Quota7dResetAt   *time.Time `json:"quota_7d_reset_at,omitempty"`
	Quota7dStatus    string     `json:"quota_7d_status,omitempty"`
	Quota1hBurnPct   *float64   `json:"quota_1h_burn_pct,omitempty"`
	QuotaUpdatedAt   *time.Time `json:"quota_updated_at,omitempty"`
	QuotaLevel       string     `json:"quota_level,omitempty"` // normal | warn | protect
	QuotaAlertReason string     `json:"quota_alert_reason,omitempty"`

	// Passive daily official API-equivalent spend (CST natural day) and optional soft cap.
	TodayCostUSD     float64 `json:"today_cost_usd,omitempty"`
	DailyLimitUSD    float64 `json:"daily_limit_usd,omitempty"`
	DailyBudgetLevel string  `json:"daily_budget_level,omitempty"` // normal | warn | protect
	TodayReqCount    int64   `json:"today_req_count,omitempty"`

	// Multi-user same-minute collision pressure in the last 1h (alert-only anti-sharing signal).
	OverlapMins1h int  `json:"overlap_mins_1h,omitempty"`
	OverlapReqs1h int  `json:"overlap_reqs_1h,omitempty"`
	OverlapWarned bool `json:"overlap_warned,omitempty"`

	// Active automated New API channel pause state (populated when channel sync paused this channel).
	PausedChannelID   int64      `json:"paused_channel_id,omitempty"`
	PausedChannelName string     `json:"paused_channel_name,omitempty"`
	PausedResumeAt    *time.Time `json:"paused_resume_at,omitempty"`
}

// QuotaProtectSignal notifies the control-plane service that an OAuth credential crossed
// the official 5h/7d protection threshold and may require pausing its mapped New API channel.
type QuotaProtectSignal struct {
	NodeID     string
	Provider   string
	AuthID     string
	Reason     string
	ObservedAt time.Time
	ResetAt    *time.Time
	Pct5h      *float64
	Pct7d      *float64
}

type quota5hPoint struct {
	ts        time.Time
	pct       float64
	resetUnix int64
}

type authMinuteBucket struct {
	callers map[string]string // canonicalID -> display
	reqs    int
}

type oauthAuthHealthState struct {
	nodeID        string
	provider      string
	authID        string
	reqTimes      []time.Time
	callers       map[string]*authCallerSeen
	minuteBuckets map[int64]*authMinuteBucket
	capHits       []time.Time
	rateLimit429  []time.Time
	error5xx      []time.Time
	contentFilter []time.Time
	poisonHits    []time.Time
	lastError     string
	lastErrorAt   time.Time
	lastSeen      time.Time

	lastOverlapAlertAt time.Time

	quotaSource      string
	quota5hHas       bool
	quota5hPct       float64
	quota5hResetAt   *time.Time
	quota5hStatus    string
	quota5hUpdatedAt time.Time
	quota7dHas       bool
	quota7dPct       float64
	quota7dResetAt   *time.Time
	quota7dStatus    string
	quota7dUpdatedAt time.Time
	quotaUpdatedAt   time.Time
	quota5hHistory   []quota5hPoint
}

type authCallerSeen struct {
	display    string
	lastSeen   time.Time
	reqTimes1h []time.Time
}

func isOAuthAuthRef(authID, authType string) bool {
	id := strings.TrimSpace(authID)
	if id == "" {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(authType), "oauth") {
		return true
	}
	return strings.HasSuffix(strings.ToLower(id), ".json")
}

func (a *Analyzer) getOrCreateAuthHealthLocked(nodeID, provider, authID string, now time.Time) *oauthAuthHealthState {
	key := nodeID + "|" + authID
	st, ok := a.authHealth[key]
	if !ok {
		if len(a.authHealth) >= 4096 {
			cutoff := now.Add(-24 * time.Hour)
			for k, v := range a.authHealth {
				if v.lastSeen.Before(cutoff) {
					delete(a.authHealth, k)
				}
			}
		}
		st = &oauthAuthHealthState{
			nodeID:        nodeID,
			provider:      provider,
			authID:        authID,
			callers:       make(map[string]*authCallerSeen),
			minuteBuckets: make(map[int64]*authMinuteBucket),
		}
		a.authHealth[key] = st
	}
	if provider != "" && st.provider == "" {
		st.provider = provider
	}
	if now.After(st.lastSeen) {
		st.lastSeen = now
	}
	return st
}

func (a *Analyzer) recordAuthHealthRequestLocked(ev protocol.TelemetryEvent, pol protocol.PolicyConfig, canonicalID, display string, now time.Time) *alert.Event {
	if !isOAuthAuthRef(ev.TargetAuthID, ev.TargetAuthType) {
		return nil
	}
	st := a.getOrCreateAuthHealthLocked(ev.NodeID, ev.TargetProvider, ev.TargetAuthID, now)
	st.reqTimes = append(st.reqTimes, now)
	if len(st.reqTimes) > 10000 {
		st.reqTimes = pruneWindow(st.reqTimes, now, 24*time.Hour)
		if len(st.reqTimes) > 10000 {
			st.reqTimes = st.reqTimes[len(st.reqTimes)-10000:]
		}
	}
	if canonicalID != "" && canonicalID != "anonymous" {
		c := st.callers[canonicalID]
		if c == nil {
			c = &authCallerSeen{}
			st.callers[canonicalID] = c
		}
		c.display = nonEmpty(display, canonicalID)
		c.lastSeen = now
		c.reqTimes1h = append(c.reqTimes1h, now)
		if len(c.reqTimes1h) > 2000 {
			c.reqTimes1h = pruneWindow(c.reqTimes1h, now, time.Hour)
			if len(c.reqTimes1h) > 2000 {
				c.reqTimes1h = c.reqTimes1h[len(c.reqTimes1h)-2000:]
			}
		}
	}
	if strings.Contains(ev.Reason, "oauth_cap") || strings.Contains(ev.Reason, "model_limit") ||
		strings.Contains(ev.Reason, "quota_protect") || strings.Contains(ev.Reason, "quota ") ||
		strings.Contains(ev.Reason, "concurrency saturated") || strings.Contains(ev.Reason, "concurrency limit") ||
		strings.Contains(ev.Reason, "RPM limit") || strings.Contains(ev.Reason, "RPH limit") {
		st.capHits = append(st.capHits, now)
	}

	// Track per-minute multi-user collisions for non-blocked requests passing through to this OAuth credential.
	if canonicalID != "" && canonicalID != "anonymous" && !ev.LocalRejected &&
		ev.Kind != protocol.EventKindBlock &&
		ev.EffectiveAction != config.ActionReject &&
		ev.EffectiveAction != config.ActionRateLimit {
		if st.minuteBuckets == nil {
			st.minuteBuckets = make(map[int64]*authMinuteBucket)
		}
		minKey := now.Unix() / 60
		b := st.minuteBuckets[minKey]
		if b == nil {
			b = &authMinuteBucket{callers: make(map[string]string, 4)}
			st.minuteBuckets[minKey] = b
		}
		b.reqs++
		b.callers[canonicalID] = nonEmpty(display, canonicalID)

		ovMins, ovReqs, ovUsers := computeOverlap1hLocked(st, now)
		ovEnabled, minMins, minReqs := pol.OAuthQuotaGuard.EffectiveOverlapAlert()
		if ovEnabled && ovMins >= minMins && ovReqs >= minReqs &&
			(st.lastOverlapAlertAt.IsZero() || now.Sub(st.lastOverlapAlertAt) >= time.Hour) {
			st.lastOverlapAlertAt = now
			userList := strings.Join(ovUsers, "、")
			if userList == "" {
				userList = "多名用户"
			}
			return &alert.Event{
				Timestamp:          now.UTC(),
				PluginID:           config.PluginDisplayName,
				NodeID:             st.nodeID,
				CallerID:           "auth:" + st.authID,
				CallerDisplay:      st.authID,
				RiskLevel:          config.RiskLevelWarn,
				RiskTags:           []string{"auth_multi_user_overlap"},
				Action:             "upstream_auth_overlap_warn",
				TargetProvider:     st.provider,
				TargetAuthID:       st.authID,
				TargetAuthType:     "oauth",
				Reason:             fmt.Sprintf("近 1 小时内有 %d 个分钟出现多人同分钟交错调用，重叠分钟内合计 %d 次请求（阈值 ≥%d 分钟且 ≥%d 次），涉及用户：%s", ovMins, ovReqs, minMins, minReqs, userList),
				TopCallersSummary:  formatTopCallersSummary(computeTopCallers1h(st.callers, now, 4)),
				QuotaActionSummary: "仅发飞书预警提醒，未拦截流量；建议在 New API 路由层将高频用户拆池至独立渠道，降低 account_on_hold 风险",
			}
		}
	}
	return nil
}

func computeOverlap1hLocked(st *oauthAuthHealthState, now time.Time) (overlapMins int, overlapReqs int, overlapUsers []string) {
	if st == nil || len(st.minuteBuckets) == 0 {
		return 0, 0, nil
	}
	minCutoff := now.Unix()/60 - 59
	userSet := make(map[string]struct{})
	for mk, b := range st.minuteBuckets {
		if mk < minCutoff {
			delete(st.minuteBuckets, mk)
			continue
		}
		if len(b.callers) >= 2 {
			overlapMins++
			overlapReqs += b.reqs
			for _, disp := range b.callers {
				if disp != "" {
					userSet[disp] = struct{}{}
				}
			}
		}
	}
	if len(userSet) > 0 {
		overlapUsers = make([]string, 0, len(userSet))
		for u := range userSet {
			overlapUsers = append(overlapUsers, u)
		}
		sort.Strings(overlapUsers)
	}
	return overlapMins, overlapReqs, overlapUsers
}

// recordAuthHealthQuotaLocked merges passive 5h/7d official quota observations from Usage events,
// emits a Feishu alert when warning or protection lines are crossed, and returns a QuotaProtectSignal
// when the protection threshold is reached.
func (a *Analyzer) recordAuthHealthQuotaLocked(ev protocol.TelemetryEvent, pol protocol.PolicyConfig, now time.Time) (*alert.Event, *QuotaProtectSignal) {
	if ev.Quota == nil || !isOAuthAuthRef(ev.TargetAuthID, ev.TargetAuthType) {
		return nil, nil
	}
	obs := ev.Quota
	if !obs.Has5h && !obs.Has7d {
		return nil, nil
	}
	st := a.getOrCreateAuthHealthLocked(ev.NodeID, ev.TargetProvider, ev.TargetAuthID, now)
	if obs.Source != "" {
		st.quotaSource = obs.Source
	}
	if obs.Has5h {
		st.quota5hHas = true
		st.quota5hPct = obs.Used5hPct
		st.quota5hStatus = obs.Status5h
		var resetUnix int64
		if obs.Reset5hAt != nil {
			cp := obs.Reset5hAt.UTC()
			st.quota5hResetAt = &cp
			resetUnix = cp.Unix()
		}
		st.quota5hUpdatedAt = now
		st.appendQuota5hHistory(now, obs.Used5hPct, resetUnix)
	}
	if obs.Has7d {
		st.quota7dHas = true
		st.quota7dPct = obs.Used7dPct
		st.quota7dStatus = obs.Status7d
		if obs.Reset7dAt != nil {
			cp := obs.Reset7dAt.UTC()
			st.quota7dResetAt = &cp
		}
		st.quota7dUpdatedAt = now
	}
	st.quotaUpdatedAt = now

	qCfg := pol.OAuthQuotaGuard.EffectiveForNode(st.nodeID)
	if !qCfg.Enabled {
		return nil, nil
	}

	eval := evaluateAuthQuota(st, qCfg, now)
	if eval.level != protocol.QuotaLevelWarn && eval.level != protocol.QuotaLevelProtect {
		return nil, nil
	}

	topCallers := computeTopCallers1h(st.callers, now, 3)
	topSummary := formatTopCallersSummary(topCallers)

	provider := nonEmpty(st.provider, obs.Source)
	action := "upstream_quota_warn"
	riskLevel := config.RiskLevelWarn
	actionSummary := "仅发飞书报警与看板标黄，未对流量限流或压并发"
	var protectSig *QuotaProtectSignal
	if eval.level == protocol.QuotaLevelProtect {
		action = "upstream_quota_protect"
		riskLevel = config.RiskLevelDegrade
		if qCfg.BlockSingleOnProtect {
			riskLevel = config.RiskLevelBlock
			actionSummary = "多号节点自动切备用号；单号节点已开启「返回 429 暂停至重置」保号开关"
		} else {
			actionSummary = "多号节点自动切备用号；单号节点当前为「仅报警不拦截」"
		}
		protectSig = &QuotaProtectSignal{
			NodeID:     st.nodeID,
			Provider:   provider,
			AuthID:     st.authID,
			Reason:     eval.reason,
			ObservedAt: now,
			ResetAt:    pickProtectResetTime(eval),
			Pct5h:      eval.pct5h,
			Pct7d:      eval.pct7d,
		}
	}

	al := &alert.Event{
		Timestamp:          now.UTC(),
		PluginID:           config.PluginDisplayName,
		NodeID:             st.nodeID,
		CallerID:           "auth:" + st.authID,
		CallerDisplay:      st.authID,
		RiskLevel:          riskLevel,
		RiskTags:           eval.tags,
		Action:             action,
		TargetProvider:     provider,
		TargetAuthID:       st.authID,
		TargetAuthType:     "oauth",
		Reason:             eval.reason,
		Quota5hPct:         eval.pct5h,
		Quota5hResetAt:     eval.reset5h,
		Quota7dPct:         eval.pct7d,
		Quota7dResetAt:     eval.reset7d,
		Quota1hBurnPct:     eval.burn1h,
		TopCallersSummary:  topSummary,
		QuotaActionSummary: actionSummary,
	}
	return al, protectSig
}

func pickProtectResetTime(eval quotaEvalResult) *time.Time {
	var best *time.Time
	has5hProt := false
	has7dProt := false
	for _, tag := range eval.tags {
		if tag == "quota_5h_protect" {
			has5hProt = true
		}
		if tag == "quota_7d_protect" {
			has7dProt = true
		}
	}
	if has5hProt && eval.reset5h != nil {
		cp := eval.reset5h.UTC()
		best = &cp
	}
	if has7dProt && eval.reset7d != nil {
		cp := eval.reset7d.UTC()
		if best == nil || cp.After(*best) {
			best = &cp
		}
	}
	return best
}

func (st *oauthAuthHealthState) appendQuota5hHistory(now time.Time, pct float64, resetUnix int64) {
	// Prune older than 65 minutes.
	cutoff := now.Add(-quotaHistoryRetention)
	cut := 0
	for cut < len(st.quota5hHistory) && st.quota5hHistory[cut].ts.Before(cutoff) {
		cut++
	}
	if cut > 0 {
		st.quota5hHistory = append([]quota5hPoint(nil), st.quota5hHistory[cut:]...)
	}

	if n := len(st.quota5hHistory); n > 0 {
		last := st.quota5hHistory[n-1]
		resetShifted := last.resetUnix > 0 && resetUnix > 0 && absInt64(resetUnix-last.resetUnix) > 120
		if !resetShifted && now.Sub(last.ts) < 30*time.Second && math.Abs(pct-last.pct) < 0.5 {
			return
		}
	}

	st.quota5hHistory = append(st.quota5hHistory, quota5hPoint{
		ts:        now,
		pct:       pct,
		resetUnix: resetUnix,
	})
	if len(st.quota5hHistory) > quotaHistoryMaxPoints {
		st.quota5hHistory = st.quota5hHistory[len(st.quota5hHistory)-quotaHistoryMaxPoints:]
	}
}

type quotaEvalResult struct {
	level   string
	reason  string
	tags    []string
	pct5h   *float64
	reset5h *time.Time
	pct7d   *float64
	reset7d *time.Time
	burn1h  *float64
}

func evaluateAuthQuota(st *oauthAuthHealthState, cfg protocol.OAuthQuotaGuardConfig, now time.Time) quotaEvalResult {
	res := quotaEvalResult{level: protocol.QuotaLevelNormal}

	// Effective 5h percentage (auto-resets to 0% once reset timestamp has passed).
	if st.quota5hHas && !st.quota5hUpdatedAt.IsZero() && now.Sub(st.quota5hUpdatedAt) <= 12*time.Hour {
		p := st.quota5hPct
		if st.quota5hResetAt != nil && now.After(st.quota5hResetAt.Add(5*time.Second)) && st.quota5hUpdatedAt.Before(*st.quota5hResetAt) {
			p = 0
		} else if st.quota5hResetAt != nil {
			cp := *st.quota5hResetAt
			res.reset5h = &cp
		}
		res.pct5h = &p
	}

	// Effective 7d percentage (auto-resets to 0% once reset timestamp has passed).
	if st.quota7dHas && !st.quota7dUpdatedAt.IsZero() && now.Sub(st.quota7dUpdatedAt) <= 48*time.Hour {
		p := st.quota7dPct
		if st.quota7dResetAt != nil && now.After(st.quota7dResetAt.Add(5*time.Second)) && st.quota7dUpdatedAt.Before(*st.quota7dResetAt) {
			p = 0
		} else if st.quota7dResetAt != nil {
			cp := *st.quota7dResetAt
			res.reset7d = &cp
		}
		res.pct7d = &p
	}

	// 1h burn rate on 5h quota (percentage points gained over the last 60 minutes in the current window).
	if res.pct5h != nil && *res.pct5h > 0 {
		if burn, ok := computeQuota1hBurn(st.quota5hHistory, now); ok {
			res.burn1h = &burn
		}
	}

	if !cfg.Enabled {
		return res
	}

	var protectReasons []string
	var warnReasons []string

	if res.pct5h != nil {
		if cfg.Protect5hPercent > 0 && *res.pct5h >= float64(cfg.Protect5hPercent) {
			protectReasons = append(protectReasons, fmt.Sprintf("5h 官方水位达 %.1f%%（保护线 %d%%）", *res.pct5h, cfg.Protect5hPercent))
			res.tags = append(res.tags, "quota_5h_protect")
		} else if cfg.Warn5hPercent > 0 && *res.pct5h >= float64(cfg.Warn5hPercent) {
			warnReasons = append(warnReasons, fmt.Sprintf("5h 官方水位达 %.1f%%（预警线 %d%%）", *res.pct5h, cfg.Warn5hPercent))
			res.tags = append(res.tags, "quota_5h_warn")
		}
	}

	if res.pct7d != nil {
		if cfg.Protect7dPercent > 0 && *res.pct7d >= float64(cfg.Protect7dPercent) {
			protectReasons = append(protectReasons, fmt.Sprintf("7d 官方水位达 %.1f%%（保护线 %d%%）", *res.pct7d, cfg.Protect7dPercent))
			res.tags = append(res.tags, "quota_7d_protect")
		} else if cfg.Warn7dPercent > 0 && *res.pct7d >= float64(cfg.Warn7dPercent) {
			warnReasons = append(warnReasons, fmt.Sprintf("7d 官方水位达 %.1f%%（预警线 %d%%）", *res.pct7d, cfg.Warn7dPercent))
			res.tags = append(res.tags, "quota_7d_warn")
		}
	}

	if res.burn1h != nil && cfg.Warn1hBurnPercent > 0 && *res.burn1h >= float64(cfg.Warn1hBurnPercent) {
		warnReasons = append(warnReasons, fmt.Sprintf("近 1 小时 5h 水位骤增 +%.1f%%（预警线 +%d%%/h）", *res.burn1h, cfg.Warn1hBurnPercent))
		res.tags = append(res.tags, "quota_1h_burn_warn")
	}

	if len(protectReasons) > 0 {
		res.level = protocol.QuotaLevelProtect
		res.reason = strings.Join(append(protectReasons, warnReasons...), "；")
	} else if len(warnReasons) > 0 {
		res.level = protocol.QuotaLevelWarn
		res.reason = strings.Join(warnReasons, "；")
	}
	return res
}

func computeQuota1hBurn(history []quota5hPoint, now time.Time) (float64, bool) {
	cutoff := now.Add(-time.Hour)
	var win []quota5hPoint
	for _, pt := range history {
		if !pt.ts.Before(cutoff) {
			win = append(win, pt)
		}
	}
	if len(win) < 2 {
		return 0, false
	}

	latest := win[len(win)-1]
	minPct := latest.pct
	spanCount := 0
	for i := len(win) - 2; i >= 0; i-- {
		pt := win[i]
		// Stop walking across a 5h window reset boundary.
		if latest.resetUnix > 0 && pt.resetUnix > 0 && absInt64(latest.resetUnix-pt.resetUnix) > 120 {
			break
		}
		if pt.pct-win[i+1].pct >= 15 {
			break
		}
		if pt.pct < minPct {
			minPct = pt.pct
		}
		spanCount++
	}
	if spanCount == 0 {
		return 0, false
	}
	delta := latest.pct - minPct
	if delta < 0 {
		delta = 0
	}
	return math.Round(delta*10) / 10, true
}

func computeTopCallers1h(callers map[string]*authCallerSeen, now time.Time, maxN int) []AuthCallerUsage1h {
	if len(callers) == 0 {
		return nil
	}
	out := make([]AuthCallerUsage1h, 0, len(callers))
	for cid, info := range callers {
		if info == nil {
			continue
		}
		cnt := countTimestampsWithin(info.reqTimes1h, now, time.Hour)
		if cnt <= 0 {
			continue
		}
		out = append(out, AuthCallerUsage1h{
			CallerID: cid,
			Display:  nonEmpty(info.display, cid),
			Reqs1h:   cnt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Reqs1h != out[j].Reqs1h {
			return out[i].Reqs1h > out[j].Reqs1h
		}
		return out[i].Display < out[j].Display
	})
	if maxN > 0 && len(out) > maxN {
		out = out[:maxN]
	}
	return out
}

func formatTopCallersSummary(list []AuthCallerUsage1h) string {
	if len(list) == 0 {
		return "暂无近 1h 用户分布"
	}
	parts := make([]string, 0, len(list))
	for _, item := range list {
		parts = append(parts, fmt.Sprintf("%s (%d次)", item.Display, item.Reqs1h))
	}
	return strings.Join(parts, "、")
}

func absInt64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

func (a *Analyzer) recordAuthHealthIncidentLocked(nodeID, provider, authID, authType, category, errSummary string, now time.Time) {
	if !isOAuthAuthRef(authID, authType) {
		return
	}
	st := a.getOrCreateAuthHealthLocked(nodeID, provider, authID, now)
	switch category {
	case upstream.CategoryPoison:
		st.poisonHits = append(st.poisonHits, now)
	case upstream.CategoryRateLimit:
		st.rateLimit429 = append(st.rateLimit429, now)
	case upstream.CategoryContentFilter:
		st.contentFilter = append(st.contentFilter, now)
	case upstream.CategoryServer5xx:
		st.error5xx = append(st.error5xx, now)
	}
	if errSummary != "" && !now.Before(st.lastErrorAt) {
		st.lastError = errSummary
		st.lastErrorAt = now
	}
}

func isLocalPluginTermination(errSummary string) bool {
	return strings.Contains(strings.ToLower(strings.TrimSpace(errSummary)), "request terminated by plugin")
}

// HydrateAuthHealthFromIncidents seeds OAuth credential error/poison/429 state from persisted
// incidents so the health dashboard remains populated immediately across control-plane restarts.
func (a *Analyzer) HydrateAuthHealthFromIncidents(incidents []upstream.Incident) {
	now := a.nowFunc()
	cutoff := now.Add(-24 * time.Hour)
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, inc := range incidents {
		if inc.Timestamp.Before(cutoff) || isLocalPluginTermination(inc.ErrorSummary) {
			continue
		}
		a.recordAuthHealthIncidentLocked(
			inc.NodeID, inc.TargetProvider, inc.TargetAuthID, inc.TargetAuthType,
			inc.Category, inc.ErrorSummary, inc.Timestamp,
		)
		if inc.CallerID != "" && inc.CallerID != "anonymous" && isOAuthAuthRef(inc.TargetAuthID, inc.TargetAuthType) {
			st := a.getOrCreateAuthHealthLocked(inc.NodeID, inc.TargetProvider, inc.TargetAuthID, inc.Timestamp)
			if existing, exists := st.callers[inc.CallerID]; !exists || inc.Timestamp.After(existing.lastSeen) {
				st.callers[inc.CallerID] = &authCallerSeen{
					display:  nonEmpty(inc.KeyMask, inc.CallerID),
					lastSeen: inc.Timestamp,
				}
			}
		}
	}
}

// ListAuthHealthViews returns sorted 24h OAuth credential health, official 5h/7d quota, and crowding summaries.
func (a *Analyzer) ListAuthHealthViews() []OAuthAuthHealthView {
	now := a.nowFunc()
	a.mu.Lock()
	defer a.mu.Unlock()

	qCfg := a.quotaGuardCfg
	views := make([]OAuthAuthHealthView, 0, len(a.authHealth))
	for key, st := range a.authHealth {
		st.reqTimes = pruneWindow(st.reqTimes, now, 24*time.Hour)
		st.capHits = pruneWindow(st.capHits, now, 24*time.Hour)
		st.rateLimit429 = pruneWindow(st.rateLimit429, now, 24*time.Hour)
		st.error5xx = pruneWindow(st.error5xx, now, 24*time.Hour)
		st.contentFilter = pruneWindow(st.contentFilter, now, 24*time.Hour)
		st.poisonHits = pruneWindow(st.poisonHits, now, 24*time.Hour)

		callerNames := make([]string, 0, len(st.callers))
		for cid, info := range st.callers {
			if info == nil || now.Sub(info.lastSeen) > 24*time.Hour {
				delete(st.callers, cid)
				continue
			}
			info.reqTimes1h = pruneWindow(info.reqTimes1h, now, time.Hour)
			callerNames = append(callerNames, info.display)
		}
		sort.Strings(callerNames)

		dailyEval := evaluateDailyBudgetLocked(a.authDaily[key], qCfg, now)

		if len(st.reqTimes) == 0 && len(st.rateLimit429) == 0 && len(st.error5xx) == 0 && len(st.poisonHits) == 0 && len(st.contentFilter) == 0 && st.quotaUpdatedAt.IsZero() && dailyEval.todayReqs == 0 && dailyEval.todayUSD <= 0 {
			if now.Sub(st.lastSeen) > 24*time.Hour {
				delete(a.authHealth, key)
				continue
			}
		}

		reqs1m := countTimestampsWithin(st.reqTimes, now, time.Minute)
		reqs1h := countTimestampsWithin(st.reqTimes, now, time.Hour)
		reqs24h := len(st.reqTimes)

		qEval := evaluateAuthQuota(st, qCfg.EffectiveForNode(st.nodeID), now)
		ovMins, ovReqs, _ := computeOverlap1hLocked(st, now)
		ovEnabled, ovMinMins, ovMinReqs := qCfg.EffectiveOverlapAlert()
		ovWarned := ovEnabled && ovMins >= ovMinMins && ovReqs >= ovMinReqs

		status := AuthHealthHealthy
		switch {
		case len(st.poisonHits) > 0:
			status = AuthHealthPoisoned
		case len(st.rateLimit429) > 0 || len(st.error5xx) >= 3 || len(st.contentFilter) > 0 ||
			len(st.capHits) >= 5 || (len(callerNames) >= 3 && reqs24h >= 500) ||
			qEval.level == protocol.QuotaLevelProtect || dailyEval.level == protocol.QuotaLevelProtect:
			status = AuthHealthOverloaded
		case len(callerNames) >= 3 || reqs1h >= 120 || len(st.capHits) > 0 ||
			qEval.level == protocol.QuotaLevelWarn || dailyEval.level == protocol.QuotaLevelWarn || ovWarned:
			status = AuthHealthCrowded
		}

		var errAtPtr *time.Time
		if !st.lastErrorAt.IsZero() && now.Sub(st.lastErrorAt) <= 24*time.Hour {
			t := st.lastErrorAt
			errAtPtr = &t
		}
		lastErr := ""
		if errAtPtr != nil {
			lastErr = st.lastError
		}
		var quotaUpdPtr *time.Time
		if !st.quotaUpdatedAt.IsZero() {
			t := st.quotaUpdatedAt
			quotaUpdPtr = &t
		}

		views = append(views, OAuthAuthHealthView{
			NodeID:           st.nodeID,
			Provider:         st.provider,
			AuthID:           st.authID,
			HealthStatus:     status,
			Reqs1m:           reqs1m,
			Reqs1h:           reqs1h,
			Reqs24h:          reqs24h,
			ActiveCallers24h: len(callerNames),
			CallerNames:      callerNames,
			TopCallers1h:     computeTopCallers1h(st.callers, now, 5),
			CapHits24h:       len(st.capHits),
			RateLimit42924h:  len(st.rateLimit429),
			Error5xx24h:      len(st.error5xx),
			ContentFilter24h: len(st.contentFilter),
			PoisonCount24h:   len(st.poisonHits),
			LastError:        lastErr,
			LastErrorAt:      errAtPtr,
			LastSeen:         st.lastSeen,
			QuotaSource:      st.quotaSource,
			Quota5hPct:       qEval.pct5h,
			Quota5hResetAt:   qEval.reset5h,
			Quota5hStatus:    st.quota5hStatus,
			Quota7dPct:       qEval.pct7d,
			Quota7dResetAt:   qEval.reset7d,
			Quota7dStatus:    st.quota7dStatus,
			Quota1hBurnPct:   qEval.burn1h,
			QuotaUpdatedAt:   quotaUpdPtr,
			QuotaLevel:       qEval.level,
			QuotaAlertReason: qEval.reason,
			TodayCostUSD:     math.Round(dailyEval.todayUSD*100) / 100,
			DailyLimitUSD:    dailyEval.limitUSD,
			DailyBudgetLevel: dailyEval.level,
			TodayReqCount:    dailyEval.todayReqs,
			OverlapMins1h:    ovMins,
			OverlapReqs1h:    ovReqs,
			OverlapWarned:    ovWarned,
		})
	}

	sort.Slice(views, func(i, j int) bool {
		ri, rj := authHealthSeverity(views[i].HealthStatus), authHealthSeverity(views[j].HealthStatus)
		if ri != rj {
			return ri > rj
		}
		if views[i].Reqs24h != views[j].Reqs24h {
			return views[i].Reqs24h > views[j].Reqs24h
		}
		return views[i].NodeID < views[j].NodeID
	})
	return views
}

// DismissAuthHealth removes a retired or replaced OAuth credential from the 24h health dashboard.
func (a *Analyzer) DismissAuthHealth(nodeID, authID string) bool {
	key := strings.TrimSpace(nodeID) + "|" + strings.TrimSpace(authID)
	a.mu.Lock()
	defer a.mu.Unlock()
	_, existed := a.authHealth[key]
	delete(a.authHealth, key)
	return existed
}

// AllActiveAuthsProtected reports whether every active OAuth credential seen in the last 24h
// for (nodeID, provider) is either protected, poisoned, or equals triggeredAuthID.
// Single-account nodes always return true; multi-account nodes stay active while a healthy backup exists.
func (a *Analyzer) AllActiveAuthsProtected(nodeID, provider, triggeredAuthID string, qCfg protocol.OAuthQuotaGuardConfig, now time.Time) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	nodeQCfg := qCfg.EffectiveForNode(nodeID)
	cutoff := now.Add(-24 * time.Hour)
	for _, st := range a.authHealth {
		if st.nodeID != nodeID || !strings.EqualFold(st.provider, provider) {
			continue
		}
		if st.lastSeen.Before(cutoff) {
			continue
		}
		if triggeredAuthID != "" && st.authID == triggeredAuthID {
			continue
		}
		if countTimestampsWithin(st.poisonHits, now, 24*time.Hour) > 0 {
			continue
		}
		if evaluateAuthQuota(st, nodeQCfg, now).level == protocol.QuotaLevelProtect {
			continue
		}
		if evaluateDailyBudgetLocked(a.authDaily[st.nodeID+"|"+st.authID], qCfg, now).level == protocol.QuotaLevelProtect {
			continue
		}
		// At least one healthy backup credential exists on this (node, provider).
		return false
	}
	return true
}

// HasOtherHealthyAuth reports whether another non-poisoned OAuth credential for (nodeID, provider)
// was active in the last 24h besides excludeAuthID.
func (a *Analyzer) HasOtherHealthyAuth(nodeID, provider, excludeAuthID string, now time.Time) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	cutoff := now.Add(-24 * time.Hour)
	for _, st := range a.authHealth {
		if st.nodeID != nodeID || !strings.EqualFold(st.provider, provider) {
			continue
		}
		if st.lastSeen.Before(cutoff) {
			continue
		}
		if excludeAuthID != "" && st.authID == excludeAuthID {
			continue
		}
		if countTimestampsWithin(st.poisonHits, now, 24*time.Hour) > 0 {
			continue
		}
		return true
	}
	return false
}

// LatestQuotaResetForAuth returns the most relevant upcoming official reset time cached for an auth.
func (a *Analyzer) LatestQuotaResetForAuth(nodeID, authID string, now time.Time) (*time.Time, *float64, *float64) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	st, ok := a.authHealth[nodeID+"|"+authID]
	if !ok || st == nil {
		return nil, nil, nil
	}
	eval := evaluateAuthQuota(st, a.quotaGuardCfg.EffectiveForNode(nodeID), now)
	var resetAt *time.Time
	if eval.pct7d != nil && *eval.pct7d >= 95 && eval.reset7d != nil && eval.reset7d.After(now) {
		cp := eval.reset7d.UTC()
		resetAt = &cp
	} else if eval.reset5h != nil && eval.reset5h.After(now) {
		cp := eval.reset5h.UTC()
		resetAt = &cp
	} else if eval.reset7d != nil && eval.reset7d.After(now) {
		cp := eval.reset7d.UTC()
		resetAt = &cp
	}
	return resetAt, eval.pct5h, eval.pct7d
}

// HasRecentPoison reports whether (nodeID, authID) recorded any 401/403 poison incident in the last 24h.
func (a *Analyzer) HasRecentPoison(nodeID, authID string, now time.Time) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if authID != "" {
		st, ok := a.authHealth[nodeID+"|"+authID]
		if !ok || st == nil {
			return false
		}
		return countTimestampsWithin(st.poisonHits, now, 24*time.Hour) > 0
	}
	for _, st := range a.authHealth {
		if st.nodeID == nodeID && countTimestampsWithin(st.poisonHits, now, 24*time.Hour) > 0 {
			return true
		}
	}
	return false
}

// ClearAuthQuotaAfterResume resets stale high-watermark quota state for a resumed channel's auth
// so the dashboard reflects recovery immediately and stale percentages cannot trigger a re-pause loop.
func (a *Analyzer) ClearAuthQuotaAfterResume(nodeID, provider, authID string, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, st := range a.authHealth {
		if st.nodeID != nodeID {
			continue
		}
		if authID != "" && st.authID != authID {
			continue
		}
		if authID == "" && provider != "" && !strings.EqualFold(st.provider, provider) {
			continue
		}
		if st.quota5hResetAt == nil || !now.Before(*st.quota5hResetAt) || authID != "" {
			st.quota5hPct = 0
			st.quota5hStatus = "allowed"
			st.quota5hResetAt = nil
			st.quota5hUpdatedAt = now
			st.quota5hHistory = nil
		}
		if st.quota7dResetAt != nil && !now.Before(*st.quota7dResetAt) {
			st.quota7dPct = 0
			st.quota7dStatus = "allowed"
			st.quota7dResetAt = nil
			st.quota7dUpdatedAt = now
		}
		st.quotaUpdatedAt = now
	}
}

func authHealthSeverity(status string) int {
	switch status {
	case AuthHealthPoisoned:
		return 4
	case AuthHealthOverloaded:
		return 3
	case AuthHealthCrowded:
		return 2
	default:
		return 1
	}
}

func countTimestampsWithin(items []time.Time, now time.Time, win time.Duration) int {
	cutoff := now.Add(-win)
	cnt := 0
	for i := len(items) - 1; i >= 0; i-- {
		if items[i].Before(cutoff) {
			break
		}
		cnt++
	}
	return cnt
}
