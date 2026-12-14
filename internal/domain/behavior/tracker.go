package behavior

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/alert"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/audit"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/identity"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// Tracker maintains live per-caller behavioral telemetry, concurrency leases, and bans.
type Tracker struct {
	mu                 sync.Mutex
	nowFunc            func() time.Time
	callers            map[string]*callerProfile
	activeCallerLeases map[string]map[string]time.Time
	activeAuthLeases   map[string]map[string]time.Time
	requestRefs        map[string]requestCallerRef
	traceRefs          map[string]requestCallerRef
	lastGC             time.Time
	OnBanChanged       func(audit.CallerBanRecord)
}

func NewTracker(nowFunc func() time.Time) *Tracker {
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &Tracker{
		nowFunc:            nowFunc,
		callers:            make(map[string]*callerProfile),
		activeCallerLeases: make(map[string]map[string]time.Time),
		activeAuthLeases:   make(map[string]map[string]time.Time),
		requestRefs:        make(map[string]requestCallerRef),
		traceRefs:          make(map[string]requestCallerRef),
	}
}

func (b *Tracker) now() time.Time {
	if b != nil && b.nowFunc != nil {
		return b.nowFunc()
	}
	return time.Now()
}

func (b *Tracker) ClearAll() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.callers = make(map[string]*callerProfile)
	b.activeCallerLeases = make(map[string]map[string]time.Time)
	b.activeAuthLeases = make(map[string]map[string]time.Time)
	b.requestRefs = make(map[string]requestCallerRef)
	b.traceRefs = make(map[string]requestCallerRef)
}

func (b *Tracker) SummaryCounts(cfg *config.CompiledConfig) (inFlight, tracked, highRisk, banned int) {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()

	b.reapExpiredLeasesLocked(now)
	for _, leases := range b.activeCallerLeases {
		inFlight += len(leases)
	}
	tracked = len(b.callers)
	degradeScore := 65
	if cfg != nil && cfg.Behavior.Cfg.Thresholds.DegradeScore > 0 {
		degradeScore = cfg.Behavior.Cfg.Thresholds.DegradeScore
	}
	for _, p := range b.callers {
		if !p.bannedUntil.IsZero() && now.Before(p.bannedUntil) {
			banned++
		}
		if p.lastRiskScore >= degradeScore {
			highRisk++
		}
	}
	return inFlight, tracked, highRisk, banned
}

// EvaluateBeforeAuth runs behavioral risk controls in BeforeAuth.
func (b *Tracker) EvaluateBeforeAuth(
	cfg *config.CompiledConfig,
	req RequestInput,
	apiKey, keyMask, keyFP, keyLabel string,
	profile identity.ClientProfile,
	simulated bool,
) EvalResult {
	if cfg == nil || !cfg.Behavior.Cfg.Enabled || cfg.Behavior.Cfg.Mode == config.BehaviorModeOff {
		return EvalResult{RiskLevel: config.RiskLevelNormal}
	}

	bg := cfg.Behavior.Cfg
	now := b.now()
	callerID, callerDisplay, isWhitelisted := resolveCallerIdentity(req.Headers, apiKey, req.CallerScope, keyMask, keyFP, keyLabel, cfg)
	clientIP, xffPublicCount := extractClientIP(req.Headers, bg.TrustedIPHeaders)
	subnet := subnetKey(clientIP)
	signals := extractBodyBehaviorSignals(req.SourceFormat, req.Headers, req.Body, xffPublicCount)
	isDC := isDatacenterIP(clientIP, cfg.Behavior.DatacenterNets)

	res := EvalResult{
		Evaluated:     true,
		CallerID:      callerID,
		CallerDisplay: callerDisplay,
		ClientIP:      clientIP,
		Subnet:        subnet,
		DeviceID:      signals.deviceID,
		SessionID:     signals.sessionID,
		SingleTurn:    signals.singleTurn,
		HasTools:      signals.hasTools,
		HasToolResult: signals.hasToolResult,
		ProxyHeaders:  signals.proxyHeaders,
		DatacenterIP:  isDC,
		RiskLevel:     config.RiskLevelNormal,
		Whitelisted:   isWhitelisted,
	}

	if isWhitelisted {
		res.RuleName = "behavior:whitelist"
		res.RuleAction = config.ActionAllow
		res.EffectiveAction = config.ActionAllow
		res.Reason = "caller is whitelisted from behavior guard"
		return res
	}

	effectiveMode := resolveEffectiveBehaviorMode(cfg.Raw.GlobalMode, bg.Mode)

	b.mu.Lock()
	defer b.mu.Unlock()

	b.maybeGCLocked(now, bg.MaxTrackedCallers)
	b.reapExpiredLeasesLocked(now)

	if simulated {
		return b.evaluateSimulatedLocked(cfg, bg, now, callerID, clientIP, signals, profile, isDC, effectiveMode, res)
	}

	cp := b.getOrCreateCallerLocked(callerID, callerDisplay, keyLabel, now, bg.MaxTrackedCallers)
	cp.callerDisplay = callerDisplay
	if keyLabel != "" {
		cp.keyLabel = keyLabel
	}
	if profile.ClientType != "" {
		cp.lastClient = profile.ClientType
	}
	if clientIP != "" {
		cp.lastIP = clientIP
	}
	cp.lastSeen = now
	cp.totalRequests++

	if !cp.bannedUntil.IsZero() && now.Before(cp.bannedUntil) {
		res.RiskScore = cp.lastRiskScore
		res.RiskLevel = config.RiskLevelBlock
		res.RiskTags = appendUnique(append([]string(nil), cp.lastRiskTags...), "caller_banned")
		res.Breakdown = append([]RiskSignalScore(nil), cp.lastBreakdown...)
		res.InFlight = len(b.activeCallerLeases[callerID])
		res.RPM, _ = countRecentTimestamps(cp.reqTimestamps, now)
		res.RuleName = "behavior:banned"
		res.RuleAction = config.ActionReject
		res.EffectiveAction = resolveBehaviorAction(effectiveMode, config.ActionReject)
		remain := max(1, int(cp.bannedUntil.Sub(now).Seconds()))
		res.Reason = fmt.Sprintf("caller banned (%s, %ds remaining)", config.FallbackText(cp.banReason, "risk_block"), remain)
		if res.EffectiveAction == config.ActionReject {
			res.Terminate = true
			res.StatusCode = cfg.Raw.RejectStatus
		}
		return res
	}
	if !cp.bannedUntil.IsZero() && !now.Before(cp.bannedUntil) {
		cp.bannedUntil = time.Time{}
		cp.banReason = ""
		cp.manualBan = false
	}

	b.ingestSignalsLocked(cp, now, subnet, signals, profile, isDC, bg)
	rpm, burst10s := countRecentTimestamps(cp.reqTimestamps, now)
	res.RPM = rpm

	score, level, tags, breakdown, overlapCount := computeCallerRiskLocked(cp, now, bg)
	cp.lastRiskScore = score
	cp.lastRiskLevel = level
	cp.lastRiskTags = tags
	cp.lastBreakdown = breakdown
	if score >= bg.Thresholds.WarnScore {
		cp.lastAnomalyAt = now
	}
	res.RiskScore = score
	res.RiskLevel = level
	res.RiskTags = tags
	res.Breakdown = breakdown

	if bg.Concurrency.Enabled {
		maxConc := bg.Concurrency.CallerMaxConcurrency
		if level == config.RiskLevelDegrade && bg.Concurrency.DegradedMaxConcurrency > 0 && (maxConc == 0 || bg.Concurrency.DegradedMaxConcurrency < maxConc) {
			maxConc = bg.Concurrency.DegradedMaxConcurrency
		}
		currentInFlight := len(b.activeCallerLeases[callerID])
		res.InFlight = currentInFlight

		limitReason := ""
		if maxConc > 0 && currentInFlight >= maxConc {
			limitReason = fmt.Sprintf("caller concurrency limit exceeded (%d/%d in-flight)", currentInFlight, maxConc)
		} else if bg.Concurrency.CallerMaxBurst10s > 0 && burst10s > bg.Concurrency.CallerMaxBurst10s {
			limitReason = fmt.Sprintf("caller 10s burst limit exceeded (%d/%d requests)", burst10s, bg.Concurrency.CallerMaxBurst10s)
		} else if bg.Concurrency.CallerMaxRPM > 0 && rpm > bg.Concurrency.CallerMaxRPM {
			limitReason = fmt.Sprintf("caller RPM limit exceeded (%d/%d req/min)", rpm, bg.Concurrency.CallerMaxRPM)
		}

		if limitReason != "" {
			cp.rateLimitedCount++
			res.RuleName = "behavior:concurrency"
			res.RuleAction = config.ActionRateLimit
			res.EffectiveAction = resolveBehaviorAction(effectiveMode, config.ActionRateLimit)
			res.Reason = limitReason
			res.RetryAfterSeconds = bg.Concurrency.RetryAfterSeconds
			res.RiskTags = appendUnique(res.RiskTags, "rate_or_concurrency_limit")
			if res.EffectiveAction == config.ActionRateLimit {
				res.Terminate = true
				res.StatusCode = http.StatusTooManyRequests
				return res
			}
		}

		if req.RequestID != "" {
			b.acquireCallerLeaseLocked(req.RequestID, callerID, now, time.Duration(bg.Concurrency.LeaseTTLSeconds)*time.Second)
			res.InFlight = len(b.activeCallerLeases[callerID])
		}
	} else if req.RequestID != "" {
		b.recordRequestRefLocked(req.RequestID, callerID, "", now)
	}
	if req.TraceID != "" {
		b.recordTraceRefLocked(req.TraceID, callerID, now)
	}

	ruleAction, effAction, degradeOAuth, terminate, statusCode, reason := decideRiskOutcome(score, level, tags, effectiveMode, cfg.Raw.RejectStatus)
	res.RuleName = "behavior:risk_score"
	res.RuleAction = ruleAction
	res.EffectiveAction = effAction
	res.DegradeOAuth = degradeOAuth
	res.Terminate = terminate
	res.StatusCode = statusCode
	res.Reason = reason

	var autoBanRec *audit.CallerBanRecord
	if level == config.RiskLevelBlock && effectiveMode == config.BehaviorModeEnforce && bg.Thresholds.AutoBanMinutes > 0 {
		cp.bannedUntil = now.Add(time.Duration(bg.Thresholds.AutoBanMinutes) * time.Minute)
		cp.banReason = fmt.Sprintf("risk score %d (%s)", score, strings.Join(tags, ","))
		cp.manualBan = false
		autoBanRec = &audit.CallerBanRecord{
			CallerID:      cp.callerID,
			CallerDisplay: cp.callerDisplay,
			KeyLabel:      cp.keyLabel,
			Banned:        true,
			BannedUntil:   cp.bannedUntil,
			BanReason:     cp.banReason,
			ManualBan:     false,
			UpdatedAt:     now.UTC(),
		}
	}
	banHook := b.OnBanChanged
	if autoBanRec != nil && banHook != nil {
		rec := *autoBanRec
		go banHook(rec)
	}

	if res.Terminate && req.RequestID != "" {
		b.releaseCallerLeaseLocked(req.RequestID)
		res.InFlight = len(b.activeCallerLeases[callerID])
	}

	if config.RiskLevelRank(level) >= config.RiskLevelRank(config.RiskLevelWarn) {
		cacheRatio, singleRatio, _, _ := computeDistillMetricsLocked(cp)
		res.AlertEvent = &alert.Event{
			Timestamp:      now.UTC(),
			CallerID:       callerID,
			CallerDisplay:  callerDisplay,
			ClientIP:       clientIP,
			RiskScore:      score,
			RiskLevel:      level,
			Action:         effAction,
			RiskTags:       append([]string(nil), tags...),
			Reason:         reason,
			InFlight:       res.InFlight,
			RPM:            rpm,
			ActiveSubnets:  max(len(cp.subnetActivity), overlapCount),
			DeviceIDs24h:   len(cp.deviceActivity),
			CacheHitRatio:  cacheRatio,
			SingleTurnRate: singleRatio,
		}
	}
	return res
}

func (b *Tracker) evaluateSimulatedLocked(
	cfg *config.CompiledConfig,
	bg config.BehaviorGuardConfig,
	now time.Time,
	callerID, clientIP string,
	signals bodySignals,
	profile identity.ClientProfile,
	isDC bool,
	effectiveMode string,
	res EvalResult,
) EvalResult {
	if existing, ok := b.callers[callerID]; ok {
		res.InFlight = len(b.activeCallerLeases[callerID])
		res.RPM, _ = countRecentTimestamps(existing.reqTimestamps, now)
		res.RiskScore = existing.lastRiskScore
		res.RiskLevel = existing.lastRiskLevel
		res.RiskTags = append([]string(nil), existing.lastRiskTags...)
		res.Breakdown = append([]RiskSignalScore(nil), existing.lastBreakdown...)
		if !existing.bannedUntil.IsZero() && now.Before(existing.bannedUntil) {
			res.RuleName = "behavior:banned"
			res.RuleAction = config.ActionReject
			res.EffectiveAction = resolveBehaviorAction(effectiveMode, config.ActionReject)
			res.Reason = "caller is currently banned: " + config.FallbackText(existing.banReason, "risk threshold exceeded")
			if res.EffectiveAction == config.ActionReject {
				res.Terminate = true
				res.StatusCode = cfg.Raw.RejectStatus
			}
			return res
		}
	}
	extraScore := 0
	if len(signals.proxyHeaders) > 0 && bg.AntiProxy.Enabled && bg.AntiProxy.DetectProxyHeaders {
		extraScore += 25
		res.RiskTags = appendUnique(res.RiskTags, "proxy_header_leak")
		res.Breakdown = append(res.Breakdown, RiskSignalScore{Tag: "proxy_header_leak", Points: 25, Detail: strings.Join(signals.proxyHeaders, ", ")})
	}
	if isDC && bg.AntiProxy.Enabled {
		extraScore += 30
		res.RiskTags = appendUnique(res.RiskTags, "datacenter_ip")
		res.Breakdown = append(res.Breakdown, RiskSignalScore{Tag: "datacenter_ip", Points: 30, Detail: clientIP + " matched datacenter CIDR"})
	}
	if len(profile.ConflictSignals) > 0 {
		extraScore += 35
		res.RiskTags = appendUnique(res.RiskTags, "spoofed_client")
		res.Breakdown = append(res.Breakdown, RiskSignalScore{Tag: "spoofed_client", Points: 35, Detail: strings.Join(profile.ConflictSignals, ", ")})
	}
	if extraScore > 0 {
		res.RiskScore = min(100, res.RiskScore+extraScore)
		res.RiskLevel = classifyRiskLevel(res.RiskScore, bg.Thresholds)
	}
	res.RuleName = "behavior:score"
	res.RuleAction, res.EffectiveAction, res.DegradeOAuth, res.Terminate, res.StatusCode, res.Reason = decideRiskOutcome(res.RiskScore, res.RiskLevel, res.RiskTags, effectiveMode, cfg.Raw.RejectStatus)
	return res
}

// CheckAfterAuth enforces per-OAuth concurrency limits and risk-based OAuth eviction.
func (b *Tracker) CheckAfterAuth(
	cfg *config.CompiledConfig,
	requestID, callerID, authID, authType string,
	riskDegraded bool,
	riskScore int,
	riskTags []string,
	simulated bool,
) (bool, string, string, string, string) {
	if cfg == nil || !cfg.Behavior.Cfg.Enabled || cfg.Behavior.Cfg.Mode == config.BehaviorModeOff {
		return false, "", "", "", ""
	}
	bg := cfg.Behavior.Cfg
	effectiveMode := resolveEffectiveBehaviorMode(cfg.Raw.GlobalMode, bg.Mode)

	if riskDegraded && authType == "oauth" {
		reason := fmt.Sprintf("high-risk caller (score=%d, tags=%s) evicted from oauth credential", riskScore, strings.Join(riskTags, ","))
		effAction := resolveBehaviorAction(effectiveMode, config.ActionFallback)
		if effAction == config.ActionFallback {
			return true, "credential", "behavior:degrade_oauth", config.ActionFallback, reason
		}
		return true, "", "behavior:degrade_oauth", config.ActionAudit, reason
	}

	if authType == "oauth" && bg.Concurrency.Enabled && bg.Concurrency.OAuthAuthMaxConcurrency > 0 && authID != "" {
		now := b.now()
		b.mu.Lock()
		defer b.mu.Unlock()
		b.reapExpiredLeasesLocked(now)

		if !simulated && requestID != "" {
			b.releaseAuthLeaseLocked(requestID)
		}
		currentAuthConc := len(b.activeAuthLeases[authID])
		if currentAuthConc >= bg.Concurrency.OAuthAuthMaxConcurrency {
			reason := fmt.Sprintf("oauth credential %s concurrency cap reached (%d/%d)", authID, currentAuthConc, bg.Concurrency.OAuthAuthMaxConcurrency)
			effAction := resolveBehaviorAction(effectiveMode, config.ActionFallback)
			if effAction == config.ActionFallback {
				return true, "credential", "behavior:oauth_concurrency", config.ActionFallback, reason
			}
			return true, "", "behavior:oauth_concurrency", config.ActionAudit, reason
		}
		if !simulated && requestID != "" {
			b.acquireAuthLeaseLocked(requestID, callerID, authID, now, time.Duration(bg.Concurrency.LeaseTTLSeconds)*time.Second)
		}
	}

	return false, "", "", "", ""
}

// HandleUsage feeds asynchronous CPA UsageRecord metrics back into the correlated caller's profile.
func (b *Tracker) HandleUsage(cfg *config.CompiledConfig, rec pluginapi.UsageRecord) *alert.Event {
	if cfg == nil || !cfg.Behavior.Cfg.Enabled || cfg.Behavior.Cfg.Mode == config.BehaviorModeOff || rec.Failed {
		return nil
	}
	bg := cfg.Behavior.Cfg
	now := b.now()

	b.mu.Lock()
	defer b.mu.Unlock()

	callerID := ""
	if rec.RequestID != "" {
		if ref, ok := b.requestRefs[rec.RequestID]; ok {
			callerID = ref.callerID
		}
	}
	if callerID == "" && rec.TraceID != "" {
		if ref, ok := b.traceRefs[rec.TraceID]; ok {
			callerID = ref.callerID
		}
	}
	if callerID == "" && strings.TrimSpace(rec.APIKey) != "" {
		callerID = "key:" + config.KeyFingerprint(rec.APIKey, "")
	}
	if callerID == "" {
		return nil
	}
	cp, ok := b.callers[callerID]
	if !ok {
		return nil
	}

	cacheRead := rec.Detail.CacheReadTokens
	if cacheRead == 0 && rec.Detail.CachedTokens > 0 {
		cacheRead = rec.Detail.CachedTokens
	}
	if rec.Detail.InputTokens <= 0 && rec.Detail.OutputTokens <= 0 && cacheRead <= 0 {
		return nil
	}

	cp.usageSamples = append(cp.usageSamples, usageSample{
		ts:            now,
		inputTokens:   rec.Detail.InputTokens,
		outputTokens:  rec.Detail.OutputTokens,
		cacheRead:     cacheRead,
		cacheCreation: rec.Detail.CacheCreationTokens,
	})
	if maxWin := bg.AntiDistill.WindowSize; len(cp.usageSamples) > maxWin {
		cp.usageSamples = cp.usageSamples[len(cp.usageSamples)-maxWin:]
	}

	prevLevel := cp.lastRiskLevel
	score, level, tags, breakdown, overlapCount := computeCallerRiskLocked(cp, now, bg)
	cp.lastRiskScore = score
	cp.lastRiskLevel = level
	cp.lastRiskTags = tags
	cp.lastBreakdown = breakdown
	if score >= bg.Thresholds.WarnScore {
		cp.lastAnomalyAt = now
	}

	if config.RiskLevelRank(level) > config.RiskLevelRank(prevLevel) && config.RiskLevelRank(level) >= config.RiskLevelRank(config.RiskLevelWarn) {
		cacheRatio, singleRatio, _, _ := computeDistillMetricsLocked(cp)
		rpm, _ := countRecentTimestamps(cp.reqTimestamps, now)
		return &alert.Event{
			Timestamp:      now.UTC(),
			CallerID:       callerID,
			CallerDisplay:  cp.callerDisplay,
			ClientIP:       cp.lastIP,
			RiskScore:      score,
			RiskLevel:      level,
			Action:         "usage_risk_escalated",
			RiskTags:       append([]string(nil), tags...),
			Reason:         fmt.Sprintf("usage telemetry escalated caller risk to %s (score=%d: %s)", level, score, strings.Join(tags, ",")),
			InFlight:       len(b.activeCallerLeases[callerID]),
			RPM:            rpm,
			ActiveSubnets:  max(len(cp.subnetActivity), overlapCount),
			DeviceIDs24h:   len(cp.deviceActivity),
			CacheHitRatio:  cacheRatio,
			SingleTurnRate: singleRatio,
		}
	}
	return nil
}

// ListCallerRisks returns sorted sanitized snapshots for the Risk Leaderboard UI.
func (b *Tracker) ListCallerRisks(cfg *config.CompiledConfig, levelFilter, search string, limit int) []CallerRiskSnapshot {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	levelFilter = strings.ToLower(strings.TrimSpace(levelFilter))
	search = strings.ToLower(strings.TrimSpace(search))
	now := b.now()

	b.mu.Lock()
	defer b.mu.Unlock()
	b.reapExpiredLeasesLocked(now)

	out := make([]CallerRiskSnapshot, 0, len(b.callers))
	bg := config.DefaultBehaviorGuardConfig()
	if cfg != nil {
		bg = cfg.Behavior.Cfg
	}

	for _, cp := range b.callers {
		score, level, tags, breakdown, overlapCount := computeCallerRiskLocked(cp, now, bg)
		cp.lastRiskScore = score
		cp.lastRiskLevel = level
		cp.lastRiskTags = tags
		cp.lastBreakdown = breakdown

		banned := !cp.bannedUntil.IsZero() && now.Before(cp.bannedUntil)
		if levelFilter != "" {
			if levelFilter == "banned" {
				if !banned {
					continue
				}
			} else if level != levelFilter {
				continue
			}
		}
		if search != "" {
			hay := strings.ToLower(cp.callerID + " " + cp.callerDisplay + " " + cp.keyLabel + " " + cp.lastIP + " " + strings.Join(tags, " "))
			if !strings.Contains(hay, search) {
				continue
			}
		}

		rpm, burst10s := countRecentTimestamps(cp.reqTimestamps, now)
		cacheRatio, singleRatio, toolRatio, outInRatio := computeDistillMetricsLocked(cp)
		var banUntilPtr *time.Time
		if banned {
			t := cp.bannedUntil.UTC()
			banUntilPtr = &t
		}
		out = append(out, CallerRiskSnapshot{
			CallerID:          cp.callerID,
			CallerDisplay:     cp.callerDisplay,
			KeyLabel:          cp.keyLabel,
			ClientType:        string(cp.lastClient),
			LastIP:            cp.lastIP,
			InFlight:          len(b.activeCallerLeases[cp.callerID]),
			RPM:               rpm,
			Burst10s:          burst10s,
			ActiveSubnets10m:  len(cp.subnetActivity),
			OverlapSubnets10m: overlapCount,
			DeviceIDs24h:      len(cp.deviceActivity),
			UAVariants10m:     len(cp.uaActivity),
			SampleCount:       len(cp.samples),
			UsageSampleCount:  len(cp.usageSamples),
			CacheHitRatio:     cacheRatio,
			SingleTurnRatio:   singleRatio,
			ToolUsageRatio:    toolRatio,
			OutputInputRatio:  outInRatio,
			ActiveHours24h:    len(cp.activeHours),
			RiskScore:         score,
			RiskLevel:         level,
			RiskTags:          append([]string(nil), tags...),
			Breakdown:         append([]RiskSignalScore(nil), breakdown...),
			Banned:            banned,
			ManualBan:         banned && cp.manualBan,
			BannedUntil:       banUntilPtr,
			BanReason:         cp.banReason,
			TotalRequests:     cp.totalRequests,
			RateLimitedCount:  cp.rateLimitedCount,
			LastSeen:          cp.lastSeen.UTC(),
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Banned != out[j].Banned {
			return out[i].Banned
		}
		if out[i].RiskScore != out[j].RiskScore {
			return out[i].RiskScore > out[j].RiskScore
		}
		if out[i].InFlight != out[j].InFlight {
			return out[i].InFlight > out[j].InFlight
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
