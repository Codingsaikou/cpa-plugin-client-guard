package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	callerProfileIdleTTL     = 24 * time.Hour
	requestCallerRefTTL      = 30 * time.Minute
	maxRequestCallerRefs     = 100000
	maxBehaviorBodyScanBytes = 128 * 1024
)

// RiskSignalScore explains one individual risk contributor in the 0-100 risk score.
type RiskSignalScore struct {
	Tag    string `json:"tag"`
	Points int    `json:"points"`
	Detail string `json:"detail"`
}

// CallerRiskSnapshot is the sanitized view returned by the Risk Leaderboard API.
type CallerRiskSnapshot struct {
	CallerID          string            `json:"caller_id"`
	CallerDisplay     string            `json:"caller_display"`
	KeyLabel          string            `json:"key_label,omitempty"`
	ClientType        string            `json:"last_client_type,omitempty"`
	LastIP            string            `json:"last_ip,omitempty"`
	InFlight          int               `json:"in_flight"`
	RPM               int               `json:"rpm"`
	Burst10s          int               `json:"burst_10s"`
	ActiveSubnets10m  int               `json:"active_subnets_10m"`
	OverlapSubnets10m int               `json:"overlap_subnets_10m"`
	DeviceIDs24h      int               `json:"device_ids_24h"`
	UAVariants10m     int               `json:"ua_variants_10m"`
	SampleCount       int               `json:"sample_count"`
	UsageSampleCount  int               `json:"usage_sample_count"`
	CacheHitRatio     float64           `json:"cache_hit_ratio"`
	SingleTurnRatio   float64           `json:"single_turn_ratio"`
	ToolUsageRatio    float64           `json:"tool_usage_ratio"`
	OutputInputRatio  float64           `json:"output_input_ratio"`
	ActiveHours24h    int               `json:"active_hours_24h"`
	RiskScore         int               `json:"risk_score"`
	RiskLevel         string            `json:"risk_level"`
	RiskTags          []string          `json:"risk_tags,omitempty"`
	Breakdown         []RiskSignalScore `json:"breakdown,omitempty"`
	Banned            bool              `json:"banned"`
	ManualBan         bool              `json:"manual_ban,omitempty"`
	BannedUntil       *time.Time        `json:"banned_until,omitempty"`
	BanReason         string            `json:"ban_reason,omitempty"`
	Whitelisted       bool              `json:"whitelisted,omitempty"`
	TotalRequests     int64             `json:"total_requests"`
	RateLimitedCount  int64             `json:"rate_limited_count"`
	LastSeen          time.Time         `json:"last_seen"`
}

// BehaviorEvalResult captures the real-time behavioral evaluation outcome during BeforeAuth.
type BehaviorEvalResult struct {
	Evaluated         bool              `json:"evaluated"`
	CallerID          string            `json:"caller_id,omitempty"`
	CallerDisplay     string            `json:"caller_display,omitempty"`
	ClientIP          string            `json:"client_ip,omitempty"`
	Subnet            string            `json:"subnet,omitempty"`
	DeviceID          string            `json:"device_id,omitempty"`
	SessionID         string            `json:"session_id,omitempty"`
	SingleTurn        bool              `json:"single_turn"`
	HasTools          bool              `json:"has_tools"`
	HasToolResult     bool              `json:"has_tool_result"`
	ProxyHeaders      []string          `json:"proxy_headers,omitempty"`
	DatacenterIP      bool              `json:"datacenter_ip,omitempty"`
	InFlight          int               `json:"in_flight"`
	RPM               int               `json:"rpm"`
	RiskScore         int               `json:"risk_score"`
	RiskLevel         string            `json:"risk_level"`
	RiskTags          []string          `json:"risk_tags,omitempty"`
	Breakdown         []RiskSignalScore `json:"breakdown,omitempty"`
	RuleName          string            `json:"rule_name,omitempty"`
	RuleAction        string            `json:"rule_action,omitempty"`
	EffectiveAction   string            `json:"effective_action,omitempty"`
	Terminate         bool              `json:"terminate,omitempty"`
	StatusCode        int               `json:"status_code,omitempty"`
	RetryAfterSeconds int               `json:"retry_after_seconds,omitempty"`
	DegradeOAuth      bool              `json:"degrade_oauth,omitempty"`
	Reason            string            `json:"reason,omitempty"`
	Whitelisted       bool              `json:"whitelisted,omitempty"`
	AlertEvent        *alertEvent       `json:"-"`
}

type behaviorBodySignals struct {
	deviceID      string
	sessionID     string
	messageCount  int
	singleTurn    bool
	hasTools      bool
	hasToolResult bool
	uaVariant     string
	proxyHeaders  []string
}

type subnetWindow struct {
	firstSeen time.Time
	lastSeen  time.Time
}

type behaviorSample struct {
	ts            time.Time
	singleTurn    bool
	hasTools      bool
	hasToolResult bool
	spoofed       bool
}

type usageSample struct {
	ts            time.Time
	inputTokens   int64
	outputTokens  int64
	cacheRead     int64
	cacheCreation int64
}

type callerProfile struct {
	callerID      string
	callerDisplay string
	keyLabel      string
	lastClient    ClientType
	lastIP        string
	lastSeen      time.Time

	totalRequests    int64
	rateLimitedCount int64

	reqTimestamps   []time.Time
	subnetActivity  map[string]*subnetWindow
	deviceActivity  map[string]time.Time
	uaActivity      map[string]time.Time
	clientTypes     map[ClientType]time.Time
	activeHours     map[int64]struct{}
	proxyHeaderHits []time.Time
	datacenterHits  []time.Time

	samples      []behaviorSample
	usageSamples []usageSample

	lastRiskScore int
	lastRiskLevel string
	lastRiskTags  []string
	lastBreakdown []RiskSignalScore
	lastAnomalyAt time.Time

	bannedUntil time.Time
	banReason   string
	manualBan   bool
}

type requestCallerRef struct {
	callerID string
	authID   string
	ts       time.Time
}

type behaviorTracker struct {
	mu                 sync.Mutex
	nowFunc            func() time.Time
	callers            map[string]*callerProfile
	activeCallerLeases map[string]map[string]time.Time // callerID -> requestID -> expiresAt
	activeAuthLeases   map[string]map[string]time.Time // authID   -> requestID -> expiresAt
	requestRefs        map[string]requestCallerRef     // requestID -> caller/auth link
	traceRefs          map[string]requestCallerRef     // traceID -> caller link (correlates UsageRecord across attempt UUIDs)
	lastGC             time.Time
	onBanChanged       func(CallerBanRecord)
}

func newBehaviorTracker(nowFunc func() time.Time) *behaviorTracker {
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &behaviorTracker{
		nowFunc:            nowFunc,
		callers:            make(map[string]*callerProfile),
		activeCallerLeases: make(map[string]map[string]time.Time),
		activeAuthLeases:   make(map[string]map[string]time.Time),
		requestRefs:        make(map[string]requestCallerRef),
		traceRefs:          make(map[string]requestCallerRef),
	}
}

func (b *behaviorTracker) now() time.Time {
	if b != nil && b.nowFunc != nil {
		return b.nowFunc()
	}
	return time.Now()
}

func (b *behaviorTracker) ClearAll() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.callers = make(map[string]*callerProfile)
	b.activeCallerLeases = make(map[string]map[string]time.Time)
	b.activeAuthLeases = make(map[string]map[string]time.Time)
	b.requestRefs = make(map[string]requestCallerRef)
	b.traceRefs = make(map[string]requestCallerRef)
}

func (b *behaviorTracker) SummaryCounts(cfg *compiledConfig) (inFlight, tracked, highRisk, banned int) {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()

	b.reapExpiredLeasesLocked(now)
	for _, leases := range b.activeCallerLeases {
		inFlight += len(leases)
	}
	tracked = len(b.callers)
	degradeScore := 65
	if cfg != nil && cfg.behavior.cfg.Thresholds.DegradeScore > 0 {
		degradeScore = cfg.behavior.cfg.Thresholds.DegradeScore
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

// EvaluateBeforeAuth runs v2 behavioral risk controls in BeforeAuth.
// When simulated is true, state is never mutated and concurrency slots are not acquired.
func (b *behaviorTracker) EvaluateBeforeAuth(
	cfg *compiledConfig,
	req rpcInterceptRequest,
	apiKey, keyMask, keyFP, keyLabel string,
	profile ClientProfile,
	simulated bool,
) BehaviorEvalResult {
	if cfg == nil || !cfg.behavior.cfg.Enabled || cfg.behavior.cfg.Mode == BehaviorModeOff {
		return BehaviorEvalResult{RiskLevel: RiskLevelNormal}
	}

	bg := cfg.behavior.cfg
	now := b.now()
	callerID, callerDisplay, isWhitelisted := resolveCallerIdentity(req.Headers, apiKey, req.CallerScope, keyMask, keyFP, keyLabel, cfg)
	clientIP, xffPublicCount := extractClientIP(req.Headers, bg.TrustedIPHeaders)
	subnet := subnetKey(clientIP)
	signals := extractBodyBehaviorSignals(req.SourceFormat, req.Headers, req.Body, xffPublicCount)
	isDC := isDatacenterIP(clientIP, cfg.behavior.datacenterNets)

	res := BehaviorEvalResult{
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
		RiskLevel:     RiskLevelNormal,
		Whitelisted:   isWhitelisted,
	}

	if isWhitelisted {
		res.RuleName = "behavior:whitelist"
		res.RuleAction = ActionAllow
		res.EffectiveAction = ActionAllow
		res.Reason = "caller is whitelisted from behavior guard"
		return res
	}

	effectiveMode := resolveEffectiveBehaviorMode(cfg.raw.GlobalMode, bg.Mode)

	b.mu.Lock()
	defer b.mu.Unlock()

	b.maybeGCLocked(now, bg.MaxTrackedCallers)
	b.reapExpiredLeasesLocked(now)

	if simulated {
		// Non-mutating preview: merge existing live profile (if any) with this simulated probe's signals.
		if existing, ok := b.callers[callerID]; ok {
			res.InFlight = len(b.activeCallerLeases[callerID])
			res.RPM, _ = countRecentTimestamps(existing.reqTimestamps, now)
			res.RiskScore = existing.lastRiskScore
			res.RiskLevel = existing.lastRiskLevel
			res.RiskTags = append([]string(nil), existing.lastRiskTags...)
			res.Breakdown = append([]RiskSignalScore(nil), existing.lastBreakdown...)
			if !existing.bannedUntil.IsZero() && now.Before(existing.bannedUntil) {
				res.RuleName = "behavior:banned"
				res.RuleAction = ActionReject
				res.EffectiveAction = resolveBehaviorAction(effectiveMode, ActionReject)
				res.Reason = "caller is currently banned: " + fallbackText(existing.banReason, "risk threshold exceeded")
				if res.EffectiveAction == ActionReject {
					res.Terminate = true
					res.StatusCode = cfg.raw.RejectStatus
				}
				return res
			}
		}
		// Compute single-request static flags so the simulator shows immediate risk cues.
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
		res.RuleAction, res.EffectiveAction, res.DegradeOAuth, res.Terminate, res.StatusCode, res.Reason = decideRiskOutcome(res.RiskScore, res.RiskLevel, res.RiskTags, effectiveMode, cfg.raw.RejectStatus)
		return res
	}

	// Ensure caller profile exists.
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

	// 1. Check active manual/automatic ban first.
	if !cp.bannedUntil.IsZero() && now.Before(cp.bannedUntil) {
		res.RiskScore = cp.lastRiskScore
		res.RiskLevel = RiskLevelBlock
		res.RiskTags = appendUnique(append([]string(nil), cp.lastRiskTags...), "caller_banned")
		res.Breakdown = append([]RiskSignalScore(nil), cp.lastBreakdown...)
		res.InFlight = len(b.activeCallerLeases[callerID])
		res.RPM, _ = countRecentTimestamps(cp.reqTimestamps, now)
		res.RuleName = "behavior:banned"
		res.RuleAction = ActionReject
		res.EffectiveAction = resolveBehaviorAction(effectiveMode, ActionReject)
		remain := int(cp.bannedUntil.Sub(now).Seconds())
		if remain < 1 {
			remain = 1
		}
		res.Reason = fmt.Sprintf("caller banned (%s, %ds remaining)", fallbackText(cp.banReason, "risk_block"), remain)
		if res.EffectiveAction == ActionReject {
			res.Terminate = true
			res.StatusCode = cfg.raw.RejectStatus
		}
		return res
	}
	if !cp.bannedUntil.IsZero() && !now.Before(cp.bannedUntil) {
		// Auto-expire finished ban.
		cp.bannedUntil = time.Time{}
		cp.banReason = ""
		cp.manualBan = false
	}

	// 2. Update sliding-window telemetry BEFORE checking RPM/burst and risk score.
	b.ingestSignalsLocked(cp, now, subnet, signals, profile, isDC, bg)
	rpm, burst10s := countRecentTimestamps(cp.reqTimestamps, now)
	res.RPM = rpm

	// 3. Recompute 0-100 risk score and level.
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

	// 4. Enforce concurrency / RPM / burst limits.
	if bg.Concurrency.Enabled {
		maxConc := bg.Concurrency.CallerMaxConcurrency
		if level == RiskLevelDegrade && bg.Concurrency.DegradedMaxConcurrency > 0 && (maxConc == 0 || bg.Concurrency.DegradedMaxConcurrency < maxConc) {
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
			res.RuleAction = ActionRateLimit
			res.EffectiveAction = resolveBehaviorAction(effectiveMode, ActionRateLimit)
			res.Reason = limitReason
			res.RetryAfterSeconds = bg.Concurrency.RetryAfterSeconds
			res.RiskTags = appendUnique(res.RiskTags, "rate_or_concurrency_limit")
			if res.EffectiveAction == ActionRateLimit {
				res.Terminate = true
				res.StatusCode = http.StatusTooManyRequests
				return res
			}
			// In audit mode, still acquire slot so live in-flight count stays accurate.
		}

		// Acquire in-flight concurrency lease for this request.
		if req.RequestID != "" {
			b.acquireCallerLeaseLocked(req.RequestID, callerID, now, time.Duration(bg.Concurrency.LeaseTTLSeconds)*time.Second)
			res.InFlight = len(b.activeCallerLeases[callerID])
		}
	} else if req.RequestID != "" {
		// Track request->caller mapping even when concurrency cap is disabled so UsagePlugin correlates.
		b.recordRequestRefLocked(req.RequestID, callerID, "", now)
	}
	if req.TraceID != "" {
		// CPA executors mint a distinct attempt RequestID on UsageRecord while preserving TraceID.
		b.recordTraceRefLocked(req.TraceID, callerID, now)
	}

	// 5. Decide tiered risk action (normal / warn / degrade / block).
	ruleAction, effAction, degradeOAuth, terminate, statusCode, reason := decideRiskOutcome(score, level, tags, effectiveMode, cfg.raw.RejectStatus)
	res.RuleName = "behavior:risk_score"
	res.RuleAction = ruleAction
	res.EffectiveAction = effAction
	res.DegradeOAuth = degradeOAuth
	res.Terminate = terminate
	res.StatusCode = statusCode
	res.Reason = reason

	// Apply automatic temporary ban when block score is reached in enforce mode.
	var autoBanRec *CallerBanRecord
	if level == RiskLevelBlock && effectiveMode == BehaviorModeEnforce && bg.Thresholds.AutoBanMinutes > 0 {
		cp.bannedUntil = now.Add(time.Duration(bg.Thresholds.AutoBanMinutes) * time.Minute)
		cp.banReason = fmt.Sprintf("risk score %d (%s)", score, strings.Join(tags, ","))
		cp.manualBan = false
		autoBanRec = &CallerBanRecord{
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
	banHook := b.onBanChanged
	if autoBanRec != nil && banHook != nil {
		rec := *autoBanRec
		go banHook(rec)
	}

	// If terminating immediately in BeforeAuth, release the just-acquired lease right away.
	if res.Terminate && req.RequestID != "" {
		b.releaseCallerLeaseLocked(req.RequestID)
		res.InFlight = len(b.activeCallerLeases[callerID])
	}

	// Build alert payload if threshold crossed.
	if riskLevelRank(level) >= riskLevelRank(RiskLevelWarn) {
		cacheRatio, singleRatio, _, _ := computeDistillMetricsLocked(cp)
		res.AlertEvent = &alertEvent{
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

// CheckAfterAuth enforces per-OAuth concurrency limits and risk-based OAuth eviction.
// Returns (triggered, terminateScope, ruleName, effectiveAction, reason).
func (b *behaviorTracker) CheckAfterAuth(
	cfg *compiledConfig,
	requestID, callerID, authID, authType string,
	riskDegraded bool,
	riskScore int,
	riskTags []string,
	simulated bool,
) (bool, string, string, string, string) {
	if cfg == nil || !cfg.behavior.cfg.Enabled || cfg.behavior.cfg.Mode == BehaviorModeOff {
		return false, "", "", "", ""
	}
	bg := cfg.behavior.cfg
	effectiveMode := resolveEffectiveBehaviorMode(cfg.raw.GlobalMode, bg.Mode)

	// 1. High-risk degraded callers are evicted from high-risk OAuth credentials via fallback.
	if riskDegraded && authType == "oauth" {
		reason := fmt.Sprintf("high-risk caller (score=%d, tags=%s) evicted from oauth credential", riskScore, strings.Join(riskTags, ","))
		effAction := resolveBehaviorAction(effectiveMode, ActionFallback)
		if effAction == ActionFallback {
			return true, "credential", "behavior:degrade_oauth", ActionFallback, reason
		}
		return true, "", "behavior:degrade_oauth", ActionAudit, reason
	}

	// 2. Per-OAuth credential concurrency cap.
	if authType == "oauth" && bg.Concurrency.Enabled && bg.Concurrency.OAuthAuthMaxConcurrency > 0 && authID != "" {
		now := b.now()
		b.mu.Lock()
		defer b.mu.Unlock()
		b.reapExpiredLeasesLocked(now)

		if !simulated && requestID != "" {
			// Release any previous credential lease for this request (in case of fallback retries).
			b.releaseAuthLeaseLocked(requestID)
		}
		currentAuthConc := len(b.activeAuthLeases[authID])
		if currentAuthConc >= bg.Concurrency.OAuthAuthMaxConcurrency {
			reason := fmt.Sprintf("oauth credential %s concurrency cap reached (%d/%d)", authID, currentAuthConc, bg.Concurrency.OAuthAuthMaxConcurrency)
			effAction := resolveBehaviorAction(effectiveMode, ActionFallback)
			if effAction == ActionFallback {
				return true, "credential", "behavior:oauth_concurrency", ActionFallback, reason
			}
			return true, "", "behavior:oauth_concurrency", ActionAudit, reason
		}
		if !simulated && requestID != "" {
			b.acquireAuthLeaseLocked(requestID, callerID, authID, now, time.Duration(bg.Concurrency.LeaseTTLSeconds)*time.Second)
		}
	}

	return false, "", "", "", ""
}

// ReleaseRequestLeases frees both caller and OAuth credential concurrency slots on OnComplete.
func (b *behaviorTracker) ReleaseRequestLeases(requestID string) {
	if requestID == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.releaseCallerLeaseLocked(requestID)
	b.releaseAuthLeaseLocked(requestID)
}

// HandleUsage feeds asynchronous CPA UsageRecord metrics (cache read tokens, output/input ratio)
// back into the correlated caller's anti-distillation profile.
func (b *behaviorTracker) HandleUsage(cfg *compiledConfig, rec pluginapi.UsageRecord) *alertEvent {
	if cfg == nil || !cfg.behavior.cfg.Enabled || cfg.behavior.cfg.Mode == BehaviorModeOff {
		return nil
	}
	if rec.Failed {
		return nil
	}
	bg := cfg.behavior.cfg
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
		callerID = "key:" + keyFingerprint(rec.APIKey, "")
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
	maxWin := bg.AntiDistill.WindowSize
	if len(cp.usageSamples) > maxWin {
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

	if riskLevelRank(level) > riskLevelRank(prevLevel) && riskLevelRank(level) >= riskLevelRank(RiskLevelWarn) {
		cacheRatio, singleRatio, _, _ := computeDistillMetricsLocked(cp)
		rpm, _ := countRecentTimestamps(cp.reqTimestamps, now)
		return &alertEvent{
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
func (b *behaviorTracker) ListCallerRisks(cfg *compiledConfig, levelFilter, search string, limit int) []CallerRiskSnapshot {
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
	bg := defaultBehaviorGuardConfig()
	if cfg != nil {
		bg = cfg.behavior.cfg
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

// ApplyCallerAction executes an operator action ("ban", "unban", "reset") on one caller profile.
func (b *behaviorTracker) ApplyCallerAction(callerID, action string, durationMinutes int, reason string) (CallerRiskSnapshot, error) {
	callerID = strings.TrimSpace(callerID)
	action = strings.ToLower(strings.TrimSpace(action))
	if callerID == "" {
		return CallerRiskSnapshot{}, fmt.Errorf("caller_id is required")
	}
	now := b.now()

	b.mu.Lock()
	cp, exists := b.callers[callerID]
	if !exists && action != "ban" {
		b.mu.Unlock()
		return CallerRiskSnapshot{}, fmt.Errorf("caller %q not found", callerID)
	}
	if !exists {
		cp = b.getOrCreateCallerLocked(callerID, callerID, "", now, 5000)
	}

	switch action {
	case "ban":
		if durationMinutes <= 0 {
			durationMinutes = 60
		}
		cp.bannedUntil = now.Add(time.Duration(durationMinutes) * time.Minute)
		cp.banReason = fallbackText(strings.TrimSpace(reason), "manual operator ban")
		cp.manualBan = true
	case "unban":
		cp.bannedUntil = time.Time{}
		cp.banReason = ""
		cp.manualBan = false
	case "reset":
		cp.reqTimestamps = nil
		cp.subnetActivity = make(map[string]*subnetWindow)
		cp.deviceActivity = make(map[string]time.Time)
		cp.uaActivity = make(map[string]time.Time)
		cp.clientTypes = make(map[ClientType]time.Time)
		cp.activeHours = make(map[int64]struct{})
		cp.proxyHeaderHits = nil
		cp.datacenterHits = nil
		cp.samples = nil
		cp.usageSamples = nil
		cp.lastRiskScore = 0
		cp.lastRiskLevel = RiskLevelNormal
		cp.lastRiskTags = nil
		cp.lastBreakdown = nil
		cp.lastAnomalyAt = time.Time{}
		cp.bannedUntil = time.Time{}
		cp.banReason = ""
		cp.manualBan = false
	default:
		b.mu.Unlock()
		return CallerRiskSnapshot{}, fmt.Errorf("unsupported action %q (expected ban, unban, or reset)", action)
	}

	banned := !cp.bannedUntil.IsZero() && now.Before(cp.bannedUntil)
	var banUntilPtr *time.Time
	if banned {
		t := cp.bannedUntil.UTC()
		banUntilPtr = &t
	}
	banRec := CallerBanRecord{
		CallerID:      cp.callerID,
		CallerDisplay: cp.callerDisplay,
		KeyLabel:      cp.keyLabel,
		Banned:        banned,
		BannedUntil:   cp.bannedUntil,
		BanReason:     cp.banReason,
		ManualBan:     cp.manualBan,
		UpdatedAt:     now.UTC(),
	}
	banHook := b.onBanChanged
	snap := CallerRiskSnapshot{
		CallerID:      cp.callerID,
		CallerDisplay: cp.callerDisplay,
		KeyLabel:      cp.keyLabel,
		RiskScore:     cp.lastRiskScore,
		RiskLevel:     cp.lastRiskLevel,
		RiskTags:      append([]string(nil), cp.lastRiskTags...),
		Banned:        banned,
		ManualBan:     banned && cp.manualBan,
		BannedUntil:   banUntilPtr,
		BanReason:     cp.banReason,
		LastSeen:      cp.lastSeen.UTC(),
	}
	b.mu.Unlock()

	if banHook != nil {
		banHook(banRec)
	}
	return snap, nil
}

// ApplyRemoteBans merges cluster-replicated ban and unban markers into local caller state.
func (b *behaviorTracker) ApplyRemoteBans(records []CallerBanRecord) {
	if len(records) == 0 {
		return
	}
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, rec := range records {
		cid := strings.TrimSpace(rec.CallerID)
		if cid == "" {
			continue
		}
		if rec.Banned && (rec.BannedUntil.IsZero() || !now.Before(rec.BannedUntil)) {
			continue
		}
		cp, exists := b.callers[cid]
		if !exists {
			if !rec.Banned {
				continue
			}
			disp := strings.TrimSpace(rec.CallerDisplay)
			if disp == "" {
				disp = cid
			}
			cp = b.getOrCreateCallerLocked(cid, disp, rec.KeyLabel, now, 5000)
		}
		if rec.Banned {
			cp.bannedUntil = rec.BannedUntil
			cp.banReason = rec.BanReason
			cp.manualBan = rec.ManualBan
			if cp.lastRiskLevel == "" || cp.lastRiskLevel == RiskLevelNormal {
				cp.lastRiskLevel = RiskLevelBlock
			}
		} else {
			cp.bannedUntil = time.Time{}
			cp.banReason = ""
			cp.manualBan = false
		}
	}
}

// ExportActiveBans snapshots all currently active in-memory bans for storage synchronization.
func (b *behaviorTracker) ExportActiveBans() []CallerBanRecord {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]CallerBanRecord, 0)
	for _, cp := range b.callers {
		if !cp.bannedUntil.IsZero() && now.Before(cp.bannedUntil) {
			out = append(out, CallerBanRecord{
				CallerID:      cp.callerID,
				CallerDisplay: cp.callerDisplay,
				KeyLabel:      cp.keyLabel,
				Banned:        true,
				BannedUntil:   cp.bannedUntil,
				BanReason:     cp.banReason,
				ManualBan:     cp.manualBan,
				UpdatedAt:     now.UTC(),
			})
		}
	}
	return out
}

// --- Internal state helpers (caller must hold b.mu) ---

func (b *behaviorTracker) getOrCreateCallerLocked(callerID, display, label string, now time.Time, maxTracked int) *callerProfile {
	if cp, ok := b.callers[callerID]; ok {
		return cp
	}
	if maxTracked > 0 && len(b.callers) >= maxTracked {
		b.evictOldestCallersLocked(max(1, maxTracked/10))
	}
	cp := &callerProfile{
		callerID:       callerID,
		callerDisplay:  display,
		keyLabel:       label,
		lastSeen:       now,
		subnetActivity: make(map[string]*subnetWindow),
		deviceActivity: make(map[string]time.Time),
		uaActivity:     make(map[string]time.Time),
		clientTypes:    make(map[ClientType]time.Time),
		activeHours:    make(map[int64]struct{}),
		lastRiskLevel:  RiskLevelNormal,
	}
	b.callers[callerID] = cp
	return cp
}

func (b *behaviorTracker) ingestSignalsLocked(
	cp *callerProfile,
	now time.Time,
	subnet string,
	signals behaviorBodySignals,
	profile ClientProfile,
	isDC bool,
	bg BehaviorGuardConfig,
) {
	// 1. Request timestamps for RPM, 10s burst, and interval CV.
	cp.reqTimestamps = append(cp.reqTimestamps, now)
	maxTS := max(bg.AntiDistill.WindowSize, 120)
	if len(cp.reqTimestamps) > maxTS {
		cp.reqTimestamps = cp.reqTimestamps[len(cp.reqTimestamps)-maxTS:]
	}

	// 2. Active hours in rolling 24h window.
	currentHour := now.Unix() / 3600
	cp.activeHours[currentHour] = struct{}{}
	for h := range cp.activeHours {
		if currentHour-h >= 24 {
			delete(cp.activeHours, h)
		}
	}

	// 3. Multi-IP subnet window.
	ipCutoff := now.Add(-time.Duration(bg.MultiIP.WindowMinutes) * time.Minute)
	for sub, win := range cp.subnetActivity {
		if win.lastSeen.Before(ipCutoff) {
			delete(cp.subnetActivity, sub)
		}
	}
	if subnet != "" {
		if win, ok := cp.subnetActivity[subnet]; ok {
			win.lastSeen = now
		} else {
			cp.subnetActivity[subnet] = &subnetWindow{firstSeen: now, lastSeen: now}
		}
	}

	// 4. Device ID tracking (24h).
	devCutoff := now.Add(-24 * time.Hour)
	for dev, ts := range cp.deviceActivity {
		if ts.Before(devCutoff) {
			delete(cp.deviceActivity, dev)
		}
	}
	if signals.deviceID != "" {
		cp.deviceActivity[signals.deviceID] = now
	}

	// 5. UA variants & client types (10m).
	tenMinCutoff := now.Add(-10 * time.Minute)
	for ua, ts := range cp.uaActivity {
		if ts.Before(tenMinCutoff) {
			delete(cp.uaActivity, ua)
		}
	}
	if signals.uaVariant != "" {
		cp.uaActivity[signals.uaVariant] = now
	}
	for ct, ts := range cp.clientTypes {
		if ts.Before(tenMinCutoff) {
			delete(cp.clientTypes, ct)
		}
	}
	if profile.ClientType != "" {
		cp.clientTypes[profile.ClientType] = now
	}

	// 6. Proxy header leaks & datacenter IP hits (10m).
	cp.proxyHeaderHits = pruneTimestamps(cp.proxyHeaderHits, tenMinCutoff)
	if len(signals.proxyHeaders) > 0 {
		cp.proxyHeaderHits = append(cp.proxyHeaderHits, now)
	}
	cp.datacenterHits = pruneTimestamps(cp.datacenterHits, tenMinCutoff)
	if isDC {
		cp.datacenterHits = append(cp.datacenterHits, now)
	}

	// 7. Behavioral sample ring for anti-distillation & spoofing.
	cp.samples = append(cp.samples, behaviorSample{
		ts:            now,
		singleTurn:    signals.singleTurn,
		hasTools:      signals.hasTools,
		hasToolResult: signals.hasToolResult,
		spoofed:       len(profile.ConflictSignals) > 0,
	})
	if len(cp.samples) > bg.AntiDistill.WindowSize {
		cp.samples = cp.samples[len(cp.samples)-bg.AntiDistill.WindowSize:]
	}
}

func computeCallerRiskLocked(cp *callerProfile, now time.Time, bg BehaviorGuardConfig) (int, string, []string, []RiskSignalScore, int) {
	score := 0
	var tags []string
	var breakdown []RiskSignalScore

	// Prune stale windows on read as well so risk decays accurately even when caller goes idle.
	ipCutoff := now.Add(-time.Duration(bg.MultiIP.WindowMinutes) * time.Minute)
	for sub, win := range cp.subnetActivity {
		if win.lastSeen.Before(ipCutoff) {
			delete(cp.subnetActivity, sub)
		}
	}
	devCutoff := now.Add(-24 * time.Hour)
	for dev, ts := range cp.deviceActivity {
		if ts.Before(devCutoff) {
			delete(cp.deviceActivity, dev)
		}
	}
	tenMinCutoff := now.Add(-10 * time.Minute)
	for ua, ts := range cp.uaActivity {
		if ts.Before(tenMinCutoff) {
			delete(cp.uaActivity, ua)
		}
	}
	for ct, ts := range cp.clientTypes {
		if ts.Before(tenMinCutoff) {
			delete(cp.clientTypes, ct)
		}
	}
	cp.proxyHeaderHits = pruneTimestamps(cp.proxyHeaderHits, tenMinCutoff)
	cp.datacenterHits = pruneTimestamps(cp.datacenterHits, tenMinCutoff)

	overlapCount := countOverlappingSubnets(cp.subnetActivity, time.Duration(bg.MultiIP.OverlapSeconds)*time.Second)

	// 1. Multi-IP concurrent sharing.
	if bg.MultiIP.Enabled {
		if overlapCount >= bg.MultiIP.AbuseConcurrentSubnets {
			score += 60
			tags = append(tags, "multi_ip_abuse")
			breakdown = append(breakdown, RiskSignalScore{
				Tag:    "multi_ip_abuse",
				Points: 60,
				Detail: fmt.Sprintf("%d overlapping /24 subnets within %dm", overlapCount, bg.MultiIP.WindowMinutes),
			})
		} else if overlapCount >= bg.MultiIP.WarnConcurrentSubnets {
			score += 35
			tags = append(tags, "multi_ip_overlap")
			breakdown = append(breakdown, RiskSignalScore{
				Tag:    "multi_ip_overlap",
				Points: 35,
				Detail: fmt.Sprintf("%d overlapping /24 subnets within %dm", overlapCount, bg.MultiIP.WindowMinutes),
			})
		}
	}

	// 2. Anti-proxy / sub-reselling signals.
	if bg.AntiProxy.Enabled {
		dev24h := len(cp.deviceActivity)
		if dev24h >= bg.AntiProxy.MaxDeviceIDs24h {
			score += 55
			tags = append(tags, "device_id_explosion")
			breakdown = append(breakdown, RiskSignalScore{
				Tag:    "device_id_explosion",
				Points: 55,
				Detail: fmt.Sprintf("%d distinct device_ids in 24h (limit %d)", dev24h, bg.AntiProxy.MaxDeviceIDs24h),
			})
			oneHourCutoff := now.Add(-1 * time.Hour)
			dev1h := 0
			for _, ts := range cp.deviceActivity {
				if !ts.Before(oneHourCutoff) {
					dev1h++
				}
			}
			if dev1h >= bg.AntiProxy.MaxDeviceIDs24h {
				score += 25
				tags = append(tags, "device_id_burst_1h")
				breakdown = append(breakdown, RiskSignalScore{
					Tag:    "device_id_burst_1h",
					Points: 25,
					Detail: fmt.Sprintf("%d distinct device_ids concurrent within 1h", dev1h),
				})
			}
		}

		if len(cp.uaActivity) >= bg.AntiProxy.MaxUAVariants10m || len(cp.clientTypes) >= 2 {
			score += 30
			tags = append(tags, "ua_drift")
			breakdown = append(breakdown, RiskSignalScore{
				Tag:    "ua_drift",
				Points: 30,
				Detail: fmt.Sprintf("%d UA variants / %d client types in 10m", len(cp.uaActivity), len(cp.clientTypes)),
			})
		}

		if bg.AntiProxy.DetectProxyHeaders && len(cp.proxyHeaderHits) > 0 {
			score += 25
			tags = append(tags, "proxy_header_leak")
			breakdown = append(breakdown, RiskSignalScore{
				Tag:    "proxy_header_leak",
				Points: 25,
				Detail: fmt.Sprintf("%d requests with downstream proxy headers in 10m", len(cp.proxyHeaderHits)),
			})
		}

		if len(cp.datacenterHits) > 0 {
			pts := 15
			if len(cp.datacenterHits) >= 3 || len(cp.deviceActivity) >= 2 {
				pts = 30
			}
			score += pts
			tags = append(tags, "datacenter_ip")
			breakdown = append(breakdown, RiskSignalScore{
				Tag:    "datacenter_ip",
				Points: pts,
				Detail: fmt.Sprintf("%d requests from datacenter CIDR in 10m", len(cp.datacenterHits)),
			})
		}
	}

	// 3. Recent spoofing conflicts from v1 strict detector.
	spoofCount := 0
	for _, s := range cp.samples {
		if s.spoofed && !s.ts.Before(tenMinCutoff) {
			spoofCount++
		}
	}
	if spoofCount > 0 {
		score += 35
		tags = append(tags, "spoofed_client")
		breakdown = append(breakdown, RiskSignalScore{
			Tag:    "spoofed_client",
			Points: 35,
			Detail: fmt.Sprintf("%d spoofed client conflicts in 10m", spoofCount),
		})
	}

	// 4. Passive anti-distillation scoring (strictly gated on MinSamples to avoid false positives).
	if bg.AntiDistill.Enabled && len(cp.samples) >= bg.AntiDistill.MinSamples {
		cacheRatio, singleRatio, toolRatio, outInRatio := computeDistillMetricsLocked(cp)
		minUsage := min(15, bg.AntiDistill.MinSamples)

		if len(cp.usageSamples) >= minUsage && cacheRatio < bg.AntiDistill.LowCacheHitRatio {
			score += 30
			tags = append(tags, "low_cache_hit")
			breakdown = append(breakdown, RiskSignalScore{
				Tag:    "low_cache_hit",
				Points: 30,
				Detail: fmt.Sprintf("prompt cache hit %.1f%% < %.1f%% (%d usage samples)", cacheRatio*100, bg.AntiDistill.LowCacheHitRatio*100, len(cp.usageSamples)),
			})
		}
		if singleRatio > bg.AntiDistill.HighSingleTurnRatio {
			score += 25
			tags = append(tags, "high_single_turn")
			breakdown = append(breakdown, RiskSignalScore{
				Tag:    "high_single_turn",
				Points: 25,
				Detail: fmt.Sprintf("single-turn ratio %.1f%% > %.1f%% (%d samples)", singleRatio*100, bg.AntiDistill.HighSingleTurnRatio*100, len(cp.samples)),
			})
		}
		if toolRatio < bg.AntiDistill.LowToolUsageRatio {
			score += 20
			tags = append(tags, "low_tool_usage")
			breakdown = append(breakdown, RiskSignalScore{
				Tag:    "low_tool_usage",
				Points: 20,
				Detail: fmt.Sprintf("tool usage ratio %.1f%% < %.1f%%", toolRatio*100, bg.AntiDistill.LowToolUsageRatio*100),
			})
		}
		cv, meanSec, hasCadence := computeIntervalCV(cp.reqTimestamps)
		if (hasCadence && meanSec < 30.0 && cv < bg.AntiDistill.LowIntervalCV) || len(cp.activeHours) >= bg.AntiDistill.MaxActiveHours24h {
			score += 25
			tags = append(tags, "mechanical_cadence")
			breakdown = append(breakdown, RiskSignalScore{
				Tag:    "mechanical_cadence",
				Points: 25,
				Detail: fmt.Sprintf("interval CV=%.2f (mean=%.1fs), active_hours_24h=%d", cv, meanSec, len(cp.activeHours)),
			})
		}
		if len(cp.usageSamples) >= minUsage && outInRatio > bg.AntiDistill.HighOutputInputRatio && avgOutputTokens(cp.usageSamples) > 800 {
			score += 15
			tags = append(tags, "output_input_inversion")
			breakdown = append(breakdown, RiskSignalScore{
				Tag:    "output_input_inversion",
				Points: 15,
				Detail: fmt.Sprintf("output/input ratio %.2f > %.2f", outInRatio, bg.AntiDistill.HighOutputInputRatio),
			})
		}
	}

	// Natural idle decay when caller has been quiet longer than score_decay_minutes.
	if score > 0 && bg.Thresholds.ScoreDecayMinutes > 0 && !cp.lastSeen.IsZero() {
		idleMin := now.Sub(cp.lastSeen).Minutes()
		if idleMin > float64(bg.Thresholds.ScoreDecayMinutes) {
			decayFactor := math.Pow(0.5, idleMin/float64(bg.Thresholds.ScoreDecayMinutes))
			score = int(math.Round(float64(score) * decayFactor))
		}
	}

	if score > 100 {
		score = 100
	}
	level := classifyRiskLevel(score, bg.Thresholds)
	return score, level, tags, breakdown, overlapCount
}

func computeDistillMetricsLocked(cp *callerProfile) (cacheRatio, singleRatio, toolRatio, outInRatio float64) {
	if len(cp.samples) > 0 {
		singleCnt := 0
		toolCnt := 0
		for _, s := range cp.samples {
			if s.singleTurn {
				singleCnt++
			}
			if s.hasTools || s.hasToolResult {
				toolCnt++
			}
		}
		singleRatio = float64(singleCnt) / float64(len(cp.samples))
		toolRatio = float64(toolCnt) / float64(len(cp.samples))
	}
	if len(cp.usageSamples) > 0 {
		var totalIn, totalOut, totalCacheRead int64
		for _, u := range cp.usageSamples {
			totalIn += u.inputTokens
			totalOut += u.outputTokens
			totalCacheRead += u.cacheRead
		}
		denom := totalIn + totalCacheRead
		if denom > 0 {
			cacheRatio = float64(totalCacheRead) / float64(denom)
		}
		if totalIn > 0 {
			outInRatio = float64(totalOut) / float64(totalIn)
		}
	}
	return cacheRatio, singleRatio, toolRatio, outInRatio
}

func avgOutputTokens(samples []usageSample) float64 {
	if len(samples) == 0 {
		return 0
	}
	var sum int64
	for _, u := range samples {
		sum += u.outputTokens
	}
	return float64(sum) / float64(len(samples))
}

// countOverlappingSubnets counts the maximum number of distinct subnets active concurrently
// (whose [firstSeen, lastSeen] intervals overlap within tolerance). Serial roaming yields 1.
func countOverlappingSubnets(windows map[string]*subnetWindow, tolerance time.Duration) int {
	if len(windows) <= 1 {
		return len(windows)
	}
	type evt struct {
		ts    time.Time
		delta int
	}
	events := make([]evt, 0, len(windows)*2)
	for _, w := range windows {
		events = append(events,
			evt{ts: w.firstSeen, delta: 1},
			evt{ts: w.lastSeen.Add(tolerance), delta: -1},
		)
	}
	sort.Slice(events, func(i, j int) bool {
		if events[i].ts.Equal(events[j].ts) {
			// Process starts (+1) before ends (-1) on exact ties.
			return events[i].delta > events[j].delta
		}
		return events[i].ts.Before(events[j].ts)
	})
	cur, peak := 0, 0
	for _, e := range events {
		cur += e.delta
		if cur > peak {
			peak = cur
		}
	}
	return peak
}

func computeIntervalCV(ts []time.Time) (cv float64, meanSec float64, ok bool) {
	if len(ts) < 10 {
		return 0, 0, false
	}
	diffs := make([]float64, 0, len(ts)-1)
	var sum float64
	for i := 1; i < len(ts); i++ {
		d := ts[i].Sub(ts[i-1]).Seconds()
		if d < 0 {
			continue
		}
		diffs = append(diffs, d)
		sum += d
	}
	if len(diffs) < 9 {
		return 0, 0, false
	}
	meanSec = sum / float64(len(diffs))
	if meanSec <= 0.001 {
		return 0, meanSec, true
	}
	var variance float64
	for _, d := range diffs {
		delta := d - meanSec
		variance += delta * delta
	}
	variance /= float64(len(diffs))
	cv = math.Sqrt(variance) / meanSec
	return cv, meanSec, true
}

func countRecentTimestamps(ts []time.Time, now time.Time) (rpm int, burst10s int) {
	c60 := now.Add(-60 * time.Second)
	c10 := now.Add(-10 * time.Second)
	for i := len(ts) - 1; i >= 0; i-- {
		if ts[i].Before(c60) {
			break
		}
		rpm++
		if !ts[i].Before(c10) {
			burst10s++
		}
	}
	return rpm, burst10s
}

func pruneTimestamps(in []time.Time, cutoff time.Time) []time.Time {
	if len(in) == 0 {
		return nil
	}
	idx := 0
	for idx < len(in) && in[idx].Before(cutoff) {
		idx++
	}
	if idx == 0 {
		return in
	}
	if idx >= len(in) {
		return nil
	}
	out := make([]time.Time, len(in)-idx)
	copy(out, in[idx:])
	return out
}

func classifyRiskLevel(score int, t RiskThresholdConfig) string {
	switch {
	case score >= t.BlockScore:
		return RiskLevelBlock
	case score >= t.DegradeScore:
		return RiskLevelDegrade
	case score >= t.WarnScore:
		return RiskLevelWarn
	default:
		return RiskLevelNormal
	}
}

func resolveEffectiveBehaviorMode(globalMode, behaviorMode string) string {
	if globalMode == GlobalModeBypass || behaviorMode == BehaviorModeOff {
		return BehaviorModeOff
	}
	if globalMode == GlobalModeAudit || behaviorMode == BehaviorModeAudit {
		return BehaviorModeAudit
	}
	return BehaviorModeEnforce
}

func resolveBehaviorAction(effectiveMode, intended string) string {
	if effectiveMode == BehaviorModeOff {
		return ActionAllow
	}
	if effectiveMode == BehaviorModeAudit {
		if intended == ActionAllow {
			return ActionAllow
		}
		return ActionAudit
	}
	return intended
}

func decideRiskOutcome(score int, level string, tags []string, effectiveMode string, rejectStatus int) (ruleAction, effectiveAction string, degradeOAuth, terminate bool, statusCode int, reason string) {
	tagStr := strings.Join(tags, ",")
	switch level {
	case RiskLevelBlock:
		ruleAction = ActionReject
		effectiveAction = resolveBehaviorAction(effectiveMode, ActionReject)
		reason = fmt.Sprintf("behavior risk score %d reached block threshold (%s)", score, tagStr)
		if effectiveAction == ActionReject {
			return ruleAction, effectiveAction, true, true, rejectStatus, reason
		}
		return ruleAction, effectiveAction, false, false, 0, reason
	case RiskLevelDegrade:
		ruleAction = ActionDegrade
		effectiveAction = resolveBehaviorAction(effectiveMode, ActionDegrade)
		reason = fmt.Sprintf("behavior risk score %d reached degrade threshold (%s)", score, tagStr)
		return ruleAction, effectiveAction, effectiveAction == ActionDegrade, false, 0, reason
	case RiskLevelWarn:
		ruleAction = ActionAudit
		effectiveAction = resolveBehaviorAction(effectiveMode, ActionAudit)
		reason = fmt.Sprintf("behavior risk score %d reached warn threshold (%s)", score, tagStr)
		return ruleAction, effectiveAction, false, false, 0, reason
	default:
		return ActionAllow, ActionAllow, false, false, 0, "caller behavior within normal baseline"
	}
}

func (b *behaviorTracker) acquireCallerLeaseLocked(requestID, callerID string, now time.Time, ttl time.Duration) {
	if b.activeCallerLeases[callerID] == nil {
		b.activeCallerLeases[callerID] = make(map[string]time.Time)
	}
	b.activeCallerLeases[callerID][requestID] = now.Add(ttl)
	b.recordRequestRefLocked(requestID, callerID, "", now)
}

func (b *behaviorTracker) acquireAuthLeaseLocked(requestID, callerID, authID string, now time.Time, ttl time.Duration) {
	if b.activeAuthLeases[authID] == nil {
		b.activeAuthLeases[authID] = make(map[string]time.Time)
	}
	b.activeAuthLeases[authID][requestID] = now.Add(ttl)
	b.recordRequestRefLocked(requestID, callerID, authID, now)
}

func (b *behaviorTracker) recordRequestRefLocked(requestID, callerID, authID string, now time.Time) {
	if requestID == "" {
		return
	}
	ref := b.requestRefs[requestID]
	if callerID != "" {
		ref.callerID = callerID
	}
	if authID != "" {
		ref.authID = authID
	}
	ref.ts = now
	b.requestRefs[requestID] = ref
}

func (b *behaviorTracker) recordTraceRefLocked(traceID, callerID string, now time.Time) {
	traceID = strings.TrimSpace(traceID)
	if traceID == "" || callerID == "" {
		return
	}
	b.traceRefs[traceID] = requestCallerRef{
		callerID: callerID,
		ts:       now,
	}
}

func (b *behaviorTracker) releaseCallerLeaseLocked(requestID string) {
	ref, ok := b.requestRefs[requestID]
	if !ok || ref.callerID == "" {
		return
	}
	if leases, exists := b.activeCallerLeases[ref.callerID]; exists {
		delete(leases, requestID)
		if len(leases) == 0 {
			delete(b.activeCallerLeases, ref.callerID)
		}
	}
}

func (b *behaviorTracker) releaseAuthLeaseLocked(requestID string) {
	ref, ok := b.requestRefs[requestID]
	if !ok || ref.authID == "" {
		return
	}
	if leases, exists := b.activeAuthLeases[ref.authID]; exists {
		delete(leases, requestID)
		if len(leases) == 0 {
			delete(b.activeAuthLeases, ref.authID)
		}
	}
	ref.authID = ""
	b.requestRefs[requestID] = ref
}

func (b *behaviorTracker) reapExpiredLeasesLocked(now time.Time) {
	for cid, leases := range b.activeCallerLeases {
		for reqID, exp := range leases {
			if !now.Before(exp) {
				delete(leases, reqID)
			}
		}
		if len(leases) == 0 {
			delete(b.activeCallerLeases, cid)
		}
	}
	for aid, leases := range b.activeAuthLeases {
		for reqID, exp := range leases {
			if !now.Before(exp) {
				delete(leases, reqID)
			}
		}
		if len(leases) == 0 {
			delete(b.activeAuthLeases, aid)
		}
	}
}

func (b *behaviorTracker) maybeGCLocked(now time.Time, maxTracked int) {
	if now.Sub(b.lastGC) < time.Minute && len(b.requestRefs) < maxRequestCallerRefs && len(b.traceRefs) < maxRequestCallerRefs {
		return
	}
	b.lastGC = now
	refCutoff := now.Add(-requestCallerRefTTL)
	for reqID, ref := range b.requestRefs {
		if ref.ts.Before(refCutoff) {
			delete(b.requestRefs, reqID)
		}
	}
	for traceID, ref := range b.traceRefs {
		if ref.ts.Before(refCutoff) {
			delete(b.traceRefs, traceID)
		}
	}
	idleCutoff := now.Add(-callerProfileIdleTTL)
	for cid, cp := range b.callers {
		if cp.lastSeen.Before(idleCutoff) && len(b.activeCallerLeases[cid]) == 0 && (cp.bannedUntil.IsZero() || !now.Before(cp.bannedUntil)) {
			delete(b.callers, cid)
		}
	}
	if maxTracked > 0 && len(b.callers) > maxTracked {
		b.evictOldestCallersLocked(len(b.callers) - maxTracked)
	}
}

func (b *behaviorTracker) evictOldestCallersLocked(count int) {
	if count <= 0 || len(b.callers) == 0 {
		return
	}
	type pair struct {
		id string
		ts time.Time
	}
	items := make([]pair, 0, len(b.callers))
	for id, cp := range b.callers {
		if len(b.activeCallerLeases[id]) > 0 {
			continue
		}
		items = append(items, pair{id: id, ts: cp.lastSeen})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ts.Before(items[j].ts) })
	if count > len(items) {
		count = len(items)
	}
	for i := 0; i < count; i++ {
		delete(b.callers, items[i].id)
	}
}

// --- Identity, IP, CIDR, and body signal extractors ---

func resolveCallerIdentity(headers http.Header, apiKey, callerScope, keyMask, keyFP, keyLabel string, cfg *compiledConfig) (callerID, display string, whitelisted bool) {
	wl := cfg.behavior.whitelistSet
	for _, hdr := range cfg.behavior.cfg.CallerIDHeaders {
		if val := strings.TrimSpace(headerGetCI(headers, hdr)); val != "" {
			// Hash raw header values only if overly long; otherwise preserve short opaque caller IDs.
			id := "hdr:" + val
			if len(val) > 48 {
				sum := sha256.Sum256([]byte(val))
				id = "hdr:" + hex.EncodeToString(sum[:8])
			}
			disp := val
			if len(disp) > 24 {
				disp = disp[:12] + "..." + disp[len(disp)-6:]
			}
			_, isWL1 := wl[val]
			_, isWL2 := wl[id]
			_, isWL3 := wl[apiKey]
			return id, disp, isWL1 || isWL2 || isWL3
		}
	}

	if strings.TrimSpace(apiKey) != "" {
		id := "key:" + keyFP
		disp := keyMask
		if keyLabel != "" {
			disp = keyMask + " (" + keyLabel + ")"
		}
		_, isWL1 := wl[apiKey]
		_, isWL2 := wl[keyFP]
		_, isWL3 := wl[id]
		return id, disp, isWL1 || isWL2 || isWL3
	}

	if strings.TrimSpace(callerScope) != "" {
		id := "scope:" + keyFP
		_, isWL1 := wl[callerScope]
		_, isWL2 := wl[id]
		return id, "scope:" + keyFP, isWL1 || isWL2
	}

	return "anonymous", "(anonymous)", false
}

func extractClientIP(headers http.Header, trustedHeaders []string) (clientIP string, xffPublicCount int) {
	if headers == nil {
		return "", 0
	}
	// Count distinct public IPs in X-Forwarded-For for sub-proxy hop detection.
	if xff := joinedHeaderValuesCI(headers, "X-Forwarded-For"); xff != "" {
		seenPub := make(map[string]struct{})
		for _, part := range strings.Split(xff, ",") {
			ip := parseCleanIP(part)
			if ip != nil && isPublicIP(ip) {
				seenPub[ip.String()] = struct{}{}
			}
		}
		xffPublicCount = len(seenPub)
	}

	for _, hdr := range trustedHeaders {
		raw := strings.TrimSpace(headerGetCI(headers, hdr))
		if raw == "" {
			continue
		}
		for _, part := range strings.Split(raw, ",") {
			if ip := parseCleanIP(part); ip != nil {
				return ip.String(), xffPublicCount
			}
		}
	}
	return "", xffPublicCount
}

func parseCleanIP(raw string) net.IP {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	// Strip optional IPv6 brackets and :port suffix.
	if host, _, errSplit := net.SplitHostPort(s); errSplit == nil {
		s = host
	}
	s = strings.Trim(s, "[]")
	return net.ParseIP(s)
}

func isPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	// Exclude CGNAT / Tailscale 100.64.0.0/10.
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return false
		}
	}
	return true
}

func subnetKey(ipStr string) string {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
	}
	masked := ip.Mask(net.CIDRMask(48, 128))
	return masked.String() + "/48"
}

func isDatacenterIP(ipStr string, cidrs []*net.IPNet) bool {
	if len(cidrs) == 0 || ipStr == "" {
		return false
	}
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil || !isPublicIP(ip) {
		return false
	}
	for _, netBlock := range cidrs {
		if netBlock.Contains(ip) {
			return true
		}
	}
	return false
}

func extractBodyBehaviorSignals(sourceFormat string, headers http.Header, body []byte, xffPublicCount int) behaviorBodySignals {
	var sig behaviorBodySignals

	// 1. UA variant normalization.
	if ua := strings.TrimSpace(headerGetCI(headers, "User-Agent")); ua != "" {
		if len(ua) > 64 {
			ua = ua[:64]
		}
		sig.uaVariant = strings.ToLower(ua)
	}

	// 2. Proxy header leak detection.
	for _, hdr := range []string{"Via", "Forwarded", "CF-Worker", "X-New-Api-Channel", "X-One-Api-Channel"} {
		if strings.TrimSpace(headerGetCI(headers, hdr)) != "" {
			sig.proxyHeaders = append(sig.proxyHeaders, strings.ToLower(hdr))
		}
	}
	if xffPublicCount >= 2 {
		sig.proxyHeaders = append(sig.proxyHeaders, fmt.Sprintf("xff_multi_hop(%d)", xffPublicCount))
	}

	// 3. Header-sourced session / device IDs.
	for _, hdr := range []string{"X-Claude-Code-Session-Id", "X-OpenCode-Session-Id", "Session_id", "X-Session-Id"} {
		if v := strings.TrimSpace(headerGetCI(headers, hdr)); v != "" {
			sig.sessionID = v
			break
		}
	}
	if dev := strings.TrimSpace(headerGetCI(headers, "X-Claude-Code-Device-Id")); dev != "" {
		sig.deviceID = dev
	}

	if len(body) == 0 {
		sig.singleTurn = true
		return sig
	}

	// 4. Extract device_id / session_id from Claude metadata.user_id.
	if uid := strings.TrimSpace(ojson.GetBytes(body, "metadata.user_id").String()); uid != "" {
		if strings.HasPrefix(uid, "{") {
			var parsed claudeUserIDPayload
			if errUnmarshal := json.Unmarshal([]byte(uid), &parsed); errUnmarshal == nil {
				if parsed.DeviceID != "" {
					sig.deviceID = parsed.DeviceID
				} else if parsed.AccountUUID != "" {
					sig.deviceID = parsed.AccountUUID
				}
				if parsed.SessionID != "" && sig.sessionID == "" {
					sig.sessionID = parsed.SessionID
				}
			}
		} else if strings.HasPrefix(uid, "user_") {
			// Legacy format: user_<64-hex>_account_<uuid>_session_<uuid>
			rest := strings.TrimPrefix(uid, "user_")
			if idx := strings.Index(rest, "_account_"); idx > 0 {
				sig.deviceID = rest[:idx]
			}
		}
	}

	// 5. Message count (single-turn vs multi-turn).
	msgCount := int(ojson.GetBytes(body, "messages.#").Int())
	if msgCount == 0 {
		msgCount = int(ojson.GetBytes(body, "input.#").Int())
	}
	if msgCount == 0 {
		msgCount = int(ojson.GetBytes(body, "contents.#").Int())
	}
	sig.messageCount = msgCount
	sig.singleTurn = msgCount <= 1

	// 6. Tool definitions & tool results.
	toolsCount := int(ojson.GetBytes(body, "tools.#").Int())
	if toolsCount == 0 {
		toolsCount = int(ojson.GetBytes(body, "functions.#").Int())
	}
	sig.hasTools = toolsCount > 0

	scanLen := len(body)
	if scanLen > maxBehaviorBodyScanBytes {
		scanLen = maxBehaviorBodyScanBytes
	}
	lowerChunk := strings.ToLower(string(body[:scanLen]))
	if strings.Contains(lowerChunk, `"tool_result"`) ||
		strings.Contains(lowerChunk, `"function_call_output"`) ||
		strings.Contains(lowerChunk, `"role":"tool"`) ||
		strings.Contains(lowerChunk, `"role": "tool"`) ||
		strings.Contains(lowerChunk, `"functionresponse"`) {
		sig.hasToolResult = true
	}

	_ = sourceFormat
	return sig
}

func appendUnique(items []string, val string) []string {
	for _, existing := range items {
		if existing == val {
			return items
		}
	}
	return append(items, val)
}
