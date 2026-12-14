package behavior

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/identity"
)

func (b *Tracker) ingestSignalsLocked(
	cp *callerProfile,
	now time.Time,
	subnet string,
	signals bodySignals,
	profile identity.ClientProfile,
	isDC bool,
	bg config.BehaviorGuardConfig,
) {
	cp.reqTimestamps = append(cp.reqTimestamps, now)
	maxTS := max(bg.AntiDistill.WindowSize, 120)
	if len(cp.reqTimestamps) > maxTS {
		cp.reqTimestamps = cp.reqTimestamps[len(cp.reqTimestamps)-maxTS:]
	}

	currentHour := now.Unix() / 3600
	cp.activeHours[currentHour] = struct{}{}
	for h := range cp.activeHours {
		if currentHour-h >= 24 {
			delete(cp.activeHours, h)
		}
	}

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

	devCutoff := now.Add(-24 * time.Hour)
	for dev, ts := range cp.deviceActivity {
		if ts.Before(devCutoff) {
			delete(cp.deviceActivity, dev)
		}
	}
	if signals.deviceID != "" {
		cp.deviceActivity[signals.deviceID] = now
	}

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

	cp.proxyHeaderHits = pruneTimestamps(cp.proxyHeaderHits, tenMinCutoff)
	if len(signals.proxyHeaders) > 0 {
		cp.proxyHeaderHits = append(cp.proxyHeaderHits, now)
	}
	cp.datacenterHits = pruneTimestamps(cp.datacenterHits, tenMinCutoff)
	if isDC {
		cp.datacenterHits = append(cp.datacenterHits, now)
	}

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

func computeCallerRiskLocked(cp *callerProfile, now time.Time, bg config.BehaviorGuardConfig) (int, string, []string, []RiskSignalScore, int) {
	score := 0
	var tags []string
	var breakdown []RiskSignalScore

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
		if denom := totalIn + totalCacheRead; denom > 0 {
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

func classifyRiskLevel(score int, t config.RiskThresholdConfig) string {
	switch {
	case score >= t.BlockScore:
		return config.RiskLevelBlock
	case score >= t.DegradeScore:
		return config.RiskLevelDegrade
	case score >= t.WarnScore:
		return config.RiskLevelWarn
	default:
		return config.RiskLevelNormal
	}
}

func resolveEffectiveBehaviorMode(globalMode, behaviorMode string) string {
	if globalMode == config.GlobalModeBypass || behaviorMode == config.BehaviorModeOff {
		return config.BehaviorModeOff
	}
	if globalMode == config.GlobalModeAudit || behaviorMode == config.BehaviorModeAudit {
		return config.BehaviorModeAudit
	}
	return config.BehaviorModeEnforce
}

func resolveBehaviorAction(effectiveMode, intended string) string {
	if effectiveMode == config.BehaviorModeOff {
		return config.ActionAllow
	}
	if effectiveMode == config.BehaviorModeAudit {
		if intended == config.ActionAllow {
			return config.ActionAllow
		}
		return config.ActionAudit
	}
	return intended
}

func decideRiskOutcome(score int, level string, tags []string, effectiveMode string, rejectStatus int) (ruleAction, effectiveAction string, degradeOAuth, terminate bool, statusCode int, reason string) {
	tagStr := strings.Join(tags, ",")
	switch level {
	case config.RiskLevelBlock:
		ruleAction = config.ActionReject
		effectiveAction = resolveBehaviorAction(effectiveMode, config.ActionReject)
		reason = fmt.Sprintf("behavior risk score %d reached block threshold (%s)", score, tagStr)
		if effectiveAction == config.ActionReject {
			return ruleAction, effectiveAction, true, true, rejectStatus, reason
		}
		return ruleAction, effectiveAction, false, false, 0, reason
	case config.RiskLevelDegrade:
		ruleAction = config.ActionDegrade
		effectiveAction = resolveBehaviorAction(effectiveMode, config.ActionDegrade)
		reason = fmt.Sprintf("behavior risk score %d reached degrade threshold (%s)", score, tagStr)
		return ruleAction, effectiveAction, effectiveAction == config.ActionDegrade, false, 0, reason
	case config.RiskLevelWarn:
		ruleAction = config.ActionAudit
		effectiveAction = resolveBehaviorAction(effectiveMode, config.ActionAudit)
		reason = fmt.Sprintf("behavior risk score %d reached warn threshold (%s)", score, tagStr)
		return ruleAction, effectiveAction, false, false, 0, reason
	default:
		return config.ActionAllow, config.ActionAllow, false, false, 0, "caller behavior within normal baseline"
	}
}
