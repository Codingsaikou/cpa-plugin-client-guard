package controlplane

import (
	"fmt"
	"math"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/alert"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/behavior"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/upstream"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/protocol"
)

// CallerProfileView is the cluster-aggregated caller risk view returned to the console and saved to PG.
type CallerProfileView struct {
	CallerID          string                     `json:"caller_id"`
	CallerDisplay     string                     `json:"caller_display"`
	UserID            int64                      `json:"user_id,omitempty"`
	Username          string                     `json:"username,omitempty"`
	UserGroup         string                     `json:"user_group,omitempty"`
	TokenNames        []string                   `json:"token_names,omitempty"`
	ActiveNodes       []string                   `json:"active_nodes,omitempty"`
	LastClientType    string                     `json:"last_client_type,omitempty"`
	LastIP            string                     `json:"last_ip,omitempty"`
	ActiveSubnets10m  int                        `json:"active_subnets_10m"`
	OverlapSubnets10m int                        `json:"overlap_subnets_10m"`
	DeviceIDs24h      int                        `json:"device_ids_24h"`
	UAVariants10m     int                        `json:"ua_variants_10m"`
	SampleCount       int                        `json:"sample_count"`
	UsageSampleCount  int                        `json:"usage_sample_count"`
	CacheHitRatio     float64                    `json:"cache_hit_ratio"`
	SingleTurnRatio   float64                    `json:"single_turn_ratio"`
	ToolUsageRatio    float64                    `json:"tool_usage_ratio"`
	OutputInputRatio  float64                    `json:"output_input_ratio"`
	ActiveHours24h    int                        `json:"active_hours_24h"`
	RiskScore         int                        `json:"risk_score"`
	RiskLevel         string                     `json:"risk_level"`
	RiskTags          []string                   `json:"risk_tags,omitempty"`
	Breakdown         []behavior.RiskSignalScore `json:"breakdown,omitempty"`
	TotalRequests     int64                      `json:"total_requests"`
	BlockedCount      int64                      `json:"blocked_count"`
	Decision          *protocol.DecisionEntry    `json:"decision,omitempty"`
	LastSeen          time.Time                  `json:"last_seen"`
}

type subnetSpan struct {
	firstSeen time.Time
	lastSeen  time.Time
}

type reqSample struct {
	ts            time.Time
	singleTurn    bool
	hasTools      bool
	hasToolResult bool
	spoofed       bool
}

type tokSample struct {
	ts             time.Time
	inputTokens    int64
	outputTokens   int64
	cacheRead      int64
	cacheCreation  int64
	cacheInclusive bool
}

type clusterProfile struct {
	callerID             string
	callerDisplay        string
	userID               int64
	username             string
	userGroup            string
	tokenNames           map[string]struct{}
	activeNodes          map[string]time.Time
	lastClient           string
	lastIP               string
	lastSeen             time.Time
	totalRequests        int64
	blockedCount         int64
	reqTimestamps        []time.Time
	subnetActivity       map[string]*subnetSpan
	deviceActivity       map[string]time.Time
	uaActivity           map[string]time.Time
	activeHours          map[int64]struct{}
	proxyHits            []time.Time
	datacenterHits       []time.Time
	contentFilterHits    []time.Time
	contentFilterBanHits []time.Time
	samples              []reqSample
	usageSamples         []tokSample
	lastScore            int
	lastLevel            string
	lastTags             []string
	lastBreakdown        []behavior.RiskSignalScore
	lastAnomalyAt        time.Time
}

// Analyzer aggregates telemetry events across all CPA nodes into unified caller risk profiles
// and upstream OAuth incident attributions.
type Analyzer struct {
	mu           sync.RWMutex
	nowFunc      func() time.Time
	profiles     map[string]*clusterProfile
	authHealth   map[string]*oauthAuthHealthState
	reqToCaller  map[string]string // req_id/trace_id -> canonical callerID
	byClient     map[string]int64
	totalEvents  int64
	totalReqs    int64
	totalBlocked int64
	totalAudited int64
	totalFallbk  int64
	dcCIDRs      []*net.IPNet
	whitelist    map[string]struct{}
	upMonitor    *upstream.Monitor
}

func NewAnalyzer(nowFunc func() time.Time) *Analyzer {
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &Analyzer{
		nowFunc:     nowFunc,
		profiles:    make(map[string]*clusterProfile),
		authHealth:  make(map[string]*oauthAuthHealthState),
		reqToCaller: make(map[string]string),
		byClient:    make(map[string]int64),
		whitelist:   make(map[string]struct{}),
		upMonitor:   upstream.NewMonitor(nowFunc),
	}
}

func (a *Analyzer) RefreshPolicy(pol protocol.PolicyConfig) {
	cidrs := behavior.ParseCIDRList(pol.AntiProxy.DatacenterCIDRs)
	wl := make(map[string]struct{}, len(pol.WhitelistCallers))
	for _, w := range pol.WhitelistCallers {
		w = strings.TrimSpace(w)
		if w != "" {
			wl[w] = struct{}{}
		}
	}
	a.mu.Lock()
	a.dcCIDRs = cidrs
	a.whitelist = wl
	a.mu.Unlock()
}

// IngestOutcome summarizes side effects triggered by processing one telemetry event.
type IngestOutcome struct {
	AuditEvent              *protocol.TelemetryEvent
	NewDecision             *protocol.DecisionEntry
	AutoDisableNewAPIUserID int64
	Incident                *upstream.Incident
	AlertEvent              *alert.Event
	ChangedCallerID         string
}

// ProcessEvent ingests one telemetry event from any CPA node and returns triggered decisions/alerts/incidents.
func (a *Analyzer) ProcessEvent(ev protocol.TelemetryEvent, pol protocol.PolicyConfig, enricher *AppUserEnricher) IngestOutcome {
	now := ev.Timestamp
	if now.IsZero() {
		now = a.nowFunc()
		ev.Timestamp = now
	}

	rawCaller := ev.CallerID
	if rawCaller == "" && ev.RequestID != "" {
		a.mu.RLock()
		rawCaller = a.reqToCaller[ev.RequestID]
		a.mu.RUnlock()
	}
	if rawCaller == "" && ev.TraceID != "" {
		a.mu.RLock()
		rawCaller = a.reqToCaller["tr:"+ev.TraceID]
		a.mu.RUnlock()
	}

	canonicalID, meta, enriched := enricher.ResolveCaller(rawCaller)
	ev.CallerID = canonicalID
	if enriched && meta.Username != "" {
		ev.CallerDisplay = meta.Username
	}

	var out IngestOutcome

	a.mu.Lock()
	a.totalEvents++
	if len(a.reqToCaller) > 50000 {
		a.reqToCaller = make(map[string]string, 1024)
	}
	if ev.RequestID != "" && canonicalID != "anonymous" {
		a.reqToCaller[ev.RequestID] = canonicalID
	}
	if ev.TraceID != "" && canonicalID != "anonymous" {
		a.reqToCaller["tr:"+ev.TraceID] = canonicalID
	}

	_, isWLCanonical := a.whitelist[canonicalID]
	_, isWLRaw := a.whitelist[rawCaller]
	_, isWLTrim := a.whitelist[strings.TrimPrefix(rawCaller, "hdr:")]
	isWhitelisted := isWLCanonical || isWLRaw || isWLTrim

	switch ev.Kind {
	case protocol.EventKindRequest, protocol.EventKindBlock:
		a.totalReqs++
		if ev.DetectedClient != "" {
			a.byClient[string(ev.DetectedClient)]++
		}
		if ev.EffectiveAction == config.ActionReject || ev.EffectiveAction == config.ActionRateLimit || ev.Kind == protocol.EventKindBlock {
			a.totalBlocked++
			evCopy := ev
			out.AuditEvent = &evCopy
		} else if ev.EffectiveAction == config.ActionAudit || ev.EffectiveAction == config.ActionDegrade {
			a.totalAudited++
			evCopy := ev
			out.AuditEvent = &evCopy
		} else if ev.EffectiveAction == config.ActionFallback {
			a.totalFallbk++
			evCopy := ev
			out.AuditEvent = &evCopy
		}

		a.recordAuthHealthRequestLocked(ev, canonicalID, nonEmpty(meta.Username, ev.CallerDisplay, canonicalID), now)

		if canonicalID != "anonymous" && !isWhitelisted {
			p := a.getOrCreateProfileLocked(canonicalID, ev, meta, enriched, now)
			p.totalRequests++
			if ev.EffectiveAction == config.ActionReject || ev.Kind == protocol.EventKindBlock {
				p.blockedCount++
			}
			a.recordRequestSignalsLocked(p, ev, pol, now)
			dec, al := a.recomputeRiskLocked(p, pol, ev.NodeID, now)
			out.NewDecision = dec
			out.AlertEvent = al
			out.ChangedCallerID = canonicalID
		}

	case protocol.EventKindUsage:
		a.recordAuthHealthRequestLocked(ev, canonicalID, nonEmpty(meta.Username, ev.CallerDisplay, canonicalID), now)

		if canonicalID != "anonymous" && !isWhitelisted {
			p := a.getOrCreateProfileLocked(canonicalID, ev, meta, enriched, now)
			// CPA v8.0.80 populates both CachedTokens and CacheReadTokens for Codex/Gemini,
			// while OpenAI/Codex/Gemini input_tokens already includes cached_tokens.
			cacheInclusive := ev.CacheInclusive || p.lastClient == string(config.ClientCodex) || p.lastClient == string(config.ClientGeminiCLI)
			p.usageSamples = append(p.usageSamples, tokSample{
				ts:             now,
				inputTokens:    ev.InputTokens,
				outputTokens:   ev.OutputTokens,
				cacheRead:      ev.CacheRead,
				cacheCreation:  ev.CacheCreation,
				cacheInclusive: cacheInclusive,
			})
			maxWin := pol.AntiDistill.WindowSize
			if maxWin < 20 {
				maxWin = 50
			}
			if len(p.usageSamples) > maxWin {
				p.usageSamples = p.usageSamples[len(p.usageSamples)-maxWin:]
			}
			dec, al := a.recomputeRiskLocked(p, pol, ev.NodeID, now)
			out.NewDecision = dec
			out.AlertEvent = al
			out.ChangedCallerID = canonicalID
		}

	case protocol.EventKindCompletion:
		if !ev.LocalRejected && !isLocalPluginTermination(ev.ErrorSummary) && ev.StatusCode >= 400 && pol.UpstreamMonitor.Enabled {
			compiledMock := &config.CompiledConfig{
				Raw: config.PluginConfig{
					GlobalMode:      pol.GlobalMode,
					UpstreamMonitor: pol.UpstreamMonitor,
					BehaviorGuard:   config.BehaviorGuardConfig{Enabled: true, Mode: pol.GlobalMode},
				},
			}
			inc, thresholdTriggered := a.upMonitor.Record(compiledMock, ev.NodeID, upstream.CompletionInput{
				RequestID:      ev.RequestID,
				TraceID:        ev.TraceID,
				StatusCode:     ev.StatusCode,
				Outcome:        ev.Outcome,
				Error:          ev.ErrorSummary,
				TargetProvider: ev.TargetProvider,
				TargetAuthID:   ev.TargetAuthID,
				TargetAuthType: ev.TargetAuthType,
				UpstreamModel:  ev.UpstreamModel,
				RequestedModel: ev.RequestedModel,
				CallerID:       canonicalID,
				KeyMask:        ev.CallerDisplay,
				ClientIP:       ev.ClientIP,
				DetectedClient: ev.DetectedClient,
			})
			shouldIsolate := pol.UpstreamMonitor.AutoIsolateEnabled &&
				(inc.Category == upstream.CategoryPoison || thresholdTriggered) &&
				!isWhitelisted && canonicalID != "anonymous" && pol.EffectiveModeForNode(ev.NodeID) == config.GlobalModeEnforce
			if shouldIsolate {
				a.upMonitor.MarkAutoIsolated(inc.ID)
				inc.AutoIsolated = true
				dur := time.Duration(max(5, pol.UpstreamMonitor.IsolateDurationMinutes)) * time.Minute
				exp := now.Add(dur)
				out.NewDecision = &protocol.DecisionEntry{
					CallerID:  canonicalID,
					UserID:    meta.UserID,
					Username:  meta.Username,
					Action:    protocol.DecisionBlock,
					Source:    protocol.DecisionSourceAutoPoison,
					Reason:    fmt.Sprintf("触发上游凭证异常 [%s HTTP %d]: %s", inc.Category, inc.StatusCode, inc.ErrorSummary),
					CreatedBy: "control-plane:upstream-monitor",
					CreatedAt: now,
					ExpiresAt: &exp,
					Active:    true,
				}
			}

			contentFilterAutoBanned := false
			matchedCFKeyword := ""
			cfBanHitCount := 0
			cfBanStatus := ""

			// Content safety / Usage Policy rejections are strong signals for Safeguards account_on_hold:
			// attribute directly to the caller's 24h risk score and enforce optional zero-tolerance auto-ban.
			if inc.Category == upstream.CategoryContentFilter && canonicalID != "anonymous" && !isWhitelisted {
				p := a.getOrCreateProfileLocked(canonicalID, ev, meta, enriched, now)
				p.contentFilterHits = append(p.contentFilterHits, now)
				p.contentFilterHits = pruneWindow(p.contentFilterHits, now, 24*time.Hour)

				if pol.UpstreamMonitor.ContentFilterAutoBanEnabled && pol.EffectiveModeForNode(ev.NodeID) == config.GlobalModeEnforce {
					if kw, matched := matchKeywordFold(inc.ErrorSummary, pol.UpstreamMonitor.ContentFilterAutoBanKeywords); matched {
						matchedCFKeyword = kw
						p.contentFilterBanHits = append(p.contentFilterBanHits, now)
						p.contentFilterBanHits = pruneWindow(p.contentFilterBanHits, now, 24*time.Hour)
						cfBanHitCount = len(p.contentFilterBanHits)
						th := pol.UpstreamMonitor.ContentFilterAutoBanThreshold
						if th <= 0 {
							th = 1
						}
						if cfBanHitCount >= th {
							contentFilterAutoBanned = true
							shouldIsolate = true
							a.upMonitor.MarkAutoIsolated(inc.ID)
							inc.AutoIsolated = true
							var exp *time.Time
							if pol.UpstreamMonitor.ContentFilterAutoBanMinutes > 0 {
								t := now.Add(time.Duration(pol.UpstreamMonitor.ContentFilterAutoBanMinutes) * time.Minute)
								exp = &t
								cfBanStatus = fmt.Sprintf("已在全集群 CPA 自动封禁 %d 分钟（3 秒内同步全部节点）", pol.UpstreamMonitor.ContentFilterAutoBanMinutes)
							} else {
								cfBanStatus = "已在全集群 CPA 永久封禁（需管理员手动解封，3 秒内同步全部节点）"
							}
							out.NewDecision = &protocol.DecisionEntry{
								CallerID:  canonicalID,
								UserID:    meta.UserID,
								Username:  meta.Username,
								Action:    protocol.DecisionBlock,
								Source:    protocol.DecisionSourceAutoContentSafety,
								Reason:    fmt.Sprintf("触发高危内容安全拒答 [%s]（24h 命中 %d 次）: %s", matchedCFKeyword, cfBanHitCount, trimReasonSummary(inc.ErrorSummary, 180)),
								CreatedBy: "control-plane:content-safety",
								CreatedAt: now,
								ExpiresAt: exp,
								Active:    true,
							}
							if pol.UpstreamMonitor.ContentFilterAutoDisableNewAPI && meta.UserID > 0 {
								out.AutoDisableNewAPIUserID = meta.UserID
							}
						}
					}
				}

				dec, _ := a.recomputeRiskLocked(p, pol, ev.NodeID, now)
				if out.NewDecision == nil && dec != nil {
					out.NewDecision = dec
				}
				out.ChangedCallerID = canonicalID
			}

			out.Incident = &inc
			a.recordAuthHealthIncidentLocked(
				ev.NodeID, inc.TargetProvider, inc.TargetAuthID, inc.TargetAuthType,
				inc.Category, inc.ErrorSummary, inc.Timestamp,
			)
			evAudit := ev
			switch inc.Category {
			case upstream.CategoryPoison:
				evAudit.EffectiveAction = "upstream_poison"
			case upstream.CategoryContentFilter:
				if contentFilterAutoBanned {
					evAudit.EffectiveAction = "upstream_content_filter_banned"
				} else {
					evAudit.EffectiveAction = "upstream_content_filter"
				}
			default:
				evAudit.EffectiveAction = "upstream_error"
			}
			evAudit.Reason = inc.ErrorSummary
			out.AuditEvent = &evAudit

			if contentFilterAutoBanned && (pol.UpstreamMonitor.AlertOnPoison || pol.Alerting.Enabled) {
				out.AlertEvent = &alert.Event{
					Timestamp:      inc.Timestamp,
					PluginID:       config.PluginDisplayName,
					NodeID:         ev.NodeID,
					CallerID:       canonicalID,
					CallerDisplay:  nonEmpty(meta.Username, ev.CallerDisplay, canonicalID),
					ClientIP:       ev.ClientIP,
					DetectedClient: string(ev.DetectedClient),
					RiskScore:      100,
					RiskLevel:      config.RiskLevelBlock,
					RiskTags:       []string{"content_safety_violation", matchedCFKeyword},
					Action:         "upstream_content_filter_banned",
					TargetProvider: inc.TargetProvider,
					TargetAuthID:   inc.TargetAuthID,
					TargetAuthType: inc.TargetAuthType,
					TraceID:        ev.TraceID,
					StatusCode:     inc.StatusCode,
					UpstreamModel:  inc.UpstreamModel,
					AutoIsolated:   true,
					AutoBanStatus:  cfBanStatus,
					Reason:         fmt.Sprintf("用户触发高危内容安全拒答 [%s]（24h 命中 %d 次，%s/%s HTTP %d）: %s", matchedCFKeyword, cfBanHitCount, inc.TargetProvider, inc.TargetAuthID, inc.StatusCode, inc.ErrorSummary),
				}
			} else if pol.UpstreamMonitor.AlertOnPoison {
				if inc.Category == upstream.CategoryPoison {
					actionName := "upstream_poison"
					if shouldIsolate {
						actionName = "upstream_poison_isolated"
					}
					out.AlertEvent = &alert.Event{
						Timestamp:      inc.Timestamp,
						PluginID:       config.PluginDisplayName,
						NodeID:         ev.NodeID,
						CallerID:       canonicalID,
						CallerDisplay:  nonEmpty(meta.Username, ev.CallerDisplay, canonicalID),
						ClientIP:       ev.ClientIP,
						DetectedClient: string(ev.DetectedClient),
						RiskScore:      100,
						RiskLevel:      config.RiskLevelBlock,
						RiskTags:       []string{"upstream_" + inc.Category},
						Action:         actionName,
						TargetProvider: inc.TargetProvider,
						TargetAuthID:   inc.TargetAuthID,
						TargetAuthType: inc.TargetAuthType,
						TraceID:        ev.TraceID,
						StatusCode:     inc.StatusCode,
						UpstreamModel:  inc.UpstreamModel,
						AutoIsolated:   shouldIsolate,
						Reason:         fmt.Sprintf("上游凭证 %s/%s (%s) 触发 HTTP %d [%s]: %s", inc.TargetProvider, inc.TargetAuthID, inc.TargetAuthType, inc.StatusCode, inc.Category, inc.ErrorSummary),
					}
				} else if inc.Category == upstream.CategoryContentFilter {
					out.AlertEvent = &alert.Event{
						Timestamp:      inc.Timestamp,
						PluginID:       config.PluginDisplayName,
						NodeID:         ev.NodeID,
						CallerID:       canonicalID,
						CallerDisplay:  nonEmpty(meta.Username, ev.CallerDisplay, canonicalID),
						ClientIP:       ev.ClientIP,
						DetectedClient: string(ev.DetectedClient),
						RiskScore:      95,
						RiskLevel:      config.RiskLevelBlock,
						RiskTags:       []string{"content_safety_violation"},
						Action:         "upstream_content_filter",
						TargetProvider: inc.TargetProvider,
						TargetAuthID:   inc.TargetAuthID,
						TargetAuthType: inc.TargetAuthType,
						TraceID:        ev.TraceID,
						StatusCode:     inc.StatusCode,
						UpstreamModel:  inc.UpstreamModel,
						AutoIsolated:   shouldIsolate,
						Reason:         fmt.Sprintf("用户触发上游内容安全/Usage Policy 审查 (%s/%s HTTP %d): %s", inc.TargetProvider, inc.TargetAuthID, inc.StatusCode, inc.ErrorSummary),
					}
				} else {
					actionName := "upstream_error"
					riskLevel := config.RiskLevelDegrade
					score := 70
					if isProxyOrTransportFailure(inc.ErrorSummary) {
						actionName = "upstream_proxy_error"
						riskLevel = config.RiskLevelBlock
						score = 95
					}
					out.AlertEvent = &alert.Event{
						Timestamp:      inc.Timestamp,
						PluginID:       config.PluginDisplayName,
						NodeID:         ev.NodeID,
						CallerID:       canonicalID,
						CallerDisplay:  nonEmpty(meta.Username, ev.CallerDisplay, canonicalID),
						ClientIP:       ev.ClientIP,
						DetectedClient: string(ev.DetectedClient),
						RiskScore:      score,
						RiskLevel:      riskLevel,
						RiskTags:       []string{"upstream_" + inc.Category},
						Action:         actionName,
						TargetProvider: inc.TargetProvider,
						TargetAuthID:   inc.TargetAuthID,
						TargetAuthType: inc.TargetAuthType,
						TraceID:        ev.TraceID,
						StatusCode:     inc.StatusCode,
						UpstreamModel:  inc.UpstreamModel,
						AutoIsolated:   shouldIsolate,
						Reason:         fmt.Sprintf("上游渠道 %s/%s (%s) 异常 HTTP %d [%s]: %s", inc.TargetProvider, inc.TargetAuthID, inc.TargetAuthType, inc.StatusCode, inc.Category, inc.ErrorSummary),
					}
				}
			}
		}
	}
	a.mu.Unlock()
	return out
}

func (a *Analyzer) getOrCreateProfileLocked(canonicalID string, ev protocol.TelemetryEvent, meta UserMeta, enriched bool, now time.Time) *clusterProfile {
	p, ok := a.profiles[canonicalID]
	if !ok {
		if len(a.profiles) >= 10000 {
			a.evictStaleLocked(now)
		}
		p = &clusterProfile{
			callerID:       canonicalID,
			callerDisplay:  nonEmpty(ev.CallerDisplay, canonicalID),
			tokenNames:     make(map[string]struct{}),
			activeNodes:    make(map[string]time.Time),
			subnetActivity: make(map[string]*subnetSpan),
			deviceActivity: make(map[string]time.Time),
			uaActivity:     make(map[string]time.Time),
			activeHours:    make(map[int64]struct{}),
			lastLevel:      config.RiskLevelNormal,
		}
		a.profiles[canonicalID] = p
	}
	if enriched {
		p.userID = meta.UserID
		if meta.Username != "" {
			p.username = meta.Username
			p.callerDisplay = meta.Username
		}
		if meta.UserGroup != "" {
			p.userGroup = meta.UserGroup
		}
		if meta.TokenName != "" {
			p.tokenNames[meta.TokenName] = struct{}{}
		}
	}
	if ev.NodeID != "" {
		p.activeNodes[ev.NodeID] = now
	}
	if ev.DetectedClient != "" {
		p.lastClient = string(ev.DetectedClient)
	}
	if ev.ClientIP != "" {
		p.lastIP = ev.ClientIP
	}
	p.lastSeen = now
	return p
}

func (a *Analyzer) recordRequestSignalsLocked(p *clusterProfile, ev protocol.TelemetryEvent, pol protocol.PolicyConfig, now time.Time) {
	p.reqTimestamps = append(p.reqTimestamps, now)
	if len(p.reqTimestamps) > 200 {
		p.reqTimestamps = p.reqTimestamps[len(p.reqTimestamps)-200:]
	}
	hourBucket := now.Unix() / 3600
	p.activeHours[hourBucket] = struct{}{}
	for hb := range p.activeHours {
		if hourBucket-hb >= 24 {
			delete(p.activeHours, hb)
		}
	}

	subnet := ev.Subnet
	if subnet == "" && ev.ClientIP != "" {
		subnet = behavior.NormalizeSubnet(ev.ClientIP)
	}
	if subnet != "" {
		winDur := time.Duration(max(1, pol.MultiIP.WindowMinutes)) * time.Minute
		for sn, span := range p.subnetActivity {
			if now.Sub(span.lastSeen) > winDur {
				delete(p.subnetActivity, sn)
			}
		}
		if span, exists := p.subnetActivity[subnet]; exists {
			span.lastSeen = now
		} else {
			p.subnetActivity[subnet] = &subnetSpan{firstSeen: now, lastSeen: now}
		}
	}

	if ev.DeviceIDHash != "" {
		for dev, ts := range p.deviceActivity {
			if now.Sub(ts) > 24*time.Hour {
				delete(p.deviceActivity, dev)
			}
		}
		p.deviceActivity[ev.DeviceIDHash] = now
	}
	if ev.UAVariant != "" {
		for ua, ts := range p.uaActivity {
			if now.Sub(ts) > 10*time.Minute {
				delete(p.uaActivity, ua)
			}
		}
		p.uaActivity[ev.UAVariant] = now
	}
	if len(ev.ProxyHeaders) > 0 {
		p.proxyHits = append(p.proxyHits, now)
	}
	p.proxyHits = pruneWindow(p.proxyHits, now, 30*time.Minute)

	if ev.ClientIP != "" && behavior.MatchDatacenterIP(ev.ClientIP, a.dcCIDRs) {
		p.datacenterHits = append(p.datacenterHits, now)
	}
	p.datacenterHits = pruneWindow(p.datacenterHits, now, 30*time.Minute)

	p.samples = append(p.samples, reqSample{
		ts:            now,
		singleTurn:    ev.SingleTurn,
		hasTools:      ev.HasTools,
		hasToolResult: ev.HasToolResult,
		spoofed:       ev.Spoofed || len(ev.ConflictSignals) > 0,
	})
	maxWin := pol.AntiDistill.WindowSize
	if maxWin < 20 {
		maxWin = 50
	}
	if len(p.samples) > maxWin {
		p.samples = p.samples[len(p.samples)-maxWin:]
	}
}

func (a *Analyzer) recomputeRiskLocked(p *clusterProfile, pol protocol.PolicyConfig, nodeID string, now time.Time) (*protocol.DecisionEntry, *alert.Event) {
	score := 0
	var breakdown []behavior.RiskSignalScore
	var tags []string
	addScore := func(tag string, pts int, detail string) {
		if pts <= 0 {
			return
		}
		score += pts
		tags = append(tags, tag)
		breakdown = append(breakdown, behavior.RiskSignalScore{Tag: tag, Points: pts, Detail: detail})
	}

	// 1. Multi-IP concurrent overlap across ALL CPA nodes.
	if pol.MultiIP.Enabled {
		overlap := countConcurrentSubnets(p.subnetActivity, time.Duration(max(5, pol.MultiIP.OverlapSeconds))*time.Second)
		if overlap >= pol.MultiIP.AbuseConcurrentSubnets && pol.MultiIP.AbuseConcurrentSubnets > 0 {
			addScore("multi_ip_abuse", 40, fmt.Sprintf("全集群 %d 个网段在 %ds 内并发重叠", overlap, pol.MultiIP.OverlapSeconds))
		} else if overlap >= pol.MultiIP.WarnConcurrentSubnets && pol.MultiIP.WarnConcurrentSubnets > 0 {
			addScore("multi_ip_warn", 20, fmt.Sprintf("全集群 %d 个网段在 %ds 内并发重叠", overlap, pol.MultiIP.OverlapSeconds))
		}
	}

	// 2. Anti-proxy signals across ALL CPA nodes.
	if pol.AntiProxy.Enabled {
		if len(p.deviceActivity) > pol.AntiProxy.MaxDeviceIDs24h && pol.AntiProxy.MaxDeviceIDs24h > 0 {
			addScore("device_id_explosion", 35, fmt.Sprintf("24h 内观测到 %d 个不同 device_id（上限 %d）", len(p.deviceActivity), pol.AntiProxy.MaxDeviceIDs24h))
		}
		if len(p.uaActivity) > pol.AntiProxy.MaxUAVariants10m && pol.AntiProxy.MaxUAVariants10m > 0 {
			addScore("ua_drift", 25, fmt.Sprintf("10m 内观测到 %d 种客户端 UA 变体（上限 %d）", len(p.uaActivity), pol.AntiProxy.MaxUAVariants10m))
		}
		if pol.AntiProxy.DetectProxyHeaders && len(p.proxyHits) > 0 {
			addScore("proxy_header_leak", 30, fmt.Sprintf("30m 内命中 %d 次代理透传头（Via/Forwarded/多跳XFF）", len(p.proxyHits)))
		}
		if len(p.datacenterHits) > 0 {
			addScore("datacenter_ip", 20, fmt.Sprintf("30m 内命中 %d 次云机房 CIDR IP", len(p.datacenterHits)))
		}
	}

	// 3. Passive anti-distillation across ALL CPA nodes.
	if pol.AntiDistill.Enabled && len(p.samples) >= pol.AntiDistill.MinSamples {
		singleCnt, toolCnt, spoofCnt := 0, 0, 0
		for _, s := range p.samples {
			if s.singleTurn {
				singleCnt++
			}
			if s.hasTools || s.hasToolResult {
				toolCnt++
			}
			if s.spoofed {
				spoofCnt++
			}
		}
		singleRatio := float64(singleCnt) / float64(len(p.samples))
		toolRatio := float64(toolCnt) / float64(len(p.samples))
		if singleRatio >= pol.AntiDistill.HighSingleTurnRatio {
			addScore("high_single_turn", 18, fmt.Sprintf("单轮无上下文占比 %.0f%%（红线 %.0f%%）", singleRatio*100, pol.AntiDistill.HighSingleTurnRatio*100))
		}
		if toolRatio <= pol.AntiDistill.LowToolUsageRatio {
			addScore("low_tool_usage", 15, fmt.Sprintf("代码工具调用占比仅 %.0f%%（红线 %.0f%%）", toolRatio*100, pol.AntiDistill.LowToolUsageRatio*100))
		}
		if len(p.activeHours) >= pol.AntiDistill.MaxActiveHours24h && pol.AntiDistill.MaxActiveHours24h > 0 {
			addScore("sustained_24h", 20, fmt.Sprintf("24h 内活跃 %d 小时（红线 %dh）", len(p.activeHours), pol.AntiDistill.MaxActiveHours24h))
		}
		if cv, okCV := intervalCV(p.reqTimestamps); okCV && cv <= pol.AntiDistill.LowIntervalCV {
			addScore("mechanical_cadence", 20, fmt.Sprintf("请求间隔变异系数 CV=%.2f（机械脚本节奏）", cv))
		}
		if spoofCnt > 0 {
			addScore("spoofed_client", 35, fmt.Sprintf("近期命中 %d 次客户端伪造内容冲突", spoofCnt))
		}
		if len(p.usageSamples) >= pol.AntiDistill.MinSamples {
			cacheRatio, outInRatio := computeUsageRatios(p.usageSamples)
			if cacheRatio <= pol.AntiDistill.LowCacheHitRatio {
				addScore("low_cache_hit", 25, fmt.Sprintf("Prompt Cache 命中率仅 %.1f%%（红线 %.0f%%）", cacheRatio*100, pol.AntiDistill.LowCacheHitRatio*100))
			}
			if outInRatio >= pol.AntiDistill.HighOutputInputRatio {
				addScore("output_input_inversion", 15, fmt.Sprintf("输出/输入 Token 比 %.2f（红线 %.2f）", outInRatio, pol.AntiDistill.HighOutputInputRatio))
			}
		}
	} else {
		// Even before min_samples, spoofed client conflict is a high-confidence immediate signal.
		for _, s := range p.samples {
			if s.spoofed {
				addScore("spoofed_client", 35, "命中客户端伪造内容冲突")
				break
			}
		}
	}

	// 4. Upstream content safety / Usage Policy rejections in 24h window.
	p.contentFilterHits = pruneWindow(p.contentFilterHits, now, 24*time.Hour)
	if len(p.contentFilterHits) > 0 {
		pts := len(p.contentFilterHits) * 25
		if pts > 75 {
			pts = 75
		}
		addScore("content_safety_violation", pts, fmt.Sprintf("24h 内触发 %d 次上游内容安全 / Usage Policy 拦截", len(p.contentFilterHits)))
	}

	if score > 100 {
		score = 100
	}
	if score > 0 {
		p.lastAnomalyAt = now
	}
	prevLevel := p.lastLevel
	p.lastScore = score
	p.lastTags = tags
	p.lastBreakdown = breakdown

	switch {
	case score >= pol.Thresholds.BlockScore:
		p.lastLevel = config.RiskLevelBlock
	case score >= pol.Thresholds.DegradeScore:
		p.lastLevel = config.RiskLevelDegrade
	case score >= pol.Thresholds.WarnScore:
		p.lastLevel = config.RiskLevelWarn
	default:
		p.lastLevel = config.RiskLevelNormal
	}

	var dec *protocol.DecisionEntry
	var al *alert.Event

	enforceMode := pol.EffectiveModeForNode(nodeID) == config.GlobalModeEnforce
	if p.lastLevel == config.RiskLevelBlock && enforceMode {
		dur := time.Duration(max(5, pol.Thresholds.AutoBanMinutes)) * time.Minute
		exp := now.Add(dur)
		dec = &protocol.DecisionEntry{
			CallerID:  p.callerID,
			UserID:    p.userID,
			Username:  p.username,
			Action:    protocol.DecisionBlock,
			Source:    protocol.DecisionSourceAutoRisk,
			Reason:    fmt.Sprintf("全集群风险分达到 %d（%s）", score, strings.Join(tags, ",")),
			CreatedBy: "control-plane:auto-risk",
			CreatedAt: now,
			ExpiresAt: &exp,
			Active:    true,
		}
	} else if p.lastLevel == config.RiskLevelDegrade && enforceMode {
		exp := now.Add(time.Duration(max(15, pol.Thresholds.ScoreDecayMinutes)) * time.Minute)
		dec = &protocol.DecisionEntry{
			CallerID:  p.callerID,
			UserID:    p.userID,
			Username:  p.username,
			Action:    protocol.DecisionDegrade,
			Source:    protocol.DecisionSourceAutoRisk,
			Reason:    fmt.Sprintf("全集群风险分达到 %d，已自动避让 OAuth 账号", score),
			CreatedBy: "control-plane:auto-risk",
			CreatedAt: now,
			ExpiresAt: &exp,
			Active:    true,
		}
	}

	if riskRank(p.lastLevel) >= riskRank(pol.Alerting.MinLevel) && (p.lastLevel != prevLevel || p.lastLevel == config.RiskLevelBlock) && p.lastLevel != config.RiskLevelNormal {
		al = &alert.Event{
			Timestamp:      now,
			PluginID:       config.PluginDisplayName,
			CallerID:       p.callerID,
			CallerDisplay:  nonEmpty(p.username, p.callerDisplay, p.callerID),
			ClientIP:       p.lastIP,
			DetectedClient: p.lastClient,
			RiskScore:      score,
			RiskLevel:      p.lastLevel,
			RiskTags:       append([]string(nil), tags...),
			Action:         p.lastLevel,
			ActiveSubnets:  len(p.subnetActivity),
			DeviceIDs24h:   len(p.deviceActivity),
			Reason:         fmt.Sprintf("全集群风险分 %d (%s)，命中特征：%s", score, p.lastLevel, strings.Join(tags, ", ")),
		}
	}

	return dec, al
}

// ListCallerViews returns sorted caller risk profiles enriched with active decisions.
func (a *Analyzer) ListCallerViews(decisions map[string]protocol.DecisionEntry, levelFilter, search string, limit int) []CallerProfileView {
	if limit <= 0 || limit > 500 {
		limit = 150
	}
	searchLower := strings.ToLower(strings.TrimSpace(search))

	a.mu.RLock()
	defer a.mu.RUnlock()

	now := a.nowFunc()
	out := make([]CallerProfileView, 0, len(a.profiles)+len(decisions))
	seen := make(map[string]struct{}, len(a.profiles))
	for _, p := range a.profiles {
		seen[p.callerID] = struct{}{}
		var decCopy *protocol.DecisionEntry
		if d, ok := decisions[p.callerID]; ok && d.Active && (d.ExpiresAt == nil || d.ExpiresAt.After(now)) {
			c := d
			decCopy = &c
		}
		effLevel := p.lastLevel
		if decCopy != nil && decCopy.Action == protocol.DecisionBlock {
			effLevel = "banned"
		}
		if levelFilter != "" && effLevel != levelFilter {
			continue
		}
		if searchLower != "" {
			hay := strings.ToLower(p.callerID + " " + p.callerDisplay + " " + p.username + " " + p.lastIP + " " + strings.Join(p.lastTags, " "))
			if !strings.Contains(hay, searchLower) {
				continue
			}
		}

		cacheRatio, outInRatio := computeUsageRatios(p.usageSamples)
		singleCnt, toolCnt := 0, 0
		for _, s := range p.samples {
			if s.singleTurn {
				singleCnt++
			}
			if s.hasTools || s.hasToolResult {
				toolCnt++
			}
		}
		var singleRatio, toolRatio float64
		if len(p.samples) > 0 {
			singleRatio = float64(singleCnt) / float64(len(p.samples))
			toolRatio = float64(toolCnt) / float64(len(p.samples))
		}

		nodes := make([]string, 0, len(p.activeNodes))
		for n := range p.activeNodes {
			nodes = append(nodes, n)
		}
		sort.Strings(nodes)

		tnames := make([]string, 0, len(p.tokenNames))
		for tn := range p.tokenNames {
			tnames = append(tnames, tn)
		}
		sort.Strings(tnames)

		out = append(out, CallerProfileView{
			CallerID:          p.callerID,
			CallerDisplay:     nonEmpty(p.username, p.callerDisplay, p.callerID),
			UserID:            p.userID,
			Username:          p.username,
			UserGroup:         p.userGroup,
			TokenNames:        tnames,
			ActiveNodes:       nodes,
			LastClientType:    p.lastClient,
			LastIP:            p.lastIP,
			ActiveSubnets10m:  len(p.subnetActivity),
			OverlapSubnets10m: countConcurrentSubnets(p.subnetActivity, 60*time.Second),
			DeviceIDs24h:      len(p.deviceActivity),
			UAVariants10m:     len(p.uaActivity),
			SampleCount:       len(p.samples),
			UsageSampleCount:  len(p.usageSamples),
			CacheHitRatio:     cacheRatio,
			SingleTurnRatio:   singleRatio,
			ToolUsageRatio:    toolRatio,
			OutputInputRatio:  outInRatio,
			ActiveHours24h:    len(p.activeHours),
			RiskScore:         p.lastScore,
			RiskLevel:         p.lastLevel,
			RiskTags:          append([]string(nil), p.lastTags...),
			Breakdown:         append([]behavior.RiskSignalScore(nil), p.lastBreakdown...),
			TotalRequests:     p.totalRequests,
			BlockedCount:      p.blockedCount,
			Decision:          decCopy,
			LastSeen:          p.lastSeen,
		})
	}

	// Ensure active persisted decisions (e.g. permanent bans after a control-plane restart)
	// remain visible and manageable even before the caller sends another request.
	for cid, d := range decisions {
		if !d.Active || (d.ExpiresAt != nil && !d.ExpiresAt.After(now)) {
			continue
		}
		if _, exists := seen[cid]; exists {
			continue
		}
		effLevel := "degrade"
		riskScore := 70
		riskLevel := config.RiskLevelDegrade
		if d.Action == protocol.DecisionBlock {
			effLevel = "banned"
			riskScore = 100
			riskLevel = config.RiskLevelBlock
		}
		if levelFilter != "" && effLevel != levelFilter {
			continue
		}
		display := nonEmpty(d.Username, cid)
		if searchLower != "" {
			hay := strings.ToLower(cid + " " + display + " " + d.Reason + " " + d.Source)
			if !strings.Contains(hay, searchLower) {
				continue
			}
		}
		decCopy := d
		out = append(out, CallerProfileView{
			CallerID:      cid,
			CallerDisplay: display,
			UserID:        d.UserID,
			Username:      d.Username,
			RiskScore:     riskScore,
			RiskLevel:     riskLevel,
			Decision:      &decCopy,
			LastSeen:      d.CreatedAt,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		bi := out[i].Decision != nil && out[i].Decision.Action == protocol.DecisionBlock
		bj := out[j].Decision != nil && out[j].Decision.Action == protocol.DecisionBlock
		if bi != bj {
			return bi
		}
		if out[i].RiskScore != out[j].RiskScore {
			return out[i].RiskScore > out[j].RiskScore
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// ResetCaller clears in-memory behavioral history and risk score for one caller.
func (a *Analyzer) ResetCaller(callerID string) {
	a.mu.Lock()
	delete(a.profiles, callerID)
	a.mu.Unlock()
}

// StatsSnapshot returns aggregate counters and upstream monitor metrics.
type StatsSnapshot struct {
	TotalIngested   int64
	TotalRequests   int64
	TotalBlocked    int64
	TotalAudited    int64
	TotalFallbacks  int64
	TrackedCallers  int
	HighRiskCallers int
	ByClient        map[string]int64
	UpstreamMetrics upstream.MetricsSnapshot
}

func (a *Analyzer) Stats() StatsSnapshot {
	a.mu.RLock()
	defer a.mu.RUnlock()
	byC := make(map[string]int64, len(a.byClient))
	for k, v := range a.byClient {
		byC[k] = v
	}
	highRisk := 0
	for _, p := range a.profiles {
		if p.lastLevel == config.RiskLevelDegrade || p.lastLevel == config.RiskLevelBlock {
			highRisk++
		}
	}
	return StatsSnapshot{
		TotalIngested:   a.totalEvents,
		TotalRequests:   a.totalReqs,
		TotalBlocked:    a.totalBlocked,
		TotalAudited:    a.totalAudited,
		TotalFallbacks:  a.totalFallbk,
		TrackedCallers:  len(a.profiles),
		HighRiskCallers: highRisk,
		ByClient:        byC,
		UpstreamMetrics: a.upMonitor.Snapshot(),
	}
}

func (a *Analyzer) evictStaleLocked(now time.Time) {
	for id, p := range a.profiles {
		if now.Sub(p.lastSeen) > 24*time.Hour {
			delete(a.profiles, id)
		}
	}
}

func countConcurrentSubnets(spans map[string]*subnetSpan, overlap time.Duration) int {
	if len(spans) <= 1 {
		return len(spans)
	}
	list := make([]*subnetSpan, 0, len(spans))
	for _, s := range spans {
		list = append(list, s)
	}
	maxOverlap := 1
	for i := range list {
		cnt := 1
		for j := range list {
			if i == j {
				continue
			}
			diff := list[i].lastSeen.Sub(list[j].lastSeen)
			if diff < 0 {
				diff = -diff
			}
			if diff <= overlap {
				cnt++
			}
		}
		if cnt > maxOverlap {
			maxOverlap = cnt
		}
	}
	return maxOverlap
}

func intervalCV(ts []time.Time) (float64, bool) {
	if len(ts) < 12 {
		return 0, false
	}
	recent := ts
	if len(recent) > 30 {
		recent = recent[len(recent)-30:]
	}
	gaps := make([]float64, 0, len(recent)-1)
	var sum float64
	for i := 1; i < len(recent); i++ {
		g := recent[i].Sub(recent[i-1]).Seconds()
		if g < 0.2 || g > 300 {
			continue
		}
		gaps = append(gaps, g)
		sum += g
	}
	if len(gaps) < 10 {
		return 0, false
	}
	mean := sum / float64(len(gaps))
	if mean <= 0 {
		return 0, false
	}
	var sq float64
	for _, g := range gaps {
		d := g - mean
		sq += d * d
	}
	std := math.Sqrt(sq / float64(len(gaps)))
	return std / mean, true
}

func computeUsageRatios(samples []tokSample) (cacheHitRatio float64, outputInputRatio float64) {
	if len(samples) == 0 {
		return 0, 0
	}
	var totalPrompt, totalOut, totalCacheRead int64
	for _, s := range samples {
		var samplePrompt int64
		if s.cacheInclusive {
			// OpenAI / Codex input_tokens already includes cached_tokens; avoid double counting.
			samplePrompt = s.inputTokens
			if s.cacheRead > samplePrompt {
				samplePrompt = s.cacheRead
			}
		} else {
			// Anthropic input_tokens excludes cache_read and cache_creation tokens.
			samplePrompt = s.inputTokens + s.cacheRead + s.cacheCreation
		}
		totalPrompt += samplePrompt
		totalOut += s.outputTokens
		totalCacheRead += s.cacheRead
	}
	if totalPrompt > 0 {
		cacheHitRatio = float64(totalCacheRead) / float64(totalPrompt)
		if cacheHitRatio > 1 {
			cacheHitRatio = 1
		}
		outputInputRatio = float64(totalOut) / float64(totalPrompt)
	}
	return cacheHitRatio, outputInputRatio
}

func pruneWindow(items []time.Time, now time.Time, win time.Duration) []time.Time {
	cut := 0
	for cut < len(items) && now.Sub(items[cut]) > win {
		cut++
	}
	if cut == 0 {
		return items
	}
	return append([]time.Time(nil), items[cut:]...)
}

func isProxyOrTransportFailure(errSummary string) bool {
	s := strings.ToLower(errSummary)
	for _, kw := range []string{
		"socks connect",
		"proxyconnect",
		"authentication failed",
		"dial upstream",
		"connection refused",
		"no such host",
		"i/o timeout",
		"tls handshake timeout",
		"unexpected eof",
	} {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
}

func riskRank(level string) int {
	switch level {
	case config.RiskLevelBlock:
		return 3
	case config.RiskLevelDegrade:
		return 2
	case config.RiskLevelWarn:
		return 1
	default:
		return 0
	}
}

func nonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func matchKeywordFold(text string, keywords []string) (string, bool) {
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" || len(keywords) == 0 {
		return "", false
	}
	for _, raw := range keywords {
		kw := strings.TrimSpace(raw)
		if kw != "" && strings.Contains(lower, strings.ToLower(kw)) {
			return kw, true
		}
	}
	return "", false
}

func trimReasonSummary(s string, maxRunes int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes]) + "..."
}
