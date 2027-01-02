package controlplane

import (
	"fmt"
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
	dirty                bool
}

const (
	transientAlertWindow        = 5 * time.Minute
	transientAlertMinCount      = 5
	transientAlertMinSpan       = 90 * time.Second
	proxyTransientAlertWindow   = 2 * time.Minute
	proxyTransientAlertMinCount = 3
	modelCooldownFoldWindow     = 60 * time.Second
	maxTransientAlertKeys       = 2048
	maxTransientTimestamps      = 512
)

// Analyzer aggregates telemetry events across all CPA nodes into unified caller monitoring profiles
// and upstream OAuth incident attributions.
type Analyzer struct {
	mu               sync.RWMutex
	nowFunc          func() time.Time
	profiles         map[string]*clusterProfile
	authHealth       map[string]*oauthAuthHealthState
	authDaily        map[string]*authDailyHistory
	reqToCaller      map[string]string // req_id/trace_id -> canonical callerID
	transientErrWin  map[string][]time.Time
	proxyErrWin      map[string][]time.Time
	cooldownEchoSeen map[string]time.Time
	byClient         map[string]int64
	totalEvents      int64
	totalReqs        int64
	totalBlocked     int64
	totalAudited     int64
	totalFallbk      int64
	dcCIDRs          []*net.IPNet
	whitelist        map[string]struct{}
	overlapSeconds   int
	quotaGuardCfg    protocol.OAuthQuotaGuardConfig
	upMonitor        *upstream.Monitor
}

func NewAnalyzer(nowFunc func() time.Time) *Analyzer {
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &Analyzer{
		nowFunc:          nowFunc,
		profiles:         make(map[string]*clusterProfile),
		authHealth:       make(map[string]*oauthAuthHealthState),
		authDaily:        make(map[string]*authDailyHistory),
		reqToCaller:      make(map[string]string),
		transientErrWin:  make(map[string][]time.Time),
		proxyErrWin:      make(map[string][]time.Time),
		cooldownEchoSeen: make(map[string]time.Time),
		byClient:         make(map[string]int64),
		whitelist:        make(map[string]struct{}),
		overlapSeconds:   60,
		upMonitor:        upstream.NewMonitor(nowFunc),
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
	overlapSec := pol.MultiIP.OverlapSeconds
	if overlapSec < 5 {
		overlapSec = 60
	}
	a.mu.Lock()
	a.dcCIDRs = cidrs
	a.whitelist = wl
	a.overlapSeconds = overlapSec
	a.quotaGuardCfg = protocol.NormalizeOAuthQuotaGuard(pol.OAuthQuotaGuard)
	a.mu.Unlock()
}

// IngestOutcome summarizes side effects triggered by processing one telemetry event.
type IngestOutcome struct {
	AuditEvent               *protocol.TelemetryEvent
	NewDecision              *protocol.DecisionEntry
	AutoDisableNewAPIUserID  int64
	Incident                 *upstream.Incident
	AlertEvent               *alert.Event
	QuotaAlertEvent          *alert.Event
	QuotaProtect             *QuotaProtectSignal
	DailyBudgetAlertEvent    *alert.Event
	DailyBudgetProtect       *QuotaProtectSignal
	DailyBudgetSnapshotDirty bool
	OverlapAlertEvent        *alert.Event
	ChangedCallerID          string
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

		out.OverlapAlertEvent = a.recordAuthHealthRequestLocked(ev, pol, canonicalID, nonEmpty(meta.Username, ev.CallerDisplay, canonicalID), now)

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
		if ev.Quota != nil {
			out.QuotaAlertEvent, out.QuotaProtect = a.recordAuthHealthQuotaLocked(ev, pol, now)
		}
		out.DailyBudgetAlertEvent, out.DailyBudgetProtect, out.DailyBudgetSnapshotDirty = a.recordAuthDailyUsageLocked(ev, pol, now)

		hasTokens := ev.InputTokens > 0 || ev.OutputTokens > 0 || ev.CacheRead > 0 || ev.CacheCreation > 0 || ev.CacheCreation5m > 0 || ev.CacheCreation1h > 0
		if hasTokens && canonicalID != "anonymous" && !isWhitelisted {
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
			maxWin := max(200, max(pol.AntiDistill.WindowSize, pol.AntiDistill.MinSamples))
			if maxWin > 1000 {
				maxWin = 1000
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
		if !ev.LocalRejected && !isLocalPluginTermination(ev.ErrorSummary) && (ev.StatusCode >= 400 || upstream.IsContentFilterError(ev.ErrorSummary)) && pol.UpstreamMonitor.Enabled {
			effectiveProvider := inferProviderFromFailure(ev.TargetProvider, ev.ErrorSummary, nonEmpty(ev.UpstreamModel, ev.RequestedModel))
			isCooldownEcho := upstream.IsModelCooldownEcho(ev.ErrorSummary)
			if isCooldownEcho && a.shouldFoldCooldownEchoLocked(ev.NodeID, effectiveProvider, nonEmpty(ev.UpstreamModel, ev.RequestedModel), now) {
				break
			}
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
				TargetProvider: effectiveProvider,
				TargetAuthID:   ev.TargetAuthID,
				TargetAuthType: ev.TargetAuthType,
				UpstreamModel:  ev.UpstreamModel,
				RequestedModel: ev.RequestedModel,
				CallerID:       canonicalID,
				KeyMask:        ev.CallerDisplay,
				ClientIP:       ev.ClientIP,
				DetectedClient: ev.DetectedClient,
				TriggerQuery:   ev.TriggerQuery,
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
			if effectiveProvider != "" && (strings.TrimSpace(evAudit.TargetProvider) == "" || strings.EqualFold(strings.TrimSpace(evAudit.TargetProvider), "unknown")) {
				evAudit.TargetProvider = effectiveProvider
			}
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
			evAudit.ErrorSummary = inc.ErrorSummary
			evAudit.TriggerQuery = inc.TriggerQuery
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
					TriggerQuery:   inc.TriggerQuery,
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
						TriggerQuery:   inc.TriggerQuery,
						Reason:         fmt.Sprintf("用户触发上游内容安全/Usage Policy 审查 (%s/%s HTTP %d): %s", inc.TargetProvider, inc.TargetAuthID, inc.StatusCode, inc.ErrorSummary),
					}
				} else if isCooldownEcho || upstream.IsModelUnsupportedError(inc.ErrorSummary) {
					// Local CPA model_cooldown echoes and client model_not_found errors are recorded cleanly
					// for diagnostics without spamming Feishu alerts.
				} else if isHardProxyFailure(inc.ErrorSummary) {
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
						RiskTags:       []string{"upstream_" + inc.Category},
						Action:         "upstream_proxy_error",
						TargetProvider: inc.TargetProvider,
						TargetAuthID:   inc.TargetAuthID,
						TargetAuthType: inc.TargetAuthType,
						TraceID:        ev.TraceID,
						StatusCode:     inc.StatusCode,
						UpstreamModel:  inc.UpstreamModel,
						AutoIsolated:   shouldIsolate,
						Reason:         fmt.Sprintf("上游渠道 %s/%s (%s) 代理配置/鉴权故障 HTTP %d [%s]: %s", inc.TargetProvider, inc.TargetAuthID, inc.TargetAuthType, inc.StatusCode, inc.Category, inc.ErrorSummary),
					}
				} else if isTransientProxyFailure(inc.ErrorSummary) {
					// Debounce single-request SOCKS/TLS/EOF network hiccups: alert Feishu only when
					// the same node hits >=3 transport failures within 2 minutes.
					if sustained, cnt, span := a.recordProxyTransientErrorLocked(ev.NodeID, now); sustained {
						out.AlertEvent = &alert.Event{
							Timestamp:      inc.Timestamp,
							PluginID:       config.PluginDisplayName,
							NodeID:         ev.NodeID,
							CallerID:       canonicalID,
							CallerDisplay:  nonEmpty(meta.Username, ev.CallerDisplay, canonicalID),
							ClientIP:       ev.ClientIP,
							DetectedClient: string(ev.DetectedClient),
							RiskScore:      90,
							RiskLevel:      config.RiskLevelBlock,
							RiskTags:       []string{"upstream_" + inc.Category},
							Action:         "upstream_proxy_error",
							TargetProvider: inc.TargetProvider,
							TargetAuthID:   inc.TargetAuthID,
							TargetAuthType: inc.TargetAuthType,
							TraceID:        ev.TraceID,
							StatusCode:     inc.StatusCode,
							UpstreamModel:  inc.UpstreamModel,
							AutoIsolated:   shouldIsolate,
							Reason:         fmt.Sprintf("上游渠道 %s/%s (%s) 代理/链路持续故障（近 2 分钟已失败 %d 次，持续 %ds，最新 HTTP %d）: %s", inc.TargetProvider, nonEmpty(inc.TargetAuthID, "-"), nonEmpty(inc.TargetAuthType, "-"), cnt, int(span.Seconds()), inc.StatusCode, inc.ErrorSummary),
						}
					}
				} else if isTransientUpstreamError(inc) {
					// Transient upstream hiccups (5xx/408/stream closed/overloaded/short CPA cooldown auth_unavailable)
					// are always recorded to dashboard & audit logs, but only alert Feishu when failures persist
					// (>=5 times spanning >=90s within 5 minutes) for the same node + credential/provider.
					if sustained, cnt, span := a.recordTransientErrorLocked(ev.NodeID, inc.TargetAuthID, inc.TargetProvider, now); sustained {
						out.AlertEvent = &alert.Event{
							Timestamp:      inc.Timestamp,
							PluginID:       config.PluginDisplayName,
							NodeID:         ev.NodeID,
							CallerID:       canonicalID,
							CallerDisplay:  nonEmpty(meta.Username, ev.CallerDisplay, canonicalID),
							ClientIP:       ev.ClientIP,
							DetectedClient: string(ev.DetectedClient),
							RiskScore:      75,
							RiskLevel:      config.RiskLevelDegrade,
							RiskTags:       []string{"upstream_" + inc.Category},
							Action:         "upstream_error",
							TargetProvider: inc.TargetProvider,
							TargetAuthID:   inc.TargetAuthID,
							TargetAuthType: inc.TargetAuthType,
							TraceID:        ev.TraceID,
							StatusCode:     inc.StatusCode,
							UpstreamModel:  inc.UpstreamModel,
							AutoIsolated:   shouldIsolate,
							Reason:         fmt.Sprintf("上游渠道 %s/%s (%s) 持续异常（近 5 分钟已失败 %d 次，持续 %ds，最新 HTTP %d [%s]）: %s", inc.TargetProvider, nonEmpty(inc.TargetAuthID, "-"), nonEmpty(inc.TargetAuthType, "-"), cnt, int(span.Seconds()), inc.StatusCode, inc.Category, inc.ErrorSummary),
						}
					}
				} else {
					out.AlertEvent = &alert.Event{
						Timestamp:      inc.Timestamp,
						PluginID:       config.PluginDisplayName,
						NodeID:         ev.NodeID,
						CallerID:       canonicalID,
						CallerDisplay:  nonEmpty(meta.Username, ev.CallerDisplay, canonicalID),
						ClientIP:       ev.ClientIP,
						DetectedClient: string(ev.DetectedClient),
						RiskScore:      70,
						RiskLevel:      config.RiskLevelDegrade,
						RiskTags:       []string{"upstream_" + inc.Category},
						Action:         "upstream_error",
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
	p.dirty = true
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
	maxWin := max(200, max(pol.AntiDistill.WindowSize, pol.AntiDistill.MinSamples))
	if maxWin > 1000 {
		maxWin = 1000
	}
	if len(p.samples) > maxWin {
		p.samples = p.samples[len(p.samples)-maxWin:]
	}
}

// recomputeRiskLocked evaluates v3.3.0 lightweight alert-only inspection rules.
// It NEVER produces heuristic auto-ban or auto-degrade decisions; hard bans come strictly
// from deterministic rules (high-risk content safety refusals, upstream poison, or manual admin actions).
func (a *Analyzer) recomputeRiskLocked(p *clusterProfile, pol protocol.PolicyConfig, nodeID string, now time.Time) (*protocol.DecisionEntry, *alert.Event) {
	var breakdown []behavior.RiskSignalScore
	var tags []string
	var alertTags []string
	var alertReasons []string

	overlapSec := max(5, pol.MultiIP.OverlapSeconds)
	overlap := countConcurrentSubnets(p.subnetActivity, time.Duration(overlapSec)*time.Second)

	// 1. Multi-IP concurrent sharing inspection (alert-only).
	if pol.MultiIP.Enabled {
		abuseSubnets := pol.MultiIP.AbuseConcurrentSubnets
		if abuseSubnets < 2 {
			abuseSubnets = 3
		}
		if overlap >= abuseSubnets {
			detail := fmt.Sprintf("全集群 %d 个不同网段在 %ds 内同时并发访问（提醒线 ≥%d 个网段）", overlap, overlapSec, abuseSubnets)
			tags = append(tags, "multi_ip_sharing")
			breakdown = append(breakdown, behavior.RiskSignalScore{Tag: "multi_ip_sharing", Points: 0, Detail: detail})
			alertTags = append(alertTags, "multi_ip_sharing")
			alertReasons = append(alertReasons, detail)
		}
	}

	// 2. Bulk low-cache distillation inspection (alert-only).
	cacheRatio, _ := computeUsageRatios(p.usageSamples)
	if pol.AntiDistill.Enabled {
		minSamples := pol.AntiDistill.MinSamples
		if minSamples <= 0 {
			minSamples = 100
		}
		lowCache := pol.AntiDistill.LowCacheHitRatio
		if lowCache <= 0 {
			lowCache = 0.20
		}
		if len(p.usageSamples) >= minSamples && cacheRatio <= lowCache {
			detail := fmt.Sprintf("近 %d 次对话上下文缓存命中率仅 %.1f%%（提醒线 ≤%.0f%%，正常编程客户端通常 >70%%）", len(p.usageSamples), cacheRatio*100, lowCache*100)
			tags = append(tags, "low_cache_bulk")
			breakdown = append(breakdown, behavior.RiskSignalScore{Tag: "low_cache_bulk", Points: 0, Detail: detail})
			alertTags = append(alertTags, "low_cache_bulk")
			alertReasons = append(alertReasons, detail)
		}
	}

	// 3. 24h upstream content-safety / Usage Policy rejections (display tag only; completion path sends urgent Feishu card).
	p.contentFilterHits = pruneWindow(p.contentFilterHits, now, 24*time.Hour)
	if len(p.contentFilterHits) > 0 {
		detail := fmt.Sprintf("24h 内触发 %d 次官方内容安全 / 使用条款拒答", len(p.contentFilterHits))
		tags = append(tags, "content_safety_violation")
		breakdown = append(breakdown, behavior.RiskSignalScore{Tag: "content_safety_violation", Points: 0, Detail: detail})
	}

	p.lastScore = 0
	p.lastTags = tags
	p.lastBreakdown = breakdown
	if len(tags) > 0 {
		p.lastLevel = config.RiskLevelWarn
		p.lastAnomalyAt = now
	} else {
		p.lastLevel = config.RiskLevelNormal
	}
	p.dirty = true

	var al *alert.Event
	if len(alertTags) > 0 {
		al = &alert.Event{
			Timestamp:      now,
			PluginID:       config.PluginDisplayName,
			NodeID:         nodeID,
			CallerID:       p.callerID,
			CallerDisplay:  nonEmpty(p.username, p.callerDisplay, p.callerID),
			ClientIP:       p.lastIP,
			DetectedClient: p.lastClient,
			RiskScore:      0,
			RiskLevel:      config.RiskLevelWarn,
			RiskTags:       alertTags,
			Action:         "caller_inspection_alert",
			ActiveSubnets:  overlap,
			DeviceIDs24h:   len(p.deviceActivity),
			CacheHitRatio:  cacheRatio,
			Reason:         strings.Join(alertReasons, "；"),
		}
	}

	return nil, al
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
	overlapDur := time.Duration(max(5, a.overlapSeconds)) * time.Second
	out := make([]CallerProfileView, 0, len(a.profiles)+len(decisions))
	seen := make(map[string]struct{}, len(a.profiles))
	for _, p := range a.profiles {
		seen[p.callerID] = struct{}{}
		var decCopy *protocol.DecisionEntry
		if d, ok := decisions[p.callerID]; ok && d.Active && (d.ExpiresAt == nil || d.ExpiresAt.After(now)) {
			c := d
			decCopy = &c
		}
		isBannedOrRestricted := decCopy != nil && (decCopy.Action == protocol.DecisionBlock || decCopy.Action == protocol.DecisionDegrade)
		hasAlert := p.lastLevel == config.RiskLevelWarn || len(p.lastTags) > 0
		switch levelFilter {
		case "":
		case "banned":
			if !isBannedOrRestricted {
				continue
			}
		case "warn":
			if !hasAlert {
				continue
			}
		case "normal":
			if isBannedOrRestricted || hasAlert {
				continue
			}
		default:
			if p.lastLevel != levelFilter {
				continue
			}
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
			OverlapSubnets10m: countConcurrentSubnets(p.subnetActivity, overlapDur),
			DeviceIDs24h:      len(p.deviceActivity),
			UAVariants10m:     len(p.uaActivity),
			SampleCount:       len(p.samples),
			UsageSampleCount:  len(p.usageSamples),
			CacheHitRatio:     cacheRatio,
			SingleTurnRatio:   singleRatio,
			ToolUsageRatio:    toolRatio,
			OutputInputRatio:  outInRatio,
			ActiveHours24h:    len(p.activeHours),
			RiskScore:         0,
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
		if levelFilter != "" && levelFilter != "banned" {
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
			RiskScore:     0,
			RiskLevel:     config.RiskLevelNormal,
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
		di := out[i].Decision != nil && out[i].Decision.Action == protocol.DecisionDegrade
		dj := out[j].Decision != nil && out[j].Decision.Action == protocol.DecisionDegrade
		if di != dj {
			return di
		}
		wi := len(out[i].RiskTags) > 0 || out[i].RiskLevel == config.RiskLevelWarn
		wj := len(out[j].RiskTags) > 0 || out[j].RiskLevel == config.RiskLevelWarn
		if wi != wj {
			return wi
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// ExportDirtyProfiles extracts modified caller profiles for periodic / graceful-shutdown persistence.
func (a *Analyzer) ExportDirtyProfiles() []PersistedCallerState {
	a.mu.Lock()
	defer a.mu.Unlock()

	now := a.nowFunc()
	nowHour := now.Unix() / 3600
	var out []PersistedCallerState
	for _, p := range a.profiles {
		if !p.dirty {
			continue
		}
		hours := make([]int64, 0, len(p.activeHours))
		for hb := range p.activeHours {
			if nowHour-hb < 24 {
				hours = append(hours, hb)
			} else {
				delete(p.activeHours, hb)
			}
		}
		sort.Slice(hours, func(i, j int) bool { return hours[i] < hours[j] })

		devs := make(map[string]int64, len(p.deviceActivity))
		for dev, ts := range p.deviceActivity {
			if now.Sub(ts) <= 24*time.Hour {
				devs[dev] = ts.UnixMilli()
			} else {
				delete(p.deviceActivity, dev)
			}
		}

		p.contentFilterHits = pruneWindow(p.contentFilterHits, now, 24*time.Hour)
		cfHits := make([]int64, 0, len(p.contentFilterHits))
		for _, ts := range p.contentFilterHits {
			cfHits = append(cfHits, ts.UnixMilli())
		}

		p.contentFilterBanHits = pruneWindow(p.contentFilterBanHits, now, 24*time.Hour)
		cfBans := make([]int64, 0, len(p.contentFilterBanHits))
		for _, ts := range p.contentFilterBanHits {
			cfBans = append(cfBans, ts.UnixMilli())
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

		out = append(out, PersistedCallerState{
			CallerID:            p.callerID,
			CallerDisplay:       p.callerDisplay,
			UserID:              p.userID,
			Username:            p.username,
			UserGroup:           p.userGroup,
			TokenNames:          tnames,
			ActiveNodes:         nodes,
			LastClient:          p.lastClient,
			LastIP:              p.lastIP,
			LastSeenMs:          p.lastSeen.UnixMilli(),
			TotalRequests:       p.totalRequests,
			BlockedCount:        p.blockedCount,
			ActiveHours:         hours,
			DeviceIDs24h:        devs,
			ContentFilterHitsMs: cfHits,
			ContentFilterBanMs:  cfBans,
			RiskScore:           0,
			RiskLevel:           p.lastLevel,
			RiskTags:            append([]string(nil), p.lastTags...),
		})
		p.dirty = false
	}
	return out
}

// HydrateProfiles restores persisted caller states from cg_caller_profiles on control-plane startup.
func (a *Analyzer) HydrateProfiles(states []PersistedCallerState) {
	if len(states) == 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	now := a.nowFunc()
	nowHour := now.Unix() / 3600
	for _, st := range states {
		if st.CallerID == "" {
			continue
		}
		if _, exists := a.profiles[st.CallerID]; exists {
			continue
		}
		lastSeen := time.UnixMilli(st.LastSeenMs)
		if st.LastSeenMs <= 0 {
			lastSeen = now
		}
		p := &clusterProfile{
			callerID:       st.CallerID,
			callerDisplay:  nonEmpty(st.Username, st.CallerDisplay, st.CallerID),
			userID:         st.UserID,
			username:       st.Username,
			userGroup:      st.UserGroup,
			tokenNames:     make(map[string]struct{}, len(st.TokenNames)),
			activeNodes:    make(map[string]time.Time, len(st.ActiveNodes)),
			lastClient:     st.LastClient,
			lastIP:         st.LastIP,
			lastSeen:       lastSeen,
			totalRequests:  st.TotalRequests,
			blockedCount:   st.BlockedCount,
			subnetActivity: make(map[string]*subnetSpan),
			deviceActivity: make(map[string]time.Time, len(st.DeviceIDs24h)),
			uaActivity:     make(map[string]time.Time),
			activeHours:    make(map[int64]struct{}, len(st.ActiveHours)),
			lastLevel:      config.RiskLevelNormal,
			dirty:          false,
		}
		for _, tn := range st.TokenNames {
			if tn != "" {
				p.tokenNames[tn] = struct{}{}
			}
		}
		for _, n := range st.ActiveNodes {
			if n != "" {
				p.activeNodes[n] = lastSeen
			}
		}
		for _, hb := range st.ActiveHours {
			if nowHour-hb < 24 {
				p.activeHours[hb] = struct{}{}
			}
		}
		for dev, tsMs := range st.DeviceIDs24h {
			ts := time.UnixMilli(tsMs)
			if dev != "" && now.Sub(ts) <= 24*time.Hour {
				p.deviceActivity[dev] = ts
			}
		}
		for _, tsMs := range st.ContentFilterHitsMs {
			ts := time.UnixMilli(tsMs)
			if now.Sub(ts) <= 24*time.Hour {
				p.contentFilterHits = append(p.contentFilterHits, ts)
			}
		}
		for _, tsMs := range st.ContentFilterBanMs {
			ts := time.UnixMilli(tsMs)
			if now.Sub(ts) <= 24*time.Hour {
				p.contentFilterBanHits = append(p.contentFilterBanHits, ts)
			}
		}
		if len(p.contentFilterHits) > 0 {
			p.lastLevel = config.RiskLevelWarn
			p.lastTags = []string{"content_safety_violation"}
			p.lastBreakdown = []behavior.RiskSignalScore{{
				Tag:    "content_safety_violation",
				Points: 0,
				Detail: fmt.Sprintf("24h 内触发 %d 次官方内容安全 / 使用条款拒答", len(p.contentFilterHits)),
			}}
		}
		a.profiles[st.CallerID] = p
	}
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
		if p.lastLevel != config.RiskLevelNormal && p.lastLevel != "" {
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

// inferProviderFromFailure resolves a canonical provider ("claude", "codex", "gemini") when CPA
// failed before selecting an auth (e.g. 503 auth_unavailable) and omitted TargetProvider.
func inferProviderFromFailure(targetProvider, errSummary, model string) string {
	p := strings.ToLower(strings.TrimSpace(targetProvider))
	if p != "" && p != "unknown" {
		return p
	}
	lower := strings.ToLower(strings.TrimSpace(errSummary))
	if idx := strings.Index(lower, "providers="); idx >= 0 {
		rest := lower[idx+len("providers="):]
		end := strings.IndexAny(rest, ";)\r\n\t ")
		if end >= 0 {
			rest = rest[:end]
		}
		for _, tok := range strings.Split(rest, ",") {
			tok = strings.TrimSpace(tok)
			switch tok {
			case "claude", "anthropic":
				return "claude"
			case "codex", "openai":
				return "codex"
			case "gemini", "google":
				return "gemini"
			}
		}
	}
	m := strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.HasPrefix(m, "claude"):
		return "claude"
	case strings.HasPrefix(m, "gpt-"), strings.HasPrefix(m, "o1"), strings.HasPrefix(m, "o3"), strings.HasPrefix(m, "o4"), strings.Contains(m, "codex"):
		return "codex"
	case strings.HasPrefix(m, "gemini"):
		return "gemini"
	}
	return p
}

// shouldFoldCooldownEchoLocked deduplicates CPA local model_cooldown echoes to at most one
// recorded incident per (node, provider, model) within modelCooldownFoldWindow.
func (a *Analyzer) shouldFoldCooldownEchoLocked(nodeID, provider, model string, now time.Time) bool {
	if len(a.cooldownEchoSeen) >= maxTransientAlertKeys {
		for k, ts := range a.cooldownEchoSeen {
			if now.Sub(ts) > modelCooldownFoldWindow {
				delete(a.cooldownEchoSeen, k)
			}
		}
	}
	key := strings.TrimSpace(nodeID) + "|" + strings.ToLower(strings.TrimSpace(provider)) + "|" + strings.ToLower(strings.TrimSpace(model))
	if prev, ok := a.cooldownEchoSeen[key]; ok && now.Sub(prev) < modelCooldownFoldWindow {
		return true
	}
	a.cooldownEchoSeen[key] = now
	return false
}

// isHardProxyFailure matches non-transient proxy configuration or authentication errors that require immediate attention.
func isHardProxyFailure(errSummary string) bool {
	s := strings.ToLower(errSummary)
	for _, kw := range []string{
		"proxyconnect",
		"authentication failed",
		"proxy authentication required",
		"no such host",
	} {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
}

// isTransientProxyFailure matches single-request SOCKS/TLS/TCP transport hiccups that should be debounced per node.
func isTransientProxyFailure(errSummary string) bool {
	s := strings.ToLower(strings.TrimSpace(errSummary))
	if s == "" {
		return false
	}
	if s == "eof" || strings.HasSuffix(s, ": eof") {
		return true
	}
	for _, kw := range []string{
		"socks connect",
		"socks5",
		"dial upstream",
		"handshake upstream",
		"connection refused",
		"connection reset by peer",
		"broken pipe",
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

func (a *Analyzer) recordProxyTransientErrorLocked(nodeID string, now time.Time) (sustained bool, count int, span time.Duration) {
	key := strings.TrimSpace(nodeID)
	if key == "" {
		key = "unknown"
	}
	if len(a.proxyErrWin) >= maxTransientAlertKeys {
		for k, times := range a.proxyErrWin {
			if len(times) == 0 || now.Sub(times[len(times)-1]) > proxyTransientAlertWindow {
				delete(a.proxyErrWin, k)
			}
		}
	}
	win := pruneWindow(a.proxyErrWin[key], now, proxyTransientAlertWindow)
	win = append(win, now)
	if len(win) > maxTransientTimestamps {
		compacted := make([]time.Time, 0, maxTransientTimestamps)
		compacted = append(compacted, win[0])
		compacted = append(compacted, win[len(win)-(maxTransientTimestamps-1):]...)
		win = compacted
	}
	a.proxyErrWin[key] = win
	count = len(win)
	if count >= 2 {
		span = win[count-1].Sub(win[0])
	}
	return count >= proxyTransientAlertMinCount, count, span
}

// isTransientUpstreamError identifies non-proxy transient upstream hiccups (5xx, 408 timeout,
// mid-stream disconnects, upstream overload, or short CPA cooldown auth_unavailable bursts)
// that should be recorded to dashboards immediately while debouncing Feishu alerts.
func isTransientUpstreamError(inc upstream.Incident) bool {
	if inc.Category == upstream.CategoryServer5xx || inc.StatusCode == 408 {
		return true
	}
	s := strings.ToLower(inc.ErrorSummary)
	for _, kw := range []string{
		"auth_unavailable",
		"upstream stream closed",
		"stream disconnected",
		"server_is_overloaded",
		"overloaded_error",
		"bad gateway",
		"gateway time-out",
		"gateway timeout",
		"service unavailable",
		"internal server error",
		"request timeout",
		"connection reset by peer",
		"broken pipe",
	} {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
}

func (a *Analyzer) recordTransientErrorLocked(nodeID, authID, provider string, now time.Time) (sustained bool, count int, span time.Duration) {
	key := strings.TrimSpace(nodeID) + "|" + nonEmpty(authID, provider, "unknown")
	if len(a.transientErrWin) >= maxTransientAlertKeys {
		for k, times := range a.transientErrWin {
			if len(times) == 0 || now.Sub(times[len(times)-1]) > transientAlertWindow {
				delete(a.transientErrWin, k)
			}
		}
	}
	win := pruneWindow(a.transientErrWin[key], now, transientAlertWindow)
	win = append(win, now)
	if len(win) > maxTransientTimestamps {
		// Preserve the oldest in-window timestamp so span calculation stays accurate during floods.
		compacted := make([]time.Time, 0, maxTransientTimestamps)
		compacted = append(compacted, win[0])
		compacted = append(compacted, win[len(win)-(maxTransientTimestamps-1):]...)
		win = compacted
	}
	a.transientErrWin[key] = win
	count = len(win)
	if count >= 2 {
		span = win[count-1].Sub(win[0])
	}
	return count >= transientAlertMinCount && span >= transientAlertMinSpan, count, span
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
