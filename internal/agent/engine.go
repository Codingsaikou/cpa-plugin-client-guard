package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/behavior"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/identity"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/policy"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/protocol"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	requestCacheTTL      = 10 * time.Minute
	maxRequestCacheItems = 50000
	authMetaCacheTTL     = 15 * time.Second
	maxAuthMetaCache     = 10000
)

// HostGateway is the minimal CPA host callback contract needed by the thin agent.
type HostGateway interface {
	GetAuthRuntime(authIndex string) (*pluginapi.HostAuthFileEntry, error)
	ListAuthFiles() ([]pluginapi.HostAuthFileEntry, error)
	Log(callbackID, level, message string, fields map[string]any)
}

// InterceptRequest wraps CPA's RequestInterceptRequest with host callback correlation.
type InterceptRequest struct {
	pluginapi.RequestInterceptRequest
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

// CompletionRequest wraps CPA's RequestCompletion with host callback correlation.
type CompletionRequest struct {
	pluginapi.RequestCompletion
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

// InterceptOutcome is returned to CPA's BeforeAuth / AfterAuth hooks.
type InterceptOutcome struct {
	Terminate      bool
	TerminateScope string
	StatusCode     int
	ResponseBody   []byte
	ResponseHeader http.Header
}

type pendingReq struct {
	createdAt      time.Time
	callerID       string
	callerDisplay  string
	whitelisted    bool
	clientIP       string
	subnet         string
	profile        identity.ClientProfile
	signals        behavior.ExtractedSignals
	requestedModel string
	sourceFormat   string
	targetProvider string
	targetAuthID   string
	targetAuthType string
	upstreamModel  string
	lastUserQuery  string // ephemeral in-memory only; attached to telemetry ONLY if upstream returns content-safety refusal
	localRejected  bool
}

type cachedAuthMeta struct {
	expiresAt   time.Time
	provider    string
	accountType string
	authID      string
}

// Engine is the ultra-thin, fail-open data-plane agent running inside each CPA process.
// It contains zero SQL drivers, zero risk-scoring state, and zero heavy UI bundles.
type Engine struct {
	startedAt    time.Time
	nowFunc      func() time.Time
	host         HostGateway
	pluginID     atomic.Value
	cfg          atomic.Pointer[AgentConfig]
	snap         atomic.Pointer[CompiledSnapshot]
	leases       *OAuthLeasePool
	modelLimiter *ModelLimiter
	quotaTracker *OAuthQuotaTracker
	localPreBan  *LocalPreBanPool

	shipperMu sync.Mutex
	shipper   *Shipper

	reqMu    sync.Mutex
	reqCache map[string]*pendingReq

	authMu    sync.RWMutex
	authCache map[string]cachedAuthMeta

	authListMu  sync.RWMutex
	authList    []pluginapi.HostAuthFileEntry
	authListExp time.Time

	quotaAuditMu   sync.Mutex
	quotaAuditLast map[string]time.Time

	totalRequests  atomic.Int64
	totalBlocked   atomic.Int64
	totalFallbacks atomic.Int64
	totalAudited   atomic.Int64
}

func NewEngine(host HostGateway, nowFunc func() time.Time) *Engine {
	if nowFunc == nil {
		nowFunc = time.Now
	}
	now := nowFunc()
	e := &Engine{
		startedAt:      now,
		nowFunc:        nowFunc,
		host:           host,
		leases:         NewOAuthLeasePool(nowFunc),
		modelLimiter:   NewModelLimiter(nowFunc),
		quotaTracker:   NewOAuthQuotaTracker(),
		localPreBan:    NewLocalPreBanPool(),
		reqCache:       make(map[string]*pendingReq),
		authCache:      make(map[string]cachedAuthMeta),
		quotaAuditLast: make(map[string]time.Time),
	}
	e.pluginID.Store(config.PluginDisplayName)
	defCfg := DefaultAgentConfig()
	e.cfg.Store(&defCfg)
	e.snap.Store(DefaultFallbackSnapshot(defCfg.LocalFallbackMode, now))
	return e
}

func (e *Engine) SetPluginID(id string) {
	if id = strings.TrimSpace(id); id != "" {
		e.pluginID.Store(id)
	}
}

func (e *Engine) CurrentPluginID() string {
	if v, ok := e.pluginID.Load().(string); ok && v != "" {
		return v
	}
	return config.PluginDisplayName
}

func (e *Engine) CurrentConfig() AgentConfig {
	if p := e.cfg.Load(); p != nil {
		return *p
	}
	return DefaultAgentConfig()
}

func (e *Engine) CurrentSnapshot() *CompiledSnapshot {
	if p := e.snap.Load(); p != nil {
		return p
	}
	return DefaultFallbackSnapshot(config.GlobalModeAudit, e.nowFunc())
}

// ConfigureFromYAML applies CPA's plugins.configs.client-guard YAML and starts/updates the shipper.
func (e *Engine) ConfigureFromYAML(rawYAML []byte) error {
	cfg, errParse := ParseAgentConfig(rawYAML)
	if errParse != nil {
		return errParse
	}
	e.cfg.Store(&cfg)

	// If no control-plane snapshot has arrived yet, reflect local_fallback_mode immediately.
	if cur := e.snap.Load(); cur == nil || !cur.FromCP {
		e.snap.Store(DefaultFallbackSnapshot(cfg.LocalFallbackMode, e.nowFunc()))
	}

	e.shipperMu.Lock()
	if e.shipper == nil {
		if cfg.ControlPlaneURL != "" {
			sh := NewShipper(cfg, e.applySnapshot, e.buildHeartbeat, e.handleIngestAck, e.nowFunc)
			e.shipper = sh
			sh.Start()
		}
	} else {
		e.shipper.UpdateConfig(cfg)
	}
	e.shipperMu.Unlock()
	return nil
}

// Shutdown flushes queued telemetry events and terminates the background worker cleanly.
func (e *Engine) Shutdown() {
	e.shipperMu.Lock()
	sh := e.shipper
	e.shipper = nil
	e.shipperMu.Unlock()
	if sh != nil {
		sh.Stop()
	}
}

// ShipperRef returns the active shipper (used by unit tests for deterministic FlushNow/PollSnapshotNow).
func (e *Engine) ShipperRef() *Shipper {
	e.shipperMu.Lock()
	defer e.shipperMu.Unlock()
	return e.shipper
}

func (e *Engine) applySnapshot(snap protocol.RuntimeSnapshot) {
	now := e.nowFunc()
	compiled := CompileSnapshot(snap, true, now)
	e.snap.Store(compiled)
	e.localPreBan.OnSnapshotApplied(compiled, now)
}

func (e *Engine) handleIngestAck(revision int64, batchSentAt time.Time) {
	e.localPreBan.OnIngestAck(revision, batchSentAt)
}

func (e *Engine) buildHeartbeat() protocol.NodeHeartbeat {
	cfg := e.CurrentConfig()
	snap := e.CurrentSnapshot()
	now := e.nowFunc()
	var dropped int64
	if sh := e.ShipperRef(); sh != nil {
		dropped = sh.DroppedCount()
	}
	uptimeSec := int64(now.Sub(e.startedAt).Seconds())
	if uptimeSec < 0 {
		uptimeSec = 0
	}
	provAuths, invReported := e.buildProviderAuthSummary(now)
	return protocol.NodeHeartbeat{
		NodeID:                cfg.NodeID,
		AgentVersion:          config.PluginVersion,
		SnapshotRevision:      snap.Raw.Revision,
		GlobalMode:            snap.EffectiveMode(cfg.NodeID),
		InFlightOAuth:         e.leases.InFlightTotal(),
		DroppedEvents:         dropped,
		TotalRequests:         e.totalRequests.Load(),
		TotalBlocked:          e.totalBlocked.Load(),
		TotalFallbacks:        e.totalFallbacks.Load(),
		TotalAudited:          e.totalAudited.Load(),
		UptimeSeconds:         uptimeSec,
		AuthInventoryReported: invReported,
		ProviderAuths:         provAuths,
		Timestamp:             now.UTC(),
	}
}

// EvaluateBeforeAuth runs on the CPA hot path before upstream auth selection:
//  1. O(1) snapshot blacklist check
//  2. Zero-copy client identity + Body spoof conflict detection
//  3. Lightweight signal extraction for async telemetry
func (e *Engine) EvaluateBeforeAuth(req InterceptRequest) InterceptOutcome {
	cfg := e.CurrentConfig()
	if !cfg.Enabled {
		return InterceptOutcome{}
	}
	snap := e.CurrentSnapshot()
	mode := snap.EffectiveMode(cfg.NodeID)
	if mode == config.GlobalModeBypass {
		return InterceptOutcome{}
	}

	e.totalRequests.Add(1)
	now := e.nowFunc()

	apiKey := identity.ExtractClientAPIKey(req.Headers)
	callerID, callerDisplay := resolveCallerID(req.Headers, apiKey, req.CallerScope, snap.CallerIDHeaders)
	whitelisted := snap.IsWhitelisted(callerID)

	requestPath := metadataString(req.Metadata, "request_path")
	profile := identity.Detect(req.SourceFormat, requestPath, req.Headers, req.Body, snap.Raw.DetectionLevel, snap.CompiledCfg)
	sig := behavior.ExtractRequestSignals(req.SourceFormat, req.Headers, req.Body, snap.TrustedIPHeaders)

	st := &pendingReq{
		createdAt:      now,
		callerID:       callerID,
		callerDisplay:  callerDisplay,
		whitelisted:    whitelisted,
		clientIP:       sig.ClientIP,
		subnet:         sig.Subnet,
		profile:        profile,
		signals:        sig,
		requestedModel: req.RequestedModel,
		sourceFormat:   req.SourceFormat,
		lastUserQuery:  ExtractLastUserQuery(req.SourceFormat, req.Body, maxTriggerQueryRunes),
	}

	// 1. O(1) blacklist enforcement: cluster snapshot + 0ms local pre-ban bridge.
	if !whitelisted {
		var reason string
		banned := false
		if dec, ok := snap.LookupBanned(callerID, now); ok {
			banned = true
			reason = dec.Reason
		} else if preReason, okPre := e.localPreBan.Lookup(callerID, now); okPre {
			banned = true
			reason = preReason
		}
		if banned {
			if reason == "" {
				reason = "caller isolated by cluster risk control policy"
			}
			if mode == config.GlobalModeEnforce {
				st.localRejected = true
				e.storePending(req.RequestID, st)
				e.totalBlocked.Add(1)
				e.enqueueEvent(e.buildTelemetryEvent(protocol.EventKindBlock, req.RequestID, req.TraceID, st, config.ActionReject, reason, true))
				e.emitHostLog(req.HostCallbackID, "warn", "client-guard v3 blocked isolated caller", map[string]any{
					"caller_id": callerID, "client_ip": sig.ClientIP, "reason": reason,
				})
				return InterceptOutcome{
					Terminate:      true,
					StatusCode:     snap.Raw.RejectStatus,
					ResponseHeader: jsonHeaders(),
					ResponseBody:   policy.BuildRejectResponseBody(req.SourceFormat, snap.Raw.ErrorDetailMode, reason),
				}
			}
			// Audit mode: observe only.
			e.totalAudited.Add(1)
			e.storePending(req.RequestID, st)
			e.enqueueEvent(e.buildTelemetryEvent(protocol.EventKindRequest, req.RequestID, req.TraceID, st, config.ActionAudit, "audit(isolated): "+reason, false))
			return InterceptOutcome{}
		}
	}

	e.storePending(req.RequestID, st)
	return InterceptOutcome{}
}

// EvaluateAfterAuth runs after CPA selects a concrete upstream credential (auth_id / provider):
//  1. Degraded caller OAuth eviction (fallback away from OAuth credentials)
//  2. Rule B: upstream provider OAuth client consistency check (blocks spoofed/mismatched clients)
//  3. Per-OAuth-account in-flight concurrency slot guard (smooth fallback to next credential)
func (e *Engine) EvaluateAfterAuth(req InterceptRequest) InterceptOutcome {
	cfg := e.CurrentConfig()
	if !cfg.Enabled {
		return InterceptOutcome{}
	}
	snap := e.CurrentSnapshot()
	mode := snap.EffectiveMode(cfg.NodeID)
	if mode == config.GlobalModeBypass {
		return InterceptOutcome{}
	}

	now := e.nowFunc()
	st := e.getPending(req.RequestID)
	if st == nil {
		// Defensive fallback if AfterAuth arrives without cached BeforeAuth state.
		apiKey := identity.ExtractClientAPIKey(req.Headers)
		callerID, callerDisplay := resolveCallerID(req.Headers, apiKey, req.CallerScope, snap.CallerIDHeaders)
		st = &pendingReq{
			createdAt:      now,
			callerID:       callerID,
			callerDisplay:  callerDisplay,
			whitelisted:    snap.IsWhitelisted(callerID),
			profile:        identity.Detect(req.SourceFormat, metadataString(req.Metadata, "request_path"), req.Headers, nil, snap.Raw.DetectionLevel, snap.CompiledCfg),
			signals:        behavior.ExtractRequestSignals(req.SourceFormat, req.Headers, nil, snap.TrustedIPHeaders),
			requestedModel: req.RequestedModel,
			sourceFormat:   req.SourceFormat,
		}
		st.clientIP = st.signals.ClientIP
		st.subnet = st.signals.Subnet
		e.storePending(req.RequestID, st)
	}

	provider, authID, authType := e.resolveTargetAuth(req)
	st.targetProvider = provider
	st.targetAuthID = authID
	st.targetAuthType = authType
	st.upstreamModel = req.Model
	isOAuth := strings.EqualFold(authType, "oauth")

	// 1. Degraded caller OAuth eviction: force smooth fallback away from OAuth credentials.
	if !st.whitelisted && isOAuth {
		if dec, degraded := snap.LookupDegraded(st.callerID, now); degraded {
			reason := dec.Reason
			if reason == "" {
				reason = "degraded risk caller evicted from OAuth pool"
			}
			if mode == config.GlobalModeEnforce {
				e.totalFallbacks.Add(1)
				e.enqueueEvent(e.buildTelemetryEvent(protocol.EventKindRequest, req.RequestID, req.TraceID, st, config.ActionFallback, reason, false))
				return InterceptOutcome{
					Terminate:      true,
					TerminateScope: "credential",
					StatusCode:     snap.Raw.RejectStatus,
					ResponseHeader: jsonHeaders(),
					ResponseBody:   policy.BuildRejectResponseBody(req.SourceFormat, snap.Raw.ErrorDetailMode, reason),
				}
			}
			e.totalAudited.Add(1)
			e.enqueueEvent(e.buildTelemetryEvent(protocol.EventKindRequest, req.RequestID, req.TraceID, st, config.ActionAudit, "audit(degrade): "+reason, false))
		}
	}

	// 2. Rule B: Upstream OAuth provider consistency check (irreplaceable in-process check).
	if !st.whitelisted && provider != "" {
		if rule, ok := snap.UpstreamRules[strings.ToLower(provider)]; ok && rule != nil {
			applies := rule.CredentialScope == config.ScopeAll || (rule.CredentialScope == config.ScopeOAuthOnly && isOAuth)
			if applies && len(rule.AllowedClients) > 0 && rule.Action != config.ActionAllow {
				if _, allowed := rule.AllowedClients[st.profile.ClientType]; !allowed {
					reason := policy.BuildMismatchReason("upstream "+provider, rule.AllowedList, st.profile)
					eff := policy.ResolveEffectiveAction(mode, rule.Action)
					if eff == config.ActionFallback {
						e.totalFallbacks.Add(1)
						e.enqueueEvent(e.buildTelemetryEvent(protocol.EventKindRequest, req.RequestID, req.TraceID, st, config.ActionFallback, reason, false))
						return InterceptOutcome{
							Terminate:      true,
							TerminateScope: "credential",
							StatusCode:     snap.Raw.RejectStatus,
							ResponseHeader: jsonHeaders(),
							ResponseBody:   policy.BuildRejectResponseBody(req.SourceFormat, snap.Raw.ErrorDetailMode, reason),
						}
					}
					if eff == config.ActionReject {
						st.localRejected = true
						e.totalBlocked.Add(1)
						e.enqueueEvent(e.buildTelemetryEvent(protocol.EventKindBlock, req.RequestID, req.TraceID, st, config.ActionReject, reason, true))
						e.emitHostLog(req.HostCallbackID, "warn", "client-guard v3 rejected upstream client mismatch", map[string]any{
							"provider": provider, "auth_id": authID, "caller_id": st.callerID, "detected": st.profile.ClientType, "reason": reason,
						})
						return InterceptOutcome{
							Terminate:      true,
							StatusCode:     snap.Raw.RejectStatus,
							ResponseHeader: jsonHeaders(),
							ResponseBody:   policy.BuildRejectResponseBody(req.SourceFormat, snap.Raw.ErrorDetailMode, reason),
						}
					}
					// Audit mode: record & allow.
					e.totalAudited.Add(1)
					e.enqueueEvent(e.buildTelemetryEvent(protocol.EventKindRequest, req.RequestID, req.TraceID, st, config.ActionAudit, reason, false))
					return InterceptOutcome{}
				}
			}
		}
	}

	// 2.5. Account-level passive official OAuth quota protection (5h / 7d) and CST daily spend cap.
	// Warnings are strictly alert-only on control-plane and never alter traffic.
	// Protection switches to a healthy backup credential on multi-account nodes; on single-account
	// nodes (no healthy backup), BlockSingleOnProtect explicitly controls alert-only vs 429 pause.
	effectiveQG := snap.Raw.OAuthQuotaGuard.EffectiveForNode(cfg.NodeID)
	if isOAuth && authID != "" {
		var qDec QuotaProtectDecision
		if effectiveQG.Enabled {
			qDec = e.quotaTracker.CheckProtection(authID, effectiveQG, now)
		}
		if !qDec.Protected {
			if resumeAt, dailyPaused := snap.LookupDailyBudgetPause(authID, now); dailyPaused {
				retrySec := int(resumeAt.Sub(now).Seconds())
				if retrySec < 60 {
					retrySec = 60
				}
				if retrySec > 86400 {
					retrySec = 86400
				}
				qDec = QuotaProtectDecision{
					Protected:         true,
					Window:            "daily_budget",
					ResetAt:           &resumeAt,
					RetryAfterSeconds: retrySec,
					Reason:            fmt.Sprintf("OAuth account %s reached CST daily equivalent USD cap", authID),
				}
			}
		}
		if qDec.Protected {
			hasBackup := e.hasHealthyBackupAuth(provider, authID, effectiveQG, snap, now)
			if mode == config.GlobalModeEnforce {
				if hasBackup {
					reason := fmt.Sprintf("%s; switching to backup credential", qDec.Reason)
					e.totalFallbacks.Add(1)
					e.enqueueEvent(e.buildTelemetryEvent(protocol.EventKindRequest, req.RequestID, req.TraceID, st, config.ActionFallback, reason, false))
					return InterceptOutcome{
						Terminate:      true,
						TerminateScope: "credential",
						StatusCode:     http.StatusTooManyRequests,
						ResponseHeader: quotaRateLimitHeaders(qDec.RetryAfterSeconds),
						ResponseBody:   policy.BuildRateLimitResponseBody(req.SourceFormat, snap.Raw.ErrorDetailMode, reason),
					}
				}
				if effectiveQG.BlockSingleOnProtect {
					reason := fmt.Sprintf("%s; paused on single-account node until reset", qDec.Reason)
					st.localRejected = true
					e.totalBlocked.Add(1)
					e.enqueueEvent(e.buildTelemetryEvent(protocol.EventKindBlock, req.RequestID, req.TraceID, st, config.ActionRateLimit, reason, true))
					return InterceptOutcome{
						Terminate:      true,
						StatusCode:     http.StatusTooManyRequests,
						ResponseHeader: quotaRateLimitHeaders(qDec.RetryAfterSeconds),
						ResponseBody:   policy.BuildRateLimitResponseBody(req.SourceFormat, snap.Raw.ErrorDetailMode, reason),
					}
				}
			} else if hasBackup || effectiveQG.BlockSingleOnProtect {
				if e.shouldEmitQuotaAudit(authID, now) {
					e.totalAudited.Add(1)
					e.enqueueEvent(e.buildTelemetryEvent(protocol.EventKindRequest, req.RequestID, req.TraceID, st, config.ActionAudit, "audit(quota_protect): "+qDec.Reason, false))
				}
			}
		}
	}

	// 3. Generic per-model concurrency & RPM/RPH gates (per_caller / per_oauth_auth / per_node).
	ttl := time.Duration(snap.Raw.OAuthLeaseTTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	outerMaxConc := snap.Raw.OAuthQuotaGuard.EffectiveMaxConcurrencyForNode(cfg.NodeID, snap.Raw.OAuthAuthMaxConcurrency)
	hasNodeOuterOverride := snap.Raw.OAuthQuotaGuard.HasNodeMaxConcurrencyOverride(cfg.NodeID)
	modelName := strings.TrimSpace(req.Model)
	if modelName == "" {
		modelName = strings.TrimSpace(st.requestedModel)
	}
	if len(snap.Raw.ModelRateLimits) > 0 && modelName != "" {
		rateLimitCallerID := snap.ResolveCallerAlias(st.callerID)
		mDec := e.modelLimiter.EvaluateAndAcquire(
			req.RequestID, modelName, rateLimitCallerID, authID, cfg.NodeID,
			isOAuth, st.whitelisted, snap.Raw.ModelRateLimits, ttl,
			mode == config.GlobalModeEnforce,
		)
		// Anti-footgun:
		//  - An explicit 0/0/0 node-specific per_oauth_auth exemption bypasses the global outer cap
		//    unless the node explicitly configured its own outer max_concurrency override.
		//  - A node-specific per_oauth_auth model rule with looser concurrency than outerMaxConc
		//    raises outerMaxConc for this request so the tighter outer cap never silently blocks it.
		if mDec.NodeOAuthExempt && !hasNodeOuterOverride {
			outerMaxConc = 0
		} else if outerMaxConc > 0 && mDec.NodeOAuthConcurrencyCap > outerMaxConc {
			outerMaxConc = mDec.NodeOAuthConcurrencyCap
		}
		if mDec.Exceeded {
			if mode == config.GlobalModeEnforce {
				hdrs := rateLimitHeaders()
				if mDec.RetryAfterSeconds > 0 {
					hdrs.Set("Retry-After", fmt.Sprintf("%d", mDec.RetryAfterSeconds))
				}
				if mDec.Fallback && e.hasOtherEnabledAuth(provider, authID, now) {
					e.totalFallbacks.Add(1)
					e.enqueueEvent(e.buildTelemetryEvent(protocol.EventKindRequest, req.RequestID, req.TraceID, st, config.ActionFallback, mDec.Reason, false))
					return InterceptOutcome{
						Terminate:      true,
						TerminateScope: "credential",
						StatusCode:     http.StatusTooManyRequests,
						ResponseHeader: hdrs,
						ResponseBody:   policy.BuildRateLimitResponseBody(req.SourceFormat, snap.Raw.ErrorDetailMode, mDec.Reason),
					}
				}
				st.localRejected = true
				e.totalBlocked.Add(1)
				e.enqueueEvent(e.buildTelemetryEvent(protocol.EventKindBlock, req.RequestID, req.TraceID, st, config.ActionRateLimit, mDec.Reason, true))
				return InterceptOutcome{
					Terminate:      true,
					StatusCode:     http.StatusTooManyRequests,
					ResponseHeader: hdrs,
					ResponseBody:   policy.BuildRateLimitResponseBody(req.SourceFormat, snap.Raw.ErrorDetailMode, mDec.Reason),
				}
			}
			e.totalAudited.Add(1)
			e.enqueueEvent(e.buildTelemetryEvent(protocol.EventKindRequest, req.RequestID, req.TraceID, st, config.ActionAudit, "audit(model_limit): "+mDec.Reason, false))
			// Continue to acquire outer OAuth lease so total in-flight tracking stays accurate, then return.
			if isOAuth && outerMaxConc > 0 && authID != "" {
				_, _ = e.leases.TryAcquire(req.RequestID, authID, outerMaxConc, ttl)
			}
			return InterceptOutcome{}
		}
	}

	// 4. Outer per-OAuth-account in-flight concurrency slot guard.
	if isOAuth && outerMaxConc > 0 && authID != "" {
		okLease, cur := e.leases.TryAcquire(req.RequestID, authID, outerMaxConc, ttl)
		if !okLease {
			reason := fmt.Sprintf("OAuth account %s in-flight concurrency saturated (%d/%d)", authID, cur, outerMaxConc)
			if mode == config.GlobalModeEnforce {
				e.modelLimiter.Rollback(req.RequestID)
				if snap.Raw.OAuthConcurrencyFallback && e.hasOtherEnabledAuth(provider, authID, now) {
					e.totalFallbacks.Add(1)
					e.enqueueEvent(e.buildTelemetryEvent(protocol.EventKindRequest, req.RequestID, req.TraceID, st, config.ActionFallback, reason, false))
					return InterceptOutcome{
						Terminate:      true,
						TerminateScope: "credential",
						StatusCode:     http.StatusTooManyRequests,
						ResponseHeader: rateLimitHeaders(),
						ResponseBody:   policy.BuildRateLimitResponseBody(req.SourceFormat, snap.Raw.ErrorDetailMode, reason),
					}
				}
				st.localRejected = true
				e.totalBlocked.Add(1)
				e.enqueueEvent(e.buildTelemetryEvent(protocol.EventKindBlock, req.RequestID, req.TraceID, st, config.ActionRateLimit, reason, true))
				return InterceptOutcome{
					Terminate:      true,
					StatusCode:     http.StatusTooManyRequests,
					ResponseHeader: rateLimitHeaders(),
					ResponseBody:   policy.BuildRateLimitResponseBody(req.SourceFormat, snap.Raw.ErrorDetailMode, reason),
				}
			}
			e.totalAudited.Add(1)
			e.enqueueEvent(e.buildTelemetryEvent(protocol.EventKindRequest, req.RequestID, req.TraceID, st, config.ActionAudit, "audit(oauth_cap): "+reason, false))
			return InterceptOutcome{}
		}
	}

	// Normal allowed request: ship minimal signals asynchronously.
	e.enqueueEvent(e.buildTelemetryEvent(protocol.EventKindRequest, req.RequestID, req.TraceID, st, config.ActionAllow, "", false))
	return InterceptOutcome{}
}

// HandleRequestComplete always releases any OAuth concurrency lease and ships upstream errors (>=400)
// to the control plane for cross-node OAuth poison attribution.
func (e *Engine) HandleRequestComplete(req CompletionRequest) {
	e.leases.Release(req.RequestID)
	e.modelLimiter.Release(req.RequestID)

	st := e.popPending(req.RequestID)
	if !e.CurrentConfig().Enabled {
		return
	}
	if req.StatusCode < 400 && strings.TrimSpace(req.Error) == "" {
		return
	}
	if st != nil && st.localRejected {
		return
	}

	cfg := e.CurrentConfig()
	now := e.nowFunc()
	snap := e.CurrentSnapshot()
	mode := snap.EffectiveMode(cfg.NodeID)

	ev := protocol.TelemetryEvent{
		Kind:           protocol.EventKindCompletion,
		NodeID:         cfg.NodeID,
		Timestamp:      now.UTC(),
		RequestID:      req.RequestID,
		TraceID:        req.TraceID,
		StatusCode:     req.StatusCode,
		Outcome:        string(req.Outcome),
		ErrorSummary:   req.Error,
		UpstreamModel:  req.Model,
		RequestedModel: req.RequestedModel,
	}
	urgent := req.StatusCode == http.StatusUnauthorized || req.StatusCode == http.StatusForbidden || isDeadAuthStatusMessage(req.Error)
	if urgent {
		// Invalidate cached host auth inventory so the next heartbeat reflects freshly disabled credentials immediately.
		e.authListMu.Lock()
		e.authListExp = time.Time{}
		e.authListMu.Unlock()
	}
	if st != nil {
		ev.CallerID = st.callerID
		ev.CallerDisplay = st.callerDisplay
		ev.ClientIP = st.clientIP
		ev.Subnet = st.subnet
		ev.DetectedClient = st.profile.ClientType
		ev.TargetProvider = st.targetProvider
		ev.TargetAuthID = st.targetAuthID
		ev.TargetAuthType = st.targetAuthType
		if ev.UpstreamModel == "" {
			ev.UpstreamModel = st.upstreamModel
		}
		if ev.RequestedModel == "" {
			ev.RequestedModel = st.requestedModel
		}

		// Privacy-preserving evidence capture: attach the ephemeral last user prompt
		// ONLY when upstream returns a content-safety / Usage Policy refusal.
		// Normal requests and all other errors never ship or persist user prompts.
		if isContentFilterRefusal(req.Error, snap) {
			urgent = true
			if st.lastUserQuery != "" {
				ev.TriggerQuery = st.lastUserQuery
			}
		}

		// 0ms local pre-ban bridge on deterministic high-risk content-safety refusals so
		// immediate client retries (0.5-1.2s later) never hit upstream a second time.
		if !st.whitelisted && mode != config.GlobalModeBypass {
			matched, preBanned, kw := e.localPreBan.MatchAndRecord(st.callerID, req.Error, snap, mode == config.GlobalModeEnforce, now)
			if matched {
				urgent = true
			}
			if preBanned {
				e.emitHostLog(req.HostCallbackID, "warn", "client-guard pre-banned caller locally on high-risk content refusal", map[string]any{
					"caller_id": st.callerID, "keyword": kw, "provider": st.targetProvider, "auth_id": st.targetAuthID,
				})
			}
		}
	}
	if urgent {
		e.enqueueEventUrgent(ev)
	} else {
		e.enqueueEvent(ev)
	}
}

// HandleUsageRecord ships passive token accounting and official 5h/7d OAuth quota headers
// extracted from upstream response headers (zero extra upstream requests).
func (e *Engine) HandleUsageRecord(rec pluginapi.UsageRecord) {
	if !e.CurrentConfig().Enabled {
		return
	}
	now := e.nowFunc()
	obs := protocol.ParseQuotaHeaders(rec.ResponseHeaders, now)

	cacheRead := rec.Detail.CacheReadTokens
	cacheInclusive := false
	if cacheRead == 0 && rec.Detail.CachedTokens > 0 {
		cacheRead = rec.Detail.CachedTokens
		cacheInclusive = true
	}
	var cacheCreate5m, cacheCreate1h int64
	if rec.Detail.CacheCreation5mTokens != nil && *rec.Detail.CacheCreation5mTokens > 0 {
		cacheCreate5m = *rec.Detail.CacheCreation5mTokens
	}
	if rec.Detail.CacheCreation1hTokens != nil && *rec.Detail.CacheCreation1hTokens > 0 {
		cacheCreate1h = *rec.Detail.CacheCreation1hTokens
	}
	hasTokens := rec.Detail.InputTokens > 0 || rec.Detail.OutputTokens > 0 || cacheRead > 0 ||
		rec.Detail.CacheCreationTokens > 0 || cacheCreate5m > 0 || cacheCreate1h > 0
	if !hasTokens && obs == nil {
		return
	}

	provider := config.CanonicalProviderKey(rec.Provider)
	authID := strings.TrimSpace(rec.AuthID)
	authType := normalizeAuthType(rec.AuthType, "")
	usageModel := strings.TrimSpace(rec.Model)
	if usageModel == "" {
		usageModel = strings.TrimSpace(rec.ResponseModel)
	}
	if st := e.getPending(rec.RequestID); st != nil {
		if provider == "" {
			provider = st.targetProvider
		}
		if authID == "" {
			authID = st.targetAuthID
		}
		if strings.TrimSpace(rec.AuthType) == "" && st.targetAuthType != "" {
			authType = st.targetAuthType
		}
		if usageModel == "" {
			usageModel = strings.TrimSpace(st.upstreamModel)
		}
		if usageModel == "" {
			usageModel = strings.TrimSpace(st.requestedModel)
		}
	}
	if authID != "" && strings.TrimSpace(rec.AuthType) == "" {
		inferredProvider, inferredType := identity.InferAuthFromID(authID)
		if provider == "" && inferredProvider != "" {
			provider = config.CanonicalProviderKey(inferredProvider)
		}
		if inferredType != "" {
			authType = inferredType
		}
	}

	if obs != nil && authID != "" {
		e.quotaTracker.Record(authID, *obs, now)
	}

	cfg := e.CurrentConfig()
	e.enqueueEvent(protocol.TelemetryEvent{
		Kind:            protocol.EventKindUsage,
		NodeID:          cfg.NodeID,
		Timestamp:       now.UTC(),
		RequestID:       rec.RequestID,
		TraceID:         rec.TraceID,
		TargetProvider:  provider,
		TargetAuthID:    authID,
		TargetAuthType:  authType,
		UpstreamModel:   usageModel,
		InputTokens:     rec.Detail.InputTokens,
		OutputTokens:    rec.Detail.OutputTokens,
		CacheRead:       cacheRead,
		CacheCreation:   rec.Detail.CacheCreationTokens,
		CacheCreation5m: cacheCreate5m,
		CacheCreation1h: cacheCreate1h,
		CacheInclusive:  cacheInclusive,
		AuthCreatedAtMs: e.lookupAuthCreatedAtMs(authID, now),
		Quota:           obs,
	})
}

// StatusPayload returns lightweight local diagnostics for GET /v0/management/plugins/client-guard/status.
func (e *Engine) StatusPayload() map[string]any {
	cfg := e.CurrentConfig()
	snap := e.CurrentSnapshot()
	var (
		dropped, shipped int64
		lastSync         time.Time
		lastSyncErr      string
		lastIngest       time.Time
		lastIngestErr    string
	)
	if sh := e.ShipperRef(); sh != nil {
		dropped = sh.DroppedCount()
		shipped = sh.ShippedCount()
		lastSync, lastSyncErr, lastIngest, lastIngestErr = sh.SyncStatus()
	}
	return map[string]any{
		"mode":                     "v3-thin-agent",
		"version":                  config.PluginVersion,
		"node_id":                  cfg.NodeID,
		"enabled":                  cfg.Enabled,
		"fail_open":                cfg.IsFailOpen(),
		"global_mode":              snap.Raw.GlobalMode,
		"effective_mode":           snap.EffectiveMode(cfg.NodeID),
		"snapshot_revision":        snap.Raw.Revision,
		"snapshot_from_cp":         snap.FromCP,
		"control_plane_url":        cfg.ControlPlaneURL,
		"console_public_url":       cfg.ConsolePublicURL,
		"in_flight_oauth":          e.leases.InFlightTotal(),
		"banned_entries":           len(snap.Banned),
		"local_pre_banned_entries": e.localPreBan.ActiveCount(e.nowFunc()),
		"degraded_entries":         len(snap.Degraded),
		"total_requests":           e.totalRequests.Load(),
		"total_blocked":            e.totalBlocked.Load(),
		"total_fallbacks":          e.totalFallbacks.Load(),
		"shipped_events":           shipped,
		"dropped_events":           dropped,
		"last_sync_at":             lastSync,
		"last_sync_error":          lastSyncErr,
		"last_ingest_at":           lastIngest,
		"last_ingest_error":        lastIngestErr,
		"uptime_seconds":           int64(e.nowFunc().Sub(e.startedAt).Seconds()),
	}
}

// RenderMetrics exports minimal Prometheus text metrics for this CPA agent node.
func (e *Engine) RenderMetrics() string {
	cfg := e.CurrentConfig()
	snap := e.CurrentSnapshot()
	var dropped, shipped int64
	if sh := e.ShipperRef(); sh != nil {
		dropped = sh.DroppedCount()
		shipped = sh.ShippedCount()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# TYPE client_guard_agent_requests_total counter\n")
	fmt.Fprintf(&b, "client_guard_agent_requests_total{node_id=%q} %d\n", cfg.NodeID, e.totalRequests.Load())
	fmt.Fprintf(&b, "# TYPE client_guard_agent_blocked_total counter\n")
	fmt.Fprintf(&b, "client_guard_agent_blocked_total{node_id=%q} %d\n", cfg.NodeID, e.totalBlocked.Load())
	fmt.Fprintf(&b, "# TYPE client_guard_agent_fallbacks_total counter\n")
	fmt.Fprintf(&b, "client_guard_agent_fallbacks_total{node_id=%q} %d\n", cfg.NodeID, e.totalFallbacks.Load())
	fmt.Fprintf(&b, "# TYPE client_guard_agent_oauth_in_flight gauge\n")
	fmt.Fprintf(&b, "client_guard_agent_oauth_in_flight{node_id=%q} %d\n", cfg.NodeID, e.leases.InFlightTotal())
	fmt.Fprintf(&b, "# TYPE client_guard_agent_snapshot_revision gauge\n")
	fmt.Fprintf(&b, "client_guard_agent_snapshot_revision{node_id=%q} %d\n", cfg.NodeID, snap.Raw.Revision)
	fmt.Fprintf(&b, "# TYPE client_guard_agent_shipped_events_total counter\n")
	fmt.Fprintf(&b, "client_guard_agent_shipped_events_total{node_id=%q} %d\n", cfg.NodeID, shipped)
	fmt.Fprintf(&b, "# TYPE client_guard_agent_dropped_events_total counter\n")
	fmt.Fprintf(&b, "client_guard_agent_dropped_events_total{node_id=%q} %d\n", cfg.NodeID, dropped)
	return b.String()
}

func (e *Engine) enqueueEvent(ev protocol.TelemetryEvent) {
	if sh := e.ShipperRef(); sh != nil {
		sh.Enqueue(ev)
	}
}

func (e *Engine) enqueueEventUrgent(ev protocol.TelemetryEvent) {
	if sh := e.ShipperRef(); sh != nil {
		sh.EnqueueUrgent(ev)
	}
}

func (e *Engine) buildTelemetryEvent(kind, reqID, traceID string, st *pendingReq, effAction, reason string, localRej bool) protocol.TelemetryEvent {
	cfg := e.CurrentConfig()
	return protocol.TelemetryEvent{
		Kind:            kind,
		NodeID:          cfg.NodeID,
		Timestamp:       e.nowFunc().UTC(),
		RequestID:       reqID,
		TraceID:         traceID,
		CallerID:        st.callerID,
		CallerDisplay:   st.callerDisplay,
		ClientIP:        st.clientIP,
		Subnet:          st.subnet,
		SourceFormat:    st.profile.EntryProtocol,
		RequestedModel:  st.requestedModel,
		DetectedClient:  st.profile.ClientType,
		ClaimedClient:   st.profile.ClaimedClient,
		Confidence:      st.profile.Confidence,
		MatchedSignals:  append([]string(nil), st.profile.MatchedSignals...),
		Spoofed:         len(st.profile.ConflictSignals) > 0,
		ConflictSignals: append([]string(nil), st.profile.ConflictSignals...),
		DeviceIDHash:    st.signals.DeviceIDHash,
		SessionID:       st.signals.SessionID,
		MessageCount:    st.signals.MessageCount,
		SingleTurn:      st.signals.SingleTurn,
		HasTools:        st.signals.HasTools,
		HasToolResult:   st.signals.HasToolResult,
		UAVariant:       st.signals.UAVariant,
		ProxyHeaders:    append([]string(nil), st.signals.ProxyHeaders...),
		TargetProvider:  st.targetProvider,
		TargetAuthID:    st.targetAuthID,
		TargetAuthType:  st.targetAuthType,
		UpstreamModel:   st.upstreamModel,
		EffectiveAction: effAction,
		Reason:          reason,
		LocalRejected:   localRej,
	}
}

func (e *Engine) resolveTargetAuth(req InterceptRequest) (provider, authID, authType string) {
	authID = strings.TrimSpace(metadataString(req.Metadata, "selected_auth_id"))
	authIdx := strings.TrimSpace(metadataString(req.Metadata, "selected_auth_index"))
	provider = config.CanonicalProviderKey(req.ToFormat)
	if simProvider := strings.TrimSpace(metadataString(req.Metadata, "sim_provider")); simProvider != "" {
		provider = config.CanonicalProviderKey(simProvider)
	}
	authType = strings.ToLower(strings.TrimSpace(metadataString(req.Metadata, "auth_type")))

	if authIdx != "" && e.host != nil {
		now := e.nowFunc()
		e.authMu.RLock()
		cached, ok := e.authCache[authIdx]
		e.authMu.RUnlock()
		if ok && cached.expiresAt.After(now) {
			if cached.provider != "" {
				provider = config.CanonicalProviderKey(cached.provider)
			}
			if authID == "" && cached.authID != "" {
				authID = cached.authID
			}
			if authType == "" && cached.accountType != "" {
				authType = cached.accountType
			}
		} else if meta, errHost := e.host.GetAuthRuntime(authIdx); errHost == nil && meta != nil {
			p := config.CanonicalProviderKey(meta.Provider)
			aid := strings.TrimSpace(meta.ID)
			at := normalizeAuthType(meta.AccountType, meta.Type)
			e.authMu.Lock()
			if len(e.authCache) >= maxAuthMetaCache {
				e.authCache = make(map[string]cachedAuthMeta, 256)
			}
			e.authCache[authIdx] = cachedAuthMeta{
				expiresAt:   now.Add(authMetaCacheTTL),
				provider:    p,
				accountType: at,
				authID:      aid,
			}
			e.authMu.Unlock()
			if p != "" {
				provider = p
			}
			if authID == "" {
				authID = aid
			}
			if authType == "" {
				authType = at
			}
		}
	}
	if authType == "" {
		inferredProvider, inferredType := identity.InferAuthFromID(authID)
		if provider == "" && inferredProvider != "" {
			provider = config.CanonicalProviderKey(inferredProvider)
		}
		authType = inferredType
	}
	if authType == "" {
		authType = "oauth"
	}
	return provider, authID, authType
}

func normalizeAuthType(accountType, typ string) string {
	for _, raw := range []string{accountType, typ} {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" {
			continue
		}
		if strings.Contains(s, "api") || strings.Contains(s, "key") {
			return "api_key"
		}
		if strings.Contains(s, "oauth") || strings.Contains(s, "cookie") || strings.Contains(s, "sub") {
			return "oauth"
		}
	}
	return "oauth"
}

func (e *Engine) storePending(reqID string, st *pendingReq) {
	if reqID == "" || st == nil {
		return
	}
	e.reqMu.Lock()
	if len(e.reqCache) >= maxRequestCacheItems {
		cutoff := e.nowFunc().Add(-requestCacheTTL)
		for k, v := range e.reqCache {
			if v.createdAt.Before(cutoff) {
				delete(e.reqCache, k)
			}
		}
		if len(e.reqCache) >= maxRequestCacheItems {
			e.reqCache = make(map[string]*pendingReq, 1024)
		}
	}
	e.reqCache[reqID] = st
	e.reqMu.Unlock()
}

func (e *Engine) getPending(reqID string) *pendingReq {
	if reqID == "" {
		return nil
	}
	e.reqMu.Lock()
	defer e.reqMu.Unlock()
	return e.reqCache[reqID]
}

func (e *Engine) popPending(reqID string) *pendingReq {
	if reqID == "" {
		return nil
	}
	e.reqMu.Lock()
	st := e.reqCache[reqID]
	delete(e.reqCache, reqID)
	e.reqMu.Unlock()
	return st
}

func (e *Engine) emitHostLog(callbackID, level, msg string, fields map[string]any) {
	if e.host != nil {
		e.host.Log(callbackID, level, msg, fields)
	}
}

func resolveCallerID(headers http.Header, apiKey, callerScope string, callerHeaders []string) (callerID, display string) {
	for _, hdr := range callerHeaders {
		if val := strings.TrimSpace(identity.HeaderGetCI(headers, hdr)); val != "" {
			id := "hdr:" + val
			if len(val) > 48 {
				sum := sha256.Sum256([]byte(val))
				id = "hdr:" + hex.EncodeToString(sum[:8])
			}
			disp := val
			if len(disp) > 24 {
				disp = disp[:12] + "..." + disp[len(disp)-6:]
			}
			return id, disp
		}
	}
	if strings.TrimSpace(apiKey) != "" {
		fp := config.KeyFingerprint(apiKey, callerScope)
		return "key:" + fp, config.MaskAPIKey(apiKey)
	}
	if strings.TrimSpace(callerScope) != "" {
		fp := config.KeyFingerprint("", callerScope)
		return "scope:" + fp, "scope:" + fp
	}
	return "anonymous", "(anonymous)"
}

func metadataString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key]; ok {
		if s, okStr := v.(string); okStr {
			return s
		}
	}
	return ""
}

func jsonHeaders() http.Header {
	h := make(http.Header, 1)
	h.Set("Content-Type", "application/json; charset=utf-8")
	return h
}

func (e *Engine) readCachedAuthFiles(now time.Time) ([]pluginapi.HostAuthFileEntry, bool) {
	if e.host == nil {
		return nil, false
	}
	e.authListMu.RLock()
	files := e.authList
	fresh := now.Before(e.authListExp)
	e.authListMu.RUnlock()

	if !fresh {
		listed, errList := e.host.ListAuthFiles()
		if errList != nil {
			return nil, false
		}
		e.authListMu.Lock()
		e.authList = listed
		e.authListExp = now.Add(authMetaCacheTTL)
		e.authListMu.Unlock()
		files = listed
	}
	return files, true
}

func (e *Engine) listCachedAuthFiles(now time.Time) []pluginapi.HostAuthFileEntry {
	files, _ := e.readCachedAuthFiles(now)
	return files
}

func (e *Engine) hasOtherEnabledAuth(provider, excludeAuthID string, now time.Time) bool {
	if e.host == nil || provider == "" {
		return false
	}
	for _, f := range e.listCachedAuthFiles(now) {
		if f.Disabled || f.Unavailable {
			continue
		}
		p := config.CanonicalProviderKey(f.Provider)
		if p == "" {
			p = config.CanonicalProviderKey(f.Type)
		}
		if p != provider {
			continue
		}
		cid := strings.TrimSpace(f.ID)
		if cid == "" {
			cid = strings.TrimSpace(f.Name)
		}
		if cid != "" && cid != excludeAuthID {
			return true
		}
	}
	return false
}

func (e *Engine) hasHealthyBackupAuth(provider, excludeAuthID string, cfg protocol.OAuthQuotaGuardConfig, snap *CompiledSnapshot, now time.Time) bool {
	if e.host == nil || provider == "" {
		return false
	}
	for _, f := range e.listCachedAuthFiles(now) {
		if f.Disabled || f.Unavailable {
			continue
		}
		p := config.CanonicalProviderKey(f.Provider)
		if p == "" {
			p = config.CanonicalProviderKey(f.Type)
		}
		if p != provider {
			continue
		}
		cid := strings.TrimSpace(f.ID)
		if cid == "" {
			cid = strings.TrimSpace(f.Name)
		}
		if cid == "" || cid == excludeAuthID {
			continue
		}
		if snap != nil {
			if _, dailyPaused := snap.LookupDailyBudgetPause(cid, now); dailyPaused {
				continue
			}
		}
		if !e.quotaTracker.IsProtected(cid, cfg, now) {
			return true
		}
	}
	return false
}

func (e *Engine) buildProviderAuthSummary(now time.Time) (map[string]protocol.ProviderAuthSummary, bool) {
	files, ok := e.readCachedAuthFiles(now)
	if !ok {
		return nil, false
	}
	out := make(map[string]protocol.ProviderAuthSummary, 4)
	for _, f := range files {
		p := config.CanonicalProviderKey(f.Provider)
		if p == "" {
			p = config.CanonicalProviderKey(f.Type)
		}
		if p == "" {
			continue
		}
		sum := out[p]
		sum.Total++
		if f.Disabled || strings.EqualFold(strings.TrimSpace(f.Status), "disabled") {
			sum.Disabled++
		} else if f.Unavailable {
			sum.Unavailable++
		} else {
			sum.Enabled++
		}
		if sum.DeadReason == "" && isDeadAuthStatusMessage(f.StatusMessage) {
			sum.DeadReason = strings.TrimSpace(f.StatusMessage)
		}
		created := f.CreatedAt
		if created.IsZero() {
			created = f.ModTime
		}
		if !created.IsZero() {
			ms := created.UnixMilli()
			if sum.OldestAuthMs == 0 || ms < sum.OldestAuthMs {
				sum.OldestAuthMs = ms
			}
		}
		out[p] = sum
	}
	return out, true
}

func (e *Engine) lookupAuthCreatedAtMs(authID string, now time.Time) int64 {
	if e.host == nil || authID == "" {
		return 0
	}
	for _, f := range e.listCachedAuthFiles(now) {
		cid := strings.TrimSpace(f.ID)
		if cid == "" {
			cid = strings.TrimSpace(f.Name)
		}
		if cid == authID {
			if !f.CreatedAt.IsZero() {
				return f.CreatedAt.UnixMilli()
			}
			if !f.ModTime.IsZero() {
				return f.ModTime.UnixMilli()
			}
			return 0
		}
	}
	return 0
}

func isDeadAuthStatusMessage(msg string) bool {
	s := strings.ToLower(strings.TrimSpace(msg))
	if s == "" {
		return false
	}
	for _, kw := range []string{
		"account_on_hold",
		"on_hold",
		"revoked",
		"invalid_grant",
		"account_disabled",
		"organization_disabled",
		"unauthorized_client",
		"banned",
	} {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
}

func (e *Engine) shouldEmitQuotaAudit(authID string, now time.Time) bool {
	e.quotaAuditMu.Lock()
	defer e.quotaAuditMu.Unlock()
	if prev, ok := e.quotaAuditLast[authID]; ok && now.Sub(prev) < time.Minute {
		return false
	}
	if len(e.quotaAuditLast) > 1024 {
		e.quotaAuditLast = make(map[string]time.Time, 64)
	}
	e.quotaAuditLast[authID] = now
	return true
}

func quotaRateLimitHeaders(retryAfterSec int) http.Header {
	h := make(http.Header, 2)
	h.Set("Content-Type", "application/json; charset=utf-8")
	if retryAfterSec <= 0 {
		retryAfterSec = 60
	}
	h.Set("Retry-After", fmt.Sprintf("%d", retryAfterSec))
	return h
}

func rateLimitHeaders() http.Header {
	h := make(http.Header, 2)
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Retry-After", "3")
	return h
}
