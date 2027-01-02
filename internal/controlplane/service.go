package controlplane

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/alert"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/upstream"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/infra/alert/webhook"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/protocol"
)

// Service is the central application orchestrator of guard-control-plane.
type Service struct {
	cfg      ServerConfig
	store    *Store
	enricher *AppUserEnricher
	analyzer *Analyzer
	alerts   *webhook.Dispatcher
	newapi   *NewAPIClient

	mu                 sync.RWMutex
	policy             protocol.PolicyConfig
	policyRev          int64
	policyUpdatedBy    string
	policyUpdatedAt    time.Time
	decisions          map[string]protocol.DecisionEntry
	nodes              map[string]protocol.NodeStatus
	nodeOfflineAlerted map[string]bool
	channelPauses      map[int64]ChannelPauseEntry
	channelLastResumed map[int64]time.Time
	unboundChannels    []UnboundNewAPIChannel
	zeroAuthStreak     map[string]int
	deadPauseInFlight  map[int64]bool
	nowFunc            func() time.Time
	snapshotRev        int64
	cachedSnap         protocol.RuntimeSnapshot
	snapNotifyCh       chan struct{}

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

func NewService(cfg ServerConfig) (*Service, error) {
	st, errStore := OpenStore(cfg.PGDSN, cfg.SQLitePath)
	if errStore != nil {
		return nil, errStore
	}

	s := &Service{
		cfg:                cfg,
		store:              st,
		enricher:           NewAppUserEnricher(cfg.AppPGDSN),
		analyzer:           NewAnalyzer(time.Now),
		alerts:             webhook.NewDispatcher(time.Now),
		newapi:             NewNewAPIClient(cfg.NewAPIBaseURL, cfg.NewAPIAdminToken, cfg.NewAPIAdminUser),
		decisions:          make(map[string]protocol.DecisionEntry),
		nodes:              make(map[string]protocol.NodeStatus),
		nodeOfflineAlerted: make(map[string]bool),
		channelPauses:      make(map[int64]ChannelPauseEntry),
		channelLastResumed: make(map[int64]time.Time),
		zeroAuthStreak:     make(map[string]int),
		deadPauseInFlight:  make(map[int64]bool),
		nowFunc:            time.Now,
		snapNotifyCh:       make(chan struct{}),
		stopCh:             make(chan struct{}),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Load latest policy from DB or seed v3 default policy.
	rev, pol, upBy, upAt, found, errPol := st.LoadLatestPolicy(ctx)
	if errPol != nil {
		_ = st.Close()
		return nil, fmt.Errorf("load policy: %w", errPol)
	}
	if !found {
		pol = protocol.DefaultPolicyConfig()
		newRev, errSave := st.SavePolicy(ctx, pol, "system:init")
		if errSave != nil {
			_ = st.Close()
			return nil, fmt.Errorf("seed default policy: %w", errSave)
		}
		rev = newRev
		upBy = "system:init"
		upAt = time.Now()
	}
	s.policy = pol
	s.policyRev = rev
	s.policyUpdatedBy = upBy
	s.policyUpdatedAt = upAt
	s.analyzer.RefreshPolicy(pol)

	// Load active decisions.
	if decs, errDec := st.ListDecisions(ctx, false); errDec == nil {
		now := time.Now()
		for _, d := range decs {
			if d.Active && (d.ExpiresAt == nil || d.ExpiresAt.After(now)) {
				s.decisions[d.CallerID] = d
			}
		}
	}

	// Load active persisted New API channel pauses so control-plane restarts never lose scheduled auto-resumes.
	if pauses, errPause := st.ListChannelPauses(ctx, true); errPause == nil {
		for _, p := range pauses {
			if p.Active && p.ChannelID > 0 {
				s.channelPauses[p.ChannelID] = p
			}
		}
	}

	// Best-effort initial app DB enrichment (non-fatal if unavailable) before hydrating auth health.
	_ = s.enricher.Refresh(ctx)

	// Hydrate 24h OAuth health indicators from persisted incidents so restarts preserve error visibility.
	if incs, errInc := st.ListIncidents(ctx, "", 200); errInc == nil && len(incs) > 0 {
		s.enrichIncidents(incs)
		s.analyzer.HydrateAuthHealthFromIncidents(incs)
	}

	// Hydrate persisted caller telemetry profiles (last 48h) so restarts preserve active hours & totals.
	if states, errStates := st.ListCallerProfileStates(ctx, time.Now().Add(-48*time.Hour).UnixMilli(), 2000); errStates == nil && len(states) > 0 {
		s.analyzer.HydrateProfiles(states)
	}

	// Hydrate persisted 16-day OAuth daily spend rollups so restarts preserve today's cap and ramp-up age/dormancy.
	sinceDay := protocol.DayKeyCST(time.Now().AddDate(0, 0, -dailyUsageHistoryKeepDays))
	if dailyRows, errDaily := st.ListAuthDailyUsageSince(ctx, sinceDay); errDaily == nil && len(dailyRows) > 0 {
		s.analyzer.HydrateDailyUsage(dailyRows)
	}

	s.rebuildSnapshotLocked()
	s.startBackgroundLoops()
	return s, nil
}

// BeginShutdown unblocks all parked snapshot long-poll requests immediately before HTTP server shutdown.
func (s *Service) BeginShutdown() {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
}

func (s *Service) Close() {
	s.BeginShutdown()
	s.wg.Wait()
	flushCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	s.flushDirtyProfiles(flushCtx)
	s.flushDirtyDailyUsage(flushCtx)
	cancel()
	s.alerts.Shutdown()
	_ = s.enricher.Close()
	_ = s.store.Close()
}

func (s *Service) flushDirtyProfiles(ctx context.Context) {
	dirty := s.analyzer.ExportDirtyProfiles()
	for _, st := range dirty {
		_ = s.store.SaveCallerProfileState(ctx, st)
	}
}

func (s *Service) flushDirtyDailyUsage(ctx context.Context) {
	dirty := s.analyzer.ExportDirtyDailyUsage()
	for _, row := range dirty {
		_ = s.store.UpsertAuthDailyUsage(ctx, row)
	}
}

func (s *Service) startBackgroundLoops() {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		enrichTicker := time.NewTicker(60 * time.Second)
		livenessTicker := time.NewTicker(15 * time.Second)
		profileFlushTicker := time.NewTicker(30 * time.Second)
		driftTicker := time.NewTicker(5 * time.Minute)
		initDriftTimer := time.NewTimer(20 * time.Second)
		pruneTicker := time.NewTicker(10 * time.Minute)
		defer enrichTicker.Stop()
		defer livenessTicker.Stop()
		defer profileFlushTicker.Stop()
		defer driftTicker.Stop()
		defer initDriftTimer.Stop()
		defer pruneTicker.Stop()
		for {
			select {
			case <-s.stopCh:
				return
			case <-livenessTicker.C:
				s.checkNodeLiveness()
			case <-profileFlushTicker.C:
				s.flushDirtyProfiles(context.Background())
				s.flushDirtyDailyUsage(context.Background())
				s.checkChannelAutoResumes(context.Background())
			case <-initDriftTimer.C:
				s.RefreshUnboundChannels(context.Background())
			case <-driftTicker.C:
				s.RefreshUnboundChannels(context.Background())
			case <-enrichTicker.C:
				prevVer := s.enricher.MappingVersion()
				_ = s.enricher.Refresh(context.Background())
				s.expireDecisionsAndRebuild(s.enricher.MappingVersion() != prevVer)
			case <-pruneTicker.C:
				s.mu.RLock()
				ret := s.policy.RetentionDays
				s.mu.RUnlock()
				_ = s.store.PruneOldData(context.Background(), ret)
			}
		}
	}()
}

func (s *Service) expireDecisionsAndRebuild(mappingChanged bool) {
	now := time.Now()
	changed := false
	s.mu.Lock()
	for cid, d := range s.decisions {
		if d.Active && d.ExpiresAt != nil && !d.ExpiresAt.After(now) {
			d.Active = false
			delete(s.decisions, cid)
			_ = s.store.UpsertDecision(context.Background(), d)
			changed = true
		}
	}
	if changed || (mappingChanged && (len(s.decisions) > 0 || len(s.policy.WhitelistCallers) > 0 || len(s.policy.ModelRateLimits) > 0 || len(s.cachedSnap.CallerAliases) > 0)) {
		s.rebuildSnapshotLocked()
	}
	s.mu.Unlock()
}

func (s *Service) rebuildSnapshotLocked() {
	s.snapshotRev++
	now := time.Now()
	banned := make(map[string]protocol.DecisionEntry)
	degraded := make(map[string]protocol.DecisionEntry)
	for cid, d := range s.decisions {
		if !d.Active {
			continue
		}
		if d.ExpiresAt != nil && !d.ExpiresAt.After(now) {
			continue
		}
		keys := s.enricher.ExpandDecisionKeys(cid)
		for _, k := range keys {
			if d.Action == protocol.DecisionBlock {
				banned[k] = d
			} else if d.Action == protocol.DecisionDegrade {
				degraded[k] = d
			}
		}
	}

	nodeModes := make(map[string]string, len(s.policy.NodeModes))
	for k, v := range s.policy.NodeModes {
		nodeModes[k] = v
	}

	var expandedWhitelist []string
	if len(s.policy.WhitelistCallers) > 0 {
		seenWL := make(map[string]struct{}, len(s.policy.WhitelistCallers)*2)
		expandedWhitelist = make([]string, 0, len(s.policy.WhitelistCallers)*2)
		for _, rawWL := range s.policy.WhitelistCallers {
			rawWL = strings.TrimSpace(rawWL)
			if rawWL == "" {
				continue
			}
			for _, k := range s.enricher.ExpandDecisionKeys(rawWL) {
				if _, dup := seenWL[k]; !dup {
					seenWL[k] = struct{}{}
					expandedWhitelist = append(expandedWhitelist, k)
				}
			}
		}
	}

	modelLimits := protocol.CloneModelRateLimitRules(s.policy.ModelRateLimits)

	snap := protocol.RuntimeSnapshot{
		Revision:                 s.snapshotRev,
		GeneratedAt:              now,
		GlobalMode:               s.policy.GlobalMode,
		NodeModes:                nodeModes,
		DetectionLevel:           s.policy.DetectionLevel,
		ErrorDetailMode:          s.policy.ErrorDetailMode,
		RejectStatus:             s.policy.RejectStatus,
		UpstreamRules:            s.policy.UpstreamRules,
		OAuthAuthMaxConcurrency:  s.policy.OAuthAuthMaxConcurrency,
		OAuthLeaseTTLSeconds:     s.policy.OAuthLeaseTTLSeconds,
		OAuthConcurrencyFallback: s.policy.OAuthConcurrencyFallback,
		OAuthQuotaGuard:          protocol.CloneOAuthQuotaGuard(s.policy.OAuthQuotaGuard),
		ContentFilterAutoBan: protocol.ContentFilterAutoBanSnapshot{
			Enabled:   s.policy.UpstreamMonitor.ContentFilterAutoBanEnabled,
			Keywords:  append([]string(nil), s.policy.UpstreamMonitor.ContentFilterAutoBanKeywords...),
			Threshold: s.policy.UpstreamMonitor.ContentFilterAutoBanThreshold,
		},
		ModelRateLimits:        modelLimits,
		CallerIDHeaders:        s.policy.CallerIDHeaders,
		TrustedIPHeaders:       s.policy.TrustedIPHeaders,
		WhitelistCallers:       expandedWhitelist,
		CustomClients:          s.policy.CustomClients,
		CustomConflicts:        s.policy.CustomConflicts,
		BannedCallers:          banned,
		DegradedCallers:        degraded,
		DailyBudgetPausedAuths: s.analyzer.ActiveDailyBudgetPausedAuths(s.policy.OAuthQuotaGuard, s.nowFunc().UTC()),
		CallerAliases:          s.enricher.ExportMultiKeyAliases(),
	}
	s.cachedSnap = snap
	if s.snapNotifyCh != nil {
		close(s.snapNotifyCh)
		s.snapNotifyCh = make(chan struct{})
	}
}

// RuntimeSnapshot returns the latest immutable runtime snapshot for thin CPA agents.
func (s *Service) RuntimeSnapshot() protocol.RuntimeSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cachedSnap
}

// WaitSnapshotChange blocks up to maxWait until the runtime snapshot revision differs from sinceRev,
// waking all waiting agents immediately when any ban, unban, or policy update is committed.
func (s *Service) WaitSnapshotChange(ctx context.Context, sinceRev int64, maxWait time.Duration) (protocol.RuntimeSnapshot, bool) {
	s.mu.RLock()
	cur := s.cachedSnap
	ch := s.snapNotifyCh
	s.mu.RUnlock()

	if cur.Revision != sinceRev {
		return cur, true
	}
	if maxWait <= 0 || ch == nil {
		return cur, false
	}

	timer := time.NewTimer(maxWait)
	defer timer.Stop()
	select {
	case <-ch:
		return s.RuntimeSnapshot(), true
	case <-s.stopCh:
		return s.RuntimeSnapshot(), false
	case <-ctx.Done():
		return s.RuntimeSnapshot(), false
	case <-timer.C:
		return s.RuntimeSnapshot(), false
	}
}

// IngestEvents processes a batch of asynchronous telemetry events from a CPA agent.
func (s *Service) IngestEvents(ctx context.Context, events []protocol.TelemetryEvent) protocol.IngestResponse {
	s.mu.RLock()
	pol := s.policy
	s.mu.RUnlock()

	auditBatch := make([]protocol.TelemetryEvent, 0, len(events)/2+1)
	decisionChanged := false

	for _, ev := range events {
		out := s.analyzer.ProcessEvent(ev, pol, s.enricher)
		if out.AuditEvent != nil {
			auditBatch = append(auditBatch, *out.AuditEvent)
		}
		if out.NewDecision != nil {
			alreadyNewAPIBanned := false
			s.mu.RLock()
			if existing, exists := s.decisions[out.NewDecision.CallerID]; exists && existing.Active && existing.NewAPIBanned {
				alreadyNewAPIBanned = true
			}
			s.mu.RUnlock()

			if out.AutoDisableNewAPIUserID > 0 && pol.UpstreamMonitor.ContentFilterAutoDisableNewAPI {
				if alreadyNewAPIBanned {
					out.NewDecision.NewAPIBanned = true
					if out.AlertEvent != nil && out.AlertEvent.AutoBanStatus != "" {
						out.AlertEvent.AutoBanStatus += " · NewAPI 账号此前已禁用"
					}
				} else if s.newapi.Configured() {
					if errDis := s.newapi.ManageUser(ctx, out.AutoDisableNewAPIUserID, "disable"); errDis != nil {
						log.Printf("WARN client-guard auto NewAPI disable failed user_id=%d caller=%s err=%v",
							out.AutoDisableNewAPIUserID, out.NewDecision.CallerID, errDis)
						if out.AlertEvent != nil {
							out.AlertEvent.AutoBanStatus += fmt.Sprintf("（NewAPI 源头禁用失败: %v）", errDis)
						}
					} else {
						out.NewDecision.NewAPIBanned = true
						if out.AlertEvent != nil {
							out.AlertEvent.AutoBanStatus += " + 已同步禁用 NewAPI 源头账号"
						}
					}
				} else if out.AlertEvent != nil {
					out.AlertEvent.AutoBanStatus += "（未配置 NewAPI 管理员令牌，仅在 CPA 侧封禁）"
				}
			}

			s.mu.Lock()
			existing, exists := s.decisions[out.NewDecision.CallerID]
			keepExistingPermanent := exists && existing.Active && existing.Action == protocol.DecisionBlock &&
				existing.ExpiresAt == nil && out.NewDecision.ExpiresAt != nil
			// Do not downgrade an active block to degrade, or a permanent block to a temporary block.
			if !keepExistingPermanent && (!exists || !existing.Active || existing.Action != protocol.DecisionBlock || out.NewDecision.Action == protocol.DecisionBlock) {
				if exists && existing.Active && existing.NewAPIBanned {
					out.NewDecision.NewAPIBanned = true
				}
				s.decisions[out.NewDecision.CallerID] = *out.NewDecision
				_ = s.store.UpsertDecision(ctx, *out.NewDecision)
				decisionChanged = true
			}
			s.mu.Unlock()
		}
		if out.Incident != nil {
			_ = s.store.SaveIncident(ctx, *out.Incident)
		}
		var deadChannelSummary string
		if out.Incident != nil && isDeadAuthIncident(*out.Incident) {
			deadReason := fmt.Sprintf("上游凭证失效/封停 [%s HTTP %d]: %s",
				out.Incident.Category, out.Incident.StatusCode, trimReasonSummary(out.Incident.ErrorSummary, 160))
			deadChannelSummary = s.maybePauseChannelOnAuthDead(
				ctx, pol, out.Incident.NodeID, out.Incident.TargetProvider, out.Incident.TargetAuthID,
				deadReason, false, out.AlertEvent == nil,
			)
			if deadChannelSummary != "" && out.AlertEvent != nil {
				if strings.TrimSpace(out.AlertEvent.AutoBanStatus) != "" {
					out.AlertEvent.AutoBanStatus += " · " + deadChannelSummary
				} else {
					out.AlertEvent.AutoBanStatus = deadChannelSummary
				}
			}
		}
		if out.AlertEvent != nil {
			if !s.alerts.Enqueue(pol.Alerting, *out.AlertEvent) && deadChannelSummary != "" && out.Incident != nil {
				s.alerts.Enqueue(pol.Alerting, alert.Event{
					Timestamp:          out.Incident.Timestamp,
					PluginID:           config.PluginDisplayName,
					NodeID:             out.Incident.NodeID,
					CallerID:           "node:" + out.Incident.NodeID + ":" + out.Incident.TargetProvider,
					CallerDisplay:      out.Incident.NodeID + " (" + out.Incident.TargetProvider + ")",
					RiskLevel:          config.RiskLevelBlock,
					Action:             "newapi_channel_dead_paused",
					TargetProvider:     out.Incident.TargetProvider,
					TargetAuthID:       out.Incident.TargetAuthID,
					TargetAuthType:     "oauth",
					Reason:             trimReasonSummary(out.Incident.ErrorSummary, 180),
					QuotaActionSummary: deadChannelSummary,
				})
			}
		}
		var channelPausedSummary string
		if out.QuotaProtect != nil {
			channelPausedSummary = s.maybePauseChannelOnQuota(ctx, pol, *out.QuotaProtect, out.QuotaAlertEvent == nil)
			if channelPausedSummary != "" && out.QuotaAlertEvent != nil {
				out.QuotaAlertEvent.QuotaActionSummary = channelPausedSummary + "；" + out.QuotaAlertEvent.QuotaActionSummary
			}
		} else if out.Incident != nil && out.Incident.Category == upstream.CategoryRateLimit &&
			isAccountQuotaRateLimitError(out.Incident.ErrorSummary) {
			resetAt, pct5h, pct7d := s.analyzer.LatestQuotaResetForAuth(out.Incident.NodeID, out.Incident.TargetAuthID, s.nowFunc().UTC())
			s.maybePauseChannelOnQuota(ctx, pol, QuotaProtectSignal{
				NodeID:     out.Incident.NodeID,
				Provider:   out.Incident.TargetProvider,
				AuthID:     out.Incident.TargetAuthID,
				Reason:     fmt.Sprintf("触发官方账号配额 429 限流: %s", trimReasonSummary(out.Incident.ErrorSummary, 160)),
				ObservedAt: out.Incident.Timestamp,
				ResetAt:    resetAt,
				Pct5h:      pct5h,
				Pct7d:      pct7d,
			}, true)
		}
		if out.QuotaAlertEvent != nil {
			if !s.alerts.Enqueue(pol.Alerting, *out.QuotaAlertEvent) && channelPausedSummary != "" && out.QuotaProtect != nil {
				// Quota protect alerts share a 30m cooldown; if that suppressed the combined card,
				// still deliver a dedicated channel-paused alert (60s cooldown) so admins are never blind.
				s.alerts.Enqueue(pol.Alerting, alert.Event{
					Timestamp:          out.QuotaAlertEvent.Timestamp,
					PluginID:           config.PluginDisplayName,
					NodeID:             out.QuotaProtect.NodeID,
					CallerID:           "node:" + out.QuotaProtect.NodeID + ":" + out.QuotaProtect.Provider,
					CallerDisplay:      out.QuotaProtect.NodeID + " (" + out.QuotaProtect.Provider + ")",
					RiskLevel:          config.RiskLevelBlock,
					Action:             "newapi_channel_paused",
					TargetProvider:     out.QuotaProtect.Provider,
					TargetAuthID:       out.QuotaProtect.AuthID,
					TargetAuthType:     "oauth",
					Quota5hPct:         out.QuotaProtect.Pct5h,
					Quota7dPct:         out.QuotaProtect.Pct7d,
					Reason:             out.QuotaProtect.Reason,
					QuotaActionSummary: channelPausedSummary,
				})
			}
		}
		var dailyPausedSummary string
		if out.DailyBudgetProtect != nil {
			dailyPausedSummary = s.maybePauseChannelOnQuota(ctx, pol, *out.DailyBudgetProtect, out.DailyBudgetAlertEvent == nil)
			if dailyPausedSummary != "" && out.DailyBudgetAlertEvent != nil {
				out.DailyBudgetAlertEvent.QuotaActionSummary = dailyPausedSummary + "；" + out.DailyBudgetAlertEvent.QuotaActionSummary
			}
		}
		if out.DailyBudgetAlertEvent != nil {
			if !s.alerts.Enqueue(pol.Alerting, *out.DailyBudgetAlertEvent) && dailyPausedSummary != "" && out.DailyBudgetProtect != nil {
				s.alerts.Enqueue(pol.Alerting, alert.Event{
					Timestamp:          out.DailyBudgetAlertEvent.Timestamp,
					PluginID:           config.PluginDisplayName,
					NodeID:             out.DailyBudgetProtect.NodeID,
					CallerID:           "node:" + out.DailyBudgetProtect.NodeID + ":" + out.DailyBudgetProtect.Provider,
					CallerDisplay:      out.DailyBudgetProtect.NodeID + " (" + out.DailyBudgetProtect.Provider + ")",
					RiskLevel:          config.RiskLevelBlock,
					Action:             "newapi_channel_paused",
					TargetProvider:     out.DailyBudgetProtect.Provider,
					TargetAuthID:       out.DailyBudgetProtect.AuthID,
					TargetAuthType:     "oauth",
					Reason:             out.DailyBudgetProtect.Reason,
					QuotaActionSummary: dailyPausedSummary,
				})
			}
		}
		if out.OverlapAlertEvent != nil {
			s.alerts.Enqueue(pol.Alerting, *out.OverlapAlertEvent)
		}
		if out.DailyBudgetSnapshotDirty {
			decisionChanged = true
			s.flushDirtyDailyUsage(ctx)
		}
	}

	if len(auditBatch) > 0 {
		_ = s.store.SaveAuditEvents(ctx, auditBatch)
	}
	if decisionChanged {
		s.mu.Lock()
		s.rebuildSnapshotLocked()
		s.mu.Unlock()
	}

	s.mu.RLock()
	rev := s.snapshotRev
	s.mu.RUnlock()
	return protocol.IngestResponse{Accepted: len(events), Revision: rev}
}

// RecordHeartbeat updates live node status for one CPA agent and emits a recovery alert if it was offline.
func (s *Service) RecordHeartbeat(hb protocol.NodeHeartbeat) {
	nid := strings.TrimSpace(hb.NodeID)
	if nid == "" {
		return
	}
	now := s.nowFunc()
	var recoveredAlert *alert.Event
	var polAlert config.AlertingConfig
	s.mu.Lock()
	wasOffline := s.nodeOfflineAlerted[nid]
	if wasOffline {
		delete(s.nodeOfflineAlerted, nid)
		polAlert = s.policy.Alerting
		recoveredAlert = &alert.Event{
			Timestamp:     now.UTC(),
			PluginID:      config.PluginDisplayName,
			NodeID:        nid,
			CallerID:      "node:" + nid,
			CallerDisplay: nid,
			RiskScore:     0,
			RiskLevel:     config.RiskLevelNormal,
			Action:        "node_recovered",
			Reason:        fmt.Sprintf("CPA 节点 %s 已重新上报心跳恢复在线（v%s / 模式 %s）", nid, hb.AgentVersion, hb.GlobalMode),
		}
	}
	s.nodes[nid] = protocol.NodeStatus{
		NodeHeartbeat: hb,
		LastSeen:      now,
		Online:        true,
	}
	pol := s.policy
	type deadTrigger struct {
		provider string
		reason   string
	}
	var deadTriggers []deadTrigger
	if (hb.AuthInventoryReported || len(hb.ProviderAuths) > 0) && hb.UptimeSeconds >= 30 && pol.NewAPIChannelSync.Enabled && pol.NewAPIChannelSync.EffectivePauseOnAuthDead() && pol.EffectiveModeForNode(nid) == config.GlobalModeEnforce {
		seenProv := make(map[string]struct{})
		for _, b := range pol.NewAPIChannelSync.Bindings {
			if !b.Enabled || b.ChannelID <= 0 || b.NodeID != nid {
				continue
			}
			prov := strings.ToLower(strings.TrimSpace(b.Provider))
			if prov == "" {
				continue
			}
			if _, dup := seenProv[prov]; dup {
				continue
			}
			seenProv[prov] = struct{}{}

			sum, ok := hb.ProviderAuths[prov]
			streakKey := nid + "|" + prov
			if ok && sum.Enabled > 0 {
				delete(s.zeroAuthStreak, streakKey)
				continue
			}
			// Nodes backed by openai-compatibility / third-party API-key aliases (e.g. GLM fallback nodes)
			// intentionally have no native claude/codex OAuth files and must never be treated as empty.
			hasCompatFallback := false
			for pk, ps := range hb.ProviderAuths {
				if ps.Enabled > 0 && strings.Contains(strings.ToLower(pk), "compat") {
					hasCompatFallback = true
					break
				}
			}
			if !ok && hasCompatFallback {
				delete(s.zeroAuthStreak, streakKey)
				continue
			}
			isEmpty := !ok || sum.Total == 0
			isAllDisabled := ok && sum.Total > 0 && sum.Enabled == 0 && (sum.Disabled >= sum.Total || strings.TrimSpace(sum.DeadReason) != "")
			if !isEmpty && !isAllDisabled {
				// Transient cooldown-only unavailability: do not increment dead-auth streak.
				delete(s.zeroAuthStreak, streakKey)
				continue
			}
			s.zeroAuthStreak[streakKey]++
			streak := s.zeroAuthStreak[streakKey]
			hasDeadReason := strings.TrimSpace(sum.DeadReason) != ""
			// Fire immediately on explicit dead reason (streak 1), on 2nd consecutive empty/disabled heartbeat (streak 2),
			// and periodically every ~5m (20 heartbeats) thereafter to avoid hammering New API every 15s on empty slots.
			if (streak == 1 && hasDeadReason) || streak == 2 || (streak > 2 && streak%20 == 0) {
				reason := fmt.Sprintf("CPA 节点 %s 的 %s 可用凭证已归零（总计 %d / 已禁用 %d）", nid, prov, sum.Total, sum.Disabled)
				if hasDeadReason {
					reason += "：" + trimReasonSummary(sum.DeadReason, 140)
				}
				deadTriggers = append(deadTriggers, deadTrigger{provider: prov, reason: reason})
			}
		}
	}
	s.mu.Unlock()
	if recoveredAlert != nil {
		s.alerts.Enqueue(polAlert, *recoveredAlert)
	}
	for _, dt := range deadTriggers {
		dt := dt
		go func() {
			bgCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			s.maybePauseChannelOnAuthDead(bgCtx, pol, nid, dt.provider, "", dt.reason, true, true)
		}()
	}
}

// checkNodeLiveness detects any previously active CPA node that stopped sending heartbeats for >60s
// and fires a deduplicated node_offline alert.
func (s *Service) checkNodeLiveness() {
	const offlineAlertThreshold = 60 * time.Second
	now := s.nowFunc()
	var toAlert []alert.Event
	var polAlert config.AlertingConfig

	s.mu.Lock()
	polAlert = s.policy.Alerting
	for nid, st := range s.nodes {
		age := now.Sub(st.LastSeen)
		if age > offlineAlertThreshold && !s.nodeOfflineAlerted[nid] {
			s.nodeOfflineAlerted[nid] = true
			toAlert = append(toAlert, alert.Event{
				Timestamp:     now.UTC(),
				PluginID:      config.PluginDisplayName,
				NodeID:        nid,
				CallerID:      "node:" + nid,
				CallerDisplay: nid,
				RiskScore:     100,
				RiskLevel:     config.RiskLevelBlock,
				Action:        "node_offline",
				Reason:        fmt.Sprintf("CPA 节点 %s 已失联 %d 秒（最后心跳: %s，版本 v%s，模式 %s），请检查容器或 Tailscale 网络", nid, int(age.Seconds()), st.LastSeen.UTC().Format(time.RFC3339), st.AgentVersion, st.GlobalMode),
			})
		}
	}
	s.mu.Unlock()

	for _, evt := range toAlert {
		s.alerts.Enqueue(polAlert, evt)
	}
}

// ListNodes returns all known CPA nodes with live online status (< 45s heartbeat age).
func (s *Service) ListNodes() []protocol.NodeStatus {
	now := time.Now()
	s.mu.RLock()
	out := make([]protocol.NodeStatus, 0, len(s.nodes))
	for _, n := range s.nodes {
		n.Online = now.Sub(n.LastSeen) <= 45*time.Second
		out = append(out, n)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

// GetPolicy returns the active policy config and revision metadata.
func (s *Service) GetPolicy() (protocol.PolicyConfig, int64, string, time.Time) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.policy, s.policyRev, s.policyUpdatedBy, s.policyUpdatedAt
}

// UpdatePolicy validates, persists, and immediately broadcasts a new PolicyConfig.
func (s *Service) UpdatePolicy(ctx context.Context, next protocol.PolicyConfig, updatedBy string) (int64, error) {
	if next.GlobalMode == "" {
		next.GlobalMode = config.GlobalModeAudit
	}
	if len(next.NodeModes) > 0 {
		cleanModes := make(map[string]string, len(next.NodeModes))
		for nodeID, m := range next.NodeModes {
			nid := strings.TrimSpace(nodeID)
			nm := config.NormalizeEnum(m, "")
			if nid != "" && (nm == config.GlobalModeAudit || nm == config.GlobalModeEnforce || nm == config.GlobalModeBypass) {
				cleanModes[nid] = nm
			}
		}
		next.NodeModes = cleanModes
	} else {
		next.NodeModes = nil
	}
	if next.DetectionLevel == "" {
		next.DetectionLevel = config.DetectionStrict
	}
	if next.RejectStatus <= 0 {
		next.RejectStatus = config.DefaultRejectStatus
	}
	if next.UpstreamRules == nil {
		next.UpstreamRules = map[string]protocol.UpstreamGuardRule{}
	}
	next.OAuthQuotaGuard = protocol.NormalizeOAuthQuotaGuard(next.OAuthQuotaGuard)
	next.NewAPIChannelSync = protocol.NormalizeNewAPIChannelSync(next.NewAPIChannelSync)
	if len(next.ModelRateLimits) > 0 {
		cleanLimits := make([]protocol.ModelRateLimitRule, 0, len(next.ModelRateLimits))
		for i, r := range next.ModelRateLimits {
			r.ModelPattern = strings.TrimSpace(r.ModelPattern)
			if r.ModelPattern == "" {
				continue
			}
			r.Name = strings.TrimSpace(r.Name)
			r.ID = strings.TrimSpace(r.ID)
			if r.ID == "" {
				r.ID = fmt.Sprintf("mrl-%d", i+1)
			}
			switch strings.ToLower(strings.TrimSpace(r.Scope)) {
			case protocol.LimitScopePerCaller:
				r.Scope = protocol.LimitScopePerCaller
				r.FallbackOnExceed = false
			case protocol.LimitScopePerNode:
				r.Scope = protocol.LimitScopePerNode
				r.FallbackOnExceed = false
			default:
				r.Scope = protocol.LimitScopePerOAuthAuth
			}
			if r.MaxConcurrency < 0 {
				r.MaxConcurrency = 0
			}
			if r.MaxRPM < 0 {
				r.MaxRPM = 0
			}
			if r.MaxRPH < 0 {
				r.MaxRPH = 0
			}
			r.Nodes = protocol.NormalizeModelRateLimitNodes(r.Nodes)
			cleanLimits = append(cleanLimits, r)
		}
		next.ModelRateLimits = cleanLimits
	} else {
		next.ModelRateLimits = nil
	}
	if len(next.UpstreamMonitor.ContentFilterAutoBanKeywords) > 0 {
		cleanCF := make([]string, 0, len(next.UpstreamMonitor.ContentFilterAutoBanKeywords))
		for _, kw := range next.UpstreamMonitor.ContentFilterAutoBanKeywords {
			if kw = strings.TrimSpace(kw); kw != "" {
				cleanCF = append(cleanCF, kw)
			}
		}
		next.UpstreamMonitor.ContentFilterAutoBanKeywords = cleanCF
	}
	if next.UpstreamMonitor.ContentFilterAutoBanThreshold <= 0 {
		next.UpstreamMonitor.ContentFilterAutoBanThreshold = 1
	}
	if next.UpstreamMonitor.ContentFilterAutoBanMinutes < 0 {
		next.UpstreamMonitor.ContentFilterAutoBanMinutes = 0
	}
	rev, errSave := s.store.SavePolicy(ctx, next, updatedBy)
	if errSave != nil {
		return 0, errSave
	}
	s.mu.Lock()
	s.policy = next
	s.policyRev = rev
	s.policyUpdatedBy = updatedBy
	s.policyUpdatedAt = time.Now()
	s.analyzer.RefreshPolicy(next)
	s.filterUnboundAgainstBindingsLocked()
	s.rebuildSnapshotLocked()
	s.mu.Unlock()
	return rev, nil
}

// ApplyDecisionAction executes manual ban, degrade, unban, or reset for a caller on CPA side.
func (s *Service) ApplyDecisionAction(ctx context.Context, callerID, action, reason, actor string, durationMinutes int) error {
	canonicalID, meta, _ := s.enricher.ResolveCaller(callerID)
	now := time.Now()

	switch strings.ToLower(strings.TrimSpace(action)) {
	case "ban", "block":
		var exp *time.Time
		if durationMinutes > 0 {
			t := now.Add(time.Duration(durationMinutes) * time.Minute)
			exp = &t
		}
		d := protocol.DecisionEntry{
			CallerID:  canonicalID,
			UserID:    meta.UserID,
			Username:  meta.Username,
			Action:    protocol.DecisionBlock,
			Source:    protocol.DecisionSourceManual,
			Reason:    nonEmpty(reason, "管理员手动临时隔离"),
			CreatedBy: nonEmpty(actor, "admin"),
			CreatedAt: now,
			ExpiresAt: exp,
			Active:    true,
		}
		if err := s.store.UpsertDecision(ctx, d); err != nil {
			return err
		}
		s.mu.Lock()
		s.decisions[canonicalID] = d
		s.rebuildSnapshotLocked()
		s.mu.Unlock()
		return nil

	case "degrade":
		var exp *time.Time
		if durationMinutes > 0 {
			t := now.Add(time.Duration(durationMinutes) * time.Minute)
			exp = &t
		}
		d := protocol.DecisionEntry{
			CallerID:  canonicalID,
			UserID:    meta.UserID,
			Username:  meta.Username,
			Action:    protocol.DecisionDegrade,
			Source:    protocol.DecisionSourceManual,
			Reason:    nonEmpty(reason, "管理员手动降级（避让 OAuth）"),
			CreatedBy: nonEmpty(actor, "admin"),
			CreatedAt: now,
			ExpiresAt: exp,
			Active:    true,
		}
		if err := s.store.UpsertDecision(ctx, d); err != nil {
			return err
		}
		s.mu.Lock()
		s.decisions[canonicalID] = d
		s.rebuildSnapshotLocked()
		s.mu.Unlock()
		return nil

	case "unban", "clear":
		s.mu.Lock()
		d, exists := s.decisions[canonicalID]
		delete(s.decisions, canonicalID)
		if exists {
			d.Active = false
			_ = s.store.UpsertDecision(ctx, d)
		}
		s.rebuildSnapshotLocked()
		s.mu.Unlock()
		return nil

	case "reset":
		s.analyzer.ResetCaller(canonicalID)
		_ = s.store.DeleteCallerProfileState(ctx, canonicalID)
		s.mu.Lock()
		if d, exists := s.decisions[canonicalID]; exists {
			d.Active = false
			delete(s.decisions, canonicalID)
			_ = s.store.UpsertDecision(ctx, d)
		}
		s.rebuildSnapshotLocked()
		s.mu.Unlock()
		return nil

	default:
		return fmt.Errorf("unsupported action %q", action)
	}
}

// ExecuteNewAPIUserAction invokes NewAPI /api/user/manage ONLY after explicit administrator confirmation.
func (s *Service) ExecuteNewAPIUserAction(ctx context.Context, userID int64, action, reason, actor string) error {
	if err := s.newapi.ManageUser(ctx, userID, action); err != nil {
		return err
	}
	canonicalID := fmt.Sprintf("user:%d", userID)
	_, meta, _ := s.enricher.ResolveCaller(canonicalID)
	now := time.Now()

	if strings.EqualFold(action, "disable") {
		d := protocol.DecisionEntry{
			CallerID:     canonicalID,
			UserID:       userID,
			Username:     meta.Username,
			Action:       protocol.DecisionBlock,
			Source:       protocol.DecisionSourceManual,
			Reason:       nonEmpty(reason, "管理员确认联动 NewAPI 源头封号"),
			CreatedBy:    nonEmpty(actor, "admin"),
			CreatedAt:    now,
			NewAPIBanned: true,
			Active:       true,
		}
		_ = s.store.UpsertDecision(ctx, d)
		s.mu.Lock()
		s.decisions[canonicalID] = d
		s.rebuildSnapshotLocked()
		s.mu.Unlock()
	} else if strings.EqualFold(action, "enable") {
		s.mu.Lock()
		if d, exists := s.decisions[canonicalID]; exists {
			d.Active = false
			d.NewAPIBanned = false
			delete(s.decisions, canonicalID)
			_ = s.store.UpsertDecision(ctx, d)
		}
		s.rebuildSnapshotLocked()
		s.mu.Unlock()
	}
	return nil
}

// ListCallers returns cluster-merged caller risk profiles.
func (s *Service) ListCallers(level, search string, limit int) []CallerProfileView {
	s.mu.RLock()
	decs := make(map[string]protocol.DecisionEntry, len(s.decisions))
	for k, v := range s.decisions {
		decs[k] = v
	}
	s.mu.RUnlock()
	return s.analyzer.ListCallerViews(decs, level, search, limit)
}

// ListDecisions returns active (or all) decisions.
func (s *Service) ListDecisions(ctx context.Context, includeInactive bool) ([]protocol.DecisionEntry, error) {
	return s.store.ListDecisions(ctx, includeInactive)
}

// ListIncidents returns recent upstream OAuth poison/error incidents enriched with NewAPI usernames.
func (s *Service) ListIncidents(ctx context.Context, category string, limit int) ([]upstream.Incident, error) {
	list, err := s.store.ListIncidents(ctx, category, limit)
	if err != nil {
		return nil, err
	}
	s.enrichIncidents(list)
	return list, nil
}

func (s *Service) enrichIncidents(list []upstream.Incident) {
	for i := range list {
		list[i].ErrorSummary = upstream.SanitizeErrorSummary(list[i].ErrorSummary)
		if s.enricher == nil {
			continue
		}
		cid := strings.TrimSpace(list[i].CallerID)
		if cid == "" || cid == "anonymous" {
			continue
		}
		km := strings.TrimSpace(list[i].KeyMask)
		if km == "" || km == cid || strings.HasPrefix(km, "user:") || strings.HasPrefix(km, "key:") {
			if _, meta, ok := s.enricher.ResolveCaller(cid); ok && meta.Username != "" {
				list[i].KeyMask = meta.Username
			}
		}
	}
}

// ListAuthHealth returns 24h upstream OAuth credential crowding and health summaries across all nodes,
// enriched with any active automated New API channel pause status.
func (s *Service) ListAuthHealth() []OAuthAuthHealthView {
	views := s.analyzer.ListAuthHealthViews()
	s.mu.RLock()
	if len(s.channelPauses) > 0 {
		for i := range views {
			for _, p := range s.channelPauses {
				if !p.Active || p.NodeID != views[i].NodeID {
					continue
				}
				if p.AuthID != "" && p.AuthID == views[i].AuthID || (p.AuthID == "" && strings.EqualFold(p.Provider, views[i].Provider)) {
					views[i].PausedChannelID = p.ChannelID
					views[i].PausedChannelName = p.ChannelName
					rt := p.ResumeAt
					views[i].PausedResumeAt = &rt
					break
				}
			}
		}
	}
	s.mu.RUnlock()
	return views
}

// DismissAuthHealth removes a retired/replaced OAuth credential from the 24h health view and clears its cached incidents and daily usage.
func (s *Service) DismissAuthHealth(ctx context.Context, nodeID, authID string) error {
	nodeID = strings.TrimSpace(nodeID)
	authID = strings.TrimSpace(authID)
	if nodeID == "" || authID == "" {
		return fmt.Errorf("node_id and auth_id are required")
	}
	s.analyzer.DismissAuthHealth(nodeID, authID)
	s.analyzer.DismissAuthDailyUsage(nodeID, authID)
	s.mu.Lock()
	s.rebuildSnapshotLocked()
	s.mu.Unlock()
	_ = s.store.DeleteAuthDailyUsage(ctx, nodeID, authID)
	return s.store.DeleteIncidentsForAuth(ctx, nodeID, authID)
}

// ListAuthDailyUsage returns persisted CST daily official-equivalent spend rollups for the last N days.
func (s *Service) ListAuthDailyUsage(ctx context.Context, days int) ([]AuthDailyUsageRow, error) {
	if days <= 0 {
		days = 7
	}
	if days > 30 {
		days = 30
	}
	s.flushDirtyDailyUsage(ctx)
	sinceDay := protocol.DayKeyCST(s.nowFunc().In(protocol.CSTLocation).AddDate(0, 0, -(days - 1)))
	rows, err := s.store.ListAuthDailyUsageSince(ctx, sinceDay)
	if err != nil {
		return nil, err
	}
	if rows == nil {
		rows = []AuthDailyUsageRow{}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].DayCST != rows[j].DayCST {
			return rows[i].DayCST > rows[j].DayCST
		}
		if rows[i].CostUSD != rows[j].CostUSD {
			return rows[i].CostUSD > rows[j].CostUSD
		}
		if rows[i].NodeID != rows[j].NodeID {
			return rows[i].NodeID < rows[j].NodeID
		}
		return rows[i].AuthID < rows[j].AuthID
	})
	return rows, nil
}

// QueryEvents queries persisted audit events.
func (s *Service) QueryEvents(ctx context.Context, f AuditEventFilter) (AuditEventPage, error) {
	return s.store.QueryAuditEvents(ctx, f)
}

// TestAlert sends a synchronous test notification to webhookURL.
func (s *Service) TestAlert(webhookURL string) error {
	_, err := s.alerts.SendTest(webhookURL, config.PluginDisplayName)
	return err
}

// OverviewPayload summarizes cluster health for Page 1 (全集群安全大盘) and Page 5 (系统集成设置).
type OverviewPayload struct {
	Version          string                 `json:"version"`
	GlobalMode       string                 `json:"global_mode"`
	PolicyRevision   int64                  `json:"policy_revision"`
	SnapshotRevision int64                  `json:"snapshot_revision"`
	StoreDriver      string                 `json:"store_driver"`
	Nodes            []protocol.NodeStatus  `json:"nodes"`
	OnlineNodes      int                    `json:"online_nodes"`
	TotalRequests    int64                  `json:"total_requests"`
	TotalBlocked     int64                  `json:"total_blocked"`
	TotalAudited     int64                  `json:"total_audited"`
	TotalFallbacks   int64                  `json:"total_fallbacks"`
	TotalIngested    int64                  `json:"total_ingested"`
	TrackedCallers   int                    `json:"tracked_callers"`
	HighRiskCallers  int                    `json:"high_risk_callers"`
	ActiveBans       int                    `json:"active_bans"`
	ActiveDegrades   int                    `json:"active_degrades"`
	UpstreamErrors   int64                  `json:"upstream_errors"`
	UpstreamPoisons  int64                  `json:"upstream_poisons"`
	ByClient         map[string]int64       `json:"by_client"`
	EnricherEnabled  bool                   `json:"enricher_enabled"`
	MappedTokens     int                    `json:"mapped_tokens"`
	MappedUsers      int                    `json:"mapped_users"`
	EnricherLastSync *time.Time             `json:"enricher_last_sync,omitempty"`
	EnricherError    string                 `json:"enricher_error,omitempty"`
	NewAPIConfigured bool                   `json:"newapi_configured"`
	TrustProxyAuth   bool                   `json:"trust_proxy_auth"`
	UnboundChannels  []UnboundNewAPIChannel `json:"unbound_channels,omitempty"`
}

func (s *Service) Overview() OverviewPayload {
	stats := s.analyzer.Stats()
	nodes := s.ListNodes()
	online := 0
	for _, n := range nodes {
		if n.Online {
			online++
		}
	}

	now := time.Now()
	s.mu.RLock()
	mode := s.policy.GlobalMode
	polRev := s.policyRev
	snapRev := s.snapshotRev
	bans, degrades := 0, 0
	for _, d := range s.decisions {
		if !d.Active || (d.ExpiresAt != nil && !d.ExpiresAt.After(now)) {
			continue
		}
		if d.Action == protocol.DecisionBlock {
			bans++
		} else if d.Action == protocol.DecisionDegrade {
			degrades++
		}
	}
	var unboundCopy []UnboundNewAPIChannel
	if len(s.unboundChannels) > 0 {
		unboundCopy = append([]UnboundNewAPIChannel(nil), s.unboundChannels...)
	}
	s.mu.RUnlock()

	enOK, tokCnt, usrCnt, enSync, enErr := s.enricher.Status()
	var enSyncPtr *time.Time
	if !enSync.IsZero() {
		t := enSync
		enSyncPtr = &t
	}

	return OverviewPayload{
		Version:          config.PluginVersion,
		GlobalMode:       mode,
		PolicyRevision:   polRev,
		SnapshotRevision: snapRev,
		StoreDriver:      s.store.Driver(),
		Nodes:            nodes,
		OnlineNodes:      online,
		TotalRequests:    stats.TotalRequests,
		TotalBlocked:     stats.TotalBlocked,
		TotalAudited:     stats.TotalAudited,
		TotalFallbacks:   stats.TotalFallbacks,
		TotalIngested:    stats.TotalIngested,
		TrackedCallers:   stats.TrackedCallers,
		HighRiskCallers:  stats.HighRiskCallers,
		ActiveBans:       bans,
		ActiveDegrades:   degrades,
		UpstreamErrors:   stats.UpstreamMetrics.TotalErrors,
		UpstreamPoisons:  stats.UpstreamMetrics.TotalPoisons,
		ByClient:         stats.ByClient,
		EnricherEnabled:  enOK,
		MappedTokens:     tokCnt,
		MappedUsers:      usrCnt,
		EnricherLastSync: enSyncPtr,
		EnricherError:    enErr,
		NewAPIConfigured: s.newapi.Configured(),
		TrustProxyAuth:   s.cfg.TrustProxyAuth,
		UnboundChannels:  unboundCopy,
	}
}

// SetAlertSendOverrideForTest hooks outbound webhook delivery for cross-package integration tests.
func (s *Service) SetAlertSendOverrideForTest(fn func(ctx context.Context, webhookURL string, payload []byte) (int, error)) {
	if s != nil && s.alerts != nil {
		s.alerts.SendOverride = fn
	}
}
