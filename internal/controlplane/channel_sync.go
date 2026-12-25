package controlplane

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/alert"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/protocol"
)

const (
	channelResumeBuffer     = 60 * time.Second
	channelResumeCooldown   = 2 * time.Minute
	channelFallbackPauseDur = 15 * time.Minute
)

// isAccountQuotaRateLimitError matches real upstream account quota exhaustion 429 errors
// while excluding plan-ineligible model errors (e.g. "Usage credits are required for this model")
// and CPA internal cooldown echoes ("model_cooldown").
func isAccountQuotaRateLimitError(errSummary string) bool {
	s := strings.ToLower(strings.TrimSpace(errSummary))
	if s == "" {
		return false
	}
	for _, exclude := range []string{
		"usage credits are required",
		"credit balance",
		"model_cooldown",
		"request terminated by plugin",
	} {
		if strings.Contains(s, exclude) {
			return false
		}
	}
	for _, kw := range []string{
		"exceed your account's rate limit",
		"exceed your rate limit",
		"usage limit",
		"quota exceeded",
		"rate_limit_exceeded",
	} {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
}

// maybePauseChannelOnQuota pauses any enabled New API channel bound to (sig.NodeID, sig.Provider)
// when quota protection triggers (or real account-quota 429 hits) and persists the scheduled resume time.
// When emitStandaloneAlert is false, callers (e.g. quota alert path) append the returned summary into
// their own Feishu card to avoid sending two cards for the same event.
func (s *Service) maybePauseChannelOnQuota(ctx context.Context, pol protocol.PolicyConfig, sig QuotaProtectSignal, emitStandaloneAlert bool) string {
	if !pol.NewAPIChannelSync.Enabled || !s.newapi.Configured() {
		return ""
	}
	if pol.EffectiveModeForNode(sig.NodeID) != config.GlobalModeEnforce {
		return ""
	}
	nodeID := strings.TrimSpace(sig.NodeID)
	provider := strings.ToLower(strings.TrimSpace(sig.Provider))
	if nodeID == "" || provider == "" {
		return ""
	}

	var matched []protocol.NewAPIChannelBinding
	for _, b := range pol.NewAPIChannelSync.Bindings {
		if b.Enabled && b.ChannelID > 0 && b.NodeID == nodeID && strings.EqualFold(b.Provider, provider) {
			matched = append(matched, b)
		}
	}
	if len(matched) == 0 {
		return ""
	}

	now := s.nowFunc().UTC()
	// Multi-account node guard: only pause the New API channel if no healthy backup OAuth account remains on this node.
	if !s.analyzer.AllActiveAuthsProtected(nodeID, provider, sig.AuthID, pol.OAuthQuotaGuard, now) {
		return ""
	}

	resumeAt := now.Add(channelFallbackPauseDur)
	if sig.ResetAt != nil && sig.ResetAt.After(now) {
		resumeAt = sig.ResetAt.UTC().Add(channelResumeBuffer)
	}

	var pausedSummaries []string
	for _, b := range matched {
		s.mu.RLock()
		_, alreadyPaused := s.channelPauses[b.ChannelID]
		lastResumed := s.channelLastResumed[b.ChannelID]
		s.mu.RUnlock()
		if alreadyPaused {
			continue
		}
		// Ignore stale in-flight telemetry that originated before the channel was just resumed.
		if !lastResumed.IsZero() && now.Sub(lastResumed) < channelResumeCooldown && !sig.ObservedAt.After(lastResumed) {
			continue
		}

		// Ownership guard: never adopt or later auto-enable a channel that was ALREADY disabled manually.
		curStatus, liveName, errGet := s.newapi.GetChannelStatus(ctx, b.ChannelID)
		if errGet != nil {
			log.Printf("WARN client-guard channel sync get status failed channel=%d node=%s err=%v", b.ChannelID, nodeID, errGet)
			continue
		}
		if curStatus != NewAPIChannelStatusEnabled {
			continue
		}

		if errSet := s.newapi.SetChannelStatus(ctx, b.ChannelID, NewAPIChannelStatusManuallyDisabled); errSet != nil {
			log.Printf("WARN client-guard channel sync pause failed channel=%d node=%s err=%v", b.ChannelID, nodeID, errSet)
			continue
		}

		chName := nonEmpty(liveName, b.ChannelName, fmt.Sprintf("Channel #%d", b.ChannelID))
		entry := ChannelPauseEntry{
			ChannelID:   b.ChannelID,
			ChannelName: chName,
			NodeID:      nodeID,
			Provider:    provider,
			AuthID:      sig.AuthID,
			Reason:      sig.Reason,
			PausedAt:    now,
			ResumeAt:    resumeAt,
			Active:      true,
		}
		s.mu.Lock()
		s.channelPauses[b.ChannelID] = entry
		s.mu.Unlock()
		_ = s.store.UpsertChannelPause(ctx, entry)

		log.Printf("INFO client-guard auto-paused NewAPI channel #%d (%s) node=%s provider=%s auth=%s resume_at=%s",
			b.ChannelID, chName, nodeID, provider, sig.AuthID, resumeAt.Format(time.RFC3339))

		summary := fmt.Sprintf("已自动停用 New API 渠道 #%d (%s)，预计 %s 自动恢复启用", b.ChannelID, chName, formatCSTTime(resumeAt))
		pausedSummaries = append(pausedSummaries, summary)

		_ = s.store.SaveAuditEvents(ctx, []protocol.TelemetryEvent{{
			Kind:            protocol.EventKindCompletion,
			NodeID:          nodeID,
			Timestamp:       now,
			CallerID:        "system:channel-sync",
			CallerDisplay:   fmt.Sprintf("NewAPI #%d %s", b.ChannelID, chName),
			TargetProvider:  provider,
			TargetAuthID:    sig.AuthID,
			TargetAuthType:  "oauth",
			EffectiveAction: "channel_auto_paused",
			Reason:          fmt.Sprintf("%s（触发原因：%s）", summary, sig.Reason),
		}})

		if emitStandaloneAlert {
			s.alerts.Enqueue(pol.Alerting, alert.Event{
				Timestamp:          now,
				PluginID:           config.PluginDisplayName,
				NodeID:             nodeID,
				CallerID:           fmt.Sprintf("channel:%d", b.ChannelID),
				CallerDisplay:      fmt.Sprintf("#%d %s", b.ChannelID, chName),
				RiskLevel:          config.RiskLevelBlock,
				Action:             "newapi_channel_paused",
				TargetProvider:     provider,
				TargetAuthID:       sig.AuthID,
				TargetAuthType:     "oauth",
				Quota5hPct:         sig.Pct5h,
				Quota7dPct:         sig.Pct7d,
				Quota5hResetAt:     &resumeAt,
				Reason:             sig.Reason,
				QuotaActionSummary: summary,
			})
		}
	}
	return strings.Join(pausedSummaries, "；")
}

// checkChannelAutoResumes inspects all persisted automated channel pauses and re-enables
// channels whose official quota reset window (plus buffer) has elapsed.
func (s *Service) checkChannelAutoResumes(ctx context.Context) {
	if !s.newapi.Configured() {
		return
	}
	now := s.nowFunc().UTC()

	s.mu.RLock()
	polAlert := s.policy.Alerting
	var due []ChannelPauseEntry
	for _, p := range s.channelPauses {
		if p.Active && !now.Before(p.ResumeAt) {
			due = append(due, p)
		}
	}
	s.mu.RUnlock()

	for _, p := range due {
		// Safety guard: never re-enable an account that got 401/403 poisoned/banned.
		if s.analyzer.HasRecentPoison(p.NodeID, p.AuthID, now) {
			p.Active = false
			s.mu.Lock()
			delete(s.channelPauses, p.ChannelID)
			s.mu.Unlock()
			_ = s.store.UpsertChannelPause(ctx, p)

			log.Printf("WARN client-guard skipped auto-resume for channel #%d (%s): credential poisoned", p.ChannelID, p.ChannelName)
			s.alerts.Enqueue(polAlert, alert.Event{
				Timestamp:          now,
				PluginID:           config.PluginDisplayName,
				NodeID:             p.NodeID,
				CallerID:           fmt.Sprintf("channel:%d", p.ChannelID),
				CallerDisplay:      fmt.Sprintf("#%d %s", p.ChannelID, p.ChannelName),
				RiskLevel:          config.RiskLevelBlock,
				Action:             "newapi_channel_resume_blocked",
				TargetProvider:     p.Provider,
				TargetAuthID:       p.AuthID,
				TargetAuthType:     "oauth",
				Reason:             fmt.Sprintf("渠道 #%d (%s) 已到达额度重置时间，但该账号近 24h 存在 401/403 失效/封停记录，已取消自动恢复，请人工核查换号", p.ChannelID, p.ChannelName),
				QuotaActionSummary: "已取消自动恢复（账号失效保护）",
			})
			continue
		}

		curStatus, _, errGet := s.newapi.GetChannelStatus(ctx, p.ChannelID)
		if errGet != nil {
			log.Printf("WARN client-guard check status before resume failed channel=%d err=%v", p.ChannelID, errGet)
			continue
		}
		alreadyEnabled := curStatus == NewAPIChannelStatusEnabled
		if !alreadyEnabled {
			if errSet := s.newapi.SetChannelStatus(ctx, p.ChannelID, NewAPIChannelStatusEnabled); errSet != nil {
				log.Printf("WARN client-guard auto-resume channel failed channel=%d err=%v", p.ChannelID, errSet)
				continue
			}
		}

		p.Active = false
		s.mu.Lock()
		delete(s.channelPauses, p.ChannelID)
		s.channelLastResumed[p.ChannelID] = now
		s.mu.Unlock()
		_ = s.store.UpsertChannelPause(ctx, p)
		s.analyzer.ClearAuthQuotaAfterResume(p.NodeID, p.Provider, p.AuthID, now)

		if alreadyEnabled {
			log.Printf("INFO client-guard cleared pause for already-enabled NewAPI channel #%d (%s)", p.ChannelID, p.ChannelName)
			continue
		}

		log.Printf("INFO client-guard auto-resumed NewAPI channel #%d (%s) node=%s provider=%s", p.ChannelID, p.ChannelName, p.NodeID, p.Provider)

		_ = s.store.SaveAuditEvents(ctx, []protocol.TelemetryEvent{{
			Kind:            protocol.EventKindCompletion,
			NodeID:          p.NodeID,
			Timestamp:       now,
			CallerID:        "system:channel-sync",
			CallerDisplay:   fmt.Sprintf("NewAPI #%d %s", p.ChannelID, p.ChannelName),
			TargetProvider:  p.Provider,
			TargetAuthID:    p.AuthID,
			TargetAuthType:  "oauth",
			EffectiveAction: "channel_auto_resumed",
			Reason:          fmt.Sprintf("官方额度窗口已重置，已自动恢复启用 New API 渠道 #%d (%s)", p.ChannelID, p.ChannelName),
		}})

		s.alerts.Enqueue(polAlert, alert.Event{
			Timestamp:          now,
			PluginID:           config.PluginDisplayName,
			NodeID:             p.NodeID,
			CallerID:           fmt.Sprintf("channel:%d", p.ChannelID),
			CallerDisplay:      fmt.Sprintf("#%d %s", p.ChannelID, p.ChannelName),
			RiskLevel:          config.RiskLevelNormal,
			Action:             "newapi_channel_resumed",
			TargetProvider:     p.Provider,
			TargetAuthID:       p.AuthID,
			TargetAuthType:     "oauth",
			Reason:             fmt.Sprintf("官方额度窗口已重置，New API 渠道 #%d (%s) 已自动恢复启用", p.ChannelID, p.ChannelName),
			QuotaActionSummary: fmt.Sprintf("已自动恢复启用 New API 渠道 #%d (%s)", p.ChannelID, p.ChannelName),
		})
	}
}

// ManualResumeChannel immediately re-enables an auto-paused New API channel on explicit admin request.
func (s *Service) ManualResumeChannel(ctx context.Context, channelID int64, actor string) error {
	if !s.newapi.Configured() {
		return fmt.Errorf("NewAPI admin integration is not configured")
	}
	if channelID <= 0 {
		return fmt.Errorf("invalid channel_id")
	}
	if err := s.newapi.SetChannelStatus(ctx, channelID, NewAPIChannelStatusEnabled); err != nil {
		return err
	}
	now := s.nowFunc().UTC()
	s.mu.Lock()
	p, existed := s.channelPauses[channelID]
	delete(s.channelPauses, channelID)
	s.channelLastResumed[channelID] = now
	s.mu.Unlock()

	if existed {
		p.Active = false
		_ = s.store.UpsertChannelPause(ctx, p)
		s.analyzer.ClearAuthQuotaAfterResume(p.NodeID, p.Provider, p.AuthID, now)
	}
	_ = s.store.SaveAuditEvents(ctx, []protocol.TelemetryEvent{{
		Kind:            protocol.EventKindCompletion,
		NodeID:          p.NodeID,
		Timestamp:       now,
		CallerID:        nonEmpty(actor, "admin"),
		CallerDisplay:   fmt.Sprintf("NewAPI #%d %s", channelID, nonEmpty(p.ChannelName, fmt.Sprintf("Channel #%d", channelID))),
		TargetProvider:  p.Provider,
		TargetAuthID:    p.AuthID,
		TargetAuthType:  "oauth",
		EffectiveAction: "channel_manual_resumed",
		Reason:          fmt.Sprintf("管理员手动提前恢复启用 New API 渠道 #%d (%s)", channelID, nonEmpty(p.ChannelName, "-")),
	}})
	return nil
}

// ListActiveChannelPauses returns all currently active automated channel pauses sorted by resume time.
func (s *Service) ListActiveChannelPauses() []ChannelPauseEntry {
	s.mu.RLock()
	out := make([]ChannelPauseEntry, 0, len(s.channelPauses))
	for _, p := range s.channelPauses {
		if p.Active {
			out = append(out, p)
		}
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ResumeAt.Before(out[j].ResumeAt) })
	return out
}

// DiscoverNewAPIChannels fetches all channels from New API and suggests matching CPA node IDs.
func (s *Service) DiscoverNewAPIChannels(ctx context.Context) ([]NewAPIChannelInfo, error) {
	channels, err := s.newapi.ListChannels(ctx)
	if err != nil {
		return nil, err
	}
	nodes := s.ListNodes()
	nodeIDs := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if n.NodeID != "" {
			nodeIDs = append(nodeIDs, n.NodeID)
		}
	}
	for i := range channels {
		channels[i].SuggestNode = suggestCPANodeForChannel(channels[i], nodeIDs)
	}
	sort.Slice(channels, func(i, j int) bool { return channels[i].ID < channels[j].ID })
	return channels, nil
}

func suggestCPANodeForChannel(ch NewAPIChannelInfo, nodeIDs []string) string {
	candidates := []string{
		strings.ToLower(strings.TrimSpace(ch.Group)),
		strings.ToLower(strings.TrimSpace(ch.Name)),
	}
	nodeByLower := make(map[string]string, len(nodeIDs))
	for _, nid := range nodeIDs {
		nodeByLower[strings.ToLower(nid)] = nid
	}
	for _, cand := range candidates {
		if cand == "" {
			continue
		}
		if exact, ok := nodeByLower[cand]; ok {
			return exact
		}
		if idx := strings.LastIndex(cand, "-"); idx >= 0 && idx+1 < len(cand) {
			suffix := strings.TrimSpace(cand[idx+1:])
			if suffix != "" {
				if match, ok := nodeByLower["cpa-"+suffix]; ok {
					return match
				}
			}
		}
	}
	return ""
}

func formatCSTTime(t time.Time) string {
	loc := time.FixedZone("CST", 8*3600)
	return t.In(loc).Format("15:04 (01-02 CST)")
}
