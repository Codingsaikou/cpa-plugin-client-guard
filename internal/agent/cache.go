package agent

import (
	"strings"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/protocol"
	"github.com/MoeForge/moego/regexp"
)

// CompiledSnapshot is the immutable, O(1)-lookup runtime state swapped atomically by the background poller.
type CompiledSnapshot struct {
	Raw                         protocol.RuntimeSnapshot
	CompiledCfg                 *config.CompiledConfig
	UpstreamRules               map[string]*config.CompiledUpstreamRule
	Whitelist                   map[string]struct{}
	Banned                      map[string]protocol.DecisionEntry
	Degraded                    map[string]protocol.DecisionEntry
	DailyBudgetPaused           map[string]time.Time
	CallerAliases               map[string]string
	CallerIDHeaders             []string
	TrustedIPHeaders            []string
	ContentFilterAutoBanEnabled bool
	ContentFilterKeywords       []string
	ContentFilterKeywordsLower  []string
	ContentFilterThreshold      int
	FromCP                      bool
	LoadedAt                    time.Time
}

// DefaultFallbackSnapshot constructs a safe local-only snapshot before the first control plane sync succeeds.
func DefaultFallbackSnapshot(localMode string, now time.Time) *CompiledSnapshot {
	pol := protocol.DefaultPolicyConfig()
	mode := config.NormalizeEnum(localMode, config.GlobalModeAudit)
	if mode != config.GlobalModeAudit && mode != config.GlobalModeEnforce && mode != config.GlobalModeBypass {
		mode = config.GlobalModeAudit
	}
	snap := protocol.RuntimeSnapshot{
		Revision:                 0,
		GeneratedAt:              now,
		GlobalMode:               mode,
		DetectionLevel:           pol.DetectionLevel,
		ErrorDetailMode:          pol.ErrorDetailMode,
		RejectStatus:             pol.RejectStatus,
		UpstreamRules:            pol.UpstreamRules,
		OAuthAuthMaxConcurrency:  pol.OAuthAuthMaxConcurrency,
		OAuthLeaseTTLSeconds:     pol.OAuthLeaseTTLSeconds,
		OAuthConcurrencyFallback: pol.OAuthConcurrencyFallback,
		OAuthQuotaGuard:          pol.OAuthQuotaGuard,
		ContentFilterAutoBan: protocol.ContentFilterAutoBanSnapshot{
			Enabled:   pol.UpstreamMonitor.ContentFilterAutoBanEnabled,
			Keywords:  append([]string(nil), pol.UpstreamMonitor.ContentFilterAutoBanKeywords...),
			Threshold: pol.UpstreamMonitor.ContentFilterAutoBanThreshold,
		},
		CallerIDHeaders:  pol.CallerIDHeaders,
		TrustedIPHeaders: pol.TrustedIPHeaders,
		WhitelistCallers: pol.WhitelistCallers,
		CustomClients:    pol.CustomClients,
		CustomConflicts:  pol.CustomConflicts,
		BannedCallers:    map[string]protocol.DecisionEntry{},
		DegradedCallers:  map[string]protocol.DecisionEntry{},
	}
	return CompileSnapshot(snap, false, now)
}

// CompileSnapshot compiles a wire RuntimeSnapshot into lock-free lookup structures.
func CompileSnapshot(snap protocol.RuntimeSnapshot, fromCP bool, now time.Time) *CompiledSnapshot {
	if snap.GlobalMode == "" {
		snap.GlobalMode = config.GlobalModeAudit
	}
	if snap.DetectionLevel == "" {
		snap.DetectionLevel = config.DetectionStrict
	}
	if snap.ErrorDetailMode == "" {
		snap.ErrorDetailMode = config.ErrorDetailDetailed
	}
	if snap.RejectStatus <= 0 {
		snap.RejectStatus = config.DefaultRejectStatus
	}

	// Build minimal CompiledConfig for identity.Detect reuse (custom clients & conflicts).
	compiledCustomClients := make([]config.CompiledCustomClient, 0, len(snap.CustomClients))
	for _, cc := range snap.CustomClients {
		ct := config.ClientType(strings.ToLower(strings.TrimSpace(cc.ClientType)))
		if ct == "" {
			continue
		}
		var re *regexp.Regexp
		if pat := strings.TrimSpace(cc.UserAgentPattern); pat != "" {
			compiled, errRe := regexp.Compile(pat)
			if errRe != nil {
				continue
			}
			re = compiled
		}
		reqHdrs := make(map[string]string, len(cc.RequiredHeaders))
		for k, v := range cc.RequiredHeaders {
			lk := strings.ToLower(strings.TrimSpace(k))
			if lk != "" {
				reqHdrs[lk] = strings.TrimSpace(v)
			}
		}
		protos := make(map[string]struct{}, len(cc.EntryProtocols))
		for _, p := range cc.EntryProtocols {
			lp := strings.ToLower(strings.TrimSpace(p))
			if lp != "" {
				protos[lp] = struct{}{}
			}
		}
		compiledCustomClients = append(compiledCustomClients, config.CompiledCustomClient{
			ClientType:      ct,
			UserAgentRegex:  re,
			RequiredHeaders: reqHdrs,
			EntryProtocols:  protos,
		})
	}

	upRules := make(map[string]*config.CompiledUpstreamRule, len(snap.UpstreamRules))
	for prov, r := range snap.UpstreamRules {
		key := strings.ToLower(strings.TrimSpace(prov))
		if key == "" {
			continue
		}
		allowed := make(map[config.ClientType]struct{}, len(r.AllowedClients))
		for _, c := range r.AllowedClients {
			ct := config.ClientType(strings.ToLower(strings.TrimSpace(c)))
			if ct != "" {
				allowed[ct] = struct{}{}
			}
		}
		upRules[key] = &config.CompiledUpstreamRule{
			Provider:        key,
			CredentialScope: config.NormalizeEnum(r.CredentialScope, config.ScopeOAuthOnly),
			AllowedClients:  allowed,
			AllowedList:     append([]string(nil), r.AllowedClients...),
			DetectionLevel:  snap.DetectionLevel,
			Action:          config.NormalizeEnum(r.Action, config.ActionReject),
		}
	}

	wl := make(map[string]struct{}, len(snap.WhitelistCallers))
	for _, w := range snap.WhitelistCallers {
		if s := strings.TrimSpace(w); s != "" {
			wl[s] = struct{}{}
		}
	}

	banned := make(map[string]protocol.DecisionEntry, len(snap.BannedCallers))
	for k, v := range snap.BannedCallers {
		banned[k] = v
	}
	degraded := make(map[string]protocol.DecisionEntry, len(snap.DegradedCallers))
	for k, v := range snap.DegradedCallers {
		degraded[k] = v
	}
	dailyPaused := make(map[string]time.Time, len(snap.DailyBudgetPausedAuths))
	for k, v := range snap.DailyBudgetPausedAuths {
		if id := strings.TrimSpace(k); id != "" && !v.IsZero() {
			dailyPaused[id] = v
		}
	}
	callerAliases := make(map[string]string, len(snap.CallerAliases))
	for k, v := range snap.CallerAliases {
		if key := strings.TrimSpace(k); key != "" && strings.TrimSpace(v) != "" {
			callerAliases[key] = strings.TrimSpace(v)
		}
	}

	callerHdrs := snap.CallerIDHeaders
	if len(callerHdrs) == 0 {
		callerHdrs = []string{"X-Guard-Caller-Id"}
	}
	ipHdrs := snap.TrustedIPHeaders
	if len(ipHdrs) == 0 {
		ipHdrs = []string{"X-Guard-Real-IP", "CF-Connecting-IP", "X-Real-IP", "X-Forwarded-For"}
	}

	cfKeywords := make([]string, 0, len(snap.ContentFilterAutoBan.Keywords))
	cfKeywordsLower := make([]string, 0, len(snap.ContentFilterAutoBan.Keywords))
	for _, kw := range snap.ContentFilterAutoBan.Keywords {
		if kw = strings.TrimSpace(kw); kw != "" {
			cfKeywords = append(cfKeywords, kw)
			cfKeywordsLower = append(cfKeywordsLower, strings.ToLower(kw))
		}
	}
	cfThreshold := snap.ContentFilterAutoBan.Threshold
	if cfThreshold <= 0 {
		cfThreshold = 1
	}

	return &CompiledSnapshot{
		Raw: snap,
		CompiledCfg: &config.CompiledConfig{
			Raw: config.PluginConfig{
				GlobalMode:      snap.GlobalMode,
				DetectionLevel:  snap.DetectionLevel,
				ErrorDetailMode: snap.ErrorDetailMode,
				RejectStatus:    snap.RejectStatus,
				CustomConflicts: append([]config.CustomConflictRule(nil), snap.CustomConflicts...),
			},
			UpstreamRules: upRules,
			CustomClients: compiledCustomClients,
		},
		UpstreamRules:               upRules,
		Whitelist:                   wl,
		Banned:                      banned,
		Degraded:                    degraded,
		DailyBudgetPaused:           dailyPaused,
		CallerAliases:               callerAliases,
		CallerIDHeaders:             callerHdrs,
		TrustedIPHeaders:            ipHdrs,
		ContentFilterAutoBanEnabled: snap.ContentFilterAutoBan.Enabled && len(cfKeywordsLower) > 0,
		ContentFilterKeywords:       cfKeywords,
		ContentFilterKeywordsLower:  cfKeywordsLower,
		ContentFilterThreshold:      cfThreshold,
		FromCP:                      fromCP,
		LoadedAt:                    now,
	}
}

// EffectiveMode resolves the effective enforcement mode for nodeID (per-node override or global_mode).
func (s *CompiledSnapshot) EffectiveMode(nodeID string) string {
	if s == nil {
		return config.GlobalModeAudit
	}
	return s.Raw.EffectiveModeForNode(nodeID)
}

// IsWhitelisted checks exact, stripped, and hdr:-prefixed caller IDs in O(1).
func (s *CompiledSnapshot) IsWhitelisted(callerID string) bool {
	if s == nil || callerID == "" {
		return false
	}
	if _, ok := s.Whitelist[callerID]; ok {
		return true
	}
	trimmed := strings.TrimPrefix(callerID, "hdr:")
	if trimmed != callerID {
		if _, ok := s.Whitelist[trimmed]; ok {
			return true
		}
	}
	return false
}

// LookupBanned returns an active block decision for callerID if present and unexpired.
func (s *CompiledSnapshot) LookupBanned(callerID string, now time.Time) (protocol.DecisionEntry, bool) {
	return lookupDecision(s.Banned, callerID, now)
}

// LookupDegraded returns an active degrade decision for callerID if present and unexpired.
func (s *CompiledSnapshot) LookupDegraded(callerID string, now time.Time) (protocol.DecisionEntry, bool) {
	return lookupDecision(s.Degraded, callerID, now)
}

// LookupDailyBudgetPause reports whether authID is currently paused by its daily equivalent USD cap.
func (s *CompiledSnapshot) LookupDailyBudgetPause(authID string, now time.Time) (time.Time, bool) {
	if s == nil || len(s.DailyBudgetPaused) == 0 {
		return time.Time{}, false
	}
	id := strings.TrimSpace(authID)
	if id == "" {
		return time.Time{}, false
	}
	if resumeAt, ok := s.DailyBudgetPaused[id]; ok && resumeAt.After(now) {
		return resumeAt, true
	}
	return time.Time{}, false
}

// ResolveCallerAlias normalizes multi-key wire caller IDs (e.g. hdr:tk_xxx) to canonical user:<id>
// so per-caller rate limits merge all tokens owned by the same user.
func (s *CompiledSnapshot) ResolveCallerAlias(callerID string) string {
	if s == nil || len(s.CallerAliases) == 0 || callerID == "" {
		return callerID
	}
	if mapped, ok := s.CallerAliases[callerID]; ok && mapped != "" {
		return mapped
	}
	trimmed := strings.TrimPrefix(callerID, "hdr:")
	if trimmed != callerID {
		if mapped, ok := s.CallerAliases[trimmed]; ok && mapped != "" {
			return mapped
		}
	} else if mapped, ok := s.CallerAliases["hdr:"+callerID]; ok && mapped != "" {
		return mapped
	}
	return callerID
}

func lookupDecision(m map[string]protocol.DecisionEntry, callerID string, now time.Time) (protocol.DecisionEntry, bool) {
	if len(m) == 0 || callerID == "" {
		return protocol.DecisionEntry{}, false
	}
	candidates := []string{callerID}
	trimmed := strings.TrimPrefix(callerID, "hdr:")
	if trimmed != callerID {
		candidates = append(candidates, trimmed)
	} else {
		candidates = append(candidates, "hdr:"+callerID)
	}
	for _, k := range candidates {
		if d, ok := m[k]; ok && d.Active {
			if d.ExpiresAt == nil || d.ExpiresAt.After(now) {
				return d, true
			}
		}
	}
	return protocol.DecisionEntry{}, false
}
