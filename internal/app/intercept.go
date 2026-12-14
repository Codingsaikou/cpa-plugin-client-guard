package app

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/alert"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/audit"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/behavior"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/identity"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/policy"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/upstream"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func (e *GuardEngine) EvaluateBeforeAuth(req InterceptRequest, simulated bool) EvalOutcome {
	cfg := e.CurrentConfig()
	if cfg == nil {
		return EvalOutcome{}
	}

	apiKey := identity.ExtractClientAPIKey(req.Headers)
	kMask := config.MaskAPIKey(apiKey)
	kFP := config.KeyFingerprint(apiKey, req.CallerScope)
	requestPath := metadataString(req.Metadata, "request_path")

	if cfg.Raw.GlobalMode == config.GlobalModeBypass {
		evt := audit.Event{
			Timestamp:       e.Now().UTC(),
			RequestID:       req.RequestID,
			TraceID:         req.TraceID,
			Phase:           "before_auth",
			GlobalMode:      config.GlobalModeBypass,
			KeyMask:         kMask,
			KeyFingerprint:  kFP,
			EntryProtocol:   req.SourceFormat,
			RequestedModel:  req.RequestedModel,
			DetectedClient:  config.ClientGeneric,
			Confidence:      "skipped",
			MatchedRule:     "global_mode:bypass",
			RuleAction:      config.GlobalModeBypass,
			EffectiveAction: config.GlobalModeBypass,
			Reason:          "global mode is bypass",
			Simulated:       simulated,
		}
		if !simulated {
			e.RecordDecision(evt, false)
		}
		return EvalOutcome{Event: evt}
	}

	keyRule := cfg.MatchKeyRule(apiKey)
	keyLevel := cfg.Raw.DetectionLevel
	if keyRule != nil && keyRule.DetectionLevel != "" {
		keyLevel = keyRule.DetectionLevel
	}

	neededLevels := policy.CollectNeededDetectionLevels(cfg, keyLevel)
	profilesByLevel := make(map[string]identity.ClientProfile, len(neededLevels))
	for lvl := range neededLevels {
		profilesByLevel[lvl] = identity.Detect(req.SourceFormat, requestPath, req.Headers, req.Body, lvl, cfg)
	}
	profile := profilesByLevel[keyLevel]

	keyLabel := ""
	ruleName := "defaults.key_policy"
	ruleAction := config.ActionAllow
	if keyRule != nil {
		keyLabel = keyRule.Label
		ruleName = keyRule.Name
		ruleAction = keyRule.Action
	}

	violation := false
	reason := "key policy allows detected client"
	if keyRule != nil && len(keyRule.AllowedClients) > 0 && ruleAction != config.ActionAllow {
		if _, allowed := keyRule.AllowedClients[profile.ClientType]; !allowed {
			violation = true
			reason = policy.BuildMismatchReason("API key binding", keyRule.AllowedList, profile)
		}
	}

	effectiveAction := config.ActionAllow
	if violation {
		effectiveAction = policy.ResolveEffectiveAction(cfg.Raw.GlobalMode, ruleAction)
	}

	evt := audit.Event{
		Timestamp:       e.Now().UTC(),
		RequestID:       req.RequestID,
		TraceID:         req.TraceID,
		Phase:           "before_auth",
		GlobalMode:      cfg.Raw.GlobalMode,
		KeyMask:         kMask,
		KeyFingerprint:  kFP,
		KeyLabel:        keyLabel,
		EntryProtocol:   profile.EntryProtocol,
		RequestedModel:  req.RequestedModel,
		DetectedClient:  profile.ClientType,
		ClaimedClient:   profile.ClaimedClient,
		Subclient:       profile.Subclient,
		Confidence:      profile.Confidence,
		MatchedSignals:  profile.MatchedSignals,
		ConflictSignals: profile.ConflictSignals,
		MatchedRule:     ruleName,
		RuleAction:      ruleAction,
		EffectiveAction: effectiveAction,
		Reason:          reason,
		Simulated:       simulated,
	}

	if violation && effectiveAction == config.ActionReject {
		if !simulated {
			e.RecordDecision(evt, true)
			e.emitHostLog(req.HostCallbackID, evt)
		}
		return EvalOutcome{
			Event:          evt,
			Terminate:      true,
			TerminateScope: "request",
			StatusCode:     cfg.Raw.RejectStatus,
			ResponseHeader: http.Header{"Content-Type": []string{"application/json; charset=utf-8"}},
			ResponseBody:   policy.BuildRejectResponseBody(req.SourceFormat, cfg.Raw.ErrorDetailMode, reason),
		}
	}

	var bRes behavior.EvalResult
	var bResPtr *behavior.EvalResult
	if e.behavior != nil {
		bRes = e.behavior.EvaluateBeforeAuth(cfg, behavior.RequestInput{
			RequestID:    req.RequestID,
			TraceID:      req.TraceID,
			CallerScope:  req.CallerScope,
			SourceFormat: req.SourceFormat,
			Headers:      req.Headers,
			Body:         req.Body,
		}, apiKey, kMask, kFP, keyLabel, profile, simulated)
		if bRes.Evaluated {
			cpRes := bRes
			bResPtr = &cpRes
			evt.CallerID = bRes.CallerID
			evt.ClientIP = bRes.ClientIP
			evt.DeviceID = bRes.DeviceID
			evt.RiskScore = bRes.RiskScore
			evt.RiskLevel = bRes.RiskLevel
			evt.RiskTags = bRes.RiskTags
			if !simulated && bRes.AlertEvent != nil && e.alerts != nil {
				bRes.AlertEvent.PluginID = e.CurrentPluginID()
				bRes.AlertEvent.NodeID = e.CurrentNodeID()
				e.alerts.Enqueue(cfg.Raw.Alerting, *bRes.AlertEvent)
			}
		}
	}

	behaviorTriggered := bRes.Evaluated && (bRes.Terminate || bRes.EffectiveAction == config.ActionAudit || bRes.EffectiveAction == config.ActionDegrade || bRes.EffectiveAction == config.ActionRateLimit || bRes.EffectiveAction == config.ActionReject)
	if !violation && behaviorTriggered {
		evt.MatchedRule = bRes.RuleName
		evt.RuleAction = bRes.RuleAction
		evt.EffectiveAction = bRes.EffectiveAction
		evt.Reason = bRes.Reason
	} else if violation && bRes.Terminate {
		evt.MatchedRule = bRes.RuleName
		evt.RuleAction = bRes.RuleAction
		evt.EffectiveAction = bRes.EffectiveAction
		evt.Reason = bRes.Reason
	}

	recorded := violation || behaviorTriggered
	if !simulated && !bRes.Terminate {
		e.PutRequestState(req.RequestID, CachedRequestState{
			APIKey:              apiKey,
			KeyMask:             kMask,
			KeyFingerprint:      kFP,
			KeyLabel:            keyLabel,
			KeyRule:             keyRule,
			Profile:             profile,
			ProfilesByLevel:     profilesByLevel,
			RequestedModel:      req.RequestedModel,
			EntryProtocol:       profile.EntryProtocol,
			BeforeEventRecorded: recorded,
			CallerID:            bRes.CallerID,
			ClientIP:            bRes.ClientIP,
			DeviceID:            bRes.DeviceID,
			RiskScore:           bRes.RiskScore,
			RiskLevel:           bRes.RiskLevel,
			RiskTags:            bRes.RiskTags,
			RiskDegraded:        bRes.DegradeOAuth,
		})
	}

	if recorded && !simulated {
		e.RecordDecision(evt, true)
		e.emitHostLog(req.HostCallbackID, evt)
	}

	if bRes.Terminate {
		respHdr := http.Header{"Content-Type": []string{"application/json; charset=utf-8"}}
		var respBody []byte
		if bRes.StatusCode == http.StatusTooManyRequests {
			if bRes.RetryAfterSeconds > 0 {
				respHdr.Set("Retry-After", strconv.Itoa(bRes.RetryAfterSeconds))
			}
			respBody = policy.BuildRateLimitResponseBody(req.SourceFormat, cfg.Raw.ErrorDetailMode, bRes.Reason)
		} else {
			respBody = policy.BuildRejectResponseBody(req.SourceFormat, cfg.Raw.ErrorDetailMode, bRes.Reason)
		}
		return EvalOutcome{
			Event:          evt,
			Behavior:       bResPtr,
			Terminate:      true,
			TerminateScope: "request",
			StatusCode:     bRes.StatusCode,
			ResponseHeader: respHdr,
			ResponseBody:   respBody,
		}
	}

	return EvalOutcome{Event: evt, Behavior: bResPtr}
}

func (e *GuardEngine) EvaluateAfterAuth(req InterceptRequest, simulated bool) EvalOutcome {
	cfg := e.CurrentConfig()
	if cfg == nil || cfg.Raw.GlobalMode == config.GlobalModeBypass {
		return EvalOutcome{}
	}

	cached, hasCached := e.GetRequestState(req.RequestID)
	if !hasCached {
		apiKey := identity.ExtractClientAPIKey(req.Headers)
		keyRule := cfg.MatchKeyRule(apiKey)
		detectLevel := cfg.Raw.DetectionLevel
		if keyRule != nil && keyRule.DetectionLevel != "" {
			detectLevel = keyRule.DetectionLevel
		}
		requestPath := metadataString(req.Metadata, "request_path")
		profile := identity.Detect(req.SourceFormat, requestPath, req.Headers, req.Body, detectLevel, cfg)
		cached = CachedRequestState{
			APIKey:         apiKey,
			KeyMask:        config.MaskAPIKey(apiKey),
			KeyFingerprint: config.KeyFingerprint(apiKey, req.CallerScope),
			KeyRule:        keyRule,
			Profile:        profile,
			RequestedModel: req.RequestedModel,
			EntryProtocol:  profile.EntryProtocol,
		}
		if keyRule != nil {
			cached.KeyLabel = keyRule.Label
		}
	}

	selectedAuthID := metadataString(req.Metadata, "selected_auth_id")
	selectedAuthIndex := metadataString(req.Metadata, "selected_auth_index")
	targetProvider := config.CanonicalProviderKey(req.ToFormat)
	targetAuthType := strings.ToLower(strings.TrimSpace(metadataString(req.Metadata, "sim_auth_type")))
	if simProvider := strings.TrimSpace(metadataString(req.Metadata, "sim_provider")); simProvider != "" {
		targetProvider = config.CanonicalProviderKey(simProvider)
	}
	if !simulated && selectedAuthIndex != "" {
		if meta, okMeta := e.ResolveAuthMeta(selectedAuthIndex); okMeta {
			if meta.Provider != "" {
				targetProvider = config.CanonicalProviderKey(meta.Provider)
			}
			if meta.AccountType != "" {
				targetAuthType = meta.AccountType
			}
			if selectedAuthID == "" {
				selectedAuthID = meta.AuthID
			}
		}
	}
	if targetAuthType == "" {
		inferredProvider, inferredType := identity.InferAuthFromID(selectedAuthID)
		if targetProvider == "" && inferredProvider != "" {
			targetProvider = config.CanonicalProviderKey(inferredProvider)
		}
		targetAuthType = inferredType
	}
	if targetAuthType == "" {
		targetAuthType = "unknown"
	}

	if !simulated && req.RequestID != "" {
		e.updateRequestUpstream(req.RequestID, targetProvider, selectedAuthID, targetAuthType, req.Model, false)
	}

	if e.behavior != nil {
		bTrig, bScope, bRule, bEffAction, bReason := e.behavior.CheckAfterAuth(
			cfg, req.RequestID, cached.CallerID, selectedAuthID, targetAuthType,
			cached.RiskDegraded, cached.RiskScore, cached.RiskTags, simulated,
		)
		if bTrig {
			bEvt := e.buildAfterEvent(cfg, req, cached, cached.Profile, targetProvider, selectedAuthID, targetAuthType, bRule, config.ActionFallback, bEffAction, bReason, simulated)
			if !simulated {
				e.RecordDecision(bEvt, true)
				e.emitHostLog(req.HostCallbackID, bEvt)
			}
			if bEffAction == config.ActionFallback && bScope == "credential" {
				if !simulated && req.RequestID != "" {
					e.updateRequestUpstream(req.RequestID, targetProvider, selectedAuthID, targetAuthType, req.Model, true)
				}
				return EvalOutcome{
					Event:          bEvt,
					Terminate:      true,
					TerminateScope: "credential",
					StatusCode:     http.StatusTooManyRequests,
					ResponseHeader: http.Header{"Content-Type": []string{"application/json; charset=utf-8"}},
					ResponseBody:   policy.BuildRateLimitResponseBody(req.SourceFormat, cfg.Raw.ErrorDetailMode, bReason+" (no compatible fallback credential available)"),
				}
			}
		}
	}

	if cached.KeyRule != nil && cached.KeyRule.BypassUpstreamCheck {
		evt := e.buildAfterEvent(cfg, req, cached, cached.Profile, targetProvider, selectedAuthID, targetAuthType, cached.KeyRule.Name, config.ActionAllow, config.ActionAllow, "key rule bypasses upstream check", simulated)
		if !simulated && !cached.BeforeEventRecorded {
			e.RecordDecision(evt, false)
		}
		return EvalOutcome{Event: evt}
	}

	upstreamRule := cfg.MatchUpstreamRule(targetProvider)
	upstreamLevel := cfg.Raw.DetectionLevel
	if upstreamRule != nil && upstreamRule.DetectionLevel != "" {
		upstreamLevel = upstreamRule.DetectionLevel
	}
	profile := cached.profileForLevel(upstreamLevel)
	if !hasCached {
		requestPath := metadataString(req.Metadata, "request_path")
		profile = identity.Detect(req.SourceFormat, requestPath, req.Headers, req.Body, upstreamLevel, cfg)
	}

	if upstreamRule == nil || upstreamRule.CredentialScope == config.ScopeOff {
		evt := e.buildAfterEvent(cfg, req, cached, profile, targetProvider, selectedAuthID, targetAuthType, "upstream:"+targetProvider, config.ActionAllow, config.ActionAllow, "upstream protection disabled", simulated)
		if !simulated && !cached.BeforeEventRecorded {
			e.RecordDecision(evt, false)
		}
		return EvalOutcome{Event: evt}
	}

	if upstreamRule.CredentialScope == config.ScopeOAuthOnly && targetAuthType != "oauth" && targetAuthType != "unknown" {
		evt := e.buildAfterEvent(cfg, req, cached, profile, targetProvider, selectedAuthID, targetAuthType, "upstream:"+upstreamRule.Provider, config.ActionAllow, config.ActionAllow, "credential is non-oauth and scope is oauth_only", simulated)
		if !simulated && !cached.BeforeEventRecorded {
			e.RecordDecision(evt, false)
		}
		return EvalOutcome{Event: evt}
	}

	ruleAction := upstreamRule.Action
	if cached.KeyRule != nil && cached.KeyRule.UpstreamActionOverride != "" {
		ruleAction = cached.KeyRule.UpstreamActionOverride
	}

	violation := false
	reason := "client matches upstream policy"
	if len(upstreamRule.AllowedClients) > 0 && ruleAction != config.ActionAllow {
		if _, allowed := upstreamRule.AllowedClients[profile.ClientType]; !allowed {
			violation = true
			reason = policy.BuildMismatchReason(
				fmt.Sprintf("upstream %s (%s)", targetProvider, targetAuthType),
				upstreamRule.AllowedList,
				profile,
			)
		}
	}

	effectiveAction := config.ActionAllow
	if violation {
		effectiveAction = policy.ResolveEffectiveAction(cfg.Raw.GlobalMode, ruleAction)
	}

	evt := e.buildAfterEvent(cfg, req, cached, profile, targetProvider, selectedAuthID, targetAuthType, "upstream:"+upstreamRule.Provider, ruleAction, effectiveAction, reason, simulated)

	if !simulated && (violation || !cached.BeforeEventRecorded) {
		e.RecordDecision(evt, violation)
		if violation {
			e.emitHostLog(req.HostCallbackID, evt)
		}
	}

	if !violation {
		return EvalOutcome{Event: evt}
	}

	switch effectiveAction {
	case config.ActionReject:
		if !simulated && req.RequestID != "" {
			e.updateRequestUpstream(req.RequestID, targetProvider, selectedAuthID, targetAuthType, req.Model, true)
			if e.behavior != nil {
				e.behavior.ReleaseRequestLeases(req.RequestID)
			}
		}
		return EvalOutcome{
			Event:          evt,
			Terminate:      true,
			TerminateScope: "request",
			StatusCode:     cfg.Raw.RejectStatus,
			ResponseHeader: http.Header{"Content-Type": []string{"application/json; charset=utf-8"}},
			ResponseBody:   policy.BuildRejectResponseBody(req.SourceFormat, cfg.Raw.ErrorDetailMode, reason),
		}
	case config.ActionFallback:
		if !simulated && req.RequestID != "" {
			e.updateRequestUpstream(req.RequestID, targetProvider, selectedAuthID, targetAuthType, req.Model, true)
			if e.behavior != nil {
				e.behavior.ReleaseAuthLease(req.RequestID)
			}
		}
		return EvalOutcome{
			Event:          evt,
			Terminate:      true,
			TerminateScope: "credential",
			StatusCode:     cfg.Raw.RejectStatus,
			ResponseHeader: http.Header{"Content-Type": []string{"application/json; charset=utf-8"}},
			ResponseBody:   policy.BuildRejectResponseBody(req.SourceFormat, cfg.Raw.ErrorDetailMode, reason+" (no compatible fallback credential available)"),
		}
	default:
		return EvalOutcome{Event: evt}
	}
}

func (e *GuardEngine) HandleRequestComplete(req CompletionRequest) {
	if req.RequestID == "" {
		return
	}
	if cached, okCached := e.GetRequestState(req.RequestID); okCached && !cached.TerminatedLocally {
		if req.StatusCode >= 400 || strings.TrimSpace(req.Error) != "" || strings.EqualFold(strings.TrimSpace(string(req.Outcome)), "error") {
			e.recordUpstreamCompletion(req, cached)
		}
	}
	if e.behavior != nil {
		e.behavior.ReleaseRequestLeases(req.RequestID)
	}
	e.DeleteRequestState(req.RequestID)
}

func (e *GuardEngine) HandleUsageRecord(rec pluginapi.UsageRecord) {
	cfg := e.CurrentConfig()
	if e.behavior != nil && cfg != nil {
		if alertEvt := e.behavior.HandleUsage(cfg, rec); alertEvt != nil && e.alerts != nil {
			alertEvt.PluginID = e.CurrentPluginID()
			alertEvt.NodeID = e.CurrentNodeID()
			e.alerts.Enqueue(cfg.Raw.Alerting, *alertEvt)
		}
	}
}

func (e *GuardEngine) recordUpstreamCompletion(req CompletionRequest, cached CachedRequestState) {
	cfg := e.CurrentConfig()
	if cfg == nil || !cfg.Raw.UpstreamMonitor.Enabled || e.upstream == nil {
		return
	}
	upstreamModel := strings.TrimSpace(req.Model)
	if upstreamModel == "" {
		upstreamModel = strings.TrimSpace(cached.UpstreamModel)
	}
	requestedModel := strings.TrimSpace(req.RequestedModel)
	if requestedModel == "" {
		requestedModel = strings.TrimSpace(cached.RequestedModel)
	}
	callerID := strings.TrimSpace(cached.CallerID)
	if callerID == "" && cached.KeyFingerprint != "" {
		callerID = "key:" + cached.KeyFingerprint
	}

	inc, shouldIsolate := e.upstream.Record(cfg, e.CurrentNodeID(), upstream.CompletionInput{
		RequestID:      req.RequestID,
		TraceID:        req.TraceID,
		StatusCode:     req.StatusCode,
		Outcome:        string(req.Outcome),
		Error:          req.Error,
		TargetProvider: cached.TargetProvider,
		TargetAuthID:   cached.TargetAuthID,
		TargetAuthType: cached.TargetAuthType,
		UpstreamModel:  upstreamModel,
		RequestedModel: requestedModel,
		CallerID:       callerID,
		KeyMask:        cached.KeyMask,
		KeyLabel:       cached.KeyLabel,
		ClientIP:       cached.ClientIP,
		DetectedClient: cached.Profile.ClientType,
	})

	autoIsolated := false
	if shouldIsolate &&
		cfg.Raw.UpstreamMonitor.AutoIsolateEnabled &&
		cfg.Raw.GlobalMode == config.GlobalModeEnforce &&
		cfg.Raw.BehaviorGuard.Mode == config.BehaviorModeEnforce &&
		inc.CallerID != "" &&
		e.behavior != nil {
		if _, whitelisted := cfg.Behavior.WhitelistSet[inc.CallerID]; !whitelisted {
			dur := cfg.Raw.UpstreamMonitor.IsolateDurationMinutes
			if dur <= 0 {
				dur = 10
			}
			banReason := fmt.Sprintf("auto-isolated: repeated upstream %s errors on %s (%s)", inc.Category, inc.TargetProvider, config.FallbackText(inc.TargetAuthID, "unknown-auth"))
			if _, errBan := e.behavior.ApplyCallerAction(inc.CallerID, "ban", dur, banReason); errBan == nil {
				autoIsolated = true
				inc.AutoIsolated = true
				e.upstream.MarkAutoIsolated(inc.ID)
			}
		}
	}

	if inc.Category != upstream.CategoryRateLimit {
		effAction := "upstream_error"
		riskLevel := config.RiskLevelWarn
		if inc.Category == upstream.CategoryPoison {
			effAction = "upstream_poison"
			riskLevel = config.RiskLevelBlock
		}
		reason := fmt.Sprintf("HTTP %d (%s): %s", inc.StatusCode, inc.Category, inc.ErrorSummary)
		if autoIsolated {
			reason += fmt.Sprintf(" [auto-isolated %dm]", cfg.Raw.UpstreamMonitor.IsolateDurationMinutes)
		}
		evt := audit.Event{
			Timestamp:       inc.Timestamp,
			RequestID:       req.RequestID,
			TraceID:         req.TraceID,
			Phase:           "complete",
			GlobalMode:      cfg.Raw.GlobalMode,
			KeyMask:         cached.KeyMask,
			KeyFingerprint:  cached.KeyFingerprint,
			KeyLabel:        cached.KeyLabel,
			EntryProtocol:   cached.EntryProtocol,
			RequestedModel:  inc.RequestedModel,
			UpstreamModel:   inc.UpstreamModel,
			DetectedClient:  cached.Profile.ClientType,
			ClaimedClient:   cached.Profile.ClaimedClient,
			Subclient:       cached.Profile.Subclient,
			Confidence:      cached.Profile.Confidence,
			TargetProvider:  inc.TargetProvider,
			TargetAuthID:    inc.TargetAuthID,
			TargetAuthType:  inc.TargetAuthType,
			MatchedRule:     "upstream_monitor:" + inc.Category,
			RuleAction:      effAction,
			EffectiveAction: effAction,
			Reason:          reason,
			CallerID:        inc.CallerID,
			ClientIP:        inc.ClientIP,
			DeviceID:        cached.DeviceID,
			RiskScore:       cached.RiskScore,
			RiskLevel:       riskLevel,
			RiskTags:        []string{"upstream_" + inc.Category},
		}
		e.appendAuditEventOnly(evt)
		e.emitHostLog(req.HostCallbackID, evt)
	}

	if cfg.Raw.UpstreamMonitor.AlertOnPoison && (inc.Category == upstream.CategoryPoison || autoIsolated) && e.alerts != nil {
		callerDisp := config.FallbackText(inc.KeyMask, inc.CallerID)
		if inc.KeyLabel != "" {
			callerDisp = callerDisp + " (" + inc.KeyLabel + ")"
		}
		action := "upstream_poison"
		if autoIsolated {
			action = "upstream_poison_isolated"
		}
		e.alerts.Enqueue(cfg.Raw.Alerting, alert.Event{
			Timestamp:      inc.Timestamp,
			PluginID:       e.CurrentPluginID(),
			NodeID:         inc.NodeID,
			CallerID:       inc.CallerID,
			CallerDisplay:  callerDisp,
			ClientIP:       inc.ClientIP,
			RiskScore:      100,
			RiskLevel:      config.RiskLevelBlock,
			Action:         action,
			RiskTags:       []string{"upstream_" + inc.Category},
			Reason:         inc.ErrorSummary,
			TargetProvider: inc.TargetProvider,
			TargetAuthID:   inc.TargetAuthID,
			TargetAuthType: inc.TargetAuthType,
			TraceID:        inc.TraceID,
			StatusCode:     inc.StatusCode,
			DetectedClient: string(inc.DetectedClient),
			UpstreamModel:  inc.UpstreamModel,
			AutoIsolated:   autoIsolated,
		})
	}
}

func (e *GuardEngine) buildAfterEvent(
	cfg *config.CompiledConfig,
	req InterceptRequest,
	cached CachedRequestState,
	profile identity.ClientProfile,
	targetProvider, targetAuthID, targetAuthType, matchedRule, ruleAction, effectiveAction, reason string,
	simulated bool,
) audit.Event {
	return audit.Event{
		Timestamp:       e.Now().UTC(),
		RequestID:       req.RequestID,
		TraceID:         req.TraceID,
		Phase:           "after_auth",
		GlobalMode:      cfg.Raw.GlobalMode,
		KeyMask:         cached.KeyMask,
		KeyFingerprint:  cached.KeyFingerprint,
		KeyLabel:        cached.KeyLabel,
		EntryProtocol:   cached.EntryProtocol,
		RequestedModel:  cached.RequestedModel,
		UpstreamModel:   req.Model,
		DetectedClient:  profile.ClientType,
		ClaimedClient:   profile.ClaimedClient,
		Subclient:       profile.Subclient,
		Confidence:      profile.Confidence,
		MatchedSignals:  profile.MatchedSignals,
		ConflictSignals: profile.ConflictSignals,
		TargetProvider:  targetProvider,
		TargetAuthID:    targetAuthID,
		TargetAuthType:  targetAuthType,
		MatchedRule:     matchedRule,
		RuleAction:      ruleAction,
		EffectiveAction: effectiveAction,
		Reason:          reason,
		CallerID:        cached.CallerID,
		ClientIP:        cached.ClientIP,
		DeviceID:        cached.DeviceID,
		RiskScore:       cached.RiskScore,
		RiskLevel:       cached.RiskLevel,
		RiskTags:        cached.RiskTags,
		Simulated:       simulated,
	}
}

func (e *GuardEngine) emitHostLog(callbackID string, evt audit.Event) {
	if e.host == nil {
		return
	}
	level := "warn"
	if evt.EffectiveAction == config.ActionAudit {
		level = "info"
	}
	e.host.Log(callbackID, level, "client-guard policy event", map[string]any{
		"phase":            evt.Phase,
		"action":           evt.EffectiveAction,
		"rule":             evt.MatchedRule,
		"client":           string(evt.DetectedClient),
		"claimed_client":   string(evt.ClaimedClient),
		"key_mask":         evt.KeyMask,
		"key_fp":           evt.KeyFingerprint,
		"target_provider":  evt.TargetProvider,
		"target_auth_type": evt.TargetAuthType,
		"reason":           evt.Reason,
	})
}

func metadataString(meta map[string]any, key string) string {
	if len(meta) == 0 {
		return ""
	}
	if raw, ok := meta[key]; ok {
		if str, okStr := raw.(string); okStr {
			return strings.TrimSpace(str)
		}
	}
	return ""
}
