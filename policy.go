package main

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type evalOutcome struct {
	Event          AuditEvent
	Behavior       *BehaviorEvalResult
	Terminate      bool
	TerminateScope string
	StatusCode     int
	ResponseBody   []byte
	ResponseHeader http.Header
}

func (e *engine) handleInterceptBefore(raw []byte) ([]byte, error) {
	var req rpcInterceptRequest
	if len(raw) > 0 {
		if errUnmarshal := json.Unmarshal(raw, &req); errUnmarshal != nil {
			return nil, fmt.Errorf("decode request.intercept_before: %w", errUnmarshal)
		}
	}

	outcome := e.evaluateBeforeAuth(req, false)
	if !outcome.Terminate {
		// Return empty response so CPA avoids copying or reallocating request headers/body.
		return okEnvelope(pluginapi.RequestInterceptResponse{})
	}
	return okEnvelope(pluginapi.RequestInterceptResponse{
		Terminate:       true,
		StatusCode:      outcome.StatusCode,
		ResponseHeaders: outcome.ResponseHeader,
		ResponseBody:    outcome.ResponseBody,
	})
}

func (e *engine) handleInterceptAfter(raw []byte) ([]byte, error) {
	var req rpcInterceptRequest
	if len(raw) > 0 {
		if errUnmarshal := json.Unmarshal(raw, &req); errUnmarshal != nil {
			return nil, fmt.Errorf("decode request.intercept_after: %w", errUnmarshal)
		}
	}

	outcome := e.evaluateAfterAuth(req, false)
	if !outcome.Terminate {
		return okEnvelope(pluginapi.RequestInterceptResponse{})
	}
	return okEnvelope(pluginapi.RequestInterceptResponse{
		Terminate:       true,
		TerminateScope:  outcome.TerminateScope,
		StatusCode:      outcome.StatusCode,
		ResponseHeaders: outcome.ResponseHeader,
		ResponseBody:    outcome.ResponseBody,
	})
}

func (e *engine) handleRequestComplete(raw []byte) ([]byte, error) {
	var req rpcCompletionRequest
	if len(raw) > 0 {
		if errUnmarshal := json.Unmarshal(raw, &req); errUnmarshal != nil {
			return nil, fmt.Errorf("decode request.complete: %w", errUnmarshal)
		}
	}
	if req.RequestID != "" {
		if cached, okCached := e.getRequestState(req.RequestID); okCached && !cached.terminatedLocally {
			if req.StatusCode >= 400 || strings.TrimSpace(req.Error) != "" || strings.EqualFold(strings.TrimSpace(string(req.Outcome)), "error") {
				e.recordUpstreamCompletion(req, cached)
			}
		}
		if e.behavior != nil {
			e.behavior.ReleaseRequestLeases(req.RequestID)
		}
		e.deleteRequestState(req.RequestID)
	}
	return okEnvelope(map[string]any{})
}

func (e *engine) recordUpstreamCompletion(req rpcCompletionRequest, cached cachedRequestState) {
	cfg := e.currentConfig()
	if cfg == nil || !cfg.raw.UpstreamMonitor.Enabled || e.upstream == nil {
		return
	}
	inc, shouldIsolate := e.upstream.Record(cfg, e.currentNodeID(), req, cached)

	autoIsolated := false
	if shouldIsolate &&
		cfg.raw.UpstreamMonitor.AutoIsolateEnabled &&
		cfg.raw.GlobalMode == GlobalModeEnforce &&
		cfg.raw.BehaviorGuard.Mode == BehaviorModeEnforce &&
		inc.CallerID != "" &&
		e.behavior != nil {
		if _, whitelisted := cfg.behavior.whitelistSet[inc.CallerID]; !whitelisted {
			dur := cfg.raw.UpstreamMonitor.IsolateDurationMinutes
			if dur <= 0 {
				dur = 10
			}
			banReason := fmt.Sprintf("auto-isolated: repeated upstream %s errors on %s (%s)", inc.Category, inc.TargetProvider, fallbackText(inc.TargetAuthID, "unknown-auth"))
			if _, errBan := e.behavior.ApplyCallerAction(inc.CallerID, "ban", dur, banReason); errBan == nil {
				autoIsolated = true
				inc.AutoIsolated = true
				e.upstream.MarkAutoIsolated(inc.ID)
			}
		}
	}

	// Persist poison, 4xx, and 5xx upstream failures into audit trail without double-counting total requests.
	if inc.Category != UpstreamCategoryRateLimit {
		effAction := "upstream_error"
		riskLevel := RiskLevelWarn
		if inc.Category == UpstreamCategoryPoison {
			effAction = "upstream_poison"
			riskLevel = RiskLevelBlock
		}
		reason := fmt.Sprintf("HTTP %d (%s): %s", inc.StatusCode, inc.Category, inc.ErrorSummary)
		if autoIsolated {
			reason += fmt.Sprintf(" [auto-isolated %dm]", cfg.raw.UpstreamMonitor.IsolateDurationMinutes)
		}
		evt := AuditEvent{
			Timestamp:       inc.Timestamp,
			RequestID:       req.RequestID,
			TraceID:         req.TraceID,
			Phase:           "complete",
			GlobalMode:      cfg.raw.GlobalMode,
			KeyMask:         cached.keyMask,
			KeyFingerprint:  cached.keyFingerprint,
			KeyLabel:        cached.keyLabel,
			EntryProtocol:   cached.entryProtocol,
			RequestedModel:  inc.RequestedModel,
			UpstreamModel:   inc.UpstreamModel,
			DetectedClient:  cached.profile.ClientType,
			ClaimedClient:   cached.profile.ClaimedClient,
			Subclient:       cached.profile.Subclient,
			Confidence:      cached.profile.Confidence,
			TargetProvider:  inc.TargetProvider,
			TargetAuthID:    inc.TargetAuthID,
			TargetAuthType:  inc.TargetAuthType,
			MatchedRule:     "upstream_monitor:" + inc.Category,
			RuleAction:      effAction,
			EffectiveAction: effAction,
			Reason:          reason,
			CallerID:        inc.CallerID,
			ClientIP:        inc.ClientIP,
			DeviceID:        cached.deviceID,
			RiskScore:       cached.riskScore,
			RiskLevel:       riskLevel,
			RiskTags:        []string{"upstream_" + inc.Category},
		}
		e.appendAuditEventOnly(evt)
		e.emitHostLog(req.HostCallbackID, evt)
	}

	if cfg.raw.UpstreamMonitor.AlertOnPoison && (inc.Category == UpstreamCategoryPoison || autoIsolated) && e.alerts != nil {
		callerDisp := fallbackText(inc.KeyMask, inc.CallerID)
		if inc.KeyLabel != "" {
			callerDisp = callerDisp + " (" + inc.KeyLabel + ")"
		}
		action := "upstream_poison"
		if autoIsolated {
			action = "upstream_poison_isolated"
		}
		e.alerts.Enqueue(cfg.raw.Alerting, alertEvent{
			Timestamp:      inc.Timestamp,
			PluginID:       e.currentPluginID(),
			NodeID:         inc.NodeID,
			CallerID:       inc.CallerID,
			CallerDisplay:  callerDisp,
			ClientIP:       inc.ClientIP,
			RiskScore:      100,
			RiskLevel:      RiskLevelBlock,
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

func (e *engine) handleUsageRecord(raw []byte) ([]byte, error) {
	var rec pluginapi.UsageRecord
	if len(raw) > 0 {
		if errUnmarshal := json.Unmarshal(raw, &rec); errUnmarshal != nil {
			return nil, fmt.Errorf("decode usage.handle: %w", errUnmarshal)
		}
	}
	cfg := e.currentConfig()
	if e.behavior != nil && cfg != nil {
		if alertEvt := e.behavior.HandleUsage(cfg, rec); alertEvt != nil && e.alerts != nil {
			alertEvt.PluginID = e.currentPluginID()
			e.alerts.Enqueue(cfg.raw.Alerting, *alertEvt)
		}
	}
	return okEnvelope(map[string]any{})
}

func (e *engine) evaluateBeforeAuth(req rpcInterceptRequest, simulated bool) evalOutcome {
	cfg := e.currentConfig()
	if cfg == nil {
		return evalOutcome{}
	}

	apiKey := extractClientAPIKey(req.Headers)
	kMask := maskAPIKey(apiKey)
	kFP := keyFingerprint(apiKey, req.CallerScope)
	requestPath := metadataString(req.Metadata, "request_path")

	if cfg.raw.GlobalMode == GlobalModeBypass {
		evt := AuditEvent{
			Timestamp:       e.now().UTC(),
			RequestID:       req.RequestID,
			TraceID:         req.TraceID,
			Phase:           "before_auth",
			GlobalMode:      GlobalModeBypass,
			KeyMask:         kMask,
			KeyFingerprint:  kFP,
			EntryProtocol:   req.SourceFormat,
			RequestedModel:  req.RequestedModel,
			DetectedClient:  ClientGeneric,
			Confidence:      "skipped",
			MatchedRule:     "global_mode:bypass",
			RuleAction:      GlobalModeBypass,
			EffectiveAction: GlobalModeBypass,
			Reason:          "global mode is bypass",
			Simulated:       simulated,
		}
		if !simulated {
			e.recordDecision(evt, false)
		}
		return evalOutcome{Event: evt}
	}

	keyRule := cfg.matchKeyRule(apiKey)
	keyLevel := cfg.raw.DetectionLevel
	if keyRule != nil && keyRule.detectionLevel != "" {
		keyLevel = keyRule.detectionLevel
	}

	neededLevels := collectNeededDetectionLevels(cfg, keyLevel)
	profilesByLevel := make(map[string]ClientProfile, len(neededLevels))
	for lvl := range neededLevels {
		profilesByLevel[lvl] = detectClient(req.SourceFormat, requestPath, req.Headers, req.Body, lvl, cfg)
	}
	profile := profilesByLevel[keyLevel]

	keyLabel := ""
	ruleName := "defaults.key_policy"
	ruleAction := ActionAllow
	if keyRule != nil {
		keyLabel = keyRule.label
		ruleName = keyRule.name
		ruleAction = keyRule.action
	}

	// Check Rule A: API Key <-> Client binding.
	violation := false
	reason := "key policy allows detected client"
	if keyRule != nil && len(keyRule.allowedClients) > 0 && ruleAction != ActionAllow {
		if _, allowed := keyRule.allowedClients[profile.ClientType]; !allowed {
			violation = true
			reason = buildMismatchReason("API key binding", keyRule.allowedList, profile)
		}
	}

	effectiveAction := ActionAllow
	if violation {
		effectiveAction = resolveEffectiveAction(cfg.raw.GlobalMode, ruleAction)
	}

	evt := AuditEvent{
		Timestamp:       e.now().UTC(),
		RequestID:       req.RequestID,
		TraceID:         req.TraceID,
		Phase:           "before_auth",
		GlobalMode:      cfg.raw.GlobalMode,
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

	// If v1 Rule A rejects immediately, skip acquiring concurrency slots.
	if violation && effectiveAction == ActionReject {
		if !simulated {
			e.recordDecision(evt, true)
			e.emitHostLog(req.HostCallbackID, evt)
		}
		return evalOutcome{
			Event:          evt,
			Terminate:      true,
			TerminateScope: "request",
			StatusCode:     cfg.raw.RejectStatus,
			ResponseHeader: http.Header{"Content-Type": []string{"application/json; charset=utf-8"}},
			ResponseBody:   buildRejectResponseBody(req.SourceFormat, cfg.raw.ErrorDetailMode, reason),
		}
	}

	// Run v2 behavioral risk control (concurrency, multi-IP, anti-proxy, anti-distillation).
	var bRes BehaviorEvalResult
	var bResPtr *BehaviorEvalResult
	if e.behavior != nil {
		bRes = e.behavior.EvaluateBeforeAuth(cfg, req, apiKey, kMask, kFP, keyLabel, profile, simulated)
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
				bRes.AlertEvent.PluginID = e.currentPluginID()
				e.alerts.Enqueue(cfg.raw.Alerting, *bRes.AlertEvent)
			}
		}
	}

	behaviorTriggered := bRes.Evaluated && (bRes.Terminate || bRes.EffectiveAction == ActionAudit || bRes.EffectiveAction == ActionDegrade || bRes.EffectiveAction == ActionRateLimit || bRes.EffectiveAction == ActionReject)
	if !violation && behaviorTriggered {
		evt.MatchedRule = bRes.RuleName
		evt.RuleAction = bRes.RuleAction
		evt.EffectiveAction = bRes.EffectiveAction
		evt.Reason = bRes.Reason
	} else if violation && bRes.Terminate {
		// Hard behavior block/rate-limit takes precedence over a v1 audit warning.
		evt.MatchedRule = bRes.RuleName
		evt.RuleAction = bRes.RuleAction
		evt.EffectiveAction = bRes.EffectiveAction
		evt.Reason = bRes.Reason
	}

	recorded := violation || behaviorTriggered
	if !simulated && !bRes.Terminate {
		e.putRequestState(req.RequestID, cachedRequestState{
			apiKey:              apiKey,
			keyMask:             kMask,
			keyFingerprint:      kFP,
			keyLabel:            keyLabel,
			keyRule:             keyRule,
			profile:             profile,
			profilesByLevel:     profilesByLevel,
			requestedModel:      req.RequestedModel,
			entryProtocol:       profile.EntryProtocol,
			beforeEventRecorded: recorded,
			callerID:            bRes.CallerID,
			clientIP:            bRes.ClientIP,
			deviceID:            bRes.DeviceID,
			riskScore:           bRes.RiskScore,
			riskLevel:           bRes.RiskLevel,
			riskTags:            bRes.RiskTags,
			riskDegraded:        bRes.DegradeOAuth,
		})
	}

	if recorded && !simulated {
		e.recordDecision(evt, true)
		e.emitHostLog(req.HostCallbackID, evt)
	}

	if bRes.Terminate {
		respHdr := http.Header{"Content-Type": []string{"application/json; charset=utf-8"}}
		var respBody []byte
		if bRes.StatusCode == http.StatusTooManyRequests {
			if bRes.RetryAfterSeconds > 0 {
				respHdr.Set("Retry-After", strconv.Itoa(bRes.RetryAfterSeconds))
			}
			respBody = buildRateLimitResponseBody(req.SourceFormat, cfg.raw.ErrorDetailMode, bRes.Reason)
		} else {
			respBody = buildRejectResponseBody(req.SourceFormat, cfg.raw.ErrorDetailMode, bRes.Reason)
		}
		return evalOutcome{
			Event:          evt,
			Behavior:       bResPtr,
			Terminate:      true,
			TerminateScope: "request",
			StatusCode:     bRes.StatusCode,
			ResponseHeader: respHdr,
			ResponseBody:   respBody,
		}
	}

	return evalOutcome{Event: evt, Behavior: bResPtr}
}

func (e *engine) evaluateAfterAuth(req rpcInterceptRequest, simulated bool) evalOutcome {
	cfg := e.currentConfig()
	if cfg == nil {
		return evalOutcome{}
	}
	if cfg.raw.GlobalMode == GlobalModeBypass {
		return evalOutcome{}
	}

	cached, hasCached := e.getRequestState(req.RequestID)
	if !hasCached {
		// Fallback if BeforeAuth did not run (for example, direct unit test or cache eviction).
		apiKey := extractClientAPIKey(req.Headers)
		keyRule := cfg.matchKeyRule(apiKey)
		detectLevel := cfg.raw.DetectionLevel
		if keyRule != nil && keyRule.detectionLevel != "" {
			detectLevel = keyRule.detectionLevel
		}
		requestPath := metadataString(req.Metadata, "request_path")
		profile := detectClient(req.SourceFormat, requestPath, req.Headers, req.Body, detectLevel, cfg)
		cached = cachedRequestState{
			apiKey:         apiKey,
			keyMask:        maskAPIKey(apiKey),
			keyFingerprint: keyFingerprint(apiKey, req.CallerScope),
			keyRule:        keyRule,
			profile:        profile,
			requestedModel: req.RequestedModel,
			entryProtocol:  profile.EntryProtocol,
		}
		if keyRule != nil {
			cached.keyLabel = keyRule.label
		}
	}

	// Determine target provider and credential account type (oauth vs api_key).
	selectedAuthID := metadataString(req.Metadata, "selected_auth_id")
	selectedAuthIndex := metadataString(req.Metadata, "selected_auth_index")
	targetProvider := canonicalProviderKey(req.ToFormat)
	targetAuthType := strings.ToLower(strings.TrimSpace(metadataString(req.Metadata, "sim_auth_type")))
	if simProvider := strings.TrimSpace(metadataString(req.Metadata, "sim_provider")); simProvider != "" {
		targetProvider = canonicalProviderKey(simProvider)
	}
	if !simulated && selectedAuthIndex != "" {
		if meta, okMeta := e.resolveAuthMeta(selectedAuthIndex); okMeta {
			if meta.provider != "" {
				targetProvider = canonicalProviderKey(meta.provider)
			}
			if meta.accountType != "" {
				targetAuthType = meta.accountType
			}
			if selectedAuthID == "" {
				selectedAuthID = meta.authID
			}
		}
	}
	if targetAuthType == "" {
		inferredProvider, inferredType := inferAuthFromID(selectedAuthID)
		if targetProvider == "" && inferredProvider != "" {
			targetProvider = canonicalProviderKey(inferredProvider)
		}
		targetAuthType = inferredType
	}
	if targetAuthType == "" {
		targetAuthType = "unknown"
	}

	if !simulated && req.RequestID != "" {
		e.updateRequestUpstream(req.RequestID, targetProvider, selectedAuthID, targetAuthType, req.Model, false)
	}

	// Evaluate v2 AfterAuth controls (risk-degraded OAuth eviction + per-OAuth concurrency cap)
	// before allowing an OAuth credential to execute.
	if e.behavior != nil {
		bTrig, bScope, bRule, bEffAction, bReason := e.behavior.CheckAfterAuth(
			cfg, req.RequestID, cached.callerID, selectedAuthID, targetAuthType,
			cached.riskDegraded, cached.riskScore, cached.riskTags, simulated,
		)
		if bTrig {
			bEvt := e.buildAfterEvent(cfg, req, cached, cached.profile, targetProvider, selectedAuthID, targetAuthType, bRule, ActionFallback, bEffAction, bReason, simulated)
			if !simulated {
				e.recordDecision(bEvt, true)
				e.emitHostLog(req.HostCallbackID, bEvt)
			}
			if bEffAction == ActionFallback && bScope == "credential" {
				if !simulated && req.RequestID != "" {
					e.updateRequestUpstream(req.RequestID, targetProvider, selectedAuthID, targetAuthType, req.Model, true)
				}
				return evalOutcome{
					Event:          bEvt,
					Terminate:      true,
					TerminateScope: "credential",
					StatusCode:     http.StatusTooManyRequests,
					ResponseHeader: http.Header{"Content-Type": []string{"application/json; charset=utf-8"}},
					ResponseBody:   buildRateLimitResponseBody(req.SourceFormat, cfg.raw.ErrorDetailMode, bReason+" (no compatible fallback credential available)"),
				}
			}
		}
	}

	// Honor explicit key-level bypass of upstream consistency checks.
	if cached.keyRule != nil && cached.keyRule.bypassUpstreamCheck {
		evt := e.buildAfterEvent(cfg, req, cached, cached.profile, targetProvider, selectedAuthID, targetAuthType, cached.keyRule.name, ActionAllow, ActionAllow, "key rule bypasses upstream check", simulated)
		if !simulated && !cached.beforeEventRecorded {
			e.recordDecision(evt, false)
		}
		return evalOutcome{Event: evt}
	}

	upstreamRule := cfg.matchUpstreamRule(targetProvider)
	upstreamLevel := cfg.raw.DetectionLevel
	if upstreamRule != nil && upstreamRule.detectionLevel != "" {
		upstreamLevel = upstreamRule.detectionLevel
	}
	profile := cached.profileForLevel(upstreamLevel)
	if !hasCached {
		requestPath := metadataString(req.Metadata, "request_path")
		profile = detectClient(req.SourceFormat, requestPath, req.Headers, req.Body, upstreamLevel, cfg)
	}

	if upstreamRule == nil || upstreamRule.credentialScope == ScopeOff {
		evt := e.buildAfterEvent(cfg, req, cached, profile, targetProvider, selectedAuthID, targetAuthType, "upstream:"+targetProvider, ActionAllow, ActionAllow, "upstream protection disabled", simulated)
		if !simulated && !cached.beforeEventRecorded {
			e.recordDecision(evt, false)
		}
		return evalOutcome{Event: evt}
	}

	// Check credential scope (oauth_only skips non-OAuth credentials such as API keys).
	if upstreamRule.credentialScope == ScopeOAuthOnly && targetAuthType != "oauth" && targetAuthType != "unknown" {
		evt := e.buildAfterEvent(cfg, req, cached, profile, targetProvider, selectedAuthID, targetAuthType, "upstream:"+upstreamRule.provider, ActionAllow, ActionAllow, "credential is non-oauth and scope is oauth_only", simulated)
		if !simulated && !cached.beforeEventRecorded {
			e.recordDecision(evt, false)
		}
		return evalOutcome{Event: evt}
	}

	ruleAction := upstreamRule.action
	if cached.keyRule != nil && cached.keyRule.upstreamActionOverride != "" {
		ruleAction = cached.keyRule.upstreamActionOverride
	}

	// Evaluate Rule B: Client <-> Upstream consistency.
	violation := false
	reason := "client matches upstream policy"
	if len(upstreamRule.allowedClients) > 0 && ruleAction != ActionAllow {
		if _, allowed := upstreamRule.allowedClients[profile.ClientType]; !allowed {
			violation = true
			reason = buildMismatchReason(
				fmt.Sprintf("upstream %s (%s)", targetProvider, targetAuthType),
				upstreamRule.allowedList,
				profile,
			)
		}
	}

	effectiveAction := ActionAllow
	if violation {
		effectiveAction = resolveEffectiveAction(cfg.raw.GlobalMode, ruleAction)
	}

	evt := e.buildAfterEvent(cfg, req, cached, profile, targetProvider, selectedAuthID, targetAuthType, "upstream:"+upstreamRule.provider, ruleAction, effectiveAction, reason, simulated)

	if !simulated && (violation || !cached.beforeEventRecorded) {
		// Record every request once unless both phases triggered distinct violations.
		e.recordDecision(evt, violation)
		if violation {
			e.emitHostLog(req.HostCallbackID, evt)
		}
	}

	if !violation {
		return evalOutcome{Event: evt}
	}

	switch effectiveAction {
	case ActionReject:
		if !simulated && req.RequestID != "" {
			e.updateRequestUpstream(req.RequestID, targetProvider, selectedAuthID, targetAuthType, req.Model, true)
			if e.behavior != nil {
				e.behavior.ReleaseRequestLeases(req.RequestID)
			}
		}
		return evalOutcome{
			Event:          evt,
			Terminate:      true,
			TerminateScope: "request",
			StatusCode:     cfg.raw.RejectStatus,
			ResponseHeader: http.Header{"Content-Type": []string{"application/json; charset=utf-8"}},
			ResponseBody:   buildRejectResponseBody(req.SourceFormat, cfg.raw.ErrorDetailMode, reason),
		}
	case ActionFallback:
		if !simulated && req.RequestID != "" {
			e.updateRequestUpstream(req.RequestID, targetProvider, selectedAuthID, targetAuthType, req.Model, true)
			if e.behavior != nil {
				e.behavior.mu.Lock()
				e.behavior.releaseAuthLeaseLocked(req.RequestID)
				e.behavior.mu.Unlock()
			}
		}
		return evalOutcome{
			Event:          evt,
			Terminate:      true,
			TerminateScope: "credential",
			StatusCode:     cfg.raw.RejectStatus,
			ResponseHeader: http.Header{"Content-Type": []string{"application/json; charset=utf-8"}},
			ResponseBody:   buildRejectResponseBody(req.SourceFormat, cfg.raw.ErrorDetailMode, reason+" (no compatible fallback credential available)"),
		}
	default:
		return evalOutcome{Event: evt}
	}
}

func (e *engine) buildAfterEvent(
	cfg *compiledConfig,
	req rpcInterceptRequest,
	cached cachedRequestState,
	profile ClientProfile,
	targetProvider, targetAuthID, targetAuthType, matchedRule, ruleAction, effectiveAction, reason string,
	simulated bool,
) AuditEvent {
	return AuditEvent{
		Timestamp:       e.now().UTC(),
		RequestID:       req.RequestID,
		TraceID:         req.TraceID,
		Phase:           "after_auth",
		GlobalMode:      cfg.raw.GlobalMode,
		KeyMask:         cached.keyMask,
		KeyFingerprint:  cached.keyFingerprint,
		KeyLabel:        cached.keyLabel,
		EntryProtocol:   cached.entryProtocol,
		RequestedModel:  cached.requestedModel,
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
		CallerID:        cached.callerID,
		ClientIP:        cached.clientIP,
		DeviceID:        cached.deviceID,
		RiskScore:       cached.riskScore,
		RiskLevel:       cached.riskLevel,
		RiskTags:        cached.riskTags,
		Simulated:       simulated,
	}
}

func (e *engine) emitHostLog(callbackID string, evt AuditEvent) {
	if e.host == nil {
		return
	}
	level := "warn"
	if evt.EffectiveAction == ActionAudit {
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

func resolveEffectiveAction(globalMode, ruleAction string) string {
	switch globalMode {
	case GlobalModeBypass:
		return GlobalModeBypass
	case GlobalModeAudit:
		if ruleAction == ActionAllow {
			return ActionAllow
		}
		return ActionAudit
	default:
		return ruleAction
	}
}

func buildMismatchReason(scope string, allowed []string, profile ClientProfile) string {
	expected := strings.Join(allowed, ", ")
	if len(profile.ConflictSignals) > 0 {
		return fmt.Sprintf(
			"%s requires client [%s], detected %s (spoofed %s downgraded due to %s)",
			scope, expected, profile.ClientType, profile.ClaimedClient, strings.Join(profile.ConflictSignals, ","),
		)
	}
	return fmt.Sprintf("%s requires client [%s], detected %s", scope, expected, profile.ClientType)
}

func buildRejectResponseBody(sourceFormat, detailMode, reason string) []byte {
	msg := "Access denied by client consistency policy."
	if detailMode == ErrorDetailDetailed && strings.TrimSpace(reason) != "" {
		msg = "Client consistency violation: " + reason
	}

	proto := strings.ToLower(strings.TrimSpace(sourceFormat))
	var payload any
	switch proto {
	case "claude":
		payload = map[string]any{
			"type": "error",
			"error": map[string]any{
				"type":    "permission_error",
				"message": msg,
			},
		}
	case "gemini", "interactions":
		payload = map[string]any{
			"error": map[string]any{
				"code":    403,
				"message": msg,
				"status":  "PERMISSION_DENIED",
			},
		}
	default:
		payload = map[string]any{
			"error": map[string]any{
				"message": msg,
				"type":    "permission_error",
				"code":    "client_consistency_violation",
			},
		}
	}
	encoded, errMarshal := json.Marshal(payload)
	if errMarshal != nil {
		return []byte(`{"error":{"message":"Access denied by client consistency policy.","type":"permission_error"}}`)
	}
	return encoded
}

func buildRateLimitResponseBody(sourceFormat, detailMode, reason string) []byte {
	msg := "Too many requests: rate or concurrency limit exceeded."
	if detailMode == ErrorDetailDetailed && strings.TrimSpace(reason) != "" {
		msg = "Client guard rate limit: " + reason
	}

	proto := strings.ToLower(strings.TrimSpace(sourceFormat))
	var payload any
	switch proto {
	case "claude":
		payload = map[string]any{
			"type": "error",
			"error": map[string]any{
				"type":    "rate_limit_error",
				"message": msg,
			},
		}
	case "gemini", "interactions":
		payload = map[string]any{
			"error": map[string]any{
				"code":    429,
				"message": msg,
				"status":  "RESOURCE_EXHAUSTED",
			},
		}
	default:
		payload = map[string]any{
			"error": map[string]any{
				"message": msg,
				"type":    "rate_limit_error",
				"code":    "rate_limit_exceeded",
			},
		}
	}
	encoded, errMarshal := json.Marshal(payload)
	if errMarshal != nil {
		return []byte(`{"error":{"message":"Too many requests: rate or concurrency limit exceeded.","type":"rate_limit_error"}}`)
	}
	return encoded
}

// extractClientAPIKey extracts the downstream client API key using the same header precedence as CPA.
func extractClientAPIKey(headers http.Header) string {
	if headers == nil {
		return ""
	}
	if auth := strings.TrimSpace(headerGetCI(headers, "Authorization")); auth != "" {
		if len(auth) >= 7 && strings.EqualFold(auth[:7], "Bearer ") {
			return strings.TrimSpace(auth[7:])
		}
		return auth
	}
	if key := strings.TrimSpace(headerGetCI(headers, "X-Api-Key")); key != "" {
		return key
	}
	if key := strings.TrimSpace(headerGetCI(headers, "X-Goog-Api-Key")); key != "" {
		return key
	}
	return ""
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

// inferAuthFromID derives provider and credential kind from CPA's deterministic auth ID
// conventions (e.g. "claude:apikey:<hash>" for config API keys, "*.json" for file-backed OAuth).
func inferAuthFromID(authID string) (provider, accountType string) {
	id := strings.ToLower(strings.TrimSpace(authID))
	if id == "" {
		return "", ""
	}
	for _, marker := range []string{":apikey:", ":api-key:", ":api_key:"} {
		if idx := strings.Index(id, marker); idx > 0 {
			return id[:idx], "api_key"
		}
	}
	if strings.HasPrefix(id, "openai-compatibility:") || strings.HasPrefix(id, "openai-compat:") {
		return "openai-compatibility", "api_key"
	}
	if strings.HasSuffix(id, ".json") {
		return "", "oauth"
	}
	return "", ""
}

func collectNeededDetectionLevels(cfg *compiledConfig, keyLevel string) map[string]struct{} {
	levels := map[string]struct{}{
		normalizeEnum(keyLevel, DetectionStandard): {},
	}
	if cfg == nil {
		return levels
	}
	levels[normalizeEnum(cfg.raw.DetectionLevel, DetectionStandard)] = struct{}{}
	if cfg.defaultUpstream != nil && cfg.defaultUpstream.credentialScope != ScopeOff {
		levels[normalizeEnum(cfg.defaultUpstream.detectionLevel, DetectionStandard)] = struct{}{}
	}
	for _, rule := range cfg.upstreamRules {
		if rule != nil && rule.credentialScope != ScopeOff {
			levels[normalizeEnum(rule.detectionLevel, DetectionStandard)] = struct{}{}
		}
	}
	return levels
}
