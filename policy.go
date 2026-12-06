package main

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type evalOutcome struct {
	Event          AuditEvent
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
		e.deleteRequestState(req.RequestID)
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

	if !simulated {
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
			beforeEventRecorded: violation,
		})
	}

	if !violation {
		return evalOutcome{Event: evt}
	}

	if !simulated {
		e.recordDecision(evt, true)
		e.emitHostLog(req.HostCallbackID, evt)
	}

	if effectiveAction == ActionReject {
		return evalOutcome{
			Event:          evt,
			Terminate:      true,
			TerminateScope: "request",
			StatusCode:     cfg.raw.RejectStatus,
			ResponseHeader: http.Header{"Content-Type": []string{"application/json; charset=utf-8"}},
			ResponseBody:   buildRejectResponseBody(req.SourceFormat, cfg.raw.ErrorDetailMode, reason),
		}
	}
	return evalOutcome{Event: evt}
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
		return evalOutcome{
			Event:          evt,
			Terminate:      true,
			TerminateScope: "request",
			StatusCode:     cfg.raw.RejectStatus,
			ResponseHeader: http.Header{"Content-Type": []string{"application/json; charset=utf-8"}},
			ResponseBody:   buildRejectResponseBody(req.SourceFormat, cfg.raw.ErrorDetailMode, reason),
		}
	case ActionFallback:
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
