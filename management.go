package main

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	uiResourceRelativePath = "/ui"
	uiMenuLabel            = "Client Guard"
	uiMenuDescription      = "Client and upstream request consistency guard console"
)

type managementRegistrationPayload struct {
	Routes    []managementRouteDescriptor    `json:"routes,omitempty"`
	Resources []managementResourceDescriptor `json:"resources,omitempty"`
}

type managementRouteDescriptor struct {
	Method string `json:"Method"`
	Path   string `json:"Path"`
}

type managementResourceDescriptor struct {
	Path        string `json:"Path"`
	Menu        string `json:"Menu"`
	Description string `json:"Description"`
}

type rpcManagementReq struct {
	Method         string      `json:"Method"`
	Path           string      `json:"Path"`
	Headers        http.Header `json:"Headers"`
	Query          url.Values  `json:"Query"`
	Body           []byte      `json:"Body"`
	HostCallbackID string      `json:"host_callback_id,omitempty"`
}

type rpcManagementResp struct {
	StatusCode int         `json:"StatusCode"`
	Headers    http.Header `json:"Headers"`
	Body       []byte      `json:"Body"`
}

// SimulateRequest defines the payload accepted by POST /v0/management/plugins/<id>/simulate.
type SimulateRequest struct {
	APIKey         string            `json:"api_key"`
	CallerID       string            `json:"caller_id,omitempty"`
	ClientIP       string            `json:"client_ip,omitempty"`
	SourceFormat   string            `json:"source_format"`
	RequestPath    string            `json:"request_path"`
	RequestedModel string            `json:"requested_model"`
	Headers        map[string]string `json:"headers"`
	Body           string            `json:"body"`
	TargetProvider string            `json:"target_provider"`
	TargetAuthType string            `json:"target_auth_type"`
	DraftConfig    *PluginConfig     `json:"draft_config,omitempty"`
}

// SimulateResponse explains both before_auth and after_auth policy evaluations for dry-run testing.
type SimulateResponse struct {
	BeforeAuth      AuditEvent          `json:"before_auth"`
	AfterAuth       *AuditEvent         `json:"after_auth,omitempty"`
	Behavior        *BehaviorEvalResult `json:"behavior,omitempty"`
	FinalAction     string              `json:"final_action"`
	Terminated      bool                `json:"terminated"`
	TerminateScope  string              `json:"terminate_scope,omitempty"`
	StatusCode      int                 `json:"status_code,omitempty"`
	ClientProfile   ClientProfile       `json:"client_profile"`
	ErrorBodySample string              `json:"error_body_sample,omitempty"`
}

type riskActionRequest struct {
	CallerID        string `json:"caller_id"`
	Action          string `json:"action"`
	DurationMinutes int    `json:"duration_minutes,omitempty"`
	Reason          string `json:"reason,omitempty"`
}

type alertTestRequest struct {
	WebhookURL string `json:"webhook_url,omitempty"`
}

type sanitizedCredentialEntry struct {
	ID          string `json:"id"`
	AuthIndex   string `json:"auth_index"`
	Name        string `json:"name"`
	Provider    string `json:"provider"`
	AccountType string `json:"account_type"`
	Label       string `json:"label,omitempty"`
	Status      string `json:"status,omitempty"`
	Disabled    bool   `json:"disabled"`
	BaseURL     string `json:"base_url,omitempty"`
}

type providerCredentialSummary struct {
	OAuth  int `json:"oauth"`
	APIKey int `json:"api_key"`
	Other  int `json:"other"`
	Total  int `json:"total"`
}

func (e *engine) handleManagementRegister(raw []byte) ([]byte, error) {
	if len(raw) > 0 {
		var req pluginapi.ManagementRegistrationRequest
		if errUnmarshal := json.Unmarshal(raw, &req); errUnmarshal == nil {
			if derived := derivePluginIDFromResourceBase(req.ResourceBasePath); derived != "" {
				e.setPluginID(derived)
			}
		}
	}

	id := e.currentPluginID()
	prefix := "/plugins/" + id
	reg := managementRegistrationPayload{
		Resources: []managementResourceDescriptor{
			{
				Path:        uiResourceRelativePath,
				Menu:        uiMenuLabel,
				Description: uiMenuDescription,
			},
		},
		Routes: []managementRouteDescriptor{
			{Method: http.MethodGet, Path: prefix + "/status"},
			{Method: http.MethodGet, Path: prefix + "/config"},
			{Method: http.MethodGet, Path: prefix + "/events"},
			{Method: http.MethodGet, Path: prefix + "/events/export"},
			{Method: http.MethodPost, Path: prefix + "/events/clear"},
			{Method: http.MethodGet, Path: prefix + "/credentials"},
			{Method: http.MethodPost, Path: prefix + "/simulate"},
			{Method: http.MethodGet, Path: prefix + "/risk/callers"},
			{Method: http.MethodPost, Path: prefix + "/risk/action"},
			{Method: http.MethodPost, Path: prefix + "/alert/test"},
			{Method: http.MethodGet, Path: prefix + "/storage/status"},
			{Method: http.MethodPost, Path: prefix + "/storage/test"},
			{Method: http.MethodPost, Path: prefix + "/storage/sync-bans"},
			{Method: http.MethodPost, Path: prefix + "/storage/push-policy"},
			{Method: http.MethodPost, Path: prefix + "/storage/pull-policy"},
			{Method: http.MethodGet, Path: prefix + "/upstream/incidents"},
			{Method: http.MethodGet, Path: prefix + "/metrics"},
		},
	}
	return okEnvelope(reg)
}

func derivePluginIDFromResourceBase(resourceBase string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(resourceBase), "/")
	const prefix = "/v0/resource/plugins/"
	if strings.HasPrefix(trimmed, prefix) {
		id := strings.TrimPrefix(trimmed, prefix)
		if id != "" && !strings.Contains(id, "/") {
			return id
		}
	}
	return ""
}

func (e *engine) handleManagementRequest(raw []byte) ([]byte, error) {
	var req rpcManagementReq
	if len(raw) > 0 {
		if errUnmarshal := json.Unmarshal(raw, &req); errUnmarshal != nil {
			return nil, fmt.Errorf("decode management request: %w", errUnmarshal)
		}
	}

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	path := strings.TrimRight(strings.TrimSpace(req.Path), "/")
	id := e.currentPluginID()
	resourcePath := "/v0/resource/plugins/" + id + uiResourceRelativePath
	mgmtPrefix := "/v0/management/plugins/" + id

	if method == http.MethodGet && path == resourcePath {
		return okEnvelope(e.serveUIHTML())
	}

	switch {
	case method == http.MethodGet && path == mgmtPrefix+"/status":
		return okEnvelope(jsonMgmtResponse(http.StatusOK, e.getStatus()))
	case method == http.MethodGet && path == mgmtPrefix+"/config":
		cfg := e.currentConfig()
		if cfg == nil {
			return okEnvelope(jsonMgmtResponse(http.StatusOK, defaultPluginConfig()))
		}
		return okEnvelope(jsonMgmtResponse(http.StatusOK, cfg.raw))
	case method == http.MethodGet && path == mgmtPrefix+"/events":
		return okEnvelope(e.handleGetEvents(req.Query))
	case method == http.MethodGet && path == mgmtPrefix+"/events/export":
		return okEnvelope(e.handleExportEvents(req.Query))
	case method == http.MethodPost && path == mgmtPrefix+"/events/clear":
		e.clearAuditAndStats()
		return okEnvelope(jsonMgmtResponse(http.StatusOK, map[string]any{"cleared": true}))
	case method == http.MethodGet && path == mgmtPrefix+"/credentials":
		return okEnvelope(e.handleListCredentials())
	case method == http.MethodPost && path == mgmtPrefix+"/simulate":
		return okEnvelope(e.handleSimulate(req.Body))
	case method == http.MethodGet && path == mgmtPrefix+"/risk/callers":
		return okEnvelope(e.handleListRiskCallers(req.Query))
	case method == http.MethodPost && path == mgmtPrefix+"/risk/action":
		return okEnvelope(e.handleRiskAction(req.Body))
	case method == http.MethodPost && path == mgmtPrefix+"/alert/test":
		return okEnvelope(e.handleAlertTest(req.Body))
	case method == http.MethodGet && path == mgmtPrefix+"/storage/status":
		return okEnvelope(jsonMgmtResponse(http.StatusOK, e.storageStatus()))
	case method == http.MethodPost && path == mgmtPrefix+"/storage/test":
		return okEnvelope(e.handleStorageTest(req.Body))
	case method == http.MethodPost && path == mgmtPrefix+"/storage/sync-bans":
		return okEnvelope(e.handleStorageSyncBans())
	case method == http.MethodPost && path == mgmtPrefix+"/storage/push-policy":
		return okEnvelope(e.handleStoragePushPolicy(req.Body))
	case method == http.MethodPost && path == mgmtPrefix+"/storage/pull-policy":
		return okEnvelope(e.handleStoragePullPolicy())
	case method == http.MethodGet && path == mgmtPrefix+"/upstream/incidents":
		return okEnvelope(e.handleUpstreamIncidents(req.Query))
	case method == http.MethodGet && path == mgmtPrefix+"/metrics":
		return okEnvelope(e.handleMetrics())
	default:
		return okEnvelope(jsonMgmtResponse(http.StatusNotFound, map[string]any{
			"error": "route not found",
			"path":  path,
		}))
	}
}

func parseAuditQueryFilter(query url.Values, defaultLimit int) auditQueryFilter {
	limit := defaultLimit
	if rawLimit := strings.TrimSpace(query.Get("limit")); rawLimit != "" {
		if parsed, errParse := strconv.Atoi(rawLimit); errParse == nil && parsed > 0 {
			limit = parsed
		}
	}
	offset := 0
	if rawOff := strings.TrimSpace(query.Get("offset")); rawOff != "" {
		if parsed, errParse := strconv.Atoi(rawOff); errParse == nil && parsed >= 0 {
			offset = parsed
		}
	}
	var sinceMS, untilMS int64
	if rawSince := strings.TrimSpace(query.Get("since")); rawSince != "" {
		if v, err := strconv.ParseInt(rawSince, 10, 64); err == nil && v > 0 {
			sinceMS = v
		}
	}
	if rawUntil := strings.TrimSpace(query.Get("until")); rawUntil != "" {
		if v, err := strconv.ParseInt(rawUntil, 10, 64); err == nil && v > 0 {
			untilMS = v
		}
	}
	return auditQueryFilter{
		Action:         query.Get("action"),
		Client:         query.Get("client"),
		Provider:       query.Get("provider"),
		NodeID:         query.Get("node_id"),
		KeyFingerprint: query.Get("key_fp"),
		SinceMS:        sinceMS,
		UntilMS:        untilMS,
		Offset:         offset,
		Limit:          limit,
	}
}

func (e *engine) handleGetEvents(query url.Values) rpcManagementResp {
	res := e.queryAuditEventsResult(parseAuditQueryFilter(query, 100))
	return jsonMgmtResponse(http.StatusOK, res)
}

func (e *engine) handleExportEvents(query url.Values) rpcManagementResp {
	format := strings.ToLower(strings.TrimSpace(query.Get("format")))
	if format != "jsonl" {
		format = "csv"
	}
	filter := parseAuditQueryFilter(query, storeMaxExportRecords)
	filter.Offset = 0
	if filter.Limit > storeMaxExportRecords {
		filter.Limit = storeMaxExportRecords
	}
	res := e.queryAuditEventsResult(filter)

	var body []byte
	var contentType, ext string
	if format == "jsonl" {
		body = formatEventsJSONL(res.Events)
		contentType = "application/x-ndjson; charset=utf-8"
		ext = "jsonl"
	} else {
		body = formatEventsCSV(res.Events)
		contentType = "text/csv; charset=utf-8"
		ext = "csv"
	}
	return rpcManagementResp{
		StatusCode: http.StatusOK,
		Headers: http.Header{
			"Content-Type":        []string{contentType},
			"Content-Disposition": []string{fmt.Sprintf(`attachment; filename="client-guard-audit.%s"`, ext)},
			"Cache-Control":       []string{"no-store"},
		},
		Body: body,
	}
}

func (e *engine) handleStorageTest(body []byte) rpcManagementResp {
	var cfg StorageConfig
	if len(body) > 0 {
		if errUnmarshal := json.Unmarshal(body, &cfg); errUnmarshal != nil {
			return jsonMgmtResponse(http.StatusBadRequest, map[string]any{
				"ok":    false,
				"error": "invalid storage config JSON: " + errUnmarshal.Error(),
			})
		}
	} else if cur := e.currentConfig(); cur != nil {
		cfg = cur.raw.Storage
	}
	result := testStorageConnection(cfg)
	status := http.StatusOK
	if !result.OK {
		status = http.StatusBadRequest
	}
	return jsonMgmtResponse(status, result)
}

func (e *engine) handleStorageSyncBans() rpcManagementResp {
	s := e.activeStore()
	if s == nil {
		return jsonMgmtResponse(http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": "persistent storage is not active",
		})
	}
	pushed := 0
	if e.behavior != nil {
		for _, rec := range e.behavior.ExportActiveBans() {
			rec.UpdatedByNode = s.nodeID
			if errUp := s.UpsertCallerBan(rec); errUp != nil {
				return jsonMgmtResponse(http.StatusBadGateway, map[string]any{
					"ok":    false,
					"error": errUp.Error(),
				})
			}
			pushed++
		}
	}
	pulled := 0
	if bans, errLoad := s.LoadActiveBans(e.now()); errLoad == nil {
		pulled = len(bans)
		e.applyRemoteBans(bans)
	}
	return jsonMgmtResponse(http.StatusOK, map[string]any{
		"ok":     true,
		"pushed": pushed,
		"pulled": pulled,
	})
}

func (e *engine) handleStoragePushPolicy(body []byte) rpcManagementResp {
	var override *SharedPolicyPayload
	if len(strings.TrimSpace(string(body))) > 0 {
		var payload SharedPolicyPayload
		if errU := json.Unmarshal(body, &payload); errU != nil {
			return jsonMgmtResponse(http.StatusBadRequest, map[string]any{
				"ok":    false,
				"error": "invalid shared policy JSON: " + errU.Error(),
			})
		}
		override = &payload
	}
	rec, errPush := e.pushSharedPolicy(override)
	if errPush != nil {
		return jsonMgmtResponse(http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": errPush.Error(),
		})
	}
	return jsonMgmtResponse(http.StatusOK, map[string]any{
		"ok":              true,
		"revision":        rec.Revision,
		"updated_by_node": rec.UpdatedByNode,
		"updated_at":      rec.UpdatedAt,
	})
}

func (e *engine) handleStoragePullPolicy() rpcManagementResp {
	rec, errPull := e.pullSharedPolicy()
	if errPull != nil {
		return jsonMgmtResponse(http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": errPull.Error(),
		})
	}
	if rec == nil {
		return jsonMgmtResponse(http.StatusOK, map[string]any{
			"ok":    true,
			"found": false,
		})
	}
	return jsonMgmtResponse(http.StatusOK, map[string]any{
		"ok":              true,
		"found":           true,
		"revision":        rec.Revision,
		"updated_by_node": rec.UpdatedByNode,
		"updated_at":      rec.UpdatedAt,
	})
}

func (e *engine) handleUpstreamIncidents(query url.Values) rpcManagementResp {
	limit := 100
	if rawLimit := strings.TrimSpace(query.Get("limit")); rawLimit != "" {
		if parsed, errParse := strconv.Atoi(rawLimit); errParse == nil && parsed > 0 {
			limit = parsed
		}
	}
	incidents := e.upstream.List(query.Get("category"), query.Get("provider"), limit)
	snap := e.upstream.Snapshot()
	return jsonMgmtResponse(http.StatusOK, map[string]any{
		"incidents":     incidents,
		"count":         len(incidents),
		"total_errors":  snap.TotalErrors,
		"total_poisons": snap.TotalPoisons,
		"by_category":   snap.ByCategory,
	})
}

func (e *engine) handleMetrics() rpcManagementResp {
	text := formatPrometheusMetrics(e)
	return rpcManagementResp{
		StatusCode: http.StatusOK,
		Headers: http.Header{
			"Content-Type":  []string{"text/plain; version=0.0.4; charset=utf-8"},
			"Cache-Control": []string{"no-store"},
		},
		Body: []byte(text),
	}
}

func (e *engine) handleListCredentials() rpcManagementResp {
	if e.host == nil {
		return jsonMgmtResponse(http.StatusOK, map[string]any{
			"credentials": []sanitizedCredentialEntry{},
			"summary":     map[string]providerCredentialSummary{},
		})
	}
	files, errList := e.host.ListAuthFiles()
	if errList != nil {
		return jsonMgmtResponse(http.StatusBadGateway, map[string]any{
			"error": errList.Error(),
		})
	}

	creds := make([]sanitizedCredentialEntry, 0, len(files))
	summary := make(map[string]providerCredentialSummary)
	for _, f := range files {
		provider := strings.TrimSpace(f.Provider)
		if provider == "" {
			provider = strings.TrimSpace(f.Type)
		}
		canon := canonicalProviderKey(provider)
		accType := strings.ToLower(strings.TrimSpace(f.AccountType))
		if accType == "" {
			if f.RuntimeOnly {
				accType = "api_key"
			} else if strings.EqualFold(f.Source, "file") {
				accType = "oauth"
			} else {
				accType = "unknown"
			}
		}
		creds = append(creds, sanitizedCredentialEntry{
			ID:          f.ID,
			AuthIndex:   f.AuthIndex,
			Name:        f.Name,
			Provider:    canon,
			AccountType: accType,
			Label:       f.Label,
			Status:      f.Status,
			Disabled:    f.Disabled,
			BaseURL:     f.BaseURL,
		})
		s := summary[canon]
		s.Total++
		switch accType {
		case "oauth":
			s.OAuth++
		case "api_key":
			s.APIKey++
		default:
			s.Other++
		}
		summary[canon] = s
	}

	sort.Slice(creds, func(i, j int) bool {
		if creds[i].Provider != creds[j].Provider {
			return creds[i].Provider < creds[j].Provider
		}
		return creds[i].Name < creds[j].Name
	})

	return jsonMgmtResponse(http.StatusOK, map[string]any{
		"credentials": creds,
		"summary":     summary,
	})
}

func (e *engine) handleSimulate(body []byte) rpcManagementResp {
	var simReq SimulateRequest
	if errUnmarshal := json.Unmarshal(body, &simReq); errUnmarshal != nil {
		return jsonMgmtResponse(http.StatusBadRequest, map[string]any{
			"error": "invalid simulate request JSON: " + errUnmarshal.Error(),
		})
	}

	// Build a temporary isolated engine if the caller provided an unsaved draft config.
	evalEng := e
	if simReq.DraftConfig != nil {
		compiled, errCompile := compileConfig(*simReq.DraftConfig)
		if errCompile != nil {
			return jsonMgmtResponse(http.StatusBadRequest, map[string]any{
				"error": "invalid draft_config: " + errCompile.Error(),
			})
		}
		tmp := newGuardEngine(nil)
		tmp.nowFunc = e.nowFunc
		tmp.applyCompiledConfig(compiled)
		evalEng = tmp
	}

	headers := make(http.Header)
	for k, v := range simReq.Headers {
		k = strings.TrimSpace(k)
		if k != "" {
			headers.Set(k, v)
		}
	}
	if apiKey := strings.TrimSpace(simReq.APIKey); apiKey != "" && extractClientAPIKey(headers) == "" {
		headers.Set("Authorization", "Bearer "+apiKey)
	}
	if simIP := strings.TrimSpace(simReq.ClientIP); simIP != "" && headerGetCI(headers, "X-Guard-Real-IP") == "" {
		headers.Set("X-Guard-Real-IP", simIP)
	}
	if simCaller := strings.TrimSpace(simReq.CallerID); simCaller != "" && headerGetCI(headers, "X-Guard-Caller-Id") == "" {
		headers.Set("X-Guard-Caller-Id", simCaller)
	}

	meta := map[string]any{}
	if p := strings.TrimSpace(simReq.RequestPath); p != "" {
		meta["request_path"] = p
	}
	if tp := strings.TrimSpace(simReq.TargetProvider); tp != "" {
		meta["sim_provider"] = tp
	}
	if ta := strings.TrimSpace(simReq.TargetAuthType); ta != "" {
		meta["sim_auth_type"] = ta
	}

	beforeReq := rpcInterceptRequest{
		RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID:      "simulate",
			SourceFormat:   strings.TrimSpace(simReq.SourceFormat),
			Model:          strings.TrimSpace(simReq.RequestedModel),
			RequestedModel: strings.TrimSpace(simReq.RequestedModel),
			Headers:        headers,
			Body:           []byte(simReq.Body),
			Metadata:       meta,
		},
	}

	beforeOut := evalEng.evaluateBeforeAuth(beforeReq, true)
	cfg := evalEng.currentConfig()
	keyRule := cfg.matchKeyRule(extractClientAPIKey(headers))
	keyLevel := cfg.raw.DetectionLevel
	if keyRule != nil && keyRule.detectionLevel != "" {
		keyLevel = keyRule.detectionLevel
	}
	profile := detectClient(beforeReq.SourceFormat, simReq.RequestPath, headers, beforeReq.Body, keyLevel, cfg)

	resp := SimulateResponse{
		BeforeAuth:    beforeOut.Event,
		Behavior:      beforeOut.Behavior,
		FinalAction:   beforeOut.Event.EffectiveAction,
		Terminated:    beforeOut.Terminate,
		StatusCode:    beforeOut.StatusCode,
		ClientProfile: profile,
	}
	if beforeOut.Terminate {
		resp.TerminateScope = beforeOut.TerminateScope
		resp.ErrorBodySample = string(beforeOut.ResponseBody)
		return jsonMgmtResponse(http.StatusOK, resp)
	}

	if strings.TrimSpace(simReq.TargetProvider) != "" {
		afterReq := beforeReq
		afterReq.ToFormat = strings.TrimSpace(simReq.TargetProvider)
		afterOut := evalEng.evaluateAfterAuth(afterReq, true)
		afterEvt := afterOut.Event
		resp.AfterAuth = &afterEvt
		resp.FinalAction = afterOut.Event.EffectiveAction
		resp.Terminated = afterOut.Terminate
		resp.TerminateScope = afterOut.TerminateScope
		resp.StatusCode = afterOut.StatusCode
		if afterOut.Terminate {
			resp.ErrorBodySample = string(afterOut.ResponseBody)
		}
		// Refresh profile with the upstream rule's detection level so the UI displays exact signals.
		upRule := cfg.matchUpstreamRule(afterEvt.TargetProvider)
		if upRule != nil && upRule.detectionLevel != "" {
			resp.ClientProfile = detectClient(beforeReq.SourceFormat, simReq.RequestPath, headers, beforeReq.Body, upRule.detectionLevel, cfg)
		}
	}

	return jsonMgmtResponse(http.StatusOK, resp)
}

func (e *engine) handleListRiskCallers(query url.Values) rpcManagementResp {
	limit := 200
	if rawLimit := strings.TrimSpace(query.Get("limit")); rawLimit != "" {
		if parsed, errParse := strconv.Atoi(rawLimit); errParse == nil && parsed > 0 {
			limit = parsed
		}
	}
	if e.behavior == nil {
		return jsonMgmtResponse(http.StatusOK, map[string]any{
			"callers": []CallerRiskSnapshot{},
			"count":   0,
		})
	}
	callers := e.behavior.ListCallerRisks(e.currentConfig(), query.Get("level"), query.Get("search"), limit)
	return jsonMgmtResponse(http.StatusOK, map[string]any{
		"callers": callers,
		"count":   len(callers),
	})
}

func (e *engine) handleRiskAction(body []byte) rpcManagementResp {
	var req riskActionRequest
	if errUnmarshal := json.Unmarshal(body, &req); errUnmarshal != nil {
		return jsonMgmtResponse(http.StatusBadRequest, map[string]any{
			"error": "invalid risk action JSON: " + errUnmarshal.Error(),
		})
	}
	if e.behavior == nil {
		return jsonMgmtResponse(http.StatusServiceUnavailable, map[string]any{
			"error": "behavior tracker unavailable",
		})
	}
	snap, errAct := e.behavior.ApplyCallerAction(req.CallerID, req.Action, req.DurationMinutes, req.Reason)
	if errAct != nil {
		return jsonMgmtResponse(http.StatusBadRequest, map[string]any{
			"error": errAct.Error(),
		})
	}
	return jsonMgmtResponse(http.StatusOK, map[string]any{
		"ok":     true,
		"caller": snap,
	})
}

func (e *engine) handleAlertTest(body []byte) rpcManagementResp {
	var req alertTestRequest
	if len(body) > 0 {
		if errUnmarshal := json.Unmarshal(body, &req); errUnmarshal != nil {
			return jsonMgmtResponse(http.StatusBadRequest, map[string]any{
				"error": "invalid alert test JSON: " + errUnmarshal.Error(),
			})
		}
	}
	webhookURL := strings.TrimSpace(req.WebhookURL)
	if webhookURL == "" {
		if cfg := e.currentConfig(); cfg != nil {
			webhookURL = strings.TrimSpace(cfg.raw.Alerting.WebhookURL)
		}
	}
	if webhookURL == "" {
		return jsonMgmtResponse(http.StatusBadRequest, map[string]any{
			"error": "alerting.webhook_url is empty",
		})
	}
	if e.alerts == nil {
		return jsonMgmtResponse(http.StatusServiceUnavailable, map[string]any{
			"error": "alert dispatcher unavailable",
		})
	}
	statusCode, errSend := e.alerts.SendTest(webhookURL, e.currentPluginID())
	if errSend != nil {
		return jsonMgmtResponse(http.StatusBadGateway, map[string]any{
			"ok":          false,
			"status_code": statusCode,
			"error":       errSend.Error(),
		})
	}
	return jsonMgmtResponse(http.StatusOK, map[string]any{
		"ok":          true,
		"status_code": statusCode,
	})
}

func jsonMgmtResponse(statusCode int, payload any) rpcManagementResp {
	body, errMarshal := json.Marshal(payload)
	if errMarshal != nil {
		body = []byte(`{"error":"failed to marshal response"}`)
		statusCode = http.StatusInternalServerError
	}
	return rpcManagementResp{
		StatusCode: statusCode,
		Headers: http.Header{
			"Content-Type":  []string{"application/json; charset=utf-8"},
			"Cache-Control": []string{"no-store"},
		},
		Body: body,
	}
}
