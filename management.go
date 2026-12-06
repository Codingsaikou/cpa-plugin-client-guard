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
	BeforeAuth      AuditEvent    `json:"before_auth"`
	AfterAuth       *AuditEvent   `json:"after_auth,omitempty"`
	FinalAction     string        `json:"final_action"`
	Terminated      bool          `json:"terminated"`
	TerminateScope  string        `json:"terminate_scope,omitempty"`
	StatusCode      int           `json:"status_code,omitempty"`
	ClientProfile   ClientProfile `json:"client_profile"`
	ErrorBodySample string        `json:"error_body_sample,omitempty"`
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
			{Method: http.MethodPost, Path: prefix + "/events/clear"},
			{Method: http.MethodGet, Path: prefix + "/credentials"},
			{Method: http.MethodPost, Path: prefix + "/simulate"},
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
	case method == http.MethodPost && path == mgmtPrefix+"/events/clear":
		e.clearAuditAndStats()
		return okEnvelope(jsonMgmtResponse(http.StatusOK, map[string]any{"cleared": true}))
	case method == http.MethodGet && path == mgmtPrefix+"/credentials":
		return okEnvelope(e.handleListCredentials())
	case method == http.MethodPost && path == mgmtPrefix+"/simulate":
		return okEnvelope(e.handleSimulate(req.Body))
	default:
		return okEnvelope(jsonMgmtResponse(http.StatusNotFound, map[string]any{
			"error": "route not found",
			"path":  path,
		}))
	}
}

func (e *engine) handleGetEvents(query url.Values) rpcManagementResp {
	limit := 200
	if rawLimit := strings.TrimSpace(query.Get("limit")); rawLimit != "" {
		if parsed, errParse := strconv.Atoi(rawLimit); errParse == nil && parsed > 0 {
			limit = parsed
		}
	}
	events := e.queryAuditEvents(auditQueryFilter{
		Action:         query.Get("action"),
		Client:         query.Get("client"),
		Provider:       query.Get("provider"),
		KeyFingerprint: query.Get("key_fp"),
		Limit:          limit,
	})
	return jsonMgmtResponse(http.StatusOK, map[string]any{
		"events": events,
		"count":  len(events),
	})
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
