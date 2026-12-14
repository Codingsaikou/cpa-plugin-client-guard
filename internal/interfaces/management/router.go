package management

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/app"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	uiResourceRelativePath = "/ui"
	uiMenuLabel            = "Client Guard"
	uiMenuDescription      = "Client and upstream request consistency guard console"
)

type RegistrationPayload struct {
	Routes    []RouteDescriptor    `json:"routes,omitempty"`
	Resources []ResourceDescriptor `json:"resources,omitempty"`
}

type RouteDescriptor struct {
	Method string `json:"Method"`
	Path   string `json:"Path"`
}

type ResourceDescriptor struct {
	Path        string `json:"Path"`
	Menu        string `json:"Menu"`
	Description string `json:"Description"`
}

type Request struct {
	Method         string      `json:"Method"`
	Path           string      `json:"Path"`
	Headers        http.Header `json:"Headers"`
	Query          url.Values  `json:"Query"`
	Body           []byte      `json:"Body"`
	HostCallbackID string      `json:"host_callback_id,omitempty"`
}

type Response struct {
	StatusCode int         `json:"StatusCode"`
	Headers    http.Header `json:"Headers"`
	Body       []byte      `json:"Body"`
}

// Handler serves the plugin's management API endpoints and embedded Web UI.
type Handler struct {
	engine *app.GuardEngine
	uiHTML []byte
}

func NewHandler(engine *app.GuardEngine, uiHTML []byte) *Handler {
	return &Handler{
		engine: engine,
		uiHTML: uiHTML,
	}
}

func (h *Handler) Register(raw []byte) (RegistrationPayload, error) {
	if len(raw) > 0 {
		var req pluginapi.ManagementRegistrationRequest
		if errUnmarshal := json.Unmarshal(raw, &req); errUnmarshal == nil {
			if derived := derivePluginIDFromResourceBase(req.ResourceBasePath); derived != "" {
				h.engine.SetPluginID(derived)
			}
		}
	}

	id := h.engine.CurrentPluginID()
	prefix := "/plugins/" + id
	return RegistrationPayload{
		Resources: []ResourceDescriptor{
			{
				Path:        uiResourceRelativePath,
				Menu:        uiMenuLabel,
				Description: uiMenuDescription,
			},
		},
		Routes: []RouteDescriptor{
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
	}, nil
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

func (h *Handler) Handle(raw []byte) (Response, error) {
	var req Request
	if len(raw) > 0 {
		if errUnmarshal := json.Unmarshal(raw, &req); errUnmarshal != nil {
			return Response{}, fmt.Errorf("decode management request: %w", errUnmarshal)
		}
	}

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	path := strings.TrimRight(strings.TrimSpace(req.Path), "/")
	id := h.engine.CurrentPluginID()
	resourcePath := "/v0/resource/plugins/" + id + uiResourceRelativePath
	mgmtPrefix := "/v0/management/plugins/" + id

	if method == http.MethodGet && path == resourcePath {
		return h.serveUIHTML(), nil
	}

	switch {
	case method == http.MethodGet && path == mgmtPrefix+"/status":
		return jsonResponse(http.StatusOK, h.engine.GetStatus()), nil
	case method == http.MethodGet && path == mgmtPrefix+"/config":
		cfg := h.engine.CurrentConfig()
		if cfg == nil {
			return jsonResponse(http.StatusOK, config.DefaultPluginConfig()), nil
		}
		return jsonResponse(http.StatusOK, cfg.Raw), nil
	case method == http.MethodGet && path == mgmtPrefix+"/events":
		return h.handleGetEvents(req.Query), nil
	case method == http.MethodGet && path == mgmtPrefix+"/events/export":
		return h.handleExportEvents(req.Query), nil
	case method == http.MethodPost && path == mgmtPrefix+"/events/clear":
		h.engine.ClearAuditAndStats()
		return jsonResponse(http.StatusOK, map[string]any{"cleared": true}), nil
	case method == http.MethodGet && path == mgmtPrefix+"/credentials":
		return h.handleListCredentials(), nil
	case method == http.MethodPost && path == mgmtPrefix+"/simulate":
		return h.handleSimulate(req.Body), nil
	case method == http.MethodGet && path == mgmtPrefix+"/risk/callers":
		return h.handleListRiskCallers(req.Query), nil
	case method == http.MethodPost && path == mgmtPrefix+"/risk/action":
		return h.handleRiskAction(req.Body), nil
	case method == http.MethodPost && path == mgmtPrefix+"/alert/test":
		return h.handleAlertTest(req.Body), nil
	case method == http.MethodGet && path == mgmtPrefix+"/storage/status":
		return jsonResponse(http.StatusOK, h.engine.StorageStatus()), nil
	case method == http.MethodPost && path == mgmtPrefix+"/storage/test":
		return h.handleStorageTest(req.Body), nil
	case method == http.MethodPost && path == mgmtPrefix+"/storage/sync-bans":
		return h.handleStorageSyncBans(), nil
	case method == http.MethodPost && path == mgmtPrefix+"/storage/push-policy":
		return h.handleStoragePushPolicy(req.Body), nil
	case method == http.MethodPost && path == mgmtPrefix+"/storage/pull-policy":
		return h.handleStoragePullPolicy(), nil
	case method == http.MethodGet && path == mgmtPrefix+"/upstream/incidents":
		return h.handleUpstreamIncidents(req.Query), nil
	case method == http.MethodGet && path == mgmtPrefix+"/metrics":
		return h.handleMetrics(), nil
	default:
		return jsonResponse(http.StatusNotFound, map[string]any{
			"error": "route not found",
			"path":  path,
		}), nil
	}
}

func jsonResponse(statusCode int, payload any) Response {
	body, errMarshal := json.Marshal(payload)
	if errMarshal != nil {
		body = []byte(`{"error":"failed to marshal response"}`)
		statusCode = http.StatusInternalServerError
	}
	return Response{
		StatusCode: statusCode,
		Headers: http.Header{
			"Content-Type":  []string{"application/json; charset=utf-8"},
			"Cache-Control": []string{"no-store"},
		},
		Body: body,
	}
}
