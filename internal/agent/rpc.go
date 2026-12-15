package agent

import (
	"fmt"
	"net/http"
	"net/url"
	"runtime/debug"
	"strings"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type LifecycleRequest struct {
	ConfigYAML    []byte `json:"config_yaml"`
	SchemaVersion uint32 `json:"schema_version"`
}

type RegistrationResponse struct {
	SchemaVersion uint32                   `json:"schema_version"`
	Metadata      pluginapi.Metadata       `json:"metadata"`
	Capabilities  RegistrationCapabilities `json:"capabilities"`
}

type RegistrationCapabilities struct {
	RequestInterceptor              bool `json:"request_interceptor"`
	RequestInterceptorOmitBodyAfter bool `json:"request_interceptor_omit_body_after"`
	RequestLifecyclePlugin          bool `json:"request_lifecycle_plugin"`
	UsagePlugin                     bool `json:"usage_plugin"`
	ManagementAPI                   bool `json:"management_api"`
}

type ManagementRegistrationPayload struct {
	Routes    []ManagementRouteDescriptor    `json:"routes,omitempty"`
	Resources []ManagementResourceDescriptor `json:"resources,omitempty"`
}

type ManagementRouteDescriptor struct {
	Method string `json:"Method"`
	Path   string `json:"Path"`
}

type ManagementResourceDescriptor struct {
	Path        string `json:"Path"`
	Menu        string `json:"Menu"`
	Description string `json:"Description"`
}

type ManagementRequest struct {
	Method         string      `json:"Method"`
	Path           string      `json:"Path"`
	Headers        http.Header `json:"Headers"`
	Query          url.Values  `json:"Query"`
	Body           []byte      `json:"Body"`
	HostCallbackID string      `json:"host_callback_id,omitempty"`
}

type ManagementResponse struct {
	StatusCode int         `json:"StatusCode"`
	Headers    http.Header `json:"Headers"`
	Body       []byte      `json:"Body"`
}

// Dispatcher handles CPA C-ABI JSON-RPC calls for the thin v3 agent plugin.
type Dispatcher struct {
	engine *Engine
}

func NewDispatcher(engine *Engine) *Dispatcher {
	return &Dispatcher{engine: engine}
}

func (d *Dispatcher) DispatchSafe(method string, request []byte) (out []byte, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			out = nil
			err = fmt.Errorf("recovered panic in %s: %v\n%s", method, recovered, string(debug.Stack()))
		}
	}()
	return d.HandleRPC(method, request)
}

func (d *Dispatcher) HandleRPC(method string, request []byte) ([]byte, error) {
	switch strings.TrimSpace(method) {
	case pluginabi.MethodPluginRegister, pluginabi.MethodPluginReconfigure:
		return d.handleConfigure(request)
	case pluginabi.MethodPluginQuiesce:
		return OkEnvelope(map[string]any{})
	case pluginabi.MethodPluginShutdown:
		d.engine.Shutdown()
		return OkEnvelope(map[string]any{})
	case pluginabi.MethodRequestInterceptBefore:
		return d.handleInterceptBefore(request)
	case pluginabi.MethodRequestInterceptAfter:
		return d.handleInterceptAfter(request)
	case pluginabi.MethodRequestComplete:
		return d.handleRequestComplete(request)
	case pluginabi.MethodUsageHandle:
		return d.handleUsageRecord(request)
	case pluginabi.MethodManagementRegister:
		return d.handleManagementRegister(request)
	case pluginabi.MethodManagementHandle:
		return d.handleManagementRequest(request)
	default:
		return MustErrorEnvelope("unknown_method", "unknown method: "+method), nil
	}
}

func (d *Dispatcher) handleConfigure(raw []byte) ([]byte, error) {
	var req LifecycleRequest
	if len(raw) > 0 {
		if errUnmarshal := json.Unmarshal(raw, &req); errUnmarshal != nil {
			return nil, fmt.Errorf("decode lifecycle request: %w", errUnmarshal)
		}
	}
	if errCfg := d.engine.ConfigureFromYAML(req.ConfigYAML); errCfg != nil {
		return nil, errCfg
	}
	return OkEnvelope(RegistrationResponse{
		SchemaVersion: pluginabi.SchemaVersionMultiAuthProviders,
		Metadata: pluginapi.Metadata{
			Name:             config.PluginDisplayName,
			Version:          config.PluginVersion,
			Author:           "Codingsaikou",
			GitHubRepository: "https://github.com/Codingsaikou/cpa-plugin-client-guard",
			ConfigFields:     AgentConfigFields(),
		},
		Capabilities: RegistrationCapabilities{
			RequestInterceptor:              true,
			RequestInterceptorOmitBodyAfter: true,
			RequestLifecyclePlugin:          true,
			UsagePlugin:                     true,
			ManagementAPI:                   true,
		},
	})
}

func (d *Dispatcher) handleInterceptBefore(raw []byte) ([]byte, error) {
	var req InterceptRequest
	if len(raw) > 0 {
		if errUnmarshal := json.Unmarshal(raw, &req); errUnmarshal != nil {
			return nil, fmt.Errorf("decode request.intercept_before: %w", errUnmarshal)
		}
	}
	outcome := d.engine.EvaluateBeforeAuth(req)
	if !outcome.Terminate {
		return OkEnvelope(pluginapi.RequestInterceptResponse{})
	}
	return OkEnvelope(pluginapi.RequestInterceptResponse{
		Terminate:       true,
		StatusCode:      outcome.StatusCode,
		ResponseHeaders: outcome.ResponseHeader,
		ResponseBody:    outcome.ResponseBody,
	})
}

func (d *Dispatcher) handleInterceptAfter(raw []byte) ([]byte, error) {
	var req InterceptRequest
	if len(raw) > 0 {
		if errUnmarshal := json.Unmarshal(raw, &req); errUnmarshal != nil {
			return nil, fmt.Errorf("decode request.intercept_after: %w", errUnmarshal)
		}
	}
	outcome := d.engine.EvaluateAfterAuth(req)
	if !outcome.Terminate {
		return OkEnvelope(pluginapi.RequestInterceptResponse{})
	}
	return OkEnvelope(pluginapi.RequestInterceptResponse{
		Terminate:       true,
		TerminateScope:  outcome.TerminateScope,
		StatusCode:      outcome.StatusCode,
		ResponseHeaders: outcome.ResponseHeader,
		ResponseBody:    outcome.ResponseBody,
	})
}

func (d *Dispatcher) handleRequestComplete(raw []byte) ([]byte, error) {
	var req CompletionRequest
	if len(raw) > 0 {
		if errUnmarshal := json.Unmarshal(raw, &req); errUnmarshal != nil {
			return nil, fmt.Errorf("decode request.complete: %w", errUnmarshal)
		}
	}
	d.engine.HandleRequestComplete(req)
	return OkEnvelope(map[string]any{})
}

func (d *Dispatcher) handleUsageRecord(raw []byte) ([]byte, error) {
	var rec pluginapi.UsageRecord
	if len(raw) > 0 {
		if errUnmarshal := json.Unmarshal(raw, &rec); errUnmarshal != nil {
			return nil, fmt.Errorf("decode usage.handle: %w", errUnmarshal)
		}
	}
	d.engine.HandleUsageRecord(rec)
	return OkEnvelope(map[string]any{})
}

func (d *Dispatcher) handleManagementRegister(raw []byte) ([]byte, error) {
	if len(raw) > 0 {
		var req pluginapi.ManagementRegistrationRequest
		if json.Unmarshal(raw, &req) == nil {
			if derived := derivePluginID(req.ResourceBasePath); derived != "" {
				d.engine.SetPluginID(derived)
			}
		}
	}
	prefix := "/plugins/" + d.engine.CurrentPluginID()
	return OkEnvelope(ManagementRegistrationPayload{
		Resources: []ManagementResourceDescriptor{
			{
				Path:        "/ui",
				Menu:        "风控控制台",
				Description: "Client Guard v3 统一风控控制台",
			},
		},
		Routes: []ManagementRouteDescriptor{
			{Method: http.MethodGet, Path: prefix + "/status"},
			{Method: http.MethodGet, Path: prefix + "/metrics"},
		},
	})
}

func (d *Dispatcher) handleManagementRequest(raw []byte) ([]byte, error) {
	var req ManagementRequest
	if len(raw) > 0 {
		if errUnmarshal := json.Unmarshal(raw, &req); errUnmarshal != nil {
			return nil, fmt.Errorf("decode management request: %w", errUnmarshal)
		}
	}

	path := strings.TrimSpace(req.Path)
	cfg := d.engine.CurrentConfig()
	snap := d.engine.CurrentSnapshot()

	switch {
	case strings.HasSuffix(path, "/ui") || path == "/ui":
		h := make(http.Header, 2)
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		return OkEnvelope(ManagementResponse{
			StatusCode: http.StatusOK,
			Headers:    h,
			Body:       RenderBridgeHTML(cfg.ConsolePublicURL, cfg.NodeID, snap.Raw.Revision, snap.Raw.GlobalMode),
		})

	case strings.HasSuffix(path, "/status"):
		body, _ := json.Marshal(d.engine.StatusPayload())
		return OkEnvelope(ManagementResponse{
			StatusCode: http.StatusOK,
			Headers:    jsonHeaders(),
			Body:       body,
		})

	case strings.HasSuffix(path, "/metrics"):
		h := make(http.Header, 1)
		h.Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		return OkEnvelope(ManagementResponse{
			StatusCode: http.StatusOK,
			Headers:    h,
			Body:       []byte(d.engine.RenderMetrics()),
		})

	default:
		return OkEnvelope(ManagementResponse{
			StatusCode: http.StatusNotFound,
			Headers:    jsonHeaders(),
			Body:       []byte(`{"error":"not_found"}`),
		})
	}
}

func derivePluginID(resourceBase string) string {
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

func OkEnvelope(result any) ([]byte, error) {
	encoded, errMarshal := json.Marshal(result)
	if errMarshal != nil {
		return nil, errMarshal
	}
	return json.Marshal(pluginabi.Envelope{
		OK:     true,
		Result: encoded,
	})
}

func MustErrorEnvelope(code, message string) []byte {
	raw, errMarshal := pluginabi.NewErrorEnvelope(code, message)
	if errMarshal != nil {
		return []byte(`{"ok":false,"error":{"code":"internal","message":"failed to marshal error envelope"}}`)
	}
	return raw
}
