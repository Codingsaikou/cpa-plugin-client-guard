package rpc

import (
	"fmt"
	"runtime/debug"
	"strings"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/app"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/interfaces/management"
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

// Dispatcher translates CPA C-ABI JSON-RPC envelopes into application service and management calls.
type Dispatcher struct {
	engine *app.GuardEngine
	mgmt   *management.Handler
}

func NewDispatcher(engine *app.GuardEngine, mgmt *management.Handler) *Dispatcher {
	return &Dispatcher{
		engine: engine,
		mgmt:   mgmt,
	}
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
		reg, errReg := d.mgmt.Register(request)
		if errReg != nil {
			return nil, errReg
		}
		return OkEnvelope(reg)
	case pluginabi.MethodManagementHandle:
		resp, errH := d.mgmt.Handle(request)
		if errH != nil {
			return nil, errH
		}
		return OkEnvelope(resp)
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
	return OkEnvelope(PluginRegistration())
}

func (d *Dispatcher) handleInterceptBefore(raw []byte) ([]byte, error) {
	var req app.InterceptRequest
	if len(raw) > 0 {
		if errUnmarshal := json.Unmarshal(raw, &req); errUnmarshal != nil {
			return nil, fmt.Errorf("decode request.intercept_before: %w", errUnmarshal)
		}
	}
	outcome := d.engine.EvaluateBeforeAuth(req, false)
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
	var req app.InterceptRequest
	if len(raw) > 0 {
		if errUnmarshal := json.Unmarshal(raw, &req); errUnmarshal != nil {
			return nil, fmt.Errorf("decode request.intercept_after: %w", errUnmarshal)
		}
	}
	outcome := d.engine.EvaluateAfterAuth(req, false)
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
	var req app.CompletionRequest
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

func PluginRegistration() RegistrationResponse {
	return RegistrationResponse{
		SchemaVersion: pluginabi.SchemaVersionMultiAuthProviders,
		Metadata: pluginapi.Metadata{
			Name:             config.PluginDisplayName,
			Version:          config.PluginVersion,
			Author:           "Codingsaikou",
			GitHubRepository: "https://github.com/Codingsaikou/cpa-plugin-client-guard",
			ConfigFields:     config.PluginConfigFields(),
		},
		Capabilities: RegistrationCapabilities{
			RequestInterceptor:              true,
			RequestInterceptorOmitBodyAfter: true,
			RequestLifecyclePlugin:          true,
			UsagePlugin:                     true,
			ManagementAPI:                   true,
		},
	}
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
