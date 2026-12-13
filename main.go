package main

/*
#include <stdint.h>
#include <stdlib.h>

typedef struct {
	void* ptr;
	size_t len;
} cg_buffer;

typedef int (*cg_plugin_call_fn)(char*, uint8_t*, size_t, cg_buffer*);
typedef void (*cg_plugin_free_fn)(void*, size_t);
typedef void (*cg_plugin_shutdown_fn)(void);

typedef struct {
	uint32_t abi_version;
	cg_plugin_call_fn call;
	cg_plugin_free_fn free_buffer;
	cg_plugin_shutdown_fn shutdown;
} cg_plugin_api;

extern int cliproxyPluginCall(char*, uint8_t*, size_t, cg_buffer*);
extern void cliproxyPluginFree(void*, size_t);
extern void cliproxyPluginShutdown(void);
*/
import "C"

import (
	"fmt"
	"runtime/debug"
	"strings"
	"unsafe"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type lifecycleRequest struct {
	ConfigYAML    []byte `json:"config_yaml"`
	SchemaVersion uint32 `json:"schema_version"`
}

type registrationResponse struct {
	SchemaVersion uint32                   `json:"schema_version"`
	Metadata      pluginapi.Metadata       `json:"metadata"`
	Capabilities  registrationCapabilities `json:"capabilities"`
}

type registrationCapabilities struct {
	RequestInterceptor              bool `json:"request_interceptor"`
	RequestInterceptorOmitBodyAfter bool `json:"request_interceptor_omit_body_after"`
	RequestLifecyclePlugin          bool `json:"request_lifecycle_plugin"`
	UsagePlugin                     bool `json:"usage_plugin"`
	ManagementAPI                   bool `json:"management_api"`
}

type rpcInterceptRequest struct {
	pluginapi.RequestInterceptRequest
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type rpcCompletionRequest struct {
	pluginapi.RequestCompletion
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

var guardEngine = newGuardEngine(newHostClient(cgoHostCaller{}))

func main() {}

//export cliproxy_plugin_init
func cliproxy_plugin_init(host unsafe.Pointer, plugin *C.cg_plugin_api) C.int {
	if plugin == nil {
		return 1
	}
	storeHostAPI(host)
	plugin.abi_version = C.uint32_t(pluginabi.ABIVersion)
	plugin.call = C.cg_plugin_call_fn(C.cliproxyPluginCall)
	plugin.free_buffer = C.cg_plugin_free_fn(C.cliproxyPluginFree)
	plugin.shutdown = C.cg_plugin_shutdown_fn(C.cliproxyPluginShutdown)
	return 0
}

//export cliproxyPluginCall
func cliproxyPluginCall(method *C.char, request *C.uint8_t, requestLen C.size_t, response *C.cg_buffer) C.int {
	if response != nil {
		response.ptr = nil
		response.len = 0
	}
	if method == nil {
		writeCResponse(response, mustErrorEnvelope("invalid_method", "method is required"))
		return 1
	}

	var reqBytes []byte
	if request != nil && requestLen > 0 {
		reqBytes = C.GoBytes(unsafe.Pointer(request), C.int(requestLen))
	}

	raw, errHandle := dispatchMethodSafe(guardEngine, C.GoString(method), reqBytes)
	if errHandle != nil {
		writeCResponse(response, mustErrorEnvelope("plugin_error", errHandle.Error()))
		return 1
	}
	writeCResponse(response, raw)
	return 0
}

//export cliproxyPluginFree
func cliproxyPluginFree(ptr unsafe.Pointer, length C.size_t) {
	if ptr != nil {
		C.free(ptr)
	}
	_ = length
}

//export cliproxyPluginShutdown
func cliproxyPluginShutdown() {
	guardEngine.Shutdown()
}

func dispatchMethodSafe(eng *engine, method string, request []byte) (out []byte, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			out = nil
			err = fmt.Errorf("recovered panic in %s: %v\n%s", method, recovered, string(debug.Stack()))
		}
	}()
	return eng.HandleRPC(method, request)
}

func (e *engine) HandleRPC(method string, request []byte) ([]byte, error) {
	switch strings.TrimSpace(method) {
	case pluginabi.MethodPluginRegister, pluginabi.MethodPluginReconfigure:
		return e.handleConfigure(request)
	case pluginabi.MethodPluginQuiesce:
		return okEnvelope(map[string]any{})
	case pluginabi.MethodPluginShutdown:
		e.Shutdown()
		return okEnvelope(map[string]any{})
	case pluginabi.MethodRequestInterceptBefore:
		return e.handleInterceptBefore(request)
	case pluginabi.MethodRequestInterceptAfter:
		return e.handleInterceptAfter(request)
	case pluginabi.MethodRequestComplete:
		return e.handleRequestComplete(request)
	case pluginabi.MethodUsageHandle:
		return e.handleUsageRecord(request)
	case pluginabi.MethodManagementRegister:
		return e.handleManagementRegister(request)
	case pluginabi.MethodManagementHandle:
		return e.handleManagementRequest(request)
	default:
		return mustErrorEnvelope("unknown_method", "unknown method: "+method), nil
	}
}

func (e *engine) handleConfigure(raw []byte) ([]byte, error) {
	var req lifecycleRequest
	if len(raw) > 0 {
		if errUnmarshal := json.Unmarshal(raw, &req); errUnmarshal != nil {
			return nil, fmt.Errorf("decode lifecycle request: %w", errUnmarshal)
		}
	}
	compiled, errCompile := parseAndCompileConfig(req.ConfigYAML)
	if errCompile != nil {
		return nil, errCompile
	}
	e.storeEnabled.Store(true)
	e.applyCompiledConfig(compiled)
	return okEnvelope(pluginRegistration())
}

func pluginRegistration() registrationResponse {
	return registrationResponse{
		// Pin SchemaVersion 10 so one binary runs cleanly across CPA v8.0.80 through v8.1.23+.
		SchemaVersion: pluginabi.SchemaVersionMultiAuthProviders,
		Metadata: pluginapi.Metadata{
			Name:             pluginDisplayName,
			Version:          pluginVersion,
			Author:           "Codingsaikou",
			GitHubRepository: "https://github.com/Codingsaikou/cpa-plugin-client-guard",
			ConfigFields:     pluginConfigFields(),
		},
		Capabilities: registrationCapabilities{
			RequestInterceptor:              true,
			RequestInterceptorOmitBodyAfter: true,
			RequestLifecyclePlugin:          true,
			UsagePlugin:                     true,
			ManagementAPI:                   true,
		},
	}
}

func okEnvelope(result any) ([]byte, error) {
	encoded, errMarshal := json.Marshal(result)
	if errMarshal != nil {
		return nil, errMarshal
	}
	return json.Marshal(pluginabi.Envelope{
		OK:     true,
		Result: encoded,
	})
}

func mustErrorEnvelope(code, message string) []byte {
	raw, errMarshal := pluginabi.NewErrorEnvelope(code, message)
	if errMarshal != nil {
		return []byte(`{"ok":false,"error":{"code":"internal","message":"failed to marshal error envelope"}}`)
	}
	return raw
}

func writeCResponse(response *C.cg_buffer, raw []byte) {
	if response == nil || len(raw) == 0 {
		return
	}
	ptr := C.CBytes(raw)
	if ptr == nil {
		return
	}
	response.ptr = ptr
	response.len = C.size_t(len(raw))
}
