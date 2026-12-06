package main

/*
#include <stdint.h>
#include <stdlib.h>

typedef struct {
	void* ptr;
	size_t len;
} cliproxy_buffer;

typedef int (*cliproxy_host_call_fn)(void*, const char*, const uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_host_free_fn)(void*, size_t);

typedef struct {
	uint32_t abi_version;
	void* host_ctx;
	cliproxy_host_call_fn call;
	cliproxy_host_free_fn free_buffer;
} cliproxy_host_api;

static const cliproxy_host_api* cg_stored_host;

static void cg_store_host_api(const cliproxy_host_api* host) {
	cg_stored_host = host;
}

static int cg_call_host_api(const char* method, const uint8_t* request, size_t request_len, cliproxy_buffer* response) {
	if (cg_stored_host == NULL || cg_stored_host->call == NULL) {
		return 1;
	}
	return cg_stored_host->call(cg_stored_host->host_ctx, method, request, request_len, response);
}

static void cg_free_host_buffer(void* ptr, size_t len) {
	if (cg_stored_host != NULL && cg_stored_host->free_buffer != NULL && ptr != NULL) {
		cg_stored_host->free_buffer(ptr, len);
	}
}
*/
import "C"

import (
	"fmt"
	"strings"
	"sync"
	"unsafe"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// hostCaller abstracts CPA host RPC callbacks so unit tests can mock host.auth and host.log.
type hostCaller interface {
	Call(method string, payload []byte) ([]byte, error)
}

type cgoHostCaller struct{}

func storeHostAPI(host unsafe.Pointer) {
	C.cg_store_host_api((*C.cliproxy_host_api)(host))
}

func (cgoHostCaller) Call(method string, payload []byte) ([]byte, error) {
	cMethod := C.CString(method)
	defer C.free(unsafe.Pointer(cMethod))

	var reqPtr *C.uint8_t
	if len(payload) > 0 {
		reqPtr = (*C.uint8_t)(C.CBytes(payload))
		defer C.free(unsafe.Pointer(reqPtr))
	}

	var response C.cliproxy_buffer
	rc := C.cg_call_host_api(cMethod, reqPtr, C.size_t(len(payload)), &response)
	if response.ptr != nil {
		defer C.cg_free_host_buffer(response.ptr, response.len)
	}
	var raw []byte
	if response.ptr != nil && response.len > 0 {
		raw = C.GoBytes(response.ptr, C.int(response.len))
	}
	if rc != 0 && len(raw) == 0 {
		return nil, fmt.Errorf("host callback %s failed with status %d", method, int(rc))
	}
	return raw, nil
}

type hostClient struct {
	mu     sync.RWMutex
	caller hostCaller
}

func newHostClient(caller hostCaller) *hostClient {
	return &hostClient{caller: caller}
}

func (hc *hostClient) setCaller(caller hostCaller) {
	hc.mu.Lock()
	hc.caller = caller
	hc.mu.Unlock()
}

func (hc *hostClient) callJSON(method string, req any, out any) error {
	hc.mu.RLock()
	caller := hc.caller
	hc.mu.RUnlock()
	if caller == nil {
		return fmt.Errorf("host callback bridge unavailable")
	}
	var payload []byte
	if req != nil {
		var errMarshal error
		payload, errMarshal = json.Marshal(req)
		if errMarshal != nil {
			return fmt.Errorf("marshal %s request: %w", method, errMarshal)
		}
	}
	raw, errCall := caller.Call(method, payload)
	if errCall != nil {
		return errCall
	}
	if len(raw) == 0 {
		return nil
	}
	var env pluginabi.Envelope
	if errUnmarshal := json.Unmarshal(raw, &env); errUnmarshal != nil {
		return fmt.Errorf("decode %s response envelope: %w", method, errUnmarshal)
	}
	if !env.OK {
		if env.Error != nil {
			return fmt.Errorf("host %s error (%s): %s", method, env.Error.Code, env.Error.Message)
		}
		return fmt.Errorf("host %s failed", method)
	}
	if out != nil && len(env.Result) > 0 {
		if errDecode := json.Unmarshal(env.Result, out); errDecode != nil {
			return fmt.Errorf("decode %s result: %w", method, errDecode)
		}
	}
	return nil
}

// GetAuthRuntime queries CPA for the live runtime entry of one credential index.
func (hc *hostClient) GetAuthRuntime(authIndex string) (*pluginapi.HostAuthFileEntry, error) {
	authIndex = strings.TrimSpace(authIndex)
	if authIndex == "" {
		return nil, fmt.Errorf("auth_index is required")
	}
	var resp pluginapi.HostAuthGetRuntimeResponse
	err := hc.callJSON(pluginabi.MethodHostAuthGetRuntime, pluginapi.HostAuthGetRequest{
		AuthIndex: authIndex,
	}, &resp)
	if err != nil {
		return nil, err
	}
	return &resp.Auth, nil
}

type hostAuthListResponse struct {
	Files []pluginapi.HostAuthFileEntry `json:"files"`
}

// ListAuthFiles queries CPA for all loaded runtime credential entries.
func (hc *hostClient) ListAuthFiles() ([]pluginapi.HostAuthFileEntry, error) {
	var resp hostAuthListResponse
	if err := hc.callJSON(pluginabi.MethodHostAuthList, map[string]any{}, &resp); err != nil {
		return nil, err
	}
	return resp.Files, nil
}

type hostLogPayload struct {
	HostCallbackID string         `json:"host_callback_id,omitempty"`
	Level          string         `json:"level"`
	Message        string         `json:"message"`
	Fields         map[string]any `json:"fields,omitempty"`
}

// Log emits a structured log entry into CPA's main logger. Failures are silently ignored.
func (hc *hostClient) Log(callbackID, level, message string, fields map[string]any) {
	if hc == nil {
		return
	}
	_ = hc.callJSON(pluginabi.MethodHostLog, hostLogPayload{
		HostCallbackID: callbackID,
		Level:          level,
		Message:        message,
		Fields:         fields,
	}, nil)
}
