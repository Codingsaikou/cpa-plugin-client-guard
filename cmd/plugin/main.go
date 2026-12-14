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
	"time"
	"unsafe"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/app"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/infra/alert/webhook"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/infra/cpa"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/infra/persistence/sqlstore"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/interfaces/management"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/interfaces/rpc"
	"github.com/Codingsaikou/cpa-plugin-client-guard/web"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
)

var (
	guardEngine = app.NewGuardEngine(app.Options{
		Host:        cpa.NewClient(cgoHostCaller{}),
		Alerts:      webhook.NewDispatcher(time.Now),
		StoreOpener: sqlstore.Open,
		StoreTester: sqlstore.TestConnection,
		NowFunc:     time.Now,
	})
	mgmtHandler   = management.NewHandler(guardEngine, web.ConsoleHTML)
	rpcDispatcher = rpc.NewDispatcher(guardEngine, mgmtHandler)
)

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
		writeCResponse(response, rpc.MustErrorEnvelope("invalid_method", "method is required"))
		return 1
	}

	var reqBytes []byte
	if request != nil && requestLen > 0 {
		reqBytes = C.GoBytes(unsafe.Pointer(request), C.int(requestLen))
	}

	raw, errHandle := rpcDispatcher.DispatchSafe(C.GoString(method), reqBytes)
	if errHandle != nil {
		writeCResponse(response, rpc.MustErrorEnvelope("plugin_error", errHandle.Error()))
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
