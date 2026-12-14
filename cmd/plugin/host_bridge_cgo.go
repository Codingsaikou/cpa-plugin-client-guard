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
	"unsafe"
)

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
