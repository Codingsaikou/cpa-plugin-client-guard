package cpa

import (
	"fmt"
	"strings"
	"sync"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// Caller abstracts low-level host RPC calls so unit tests can inject mocks without CGO.
type Caller interface {
	Call(method string, payload []byte) ([]byte, error)
}

// HostAuthListResponse decodes the host.auth.list envelope result.
type HostAuthListResponse struct {
	Files []pluginapi.HostAuthFileEntry `json:"files"`
}

// HostLogPayload encodes structured logs emitted to CPA's host logger.
type HostLogPayload struct {
	HostCallbackID string         `json:"host_callback_id,omitempty"`
	Level          string         `json:"level"`
	Message        string         `json:"message"`
	Fields         map[string]any `json:"fields,omitempty"`
}

// Client implements app.HostGateway over CPA's JSON-RPC host callback interface.
type Client struct {
	mu     sync.RWMutex
	caller Caller
}

func NewClient(caller Caller) *Client {
	return &Client{caller: caller}
}

func (c *Client) SetCaller(caller Caller) {
	c.mu.Lock()
	c.caller = caller
	c.mu.Unlock()
}

func (c *Client) callJSON(method string, req any, out any) error {
	c.mu.RLock()
	caller := c.caller
	c.mu.RUnlock()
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

func (c *Client) GetAuthRuntime(authIndex string) (*pluginapi.HostAuthFileEntry, error) {
	authIndex = strings.TrimSpace(authIndex)
	if authIndex == "" {
		return nil, fmt.Errorf("auth_index is required")
	}
	var resp pluginapi.HostAuthGetRuntimeResponse
	err := c.callJSON(pluginabi.MethodHostAuthGetRuntime, pluginapi.HostAuthGetRequest{
		AuthIndex: authIndex,
	}, &resp)
	if err != nil {
		return nil, err
	}
	return &resp.Auth, nil
}

func (c *Client) ListAuthFiles() ([]pluginapi.HostAuthFileEntry, error) {
	var resp HostAuthListResponse
	if err := c.callJSON(pluginabi.MethodHostAuthList, map[string]any{}, &resp); err != nil {
		return nil, err
	}
	return resp.Files, nil
}

func (c *Client) Log(callbackID, level, message string, fields map[string]any) {
	if c == nil {
		return
	}
	_ = c.callJSON(pluginabi.MethodHostLog, HostLogPayload{
		HostCallbackID: callbackID,
		Level:          level,
		Message:        message,
		Fields:         fields,
	}, nil)
}
