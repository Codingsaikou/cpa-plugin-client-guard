package main

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func TestManagementRegisterAndRoutes(t *testing.T) {
	mock := &mockHostCaller{
		auths: map[string]pluginapi.HostAuthFileEntry{
			"idx-1": {ID: "a1", AuthIndex: "idx-1", Name: "claude.json", Provider: "claude", AccountType: "oauth"},
			"idx-2": {ID: "a2", AuthIndex: "idx-2", Name: "claude-key", Provider: "claude", AccountType: "api_key"},
			"idx-3": {ID: "a3", AuthIndex: "idx-3", Name: "codex.json", Provider: "codex", AccountType: "oauth"},
		},
	}
	eng := newGuardEngine(newHostClient(mock))

	// Register with a custom pluginID derived from ResourceBasePath.
	regRaw, err := eng.HandleRPC(pluginabi.MethodManagementRegister, mustJSON(t, pluginapi.ManagementRegistrationRequest{
		BasePath:         "/v0/management",
		ResourceBasePath: "/v0/resource/plugins/my-custom-guard",
	}))
	if err != nil {
		t.Fatalf("management.register failed: %v", err)
	}
	regResp := decodeResult[managementRegistrationPayload](t, regRaw)
	if len(regResp.Resources) != 1 || regResp.Resources[0].Path != "/ui" {
		t.Fatalf("unexpected resources: %+v", regResp.Resources)
	}
	if len(regResp.Routes) != 13 {
		t.Fatalf("expected 13 management routes, got %d", len(regResp.Routes))
	}

	// Verify static UI shell serves HTML without leaking any secrets.
	uiRaw, err := eng.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, rpcManagementReq{
		Method: http.MethodGet,
		Path:   "/v0/resource/plugins/my-custom-guard/ui",
	}))
	if err != nil {
		t.Fatalf("serve ui failed: %v", err)
	}
	uiResp := decodeResult[rpcManagementResp](t, uiRaw)
	if uiResp.StatusCode != http.StatusOK || !strings.Contains(string(uiResp.Body), "<!doctype html>") {
		t.Fatalf("unexpected UI response: status=%d", uiResp.StatusCode)
	}

	// Verify credentials endpoint aggregates OAuth vs API Key counts safely.
	credRaw, err := eng.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, rpcManagementReq{
		Method: http.MethodGet,
		Path:   "/v0/management/plugins/my-custom-guard/credentials",
	}))
	if err != nil {
		t.Fatalf("credentials route failed: %v", err)
	}
	credResp := decodeResult[rpcManagementResp](t, credRaw)
	if credResp.StatusCode != http.StatusOK {
		t.Fatalf("credentials status=%d body=%s", credResp.StatusCode, string(credResp.Body))
	}
	var credBody struct {
		Credentials []sanitizedCredentialEntry           `json:"credentials"`
		Summary     map[string]providerCredentialSummary `json:"summary"`
	}
	if err := json.Unmarshal(credResp.Body, &credBody); err != nil {
		t.Fatalf("decode credentials body: %v", err)
	}
	if credBody.Summary["claude"].OAuth != 1 || credBody.Summary["claude"].APIKey != 1 || credBody.Summary["codex"].OAuth != 1 {
		t.Fatalf("unexpected credential summary: %+v", credBody.Summary)
	}

	// Verify dry-run simulator with draft_config catches Codex -> Claude OAuth mismatch without mutating stats.
	draft := defaultPluginConfig()
	draft.GlobalMode = GlobalModeEnforce
	simReq := SimulateRequest{
		APIKey:         "sk-demo-key",
		SourceFormat:   "openai-response",
		RequestPath:    "/v1/responses",
		TargetProvider: "claude",
		TargetAuthType: "oauth",
		Headers: map[string]string{
			"User-Agent": "codex-tui/0.154.0 (Mac OS 26.5.2; arm64)",
			"Originator": "codex-tui",
		},
		Body:        `{"model":"claude-sonnet-5-5","instructions":"You are Codex.","input":[{"role":"user","content":"hi"}]}`,
		DraftConfig: &draft,
	}
	simRaw, err := eng.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, rpcManagementReq{
		Method: http.MethodPost,
		Path:   "/v0/management/plugins/my-custom-guard/simulate",
		Body:   mustJSON(t, simReq),
	}))
	if err != nil {
		t.Fatalf("simulate route failed: %v", err)
	}
	simHTTP := decodeResult[rpcManagementResp](t, simRaw)
	if simHTTP.StatusCode != http.StatusOK {
		t.Fatalf("simulate status=%d body=%s", simHTTP.StatusCode, string(simHTTP.Body))
	}
	var simResp SimulateResponse
	if err := json.Unmarshal(simHTTP.Body, &simResp); err != nil {
		t.Fatalf("decode simulate response: %v", err)
	}
	if !simResp.Terminated || simResp.FinalAction != ActionReject || simResp.StatusCode != 403 {
		t.Fatalf("expected simulated reject 403, got %+v", simResp)
	}
	if simResp.ClientProfile.ClientType != ClientCodex {
		t.Fatalf("expected detected codex, got %+v", simResp.ClientProfile)
	}
	// Ensure dry-run simulation did not pollute live counters.
	if st := eng.getStatus(); st.Counters.Total != 0 {
		t.Fatalf("simulate polluted live counters: %+v", st.Counters)
	}

	// Record one live event, query with filter, then clear.
	eng.recordDecision(AuditEvent{
		Phase:           "after_auth",
		KeyMask:         "sk-a****1234",
		KeyFingerprint:  "abc123",
		DetectedClient:  ClientCodex,
		TargetProvider:  "claude",
		EffectiveAction: ActionReject,
	}, true)
	evRaw, err := eng.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, rpcManagementReq{
		Method: http.MethodGet,
		Path:   "/v0/management/plugins/my-custom-guard/events",
		Query:  url.Values{"action": {"reject"}, "client": {"codex"}},
	}))
	if err != nil {
		t.Fatalf("events route failed: %v", err)
	}
	evHTTP := decodeResult[rpcManagementResp](t, evRaw)
	var evBody struct {
		Events []AuditEvent `json:"events"`
		Count  int          `json:"count"`
	}
	if err := json.Unmarshal(evHTTP.Body, &evBody); err != nil {
		t.Fatalf("decode events: %v", err)
	}
	if evBody.Count != 1 || evBody.Events[0].KeyFingerprint != "abc123" {
		t.Fatalf("unexpected events response: %+v", evBody)
	}

	if _, err := eng.HandleRPC(pluginabi.MethodManagementHandle, mustJSON(t, rpcManagementReq{
		Method: http.MethodPost,
		Path:   "/v0/management/plugins/my-custom-guard/events/clear",
	})); err != nil {
		t.Fatalf("events clear failed: %v", err)
	}
	if st := eng.getStatus(); st.Counters.Total != 0 || len(eng.queryAuditEvents(auditQueryFilter{})) != 0 {
		t.Fatalf("expected cleared stats and events, got %+v", st)
	}
}

func decodeResult[T any](t *testing.T, raw []byte) T {
	t.Helper()
	var env pluginabi.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("unmarshal envelope: %v (raw=%s)", err, string(raw))
	}
	if !env.OK {
		t.Fatalf("envelope returned error: %+v", env.Error)
	}
	var out T
	if err := json.Unmarshal(env.Result, &out); err != nil {
		t.Fatalf("unmarshal result %T: %v", out, err)
	}
	return out
}
