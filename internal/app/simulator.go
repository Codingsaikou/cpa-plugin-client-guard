package app

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/identity"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// Simulate evaluates a synthetic request against the live or draft configuration without mutating state.
func (e *GuardEngine) Simulate(simReq SimulateRequest) (SimulateResponse, error) {
	evalEng := e
	if simReq.DraftConfig != nil {
		compiled, errCompile := config.Compile(*simReq.DraftConfig)
		if errCompile != nil {
			return SimulateResponse{}, fmt.Errorf("invalid draft_config: %w", errCompile)
		}
		tmp := NewGuardEngine(Options{NowFunc: e.nowFunc})
		tmp.ApplyCompiledConfig(compiled)
		evalEng = tmp
	}

	headers := make(http.Header)
	for k, v := range simReq.Headers {
		k = strings.TrimSpace(k)
		if k != "" {
			headers.Set(k, v)
		}
	}
	if apiKey := strings.TrimSpace(simReq.APIKey); apiKey != "" && identity.ExtractClientAPIKey(headers) == "" {
		headers.Set("Authorization", "Bearer "+apiKey)
	}
	if simIP := strings.TrimSpace(simReq.ClientIP); simIP != "" && identity.HeaderGetCI(headers, "X-Guard-Real-IP") == "" {
		headers.Set("X-Guard-Real-IP", simIP)
	}
	if simCaller := strings.TrimSpace(simReq.CallerID); simCaller != "" && identity.HeaderGetCI(headers, "X-Guard-Caller-Id") == "" {
		headers.Set("X-Guard-Caller-Id", simCaller)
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

	beforeReq := InterceptRequest{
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

	beforeOut := evalEng.EvaluateBeforeAuth(beforeReq, true)
	cfg := evalEng.CurrentConfig()
	keyRule := cfg.MatchKeyRule(identity.ExtractClientAPIKey(headers))
	keyLevel := cfg.Raw.DetectionLevel
	if keyRule != nil && keyRule.DetectionLevel != "" {
		keyLevel = keyRule.DetectionLevel
	}
	profile := identity.Detect(beforeReq.SourceFormat, simReq.RequestPath, headers, beforeReq.Body, keyLevel, cfg)

	resp := SimulateResponse{
		BeforeAuth:    beforeOut.Event,
		Behavior:      beforeOut.Behavior,
		FinalAction:   beforeOut.Event.EffectiveAction,
		Terminated:    beforeOut.Terminate,
		StatusCode:    beforeOut.StatusCode,
		ClientProfile: profile,
	}
	if beforeOut.Terminate {
		resp.TerminateScope = beforeOut.TerminateScope
		resp.ErrorBodySample = string(beforeOut.ResponseBody)
		return resp, nil
	}

	if strings.TrimSpace(simReq.TargetProvider) != "" {
		afterReq := beforeReq
		afterReq.ToFormat = strings.TrimSpace(simReq.TargetProvider)
		afterOut := evalEng.EvaluateAfterAuth(afterReq, true)
		afterEvt := afterOut.Event
		resp.AfterAuth = &afterEvt
		resp.FinalAction = afterOut.Event.EffectiveAction
		resp.Terminated = afterOut.Terminate
		resp.TerminateScope = afterOut.TerminateScope
		resp.StatusCode = afterOut.StatusCode
		if afterOut.Terminate {
			resp.ErrorBodySample = string(afterOut.ResponseBody)
		}
		upRule := cfg.MatchUpstreamRule(afterEvt.TargetProvider)
		if upRule != nil && upRule.DetectionLevel != "" {
			resp.ClientProfile = identity.Detect(beforeReq.SourceFormat, simReq.RequestPath, headers, beforeReq.Body, upRule.DetectionLevel, cfg)
		}
	}

	return resp, nil
}
