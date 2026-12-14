package management

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/behavior"
	"github.com/MoeForge/moego/json"
)

type RiskActionRequest struct {
	CallerID        string `json:"caller_id"`
	Action          string `json:"action"`
	DurationMinutes int    `json:"duration_minutes,omitempty"`
	Reason          string `json:"reason,omitempty"`
}

type AlertTestRequest struct {
	WebhookURL string `json:"webhook_url,omitempty"`
}

func (h *Handler) handleListRiskCallers(query url.Values) Response {
	limit := 200
	if rawLimit := strings.TrimSpace(query.Get("limit")); rawLimit != "" {
		if parsed, errParse := strconv.Atoi(rawLimit); errParse == nil && parsed > 0 {
			limit = parsed
		}
	}
	beh := h.engine.Behavior()
	if beh == nil {
		return jsonResponse(http.StatusOK, map[string]any{
			"callers": []behavior.CallerRiskSnapshot{},
			"count":   0,
		})
	}
	callers := beh.ListCallerRisks(h.engine.CurrentConfig(), query.Get("level"), query.Get("search"), limit)
	return jsonResponse(http.StatusOK, map[string]any{
		"callers": callers,
		"count":   len(callers),
	})
}

func (h *Handler) handleRiskAction(body []byte) Response {
	var req RiskActionRequest
	if errUnmarshal := json.Unmarshal(body, &req); errUnmarshal != nil {
		return jsonResponse(http.StatusBadRequest, map[string]any{
			"error": "invalid risk action JSON: " + errUnmarshal.Error(),
		})
	}
	beh := h.engine.Behavior()
	if beh == nil {
		return jsonResponse(http.StatusServiceUnavailable, map[string]any{
			"error": "behavior tracker unavailable",
		})
	}
	snap, errAct := beh.ApplyCallerAction(req.CallerID, req.Action, req.DurationMinutes, req.Reason)
	if errAct != nil {
		return jsonResponse(http.StatusBadRequest, map[string]any{
			"error": errAct.Error(),
		})
	}
	return jsonResponse(http.StatusOK, map[string]any{
		"ok":     true,
		"caller": snap,
	})
}

func (h *Handler) handleAlertTest(body []byte) Response {
	var req AlertTestRequest
	if len(body) > 0 {
		if errUnmarshal := json.Unmarshal(body, &req); errUnmarshal != nil {
			return jsonResponse(http.StatusBadRequest, map[string]any{
				"error": "invalid alert test JSON: " + errUnmarshal.Error(),
			})
		}
	}
	webhookURL := strings.TrimSpace(req.WebhookURL)
	if webhookURL == "" {
		if cfg := h.engine.CurrentConfig(); cfg != nil {
			webhookURL = strings.TrimSpace(cfg.Raw.Alerting.WebhookURL)
		}
	}
	if webhookURL == "" {
		return jsonResponse(http.StatusBadRequest, map[string]any{
			"error": "alerting.webhook_url is empty",
		})
	}
	alerts := h.engine.Alerts()
	if alerts == nil {
		return jsonResponse(http.StatusServiceUnavailable, map[string]any{
			"error": "alert dispatcher unavailable",
		})
	}
	statusCode, errSend := alerts.SendTest(webhookURL, h.engine.CurrentPluginID())
	if errSend != nil {
		return jsonResponse(http.StatusBadGateway, map[string]any{
			"ok":          false,
			"status_code": statusCode,
			"error":       errSend.Error(),
		})
	}
	return jsonResponse(http.StatusOK, map[string]any{
		"ok":          true,
		"status_code": statusCode,
	})
}
