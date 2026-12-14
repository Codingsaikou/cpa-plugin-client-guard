package management

import (
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/app"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/infra/metrics"
	"github.com/MoeForge/moego/json"
)

type SanitizedCredentialEntry struct {
	ID          string `json:"id"`
	AuthIndex   string `json:"auth_index"`
	Name        string `json:"name"`
	Provider    string `json:"provider"`
	AccountType string `json:"account_type"`
	Label       string `json:"label,omitempty"`
	Status      string `json:"status,omitempty"`
	Disabled    bool   `json:"disabled"`
	BaseURL     string `json:"base_url,omitempty"`
}

type ProviderCredentialSummary struct {
	OAuth  int `json:"oauth"`
	APIKey int `json:"api_key"`
	Other  int `json:"other"`
	Total  int `json:"total"`
}

func (h *Handler) serveUIHTML() Response {
	return Response{
		StatusCode: http.StatusOK,
		Headers: http.Header{
			"Content-Type":  []string{"text/html; charset=utf-8"},
			"Cache-Control": []string{"no-store"},
		},
		Body: h.uiHTML,
	}
}

func (h *Handler) handleListCredentials() Response {
	host := h.engine.Host()
	if host == nil {
		return jsonResponse(http.StatusOK, map[string]any{
			"credentials": []SanitizedCredentialEntry{},
			"summary":     map[string]ProviderCredentialSummary{},
		})
	}
	files, errList := host.ListAuthFiles()
	if errList != nil {
		return jsonResponse(http.StatusBadGateway, map[string]any{
			"error": errList.Error(),
		})
	}

	creds := make([]SanitizedCredentialEntry, 0, len(files))
	summary := make(map[string]ProviderCredentialSummary)
	for _, f := range files {
		provider := strings.TrimSpace(f.Provider)
		if provider == "" {
			provider = strings.TrimSpace(f.Type)
		}
		canon := config.CanonicalProviderKey(provider)
		accType := strings.ToLower(strings.TrimSpace(f.AccountType))
		if accType == "" {
			if f.RuntimeOnly {
				accType = "api_key"
			} else if strings.EqualFold(f.Source, "file") {
				accType = "oauth"
			} else {
				accType = "unknown"
			}
		}
		creds = append(creds, SanitizedCredentialEntry{
			ID:          f.ID,
			AuthIndex:   f.AuthIndex,
			Name:        f.Name,
			Provider:    canon,
			AccountType: accType,
			Label:       f.Label,
			Status:      f.Status,
			Disabled:    f.Disabled,
			BaseURL:     f.BaseURL,
		})
		s := summary[canon]
		s.Total++
		switch accType {
		case "oauth":
			s.OAuth++
		case "api_key":
			s.APIKey++
		default:
			s.Other++
		}
		summary[canon] = s
	}

	sort.Slice(creds, func(i, j int) bool {
		if creds[i].Provider != creds[j].Provider {
			return creds[i].Provider < creds[j].Provider
		}
		return creds[i].Name < creds[j].Name
	})

	return jsonResponse(http.StatusOK, map[string]any{
		"credentials": creds,
		"summary":     summary,
	})
}

func (h *Handler) handleSimulate(body []byte) Response {
	var simReq app.SimulateRequest
	if errUnmarshal := json.Unmarshal(body, &simReq); errUnmarshal != nil {
		return jsonResponse(http.StatusBadRequest, map[string]any{
			"error": "invalid simulate request JSON: " + errUnmarshal.Error(),
		})
	}
	resp, errSim := h.engine.Simulate(simReq)
	if errSim != nil {
		return jsonResponse(http.StatusBadRequest, map[string]any{
			"error": errSim.Error(),
		})
	}
	return jsonResponse(http.StatusOK, resp)
}

func (h *Handler) handleUpstreamIncidents(query url.Values) Response {
	limit := 100
	if rawLimit := strings.TrimSpace(query.Get("limit")); rawLimit != "" {
		if parsed, errParse := strconv.Atoi(rawLimit); errParse == nil && parsed > 0 {
			limit = parsed
		}
	}
	incidents := h.engine.Upstream().List(query.Get("category"), query.Get("provider"), limit)
	snap := h.engine.Upstream().Snapshot()
	return jsonResponse(http.StatusOK, map[string]any{
		"incidents":     incidents,
		"count":         len(incidents),
		"total_errors":  snap.TotalErrors,
		"total_poisons": snap.TotalPoisons,
		"by_category":   snap.ByCategory,
	})
}

func (h *Handler) handleMetrics() Response {
	text := metrics.FormatPrometheus(
		h.engine.GetStatus(),
		h.engine.CurrentNodeID(),
		h.engine.Upstream().Snapshot(),
	)
	return Response{
		StatusCode: http.StatusOK,
		Headers: http.Header{
			"Content-Type":  []string{"text/plain; version=0.0.4; charset=utf-8"},
			"Cache-Control": []string{"no-store"},
		},
		Body: []byte(text),
	}
}
