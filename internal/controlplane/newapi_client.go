package controlplane

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
)

const (
	NewAPIChannelStatusEnabled          = 1
	NewAPIChannelStatusManuallyDisabled = 2
	NewAPIChannelStatusAutoDisabled     = 3
)

// NewAPIChannelInfo is the safe metadata projection of a New API channel (never includes secrets/keys).
type NewAPIChannelInfo struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Type        int    `json:"type"`
	Status      int    `json:"status"`
	Group       string `json:"group"`
	BaseURL     string `json:"base_url"`
	Provider    string `json:"provider,omitempty"`
	SuggestNode string `json:"suggest_node,omitempty"`
}

// NewAPIClient invokes New API admin endpoints for user moderation and channel status automation.
type NewAPIClient struct {
	baseURL    string
	adminToken string
	adminUser  string
	httpClient *http.Client
}

func NewNewAPIClient(baseURL, adminToken, adminUser string) *NewAPIClient {
	return &NewAPIClient{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		adminToken: strings.TrimSpace(adminToken),
		adminUser:  strings.TrimSpace(adminUser),
		httpClient: &http.Client{Timeout: 8 * time.Second},
	}
}

func (c *NewAPIClient) Configured() bool {
	return c != nil && c.baseURL != "" && c.adminToken != ""
}

func (c *NewAPIClient) applyAuthHeaders(req *http.Request) {
	req.Header.Set("Authorization", "Bearer "+c.adminToken)
	if c.adminUser != "" {
		req.Header.Set("New-Api-User", c.adminUser)
	}
}

// ManageUser invokes POST /api/user/manage with action "disable" or "enable".
func (c *NewAPIClient) ManageUser(ctx context.Context, userID int64, action string) error {
	if !c.Configured() {
		return fmt.Errorf("NewAPI admin integration is not configured (set CG_NEWAPI_BASE_URL and CG_NEWAPI_ADMIN_TOKEN)")
	}
	if userID <= 0 {
		return fmt.Errorf("invalid NewAPI user_id: %d", userID)
	}
	action = strings.ToLower(strings.TrimSpace(action))
	if action != "disable" && action != "enable" {
		return fmt.Errorf("unsupported NewAPI manage action %q (allowed: disable, enable)", action)
	}

	payload, errEnc := json.Marshal(map[string]any{
		"id":     userID,
		"action": action,
	})
	if errEnc != nil {
		return errEnc
	}
	req, errReq := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/user/manage", bytes.NewReader(payload))
	if errReq != nil {
		return errReq
	}
	req.Header.Set("Content-Type", "application/json")
	c.applyAuthHeaders(req)

	resp, errDo := c.httpClient.Do(req)
	if errDo != nil {
		return fmt.Errorf("call NewAPI /api/user/manage: %w", errDo)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("NewAPI returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var parsed struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &parsed) == nil && !parsed.Success && parsed.Message != "" {
		return fmt.Errorf("NewAPI rejected action: %s", parsed.Message)
	}
	return nil
}

// ListChannels fetches all New API channels via GET /api/channel/?p=0&page_size=200 (never exposes keys).
func (c *NewAPIClient) ListChannels(ctx context.Context) ([]NewAPIChannelInfo, error) {
	if !c.Configured() {
		return nil, fmt.Errorf("NewAPI admin integration is not configured (set CG_NEWAPI_BASE_URL and CG_NEWAPI_ADMIN_TOKEN)")
	}
	req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/channel/?p=0&page_size=200", nil)
	if errReq != nil {
		return nil, errReq
	}
	c.applyAuthHeaders(req)

	resp, errDo := c.httpClient.Do(req)
	if errDo != nil {
		return nil, fmt.Errorf("call NewAPI GET /api/channel/: %w", errDo)
	}
	defer func() { _ = resp.Body.Close() }()
	body, errRead := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if errRead != nil {
		return nil, fmt.Errorf("read NewAPI channels response: %w", errRead)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("NewAPI returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var envelope struct {
		Success bool            `json:"success"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	}
	if errDec := json.Unmarshal(body, &envelope); errDec != nil {
		return nil, fmt.Errorf("decode NewAPI channels response: %w", errDec)
	}
	if !envelope.Success {
		return nil, fmt.Errorf("NewAPI rejected channel list: %s", nonEmpty(envelope.Message, "unknown error"))
	}

	type rawItem struct {
		ID      int64  `json:"id"`
		Name    string `json:"name"`
		Type    int    `json:"type"`
		Status  int    `json:"status"`
		Group   string `json:"group"`
		BaseURL string `json:"base_url"`
	}
	var items []rawItem
	var paged struct {
		Items []rawItem `json:"items"`
	}
	if json.Unmarshal(envelope.Data, &paged) == nil && paged.Items != nil {
		items = paged.Items
	} else if errArr := json.Unmarshal(envelope.Data, &items); errArr != nil {
		return nil, fmt.Errorf("decode NewAPI channel items: %w", errArr)
	}

	out := make([]NewAPIChannelInfo, 0, len(items))
	for _, it := range items {
		out = append(out, NewAPIChannelInfo{
			ID:       it.ID,
			Name:     strings.TrimSpace(it.Name),
			Type:     it.Type,
			Status:   it.Status,
			Group:    strings.TrimSpace(it.Group),
			BaseURL:  strings.TrimSpace(it.BaseURL),
			Provider: inferProviderFromNewAPIChannel(it.Type, it.Name),
		})
	}
	return out, nil
}

// GetChannelStatus retrieves the current status and name of a single New API channel via GET /api/channel/:id.
func (c *NewAPIClient) GetChannelStatus(ctx context.Context, channelID int64) (int, string, error) {
	if !c.Configured() {
		return 0, "", fmt.Errorf("NewAPI admin integration is not configured")
	}
	if channelID <= 0 {
		return 0, "", fmt.Errorf("invalid channel_id: %d", channelID)
	}
	req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/api/channel/%d", c.baseURL, channelID), nil)
	if errReq != nil {
		return 0, "", errReq
	}
	c.applyAuthHeaders(req)

	resp, errDo := c.httpClient.Do(req)
	if errDo != nil {
		return 0, "", fmt.Errorf("call NewAPI GET /api/channel/%d: %w", channelID, errDo)
	}
	defer func() { _ = resp.Body.Close() }()
	body, errRead := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if errRead != nil {
		return 0, "", errRead
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, "", fmt.Errorf("NewAPI returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var parsed struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
		Data    struct {
			ID     int64  `json:"id"`
			Name   string `json:"name"`
			Status int    `json:"status"`
		} `json:"data"`
	}
	if errDec := json.Unmarshal(body, &parsed); errDec != nil {
		return 0, "", fmt.Errorf("decode channel status: %w", errDec)
	}
	if !parsed.Success {
		return 0, "", fmt.Errorf("NewAPI rejected get channel: %s", nonEmpty(parsed.Message, "unknown error"))
	}
	return parsed.Data.Status, strings.TrimSpace(parsed.Data.Name), nil
}

// SetChannelStatus updates ONLY the status field of a New API channel via POST /api/channel/:id/status.
// Accepted status values in New API v1.0.0+: 1 (enabled) or 2 (disabled). Never touches keys or routing settings.
func (c *NewAPIClient) SetChannelStatus(ctx context.Context, channelID int64, status int) error {
	if !c.Configured() {
		return fmt.Errorf("NewAPI admin integration is not configured (set CG_NEWAPI_BASE_URL and CG_NEWAPI_ADMIN_TOKEN)")
	}
	if channelID <= 0 {
		return fmt.Errorf("invalid channel_id: %d", channelID)
	}
	if status != NewAPIChannelStatusEnabled && status != NewAPIChannelStatusManuallyDisabled {
		return fmt.Errorf("unsupported NewAPI channel status %d (allowed: 1=enabled, 2=disabled)", status)
	}
	payload, errEnc := json.Marshal(map[string]any{"status": status})
	if errEnc != nil {
		return errEnc
	}
	url := fmt.Sprintf("%s/api/channel/%d/status", c.baseURL, channelID)
	req, errReq := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if errReq != nil {
		return errReq
	}
	req.Header.Set("Content-Type", "application/json")
	c.applyAuthHeaders(req)

	resp, errDo := c.httpClient.Do(req)
	if errDo != nil {
		return fmt.Errorf("call NewAPI POST /api/channel/%d/status: %w", channelID, errDo)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("NewAPI returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var parsed struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
	}
	if errDec := json.Unmarshal(body, &parsed); errDec == nil && !parsed.Success {
		return fmt.Errorf("NewAPI rejected channel status update: %s", nonEmpty(parsed.Message, "unknown error"))
	}
	return nil
}

func inferProviderFromNewAPIChannel(chType int, name string) string {
	switch chType {
	case 14:
		return "claude"
	case 1:
		return "codex"
	case 24:
		return "gemini"
	}
	lower := strings.ToLower(strings.TrimSpace(name))
	switch {
	case strings.Contains(lower, "anthropic") || strings.Contains(lower, "claude"):
		return "claude"
	case strings.Contains(lower, "codex") || strings.Contains(lower, "openai"):
		return "codex"
	case strings.Contains(lower, "gemini") || strings.Contains(lower, "google"):
		return "gemini"
	default:
		return "claude"
	}
}
