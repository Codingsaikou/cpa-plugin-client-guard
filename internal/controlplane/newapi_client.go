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

// NewAPIClient performs user disable/enable calls against NewAPI.
// Invoked on explicit administrator confirmation or when the opt-in content-safety auto-ban rule enables NewAPI sync.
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
	req.Header.Set("Authorization", "Bearer "+c.adminToken)
	if c.adminUser != "" {
		req.Header.Set("New-Api-User", c.adminUser)
	}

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
