package app

import (
	"net/http"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/audit"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/behavior"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/identity"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// HostGateway abstracts CPA host callbacks (credential lookup & structured host logging).
type HostGateway interface {
	GetAuthRuntime(authIndex string) (*pluginapi.HostAuthFileEntry, error)
	ListAuthFiles() ([]pluginapi.HostAuthFileEntry, error)
	Log(callbackID, level, message string, fields map[string]any)
}

// StoreOpener constructs a concrete persistent Store adapter (SQLite/PostgreSQL/MySQL).
type StoreOpener func(
	cfg config.StorageConfig,
	onRemoteBans func([]audit.CallerBanRecord),
	onRemotePolicy func(audit.SharedPolicyRecord),
	statsProvider func() audit.NodeStats,
) (audit.Store, error)

// StoreTester validates a draft StorageConfig against its backing SQL database.
type StoreTester func(cfg config.StorageConfig) audit.StorageTestResult

// InterceptRequest wraps CPA's RequestInterceptRequest with host callback correlation.
type InterceptRequest struct {
	pluginapi.RequestInterceptRequest
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

// CompletionRequest wraps CPA's RequestCompletion with host callback correlation.
type CompletionRequest struct {
	pluginapi.RequestCompletion
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

// EvalOutcome captures the evaluation result of BeforeAuth or AfterAuth.
type EvalOutcome struct {
	Event          audit.Event
	Behavior       *behavior.EvalResult
	Terminate      bool
	TerminateScope string
	StatusCode     int
	ResponseBody   []byte
	ResponseHeader http.Header
}

// SimulateRequest defines the payload accepted by POST /v0/management/plugins/<id>/simulate.
type SimulateRequest struct {
	APIKey         string               `json:"api_key"`
	CallerID       string               `json:"caller_id,omitempty"`
	ClientIP       string               `json:"client_ip,omitempty"`
	SourceFormat   string               `json:"source_format"`
	RequestPath    string               `json:"request_path"`
	RequestedModel string               `json:"requested_model"`
	Headers        map[string]string    `json:"headers"`
	Body           string               `json:"body"`
	TargetProvider string               `json:"target_provider"`
	TargetAuthType string               `json:"target_auth_type"`
	DraftConfig    *config.PluginConfig `json:"draft_config,omitempty"`
}

// SimulateResponse explains both before_auth and after_auth policy evaluations for dry-run testing.
type SimulateResponse struct {
	BeforeAuth      audit.Event            `json:"before_auth"`
	AfterAuth       *audit.Event           `json:"after_auth,omitempty"`
	Behavior        *behavior.EvalResult   `json:"behavior,omitempty"`
	FinalAction     string                 `json:"final_action"`
	Terminated      bool                   `json:"terminated"`
	TerminateScope  string                 `json:"terminate_scope,omitempty"`
	StatusCode      int                    `json:"status_code,omitempty"`
	ClientProfile   identity.ClientProfile `json:"client_profile"`
	ErrorBodySample string                 `json:"error_body_sample,omitempty"`
}
