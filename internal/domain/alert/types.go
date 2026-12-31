package alert

import (
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
)

// Event represents an asynchronous risk or upstream-poison notification payload.
type Event struct {
	WebhookURL         string
	Timestamp          time.Time
	PluginID           string
	NodeID             string
	CallerID           string
	CallerDisplay      string
	ClientIP           string
	RiskScore          int
	RiskLevel          string
	Action             string
	RiskTags           []string
	Reason             string
	InFlight           int
	RPM                int
	ActiveSubnets      int
	DeviceIDs24h       int
	CacheHitRatio      float64
	SingleTurnRate     float64
	TargetProvider     string
	TargetAuthID       string
	TargetAuthType     string
	TraceID            string
	StatusCode         int
	DetectedClient     string
	UpstreamModel      string
	AutoIsolated       bool
	AutoBanStatus      string
	TriggerQuery       string
	Quota5hPct         *float64
	Quota5hResetAt     *time.Time
	Quota7dPct         *float64
	Quota7dResetAt     *time.Time
	Quota1hBurnPct     *float64
	DailyCostUSD       float64
	DailyLimitUSD      float64
	DailyBudgetStage   string
	TopCallersSummary  string
	QuotaActionSummary string
}

// Notifier defines the outbound domain port for delivering alerts.
type Notifier interface {
	Enqueue(cfg config.AlertingConfig, evt Event) bool
	SendTest(webhookURL, pluginID string) (int, error)
	Shutdown()
}
