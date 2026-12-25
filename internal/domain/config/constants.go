package config

// ClientType identifies a normalized downstream client category.
type ClientType string

const (
	PluginDisplayName = "client-guard"
	PluginVersion     = "3.7.0"

	ClientClaudeCode ClientType = "claude-code"
	ClientCodex      ClientType = "codex"
	ClientGeminiCLI  ClientType = "gemini-cli"
	ClientGeneric    ClientType = "generic"

	StorageDriverMemory   = "memory"
	StorageDriverSQLite   = "sqlite"
	StorageDriverPostgres = "postgres"
	StorageDriverMySQL    = "mysql"

	GlobalModeAudit   = "audit"
	GlobalModeEnforce = "enforce"
	GlobalModeBypass  = "bypass"

	BehaviorModeAudit   = "audit"
	BehaviorModeEnforce = "enforce"
	BehaviorModeOff     = "off"

	RiskLevelNormal  = "normal"
	RiskLevelWarn    = "warn"
	RiskLevelDegrade = "degrade"
	RiskLevelBlock   = "block"

	DetectionLoose    = "loose"
	DetectionStandard = "standard"
	DetectionStrict   = "strict"

	ActionAllow     = "allow"
	ActionAudit     = "audit"
	ActionReject    = "reject"
	ActionFallback  = "fallback"
	ActionRateLimit = "rate_limit"
	ActionDegrade   = "degrade"

	ScopeAll       = "all"
	ScopeOAuthOnly = "oauth_only"
	ScopeOff       = "off"

	ErrorDetailDetailed = "detailed"
	ErrorDetailGeneric  = "generic"

	DefaultAuditBufferSize = 500
	MinAuditBufferSize     = 10
	MaxAuditBufferSize     = 5000
	DefaultRejectStatus    = 403
)
