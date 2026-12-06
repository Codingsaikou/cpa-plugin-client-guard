package main

import (
	"fmt"
	"strings"

	"github.com/MoeForge/moego/regexp"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
	"gopkg.in/yaml.v3"
)

const (
	pluginDisplayName = "client-guard"
	pluginVersion     = "1.0.0"

	GlobalModeAudit   = "audit"
	GlobalModeEnforce = "enforce"
	GlobalModeBypass  = "bypass"

	DetectionLoose    = "loose"
	DetectionStandard = "standard"
	DetectionStrict   = "strict"

	ActionAllow    = "allow"
	ActionAudit    = "audit"
	ActionReject   = "reject"
	ActionFallback = "fallback"

	ScopeAll       = "all"
	ScopeOAuthOnly = "oauth_only"
	ScopeOff       = "off"

	ErrorDetailDetailed = "detailed"
	ErrorDetailGeneric  = "generic"

	defaultAuditBufferSize = 500
	minAuditBufferSize     = 10
	maxAuditBufferSize     = 5000
	defaultRejectStatus    = 403
)

// PluginConfig represents the user-editable YAML/JSON configuration stored under
// plugins.configs.<pluginID> in CPA's config.yaml.
type PluginConfig struct {
	Enabled         bool                    `yaml:"enabled" json:"enabled"`
	Priority        int                     `yaml:"priority" json:"priority"`
	GlobalMode      string                  `yaml:"global_mode" json:"global_mode"`
	DetectionLevel  string                  `yaml:"detection_level" json:"detection_level"`
	ErrorDetailMode string                  `yaml:"error_detail_mode" json:"error_detail_mode"`
	RejectStatus    int                     `yaml:"reject_status_code" json:"reject_status_code"`
	AuditBufferSize int                     `yaml:"audit_buffer_size" json:"audit_buffer_size"`
	Defaults        DefaultPolicyConfig     `yaml:"defaults" json:"defaults"`
	KeyGroups       []KeyGroupRule          `yaml:"key_groups" json:"key_groups"`
	APIKeyRules     []APIKeyRule            `yaml:"api_key_rules" json:"api_key_rules"`
	UpstreamRules   map[string]UpstreamRule `yaml:"upstream_rules" json:"upstream_rules"`
	CustomClients   []CustomClientRule      `yaml:"custom_clients,omitempty" json:"custom_clients,omitempty"`
	CustomConflicts []CustomConflictRule    `yaml:"custom_conflicts,omitempty" json:"custom_conflicts,omitempty"`
}

// DefaultPolicyConfig defines fallback policies when no explicit key or provider rule matches.
type DefaultPolicyConfig struct {
	KeyPolicy      DefaultKeyPolicy      `yaml:"key_policy" json:"key_policy"`
	UpstreamPolicy DefaultUpstreamPolicy `yaml:"upstream_policy" json:"upstream_policy"`
}

// DefaultKeyPolicy controls inbound API-key-to-client enforcement for unmatched keys.
type DefaultKeyPolicy struct {
	AllowedClients []string `yaml:"allowed_clients" json:"allowed_clients"`
	Action         string   `yaml:"action" json:"action"`
}

// DefaultUpstreamPolicy controls outbound client-to-upstream enforcement for unconfigured providers.
type DefaultUpstreamPolicy struct {
	CredentialScope string   `yaml:"credential_scope" json:"credential_scope"`
	AllowedClients  []string `yaml:"allowed_clients,omitempty" json:"allowed_clients,omitempty"`
	Action          string   `yaml:"action" json:"action"`
}

// KeyGroupRule applies a shared client-binding policy to keys matching prefixes or explicit key lists.
type KeyGroupRule struct {
	Name                   string   `yaml:"name" json:"name"`
	Prefixes               []string `yaml:"prefixes,omitempty" json:"prefixes,omitempty"`
	Keys                   []string `yaml:"keys,omitempty" json:"keys,omitempty"`
	AllowedClients         []string `yaml:"allowed_clients" json:"allowed_clients"`
	DetectionLevel         string   `yaml:"detection_level,omitempty" json:"detection_level,omitempty"`
	Action                 string   `yaml:"action" json:"action"`
	UpstreamActionOverride string   `yaml:"upstream_action_override,omitempty" json:"upstream_action_override,omitempty"`
	BypassUpstreamCheck    bool     `yaml:"bypass_upstream_check" json:"bypass_upstream_check"`
}

// APIKeyRule applies a client-binding policy to one specific client API key.
type APIKeyRule struct {
	APIKey                 string   `yaml:"api_key" json:"api_key"`
	Label                  string   `yaml:"label,omitempty" json:"label,omitempty"`
	AllowedClients         []string `yaml:"allowed_clients" json:"allowed_clients"`
	DetectionLevel         string   `yaml:"detection_level,omitempty" json:"detection_level,omitempty"`
	Action                 string   `yaml:"action" json:"action"`
	UpstreamActionOverride string   `yaml:"upstream_action_override,omitempty" json:"upstream_action_override,omitempty"`
	BypassUpstreamCheck    bool     `yaml:"bypass_upstream_check" json:"bypass_upstream_check"`
}

// UpstreamRule configures consistency requirements for one upstream provider key.
type UpstreamRule struct {
	CredentialScope string   `yaml:"credential_scope" json:"credential_scope"`
	AllowedClients  []string `yaml:"allowed_clients" json:"allowed_clients"`
	DetectionLevel  string   `yaml:"detection_level,omitempty" json:"detection_level,omitempty"`
	Action          string   `yaml:"action" json:"action"`
}

// CustomClientRule allows operators to recognize additional client types via header/UA regexes.
type CustomClientRule struct {
	ClientType       string            `yaml:"client_type" json:"client_type"`
	UserAgentPattern string            `yaml:"user_agent_pattern,omitempty" json:"user_agent_pattern,omitempty"`
	RequiredHeaders  map[string]string `yaml:"required_headers,omitempty" json:"required_headers,omitempty"`
	EntryProtocols   []string          `yaml:"entry_protocols,omitempty" json:"entry_protocols,omitempty"`
}

// CustomConflictRule lets operators add extra cross-client conflict markers for strict detection.
type CustomConflictRule struct {
	ClaimedClient string   `yaml:"claimed_client" json:"claimed_client"`
	ContainsAny   []string `yaml:"contains_any" json:"contains_any"`
	Reason        string   `yaml:"reason,omitempty" json:"reason,omitempty"`
}

type compiledCustomClient struct {
	clientType      ClientType
	userAgentRegex  *regexp.Regexp
	requiredHeaders map[string]string
	entryProtocols  map[string]struct{}
}

type compiledKeyRule struct {
	name                   string
	label                  string
	allowedClients         map[ClientType]struct{}
	allowedList            []string
	detectionLevel         string
	action                 string
	upstreamActionOverride string
	bypassUpstreamCheck    bool
	prefixes               []string
}

type compiledUpstreamRule struct {
	provider        string
	credentialScope string
	allowedClients  map[ClientType]struct{}
	allowedList     []string
	detectionLevel  string
	action          string
}

// compiledConfig holds an immutable, pre-indexed view of PluginConfig for lock-free reads.
type compiledConfig struct {
	raw             PluginConfig
	exactKeyRules   map[string]*compiledKeyRule
	groupRules      []*compiledKeyRule
	defaultKeyRule  *compiledKeyRule
	upstreamRules   map[string]*compiledUpstreamRule
	defaultUpstream *compiledUpstreamRule
	customClients   []compiledCustomClient
}

// defaultPluginConfig returns the safe default configuration (global_mode: audit).
func defaultPluginConfig() PluginConfig {
	return PluginConfig{
		Enabled:         true,
		Priority:        100,
		GlobalMode:      GlobalModeAudit,
		DetectionLevel:  DetectionStandard,
		ErrorDetailMode: ErrorDetailDetailed,
		RejectStatus:    defaultRejectStatus,
		AuditBufferSize: defaultAuditBufferSize,
		Defaults: DefaultPolicyConfig{
			KeyPolicy: DefaultKeyPolicy{
				AllowedClients: []string{},
				Action:         ActionAllow,
			},
			UpstreamPolicy: DefaultUpstreamPolicy{
				CredentialScope: ScopeOAuthOnly,
				AllowedClients:  []string{},
				Action:          ActionAudit,
			},
		},
		KeyGroups:   []KeyGroupRule{},
		APIKeyRules: []APIKeyRule{},
		UpstreamRules: map[string]UpstreamRule{
			"claude": {
				CredentialScope: ScopeAll,
				AllowedClients:  []string{string(ClientClaudeCode)},
				Action:          ActionReject,
			},
			"codex": {
				CredentialScope: ScopeAll,
				AllowedClients:  []string{string(ClientCodex)},
				Action:          ActionReject,
			},
			"gemini": {
				CredentialScope: ScopeOAuthOnly,
				AllowedClients:  []string{string(ClientGeminiCLI)},
				Action:          ActionAudit,
			},
			"openai-compatibility": {
				CredentialScope: ScopeOff,
				AllowedClients:  []string{},
				Action:          ActionAllow,
			},
		},
	}
}

// parseAndCompileConfig parses YAML bytes, applies defaults, validates every field, and compiles lookup indexes.
func parseAndCompileConfig(rawYAML []byte) (*compiledConfig, error) {
	cfg := defaultPluginConfig()
	if len(rawYAML) > 0 {
		// Unmarshal into a fresh map presence detector first so explicitly supplied empty
		// upstream_rules do not get silently merged with defaults unless omitted.
		var rawMap map[string]any
		if errMap := yaml.Unmarshal(rawYAML, &rawMap); errMap != nil {
			return nil, fmt.Errorf("parse config yaml: %w", errMap)
		}
		if _, hasUpstream := rawMap["upstream_rules"]; hasUpstream {
			cfg.UpstreamRules = nil
		}
		if errUnmarshal := yaml.Unmarshal(rawYAML, &cfg); errUnmarshal != nil {
			return nil, fmt.Errorf("decode config yaml: %w", errUnmarshal)
		}
	}
	return compileConfig(cfg)
}

func compileConfig(cfg PluginConfig) (*compiledConfig, error) {
	cfg.GlobalMode = normalizeEnum(cfg.GlobalMode, GlobalModeAudit)
	if !isValidGlobalMode(cfg.GlobalMode) {
		return nil, fmt.Errorf("invalid global_mode %q (expected audit, enforce, or bypass)", cfg.GlobalMode)
	}

	cfg.DetectionLevel = normalizeEnum(cfg.DetectionLevel, DetectionStandard)
	if !isValidDetectionLevel(cfg.DetectionLevel) {
		return nil, fmt.Errorf("invalid detection_level %q (expected loose, standard, or strict)", cfg.DetectionLevel)
	}

	cfg.ErrorDetailMode = normalizeEnum(cfg.ErrorDetailMode, ErrorDetailDetailed)
	if cfg.ErrorDetailMode != ErrorDetailDetailed && cfg.ErrorDetailMode != ErrorDetailGeneric {
		return nil, fmt.Errorf("invalid error_detail_mode %q (expected detailed or generic)", cfg.ErrorDetailMode)
	}

	if cfg.RejectStatus == 0 {
		cfg.RejectStatus = defaultRejectStatus
	}
	if cfg.RejectStatus < 400 || cfg.RejectStatus > 599 {
		return nil, fmt.Errorf("invalid reject_status_code %d (expected 400-599)", cfg.RejectStatus)
	}

	if cfg.AuditBufferSize == 0 {
		cfg.AuditBufferSize = defaultAuditBufferSize
	}
	if cfg.AuditBufferSize < minAuditBufferSize || cfg.AuditBufferSize > maxAuditBufferSize {
		return nil, fmt.Errorf("invalid audit_buffer_size %d (expected %d-%d)", cfg.AuditBufferSize, minAuditBufferSize, maxAuditBufferSize)
	}

	cfg.Defaults.KeyPolicy.Action = normalizeEnum(cfg.Defaults.KeyPolicy.Action, ActionAllow)
	if !isValidKeyAction(cfg.Defaults.KeyPolicy.Action) {
		return nil, fmt.Errorf("invalid defaults.key_policy.action %q", cfg.Defaults.KeyPolicy.Action)
	}
	cfg.Defaults.KeyPolicy.AllowedClients = normalizeClientList(cfg.Defaults.KeyPolicy.AllowedClients)

	cfg.Defaults.UpstreamPolicy.CredentialScope = normalizeEnum(cfg.Defaults.UpstreamPolicy.CredentialScope, ScopeOAuthOnly)
	if !isValidScope(cfg.Defaults.UpstreamPolicy.CredentialScope) {
		return nil, fmt.Errorf("invalid defaults.upstream_policy.credential_scope %q", cfg.Defaults.UpstreamPolicy.CredentialScope)
	}
	cfg.Defaults.UpstreamPolicy.Action = normalizeEnum(cfg.Defaults.UpstreamPolicy.Action, ActionAudit)
	if !isValidUpstreamAction(cfg.Defaults.UpstreamPolicy.Action) {
		return nil, fmt.Errorf("invalid defaults.upstream_policy.action %q", cfg.Defaults.UpstreamPolicy.Action)
	}
	cfg.Defaults.UpstreamPolicy.AllowedClients = normalizeClientList(cfg.Defaults.UpstreamPolicy.AllowedClients)

	out := &compiledConfig{
		exactKeyRules: make(map[string]*compiledKeyRule, len(cfg.APIKeyRules)),
		groupRules:    make([]*compiledKeyRule, 0, len(cfg.KeyGroups)),
		upstreamRules: make(map[string]*compiledUpstreamRule, len(cfg.UpstreamRules)),
		customClients: make([]compiledCustomClient, 0, len(cfg.CustomClients)),
	}

	out.defaultKeyRule = &compiledKeyRule{
		name:           "defaults.key_policy",
		allowedClients: clientSet(cfg.Defaults.KeyPolicy.AllowedClients),
		allowedList:    cfg.Defaults.KeyPolicy.AllowedClients,
		detectionLevel: cfg.DetectionLevel,
		action:         cfg.Defaults.KeyPolicy.Action,
	}

	out.defaultUpstream = &compiledUpstreamRule{
		provider:        "default",
		credentialScope: cfg.Defaults.UpstreamPolicy.CredentialScope,
		allowedClients:  clientSet(cfg.Defaults.UpstreamPolicy.AllowedClients),
		allowedList:     cfg.Defaults.UpstreamPolicy.AllowedClients,
		detectionLevel:  cfg.DetectionLevel,
		action:          cfg.Defaults.UpstreamPolicy.Action,
	}

	// Compile exact API key rules.
	normalizedAPIKeyRules := make([]APIKeyRule, 0, len(cfg.APIKeyRules))
	for i, rule := range cfg.APIKeyRules {
		key := strings.TrimSpace(rule.APIKey)
		if key == "" {
			continue
		}
		rule.APIKey = key
		rule.Label = strings.TrimSpace(rule.Label)
		rule.AllowedClients = normalizeClientList(rule.AllowedClients)
		rule.DetectionLevel = normalizeEnum(rule.DetectionLevel, cfg.DetectionLevel)
		if !isValidDetectionLevel(rule.DetectionLevel) {
			return nil, fmt.Errorf("api_key_rules[%d]: invalid detection_level %q", i, rule.DetectionLevel)
		}
		rule.Action = normalizeEnum(rule.Action, ActionReject)
		if !isValidKeyAction(rule.Action) {
			return nil, fmt.Errorf("api_key_rules[%d]: invalid action %q", i, rule.Action)
		}
		rule.UpstreamActionOverride = strings.ToLower(strings.TrimSpace(rule.UpstreamActionOverride))
		if rule.UpstreamActionOverride != "" && !isValidUpstreamAction(rule.UpstreamActionOverride) {
			return nil, fmt.Errorf("api_key_rules[%d]: invalid upstream_action_override %q", i, rule.UpstreamActionOverride)
		}
		normalizedAPIKeyRules = append(normalizedAPIKeyRules, rule)
		ruleName := "api_key:" + maskAPIKey(key)
		if rule.Label != "" {
			ruleName = "api_key:" + rule.Label
		}
		out.exactKeyRules[key] = &compiledKeyRule{
			name:                   ruleName,
			label:                  rule.Label,
			allowedClients:         clientSet(rule.AllowedClients),
			allowedList:            rule.AllowedClients,
			detectionLevel:         rule.DetectionLevel,
			action:                 rule.Action,
			upstreamActionOverride: rule.UpstreamActionOverride,
			bypassUpstreamCheck:    rule.BypassUpstreamCheck,
		}
	}
	cfg.APIKeyRules = normalizedAPIKeyRules

	// Compile key group rules.
	normalizedGroups := make([]KeyGroupRule, 0, len(cfg.KeyGroups))
	for i, grp := range cfg.KeyGroups {
		grp.Name = strings.TrimSpace(grp.Name)
		if grp.Name == "" {
			grp.Name = fmt.Sprintf("group-%d", i+1)
		}
		grp.Prefixes = normalizeStringSlice(grp.Prefixes)
		grp.Keys = normalizeStringSlice(grp.Keys)
		grp.AllowedClients = normalizeClientList(grp.AllowedClients)
		grp.DetectionLevel = normalizeEnum(grp.DetectionLevel, cfg.DetectionLevel)
		if !isValidDetectionLevel(grp.DetectionLevel) {
			return nil, fmt.Errorf("key_groups[%d] (%s): invalid detection_level %q", i, grp.Name, grp.DetectionLevel)
		}
		grp.Action = normalizeEnum(grp.Action, ActionReject)
		if !isValidKeyAction(grp.Action) {
			return nil, fmt.Errorf("key_groups[%d] (%s): invalid action %q", i, grp.Name, grp.Action)
		}
		grp.UpstreamActionOverride = strings.ToLower(strings.TrimSpace(grp.UpstreamActionOverride))
		if grp.UpstreamActionOverride != "" && !isValidUpstreamAction(grp.UpstreamActionOverride) {
			return nil, fmt.Errorf("key_groups[%d] (%s): invalid upstream_action_override %q", i, grp.Name, grp.UpstreamActionOverride)
		}
		normalizedGroups = append(normalizedGroups, grp)

		compiled := &compiledKeyRule{
			name:                   "key_group:" + grp.Name,
			label:                  grp.Name,
			allowedClients:         clientSet(grp.AllowedClients),
			allowedList:            grp.AllowedClients,
			detectionLevel:         grp.DetectionLevel,
			action:                 grp.Action,
			upstreamActionOverride: grp.UpstreamActionOverride,
			bypassUpstreamCheck:    grp.BypassUpstreamCheck,
			prefixes:               grp.Prefixes,
		}
		for _, explicitKey := range grp.Keys {
			if _, exists := out.exactKeyRules[explicitKey]; !exists {
				out.exactKeyRules[explicitKey] = compiled
			}
		}
		if len(compiled.prefixes) > 0 {
			out.groupRules = append(out.groupRules, compiled)
		}
	}
	cfg.KeyGroups = normalizedGroups

	// Compile upstream provider rules.
	normalizedUpstreams := make(map[string]UpstreamRule, len(cfg.UpstreamRules))
	for providerRaw, rule := range cfg.UpstreamRules {
		provider := strings.ToLower(strings.TrimSpace(providerRaw))
		if provider == "" {
			continue
		}
		rule.CredentialScope = normalizeEnum(rule.CredentialScope, ScopeOAuthOnly)
		if !isValidScope(rule.CredentialScope) {
			return nil, fmt.Errorf("upstream_rules.%s: invalid credential_scope %q", provider, rule.CredentialScope)
		}
		rule.AllowedClients = normalizeClientList(rule.AllowedClients)
		rule.DetectionLevel = normalizeEnum(rule.DetectionLevel, cfg.DetectionLevel)
		if !isValidDetectionLevel(rule.DetectionLevel) {
			return nil, fmt.Errorf("upstream_rules.%s: invalid detection_level %q", provider, rule.DetectionLevel)
		}
		rule.Action = normalizeEnum(rule.Action, ActionReject)
		if !isValidUpstreamAction(rule.Action) {
			return nil, fmt.Errorf("upstream_rules.%s: invalid action %q", provider, rule.Action)
		}
		normalizedUpstreams[provider] = rule
		out.upstreamRules[provider] = &compiledUpstreamRule{
			provider:        provider,
			credentialScope: rule.CredentialScope,
			allowedClients:  clientSet(rule.AllowedClients),
			allowedList:     rule.AllowedClients,
			detectionLevel:  rule.DetectionLevel,
			action:          rule.Action,
		}
	}
	cfg.UpstreamRules = normalizedUpstreams

	// Compile custom client definitions.
	for i, custom := range cfg.CustomClients {
		ct := strings.ToLower(strings.TrimSpace(custom.ClientType))
		if ct == "" {
			continue
		}
		entry := compiledCustomClient{
			clientType:      ClientType(ct),
			requiredHeaders: make(map[string]string, len(custom.RequiredHeaders)),
			entryProtocols:  make(map[string]struct{}, len(custom.EntryProtocols)),
		}
		if pattern := strings.TrimSpace(custom.UserAgentPattern); pattern != "" {
			compiledRegex, errCompile := regexp.Compile(pattern)
			if errCompile != nil {
				return nil, fmt.Errorf("custom_clients[%d] (%s): invalid user_agent_pattern: %w", i, ct, errCompile)
			}
			entry.userAgentRegex = compiledRegex
		}
		for hk, hv := range custom.RequiredHeaders {
			hk = strings.TrimSpace(hk)
			if hk != "" {
				entry.requiredHeaders[hk] = strings.TrimSpace(hv)
			}
		}
		for _, proto := range custom.EntryProtocols {
			proto = strings.ToLower(strings.TrimSpace(proto))
			if proto != "" {
				entry.entryProtocols[proto] = struct{}{}
			}
		}
		if entry.userAgentRegex == nil && len(entry.requiredHeaders) == 0 {
			return nil, fmt.Errorf("custom_clients[%d] (%s): at least one of user_agent_pattern or required_headers is required", i, ct)
		}
		out.customClients = append(out.customClients, entry)
	}

	out.raw = cfg
	return out, nil
}

func (c *compiledConfig) matchKeyRule(apiKey string) *compiledKeyRule {
	if c == nil {
		return nil
	}
	if apiKey != "" {
		if exact, ok := c.exactKeyRules[apiKey]; ok {
			return exact
		}
		for _, grp := range c.groupRules {
			for _, prefix := range grp.prefixes {
				if strings.HasPrefix(apiKey, prefix) {
					return grp
				}
			}
		}
	}
	return c.defaultKeyRule
}

func (c *compiledConfig) matchUpstreamRule(provider string) *compiledUpstreamRule {
	if c == nil {
		return nil
	}
	key := canonicalProviderKey(provider)
	if rule, ok := c.upstreamRules[key]; ok {
		return rule
	}
	return c.defaultUpstream
}

func canonicalProviderKey(provider string) string {
	p := strings.ToLower(strings.TrimSpace(provider))
	switch {
	case p == "anthropic":
		return "claude"
	case p == "openai-response" || p == "codex-ws":
		return "codex"
	case p == "gemini-cli" || p == "gemini-interactions" || p == "interactions":
		return "gemini"
	case strings.HasPrefix(p, "openai-compat"):
		return "openai-compatibility"
	default:
		return p
	}
}

func pluginConfigFields() []pluginapi.ConfigField {
	return []pluginapi.ConfigField{
		{
			Name:        "global_mode",
			Type:        pluginapi.ConfigFieldTypeEnum,
			Default:     GlobalModeAudit,
			EnumValues:  []string{GlobalModeAudit, GlobalModeEnforce, GlobalModeBypass},
			Description: "Global mode: audit (observe only), enforce (apply actions), or bypass (allow all).",
		},
		{
			Name:        "detection_level",
			Type:        pluginapi.ConfigFieldTypeEnum,
			Default:     DetectionStandard,
			EnumValues:  []string{DetectionLoose, DetectionStandard, DetectionStrict},
			Description: "Default client fingerprint strictness: loose, standard, or strict.",
		},
		{
			Name:        "error_detail_mode",
			Type:        pluginapi.ConfigFieldTypeEnum,
			Default:     ErrorDetailDetailed,
			EnumValues:  []string{ErrorDetailDetailed, ErrorDetailGeneric},
			Description: "Whether 403 rejection responses return detailed reasons or a generic policy message.",
		},
		{
			Name:        "reject_status_code",
			Type:        pluginapi.ConfigFieldTypeInteger,
			Default:     defaultRejectStatus,
			Description: "HTTP status code returned when a request is rejected (default 403).",
		},
		{
			Name:        "audit_buffer_size",
			Type:        pluginapi.ConfigFieldTypeInteger,
			Default:     defaultAuditBufferSize,
			Description: "Maximum number of recent audit/rejection events retained in memory (10-5000).",
		},
		{
			Name:        "defaults",
			Type:        pluginapi.ConfigFieldTypeObject,
			Description: "Fallback key and upstream consistency policies.",
		},
		{
			Name:        "key_groups",
			Type:        pluginapi.ConfigFieldTypeArray,
			Description: "Prefix-based or grouped API key client-binding policies.",
		},
		{
			Name:        "api_key_rules",
			Type:        pluginapi.ConfigFieldTypeArray,
			Description: "Per-API-key client-binding policies.",
		},
		{
			Name:        "upstream_rules",
			Type:        pluginapi.ConfigFieldTypeObject,
			Description: "Per-provider upstream client consistency rules.",
		},
		{
			Name:        "custom_clients",
			Type:        pluginapi.ConfigFieldTypeArray,
			Description: "Optional custom client detection definitions (UA regex / headers).",
		},
	}
}

func normalizeEnum(val, fallback string) string {
	trimmed := strings.ToLower(strings.TrimSpace(val))
	if trimmed == "" {
		return fallback
	}
	return trimmed
}

func normalizeClientList(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, item := range in {
		v := strings.ToLower(strings.TrimSpace(item))
		if v == "" {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func normalizeStringSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, item := range in {
		v := strings.TrimSpace(item)
		if v == "" {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func clientSet(list []string) map[ClientType]struct{} {
	set := make(map[ClientType]struct{}, len(list))
	for _, item := range list {
		set[ClientType(item)] = struct{}{}
	}
	return set
}

func isValidGlobalMode(v string) bool {
	return v == GlobalModeAudit || v == GlobalModeEnforce || v == GlobalModeBypass
}

func isValidDetectionLevel(v string) bool {
	return v == DetectionLoose || v == DetectionStandard || v == DetectionStrict
}

func isValidKeyAction(v string) bool {
	return v == ActionAllow || v == ActionAudit || v == ActionReject
}

func isValidUpstreamAction(v string) bool {
	return v == ActionAllow || v == ActionAudit || v == ActionReject || v == ActionFallback
}

func isValidScope(v string) bool {
	return v == ScopeAll || v == ScopeOAuthOnly || v == ScopeOff
}
