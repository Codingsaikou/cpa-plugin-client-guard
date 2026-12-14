package config

import (
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/MoeForge/moego/regexp"
	"gopkg.in/yaml.v3"
)

var (
	tablePrefixRegex = regexp.MustCompile(`^[a-zA-Z0-9_]{0,24}$`)
	pgSchemaRegex    = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`)
)

// ParseAndCompile parses YAML bytes, applies defaults, validates every field, and compiles lookup indexes.
func ParseAndCompile(rawYAML []byte) (*CompiledConfig, error) {
	cfg := DefaultPluginConfig()
	if len(rawYAML) > 0 {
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
	return Compile(cfg)
}

// Compile normalizes, validates, and builds lock-free lookup structures for cfg.
func Compile(cfg PluginConfig) (*CompiledConfig, error) {
	cfg.GlobalMode = NormalizeEnum(cfg.GlobalMode, GlobalModeAudit)
	if !isValidGlobalMode(cfg.GlobalMode) {
		return nil, fmt.Errorf("invalid global_mode %q (expected audit, enforce, or bypass)", cfg.GlobalMode)
	}

	cfg.DetectionLevel = NormalizeEnum(cfg.DetectionLevel, DetectionStandard)
	if !isValidDetectionLevel(cfg.DetectionLevel) {
		return nil, fmt.Errorf("invalid detection_level %q (expected loose, standard, or strict)", cfg.DetectionLevel)
	}

	cfg.ErrorDetailMode = NormalizeEnum(cfg.ErrorDetailMode, ErrorDetailDetailed)
	if cfg.ErrorDetailMode != ErrorDetailDetailed && cfg.ErrorDetailMode != ErrorDetailGeneric {
		return nil, fmt.Errorf("invalid error_detail_mode %q (expected detailed or generic)", cfg.ErrorDetailMode)
	}

	if cfg.RejectStatus == 0 {
		cfg.RejectStatus = DefaultRejectStatus
	}
	if cfg.RejectStatus < 400 || cfg.RejectStatus > 599 {
		return nil, fmt.Errorf("invalid reject_status_code %d (expected 400-599)", cfg.RejectStatus)
	}

	if cfg.AuditBufferSize == 0 {
		cfg.AuditBufferSize = DefaultAuditBufferSize
	}
	if cfg.AuditBufferSize < MinAuditBufferSize || cfg.AuditBufferSize > MaxAuditBufferSize {
		return nil, fmt.Errorf("invalid audit_buffer_size %d (expected %d-%d)", cfg.AuditBufferSize, MinAuditBufferSize, MaxAuditBufferSize)
	}

	cfg.Defaults.KeyPolicy.Action = NormalizeEnum(cfg.Defaults.KeyPolicy.Action, ActionAllow)
	if !isValidKeyAction(cfg.Defaults.KeyPolicy.Action) {
		return nil, fmt.Errorf("invalid defaults.key_policy.action %q", cfg.Defaults.KeyPolicy.Action)
	}
	cfg.Defaults.KeyPolicy.AllowedClients = normalizeClientList(cfg.Defaults.KeyPolicy.AllowedClients)

	cfg.Defaults.UpstreamPolicy.CredentialScope = NormalizeEnum(cfg.Defaults.UpstreamPolicy.CredentialScope, ScopeOAuthOnly)
	if !isValidScope(cfg.Defaults.UpstreamPolicy.CredentialScope) {
		return nil, fmt.Errorf("invalid defaults.upstream_policy.credential_scope %q", cfg.Defaults.UpstreamPolicy.CredentialScope)
	}
	cfg.Defaults.UpstreamPolicy.Action = NormalizeEnum(cfg.Defaults.UpstreamPolicy.Action, ActionAudit)
	if !isValidUpstreamAction(cfg.Defaults.UpstreamPolicy.Action) {
		return nil, fmt.Errorf("invalid defaults.upstream_policy.action %q", cfg.Defaults.UpstreamPolicy.Action)
	}
	cfg.Defaults.UpstreamPolicy.AllowedClients = normalizeClientList(cfg.Defaults.UpstreamPolicy.AllowedClients)

	out := &CompiledConfig{
		ExactKeyRules: make(map[string]*CompiledKeyRule, len(cfg.APIKeyRules)),
		GroupRules:    make([]*CompiledKeyRule, 0, len(cfg.KeyGroups)),
		UpstreamRules: make(map[string]*CompiledUpstreamRule, len(cfg.UpstreamRules)),
		CustomClients: make([]CompiledCustomClient, 0, len(cfg.CustomClients)),
	}

	out.DefaultKeyRule = &CompiledKeyRule{
		Name:           "defaults.key_policy",
		AllowedClients: clientSet(cfg.Defaults.KeyPolicy.AllowedClients),
		AllowedList:    cfg.Defaults.KeyPolicy.AllowedClients,
		DetectionLevel: cfg.DetectionLevel,
		Action:         cfg.Defaults.KeyPolicy.Action,
	}
	out.DefaultUpstream = &CompiledUpstreamRule{
		Provider:        "default",
		CredentialScope: cfg.Defaults.UpstreamPolicy.CredentialScope,
		AllowedClients:  clientSet(cfg.Defaults.UpstreamPolicy.AllowedClients),
		AllowedList:     cfg.Defaults.UpstreamPolicy.AllowedClients,
		DetectionLevel:  cfg.DetectionLevel,
		Action:          cfg.Defaults.UpstreamPolicy.Action,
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
		rule.DetectionLevel = NormalizeEnum(rule.DetectionLevel, cfg.DetectionLevel)
		if !isValidDetectionLevel(rule.DetectionLevel) {
			return nil, fmt.Errorf("api_key_rules[%d]: invalid detection_level %q", i, rule.DetectionLevel)
		}
		rule.Action = NormalizeEnum(rule.Action, ActionReject)
		if !isValidKeyAction(rule.Action) {
			return nil, fmt.Errorf("api_key_rules[%d]: invalid action %q", i, rule.Action)
		}
		rule.UpstreamActionOverride = strings.ToLower(strings.TrimSpace(rule.UpstreamActionOverride))
		if rule.UpstreamActionOverride != "" && !isValidUpstreamAction(rule.UpstreamActionOverride) {
			return nil, fmt.Errorf("api_key_rules[%d]: invalid upstream_action_override %q", i, rule.UpstreamActionOverride)
		}
		normalizedAPIKeyRules = append(normalizedAPIKeyRules, rule)
		ruleName := "api_key:" + MaskAPIKey(key)
		if rule.Label != "" {
			ruleName = "api_key:" + rule.Label
		}
		out.ExactKeyRules[key] = &CompiledKeyRule{
			Name:                   ruleName,
			Label:                  rule.Label,
			AllowedClients:         clientSet(rule.AllowedClients),
			AllowedList:            rule.AllowedClients,
			DetectionLevel:         rule.DetectionLevel,
			Action:                 rule.Action,
			UpstreamActionOverride: rule.UpstreamActionOverride,
			BypassUpstreamCheck:    rule.BypassUpstreamCheck,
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
		grp.DetectionLevel = NormalizeEnum(grp.DetectionLevel, cfg.DetectionLevel)
		if !isValidDetectionLevel(grp.DetectionLevel) {
			return nil, fmt.Errorf("key_groups[%d] (%s): invalid detection_level %q", i, grp.Name, grp.DetectionLevel)
		}
		grp.Action = NormalizeEnum(grp.Action, ActionReject)
		if !isValidKeyAction(grp.Action) {
			return nil, fmt.Errorf("key_groups[%d] (%s): invalid action %q", i, grp.Name, grp.Action)
		}
		grp.UpstreamActionOverride = strings.ToLower(strings.TrimSpace(grp.UpstreamActionOverride))
		if grp.UpstreamActionOverride != "" && !isValidUpstreamAction(grp.UpstreamActionOverride) {
			return nil, fmt.Errorf("key_groups[%d] (%s): invalid upstream_action_override %q", i, grp.Name, grp.UpstreamActionOverride)
		}
		normalizedGroups = append(normalizedGroups, grp)

		compiled := &CompiledKeyRule{
			Name:                   "key_group:" + grp.Name,
			Label:                  grp.Name,
			AllowedClients:         clientSet(grp.AllowedClients),
			AllowedList:            grp.AllowedClients,
			DetectionLevel:         grp.DetectionLevel,
			Action:                 grp.Action,
			UpstreamActionOverride: grp.UpstreamActionOverride,
			BypassUpstreamCheck:    grp.BypassUpstreamCheck,
			Prefixes:               grp.Prefixes,
		}
		for _, explicitKey := range grp.Keys {
			if _, exists := out.ExactKeyRules[explicitKey]; !exists {
				out.ExactKeyRules[explicitKey] = compiled
			}
		}
		if len(compiled.Prefixes) > 0 {
			out.GroupRules = append(out.GroupRules, compiled)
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
		rule.CredentialScope = NormalizeEnum(rule.CredentialScope, ScopeOAuthOnly)
		if !isValidScope(rule.CredentialScope) {
			return nil, fmt.Errorf("upstream_rules.%s: invalid credential_scope %q", provider, rule.CredentialScope)
		}
		rule.AllowedClients = normalizeClientList(rule.AllowedClients)
		rule.DetectionLevel = NormalizeEnum(rule.DetectionLevel, cfg.DetectionLevel)
		if !isValidDetectionLevel(rule.DetectionLevel) {
			return nil, fmt.Errorf("upstream_rules.%s: invalid detection_level %q", provider, rule.DetectionLevel)
		}
		rule.Action = NormalizeEnum(rule.Action, ActionReject)
		if !isValidUpstreamAction(rule.Action) {
			return nil, fmt.Errorf("upstream_rules.%s: invalid action %q", provider, rule.Action)
		}
		normalizedUpstreams[provider] = rule
		out.UpstreamRules[provider] = &CompiledUpstreamRule{
			Provider:        provider,
			CredentialScope: rule.CredentialScope,
			AllowedClients:  clientSet(rule.AllowedClients),
			AllowedList:     rule.AllowedClients,
			DetectionLevel:  rule.DetectionLevel,
			Action:          rule.Action,
		}
	}
	cfg.UpstreamRules = normalizedUpstreams

	// Compile custom client definitions.
	for i, custom := range cfg.CustomClients {
		ct := strings.ToLower(strings.TrimSpace(custom.ClientType))
		if ct == "" {
			continue
		}
		entry := CompiledCustomClient{
			ClientType:      ClientType(ct),
			RequiredHeaders: make(map[string]string, len(custom.RequiredHeaders)),
			EntryProtocols:  make(map[string]struct{}, len(custom.EntryProtocols)),
		}
		if pattern := strings.TrimSpace(custom.UserAgentPattern); pattern != "" {
			compiledRegex, errCompile := regexp.Compile(pattern)
			if errCompile != nil {
				return nil, fmt.Errorf("custom_clients[%d] (%s): invalid user_agent_pattern: %w", i, ct, errCompile)
			}
			entry.UserAgentRegex = compiledRegex
		}
		for hk, hv := range custom.RequiredHeaders {
			hk = strings.TrimSpace(hk)
			if hk != "" {
				entry.RequiredHeaders[hk] = strings.TrimSpace(hv)
			}
		}
		for _, proto := range custom.EntryProtocols {
			proto = strings.ToLower(strings.TrimSpace(proto))
			if proto != "" {
				entry.EntryProtocols[proto] = struct{}{}
			}
		}
		if entry.UserAgentRegex == nil && len(entry.RequiredHeaders) == 0 {
			return nil, fmt.Errorf("custom_clients[%d] (%s): at least one of user_agent_pattern or required_headers is required", i, ct)
		}
		out.CustomClients = append(out.CustomClients, entry)
	}

	compiledBehavior, errBehavior := compileBehaviorGuardConfig(&cfg.BehaviorGuard)
	if errBehavior != nil {
		return nil, errBehavior
	}
	out.Behavior = compiledBehavior

	normalizeUpstreamMonitorConfig(&cfg.UpstreamMonitor)

	if errAlert := normalizeAndValidateAlertingConfig(&cfg.Alerting); errAlert != nil {
		return nil, errAlert
	}
	if errStore := NormalizeAndValidateStorageConfig(&cfg.Storage); errStore != nil {
		return nil, errStore
	}

	out.Raw = cfg
	return out, nil
}

func compileBehaviorGuardConfig(bg *BehaviorGuardConfig) (CompiledBehaviorGuard, error) {
	defaults := DefaultBehaviorGuardConfig()
	bg.Mode = NormalizeEnum(bg.Mode, defaults.Mode)
	if !isValidBehaviorMode(bg.Mode) {
		return CompiledBehaviorGuard{}, fmt.Errorf("invalid behavior_guard.mode %q (expected audit, enforce, or off)", bg.Mode)
	}
	if bg.CallerIDHeaders = normalizeStringSlice(bg.CallerIDHeaders); len(bg.CallerIDHeaders) == 0 {
		bg.CallerIDHeaders = append([]string(nil), defaults.CallerIDHeaders...)
	}
	if bg.TrustedIPHeaders = normalizeStringSlice(bg.TrustedIPHeaders); len(bg.TrustedIPHeaders) == 0 {
		bg.TrustedIPHeaders = append([]string(nil), defaults.TrustedIPHeaders...)
	}
	bg.WhitelistCallers = normalizeStringSlice(bg.WhitelistCallers)
	if bg.WhitelistCallers == nil {
		bg.WhitelistCallers = []string{}
	}
	if bg.MaxTrackedCallers <= 0 {
		bg.MaxTrackedCallers = defaults.MaxTrackedCallers
	}
	if bg.MaxTrackedCallers > 100000 {
		bg.MaxTrackedCallers = 100000
	}

	c := &bg.Concurrency
	if c.CallerMaxConcurrency < 0 {
		return CompiledBehaviorGuard{}, fmt.Errorf("behavior_guard.concurrency.caller_max_concurrency must be >= 0")
	}
	if c.DegradedMaxConcurrency <= 0 {
		c.DegradedMaxConcurrency = defaults.Concurrency.DegradedMaxConcurrency
	}
	if c.CallerMaxRPM < 0 || c.CallerMaxBurst10s < 0 || c.OAuthAuthMaxConcurrency < 0 {
		return CompiledBehaviorGuard{}, fmt.Errorf("behavior_guard.concurrency limits must be >= 0")
	}
	if c.LeaseTTLSeconds <= 0 {
		c.LeaseTTLSeconds = defaults.Concurrency.LeaseTTLSeconds
	}
	if c.RetryAfterSeconds <= 0 {
		c.RetryAfterSeconds = defaults.Concurrency.RetryAfterSeconds
	}

	m := &bg.MultiIP
	if m.WindowMinutes <= 0 {
		m.WindowMinutes = defaults.MultiIP.WindowMinutes
	}
	if m.OverlapSeconds <= 0 {
		m.OverlapSeconds = defaults.MultiIP.OverlapSeconds
	}
	if m.WarnConcurrentSubnets <= 0 {
		m.WarnConcurrentSubnets = defaults.MultiIP.WarnConcurrentSubnets
	}
	if m.AbuseConcurrentSubnets <= 0 {
		m.AbuseConcurrentSubnets = defaults.MultiIP.AbuseConcurrentSubnets
	}
	if m.AbuseConcurrentSubnets < m.WarnConcurrentSubnets {
		m.AbuseConcurrentSubnets = m.WarnConcurrentSubnets
	}

	p := &bg.AntiProxy
	if p.MaxDeviceIDs24h <= 0 {
		p.MaxDeviceIDs24h = defaults.AntiProxy.MaxDeviceIDs24h
	}
	if p.MaxUAVariants10m <= 0 {
		p.MaxUAVariants10m = defaults.AntiProxy.MaxUAVariants10m
	}
	p.DatacenterCIDRs = normalizeStringSlice(p.DatacenterCIDRs)
	if p.DatacenterCIDRs == nil {
		p.DatacenterCIDRs = []string{}
	}
	parsedNets := make([]*net.IPNet, 0, len(p.DatacenterCIDRs))
	for i, rawCIDR := range p.DatacenterCIDRs {
		if !strings.Contains(rawCIDR, "/") {
			if ip := net.ParseIP(rawCIDR); ip != nil {
				if ip.To4() != nil {
					rawCIDR += "/32"
				} else {
					rawCIDR += "/128"
				}
			}
		}
		_, ipNet, errCIDR := net.ParseCIDR(rawCIDR)
		if errCIDR != nil {
			return CompiledBehaviorGuard{}, fmt.Errorf("behavior_guard.anti_proxy.datacenter_cidrs[%d] (%q): %w", i, rawCIDR, errCIDR)
		}
		parsedNets = append(parsedNets, ipNet)
	}

	d := &bg.AntiDistill
	if d.MinSamples <= 0 {
		d.MinSamples = defaults.AntiDistill.MinSamples
	}
	if d.WindowSize <= 0 {
		d.WindowSize = defaults.AntiDistill.WindowSize
	}
	if d.WindowSize < d.MinSamples {
		d.WindowSize = d.MinSamples
	}
	if d.WindowSize > 500 {
		d.WindowSize = 500
	}
	if d.LowCacheHitRatio <= 0 || d.LowCacheHitRatio > 1 {
		d.LowCacheHitRatio = defaults.AntiDistill.LowCacheHitRatio
	}
	if d.HighSingleTurnRatio <= 0 || d.HighSingleTurnRatio > 1 {
		d.HighSingleTurnRatio = defaults.AntiDistill.HighSingleTurnRatio
	}
	if d.LowToolUsageRatio <= 0 || d.LowToolUsageRatio > 1 {
		d.LowToolUsageRatio = defaults.AntiDistill.LowToolUsageRatio
	}
	if d.LowIntervalCV <= 0 || d.LowIntervalCV > 2 {
		d.LowIntervalCV = defaults.AntiDistill.LowIntervalCV
	}
	if d.MaxActiveHours24h <= 0 || d.MaxActiveHours24h > 24 {
		d.MaxActiveHours24h = defaults.AntiDistill.MaxActiveHours24h
	}
	if d.HighOutputInputRatio <= 0 {
		d.HighOutputInputRatio = defaults.AntiDistill.HighOutputInputRatio
	}

	t := &bg.Thresholds
	if t.WarnScore <= 0 {
		t.WarnScore = defaults.Thresholds.WarnScore
	}
	if t.DegradeScore <= 0 {
		t.DegradeScore = defaults.Thresholds.DegradeScore
	}
	if t.BlockScore <= 0 {
		t.BlockScore = defaults.Thresholds.BlockScore
	}
	if t.WarnScore >= t.DegradeScore || t.DegradeScore >= t.BlockScore || t.BlockScore > 100 {
		return CompiledBehaviorGuard{}, fmt.Errorf("behavior_guard.thresholds must satisfy 0 < warn_score (%d) < degrade_score (%d) < block_score (%d) <= 100", t.WarnScore, t.DegradeScore, t.BlockScore)
	}
	if t.AutoBanMinutes < 0 {
		t.AutoBanMinutes = defaults.Thresholds.AutoBanMinutes
	}
	if t.ScoreDecayMinutes <= 0 {
		t.ScoreDecayMinutes = defaults.Thresholds.ScoreDecayMinutes
	}

	whitelist := make(map[string]struct{}, len(bg.WhitelistCallers))
	for _, item := range bg.WhitelistCallers {
		whitelist[strings.TrimSpace(item)] = struct{}{}
	}

	return CompiledBehaviorGuard{
		Cfg:            *bg,
		WhitelistSet:   whitelist,
		DatacenterNets: parsedNets,
	}, nil
}

func normalizeUpstreamMonitorConfig(um *UpstreamMonitorConfig) {
	defaults := DefaultUpstreamMonitorConfig()
	if um.IsolateThreshold400 <= 0 {
		um.IsolateThreshold400 = defaults.IsolateThreshold400
	}
	if um.IsolateWindowMinutes <= 0 {
		um.IsolateWindowMinutes = defaults.IsolateWindowMinutes
	}
	if um.IsolateDurationMinutes <= 0 {
		um.IsolateDurationMinutes = defaults.IsolateDurationMinutes
	}
	cleaned := make([]string, 0, len(um.PoisonKeywords))
	for _, kw := range um.PoisonKeywords {
		kw = strings.ToLower(strings.TrimSpace(kw))
		if kw != "" {
			cleaned = append(cleaned, kw)
		}
	}
	if len(cleaned) == 0 {
		cleaned = append([]string(nil), defaults.PoisonKeywords...)
	}
	um.PoisonKeywords = cleaned
}

func normalizeAndValidateAlertingConfig(ac *AlertingConfig) error {
	defaults := DefaultAlertingConfig()
	ac.WebhookURL = strings.TrimSpace(ac.WebhookURL)
	ac.MinLevel = NormalizeEnum(ac.MinLevel, defaults.MinLevel)
	if !isValidAlertLevel(ac.MinLevel) {
		return fmt.Errorf("invalid alerting.min_level %q (expected warn, degrade, or block)", ac.MinLevel)
	}
	if ac.CooldownSeconds <= 0 {
		ac.CooldownSeconds = defaults.CooldownSeconds
	}
	if ac.WebhookURL != "" {
		parsed, errParse := url.Parse(ac.WebhookURL)
		if errParse != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || strings.TrimSpace(parsed.Host) == "" {
			return fmt.Errorf("invalid alerting.webhook_url %q (must be a valid http/https URL)", ac.WebhookURL)
		}
	}
	return nil
}

// NormalizeAndValidateStorageConfig normalizes aliases, bounds, and validates SQL driver settings.
func NormalizeAndValidateStorageConfig(sc *StorageConfig) error {
	defaults := DefaultStorageConfig()
	sc.Driver = NormalizeEnum(sc.Driver, defaults.Driver)
	if sc.Driver == "postgresql" || sc.Driver == "pgsql" || sc.Driver == "pg" {
		sc.Driver = StorageDriverPostgres
	}
	switch sc.Driver {
	case StorageDriverMemory, StorageDriverSQLite, StorageDriverPostgres, StorageDriverMySQL:
	default:
		return fmt.Errorf("invalid storage.driver %q (expected sqlite, postgres, mysql, or memory)", sc.Driver)
	}
	sc.NodeID = strings.TrimSpace(sc.NodeID)
	sc.SQLitePath = strings.TrimSpace(sc.SQLitePath)
	if sc.SQLitePath == "" {
		sc.SQLitePath = defaults.SQLitePath
	}
	if sc.RetentionDays < 0 {
		sc.RetentionDays = defaults.RetentionDays
	}
	if sc.SyncIntervalSec <= 0 {
		sc.SyncIntervalSec = defaults.SyncIntervalSec
	}
	if sc.SyncIntervalSec > 300 {
		sc.SyncIntervalSec = 300
	}

	p := &sc.Postgres
	p.DSN = strings.TrimSpace(p.DSN)
	p.Host = strings.TrimSpace(p.Host)
	p.User = strings.TrimSpace(p.User)
	p.PasswordEnv = strings.TrimSpace(p.PasswordEnv)
	p.Database = strings.TrimSpace(p.Database)
	p.Schema = strings.TrimSpace(p.Schema)
	p.SSLMode = strings.ToLower(strings.TrimSpace(p.SSLMode))
	p.Params = strings.TrimSpace(p.Params)
	p.TablePrefix = strings.TrimSpace(p.TablePrefix)
	if p.TablePrefix == "" {
		p.TablePrefix = defaults.Postgres.TablePrefix
	}
	if !tablePrefixRegex.MatchString(p.TablePrefix) {
		return fmt.Errorf("invalid storage.postgres.table_prefix %q (only alphanumeric and underscore allowed, max 24 chars)", p.TablePrefix)
	}
	if p.Schema != "" && !pgSchemaRegex.MatchString(p.Schema) {
		return fmt.Errorf("invalid storage.postgres.schema %q (only valid SQL identifier allowed)", p.Schema)
	}
	if p.SSLMode == "" {
		p.SSLMode = defaults.Postgres.SSLMode
	}
	switch p.SSLMode {
	case "disable", "allow", "prefer", "require", "verify-ca", "verify-full":
	default:
		return fmt.Errorf("invalid storage.postgres.ssl_mode %q", p.SSLMode)
	}
	if p.Port <= 0 {
		p.Port = defaults.Postgres.Port
	}
	if p.MaxOpenConns <= 0 {
		p.MaxOpenConns = defaults.Postgres.MaxOpenConns
	}
	if p.MaxIdleConns <= 0 {
		p.MaxIdleConns = defaults.Postgres.MaxIdleConns
	}
	if p.ConnMaxLifeSecs <= 0 {
		p.ConnMaxLifeSecs = defaults.Postgres.ConnMaxLifeSecs
	}
	if sc.Driver == StorageDriverPostgres && p.DSN == "" {
		if p.Host == "" || p.User == "" || p.Database == "" {
			return fmt.Errorf("storage.postgres requires either dsn or host, user, and database")
		}
	}

	m := &sc.MySQL
	m.DSN = strings.TrimSpace(m.DSN)
	m.Host = strings.TrimSpace(m.Host)
	m.User = strings.TrimSpace(m.User)
	m.PasswordEnv = strings.TrimSpace(m.PasswordEnv)
	m.Database = strings.TrimSpace(m.Database)
	m.Params = strings.TrimSpace(m.Params)
	m.TablePrefix = strings.TrimSpace(m.TablePrefix)
	if m.TablePrefix == "" {
		m.TablePrefix = defaults.MySQL.TablePrefix
	}
	if !tablePrefixRegex.MatchString(m.TablePrefix) {
		return fmt.Errorf("invalid storage.mysql.table_prefix %q (only alphanumeric and underscore allowed, max 24 chars)", m.TablePrefix)
	}
	if m.Port <= 0 {
		m.Port = defaults.MySQL.Port
	}
	if m.MaxOpenConns <= 0 {
		m.MaxOpenConns = defaults.MySQL.MaxOpenConns
	}
	if m.MaxIdleConns <= 0 {
		m.MaxIdleConns = defaults.MySQL.MaxIdleConns
	}
	if m.ConnMaxLifeSecs <= 0 {
		m.ConnMaxLifeSecs = defaults.MySQL.ConnMaxLifeSecs
	}
	if sc.Driver == StorageDriverMySQL && m.DSN == "" {
		if m.Host == "" || m.User == "" || m.Database == "" {
			return fmt.Errorf("storage.mysql requires either dsn or host, user, and database")
		}
	}
	return nil
}

func (c *CompiledConfig) MatchKeyRule(apiKey string) *CompiledKeyRule {
	if c == nil {
		return nil
	}
	if apiKey != "" {
		if exact, ok := c.ExactKeyRules[apiKey]; ok {
			return exact
		}
		for _, grp := range c.GroupRules {
			for _, prefix := range grp.Prefixes {
				if strings.HasPrefix(apiKey, prefix) {
					return grp
				}
			}
		}
	}
	return c.DefaultKeyRule
}

func (c *CompiledConfig) MatchUpstreamRule(provider string) *CompiledUpstreamRule {
	if c == nil {
		return nil
	}
	key := CanonicalProviderKey(provider)
	if rule, ok := c.UpstreamRules[key]; ok {
		return rule
	}
	return c.DefaultUpstream
}
