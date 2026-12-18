package config

// DefaultPluginConfig returns the safe default configuration (global_mode: audit).
func DefaultPluginConfig() PluginConfig {
	return PluginConfig{
		Enabled:         true,
		Priority:        100,
		GlobalMode:      GlobalModeAudit,
		DetectionLevel:  DetectionStandard,
		ErrorDetailMode: ErrorDetailDetailed,
		RejectStatus:    DefaultRejectStatus,
		AuditBufferSize: DefaultAuditBufferSize,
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
		BehaviorGuard:   DefaultBehaviorGuardConfig(),
		UpstreamMonitor: DefaultUpstreamMonitorConfig(),
		Alerting:        DefaultAlertingConfig(),
		Storage:         DefaultStorageConfig(),
	}
}

func DefaultBehaviorGuardConfig() BehaviorGuardConfig {
	return BehaviorGuardConfig{
		Enabled:           true,
		Mode:              BehaviorModeAudit,
		CallerIDHeaders:   []string{"X-Guard-Caller-Id"},
		TrustedIPHeaders:  []string{"X-Guard-Real-IP", "CF-Connecting-IP", "X-Real-IP", "X-Forwarded-For"},
		WhitelistCallers:  []string{},
		MaxTrackedCallers: 5000,
		Concurrency: ConcurrencyConfig{
			Enabled:                 true,
			CallerMaxConcurrency:    8,
			DegradedMaxConcurrency:  2,
			CallerMaxRPM:            60,
			CallerMaxBurst10s:       20,
			OAuthAuthMaxConcurrency: 4,
			LeaseTTLSeconds:         900,
			RetryAfterSeconds:       5,
		},
		MultiIP: MultiIPConfig{
			Enabled:                true,
			WindowMinutes:          10,
			OverlapSeconds:         60,
			WarnConcurrentSubnets:  2,
			AbuseConcurrentSubnets: 3,
		},
		AntiProxy: AntiProxyConfig{
			Enabled:            true,
			MaxDeviceIDs24h:    3,
			MaxUAVariants10m:   3,
			DetectProxyHeaders: true,
			DatacenterCIDRs:    []string{},
		},
		AntiDistill: AntiDistillConfig{
			Enabled:              true,
			MinSamples:           20,
			WindowSize:           50,
			LowCacheHitRatio:     0.10,
			HighSingleTurnRatio:  0.75,
			LowToolUsageRatio:    0.15,
			LowIntervalCV:        0.25,
			MaxActiveHours24h:    18,
			HighOutputInputRatio: 0.60,
		},
		Thresholds: RiskThresholdConfig{
			WarnScore:         40,
			DegradeScore:      65,
			BlockScore:        85,
			AutoBanMinutes:    30,
			ScoreDecayMinutes: 60,
		},
	}
}

func DefaultUpstreamMonitorConfig() UpstreamMonitorConfig {
	return UpstreamMonitorConfig{
		Enabled:                true,
		AlertOnPoison:          true,
		AutoIsolateEnabled:     false,
		IsolateThreshold400:    3,
		IsolateWindowMinutes:   5,
		IsolateDurationMinutes: 10,
		PoisonKeywords: []string{
			"thinking blocks cannot be modified",
			"invalid signature",
			"thinking signature",
			"revoked",
			"on_hold",
			"account_disabled",
			"organization_disabled",
			"invalid_grant",
			"unauthorized_client",
			"banned",
		},
		ContentFilterAutoBanEnabled: false,
		ContentFilterAutoBanKeywords: []string{
			"claude refusal (cyber)",
			"claude refusal (reasoning_extraction)",
		},
		ContentFilterAutoBanThreshold:  1,
		ContentFilterAutoBanMinutes:    0,
		ContentFilterAutoDisableNewAPI: false,
	}
}

func DefaultAlertingConfig() AlertingConfig {
	return AlertingConfig{
		Enabled:         false,
		WebhookURL:      "",
		MinLevel:        RiskLevelDegrade,
		CooldownSeconds: 300,
	}
}

func DefaultStorageConfig() StorageConfig {
	return StorageConfig{
		Driver:          StorageDriverSQLite,
		SQLitePath:      "./logs/client-guard.db",
		RetentionDays:   30,
		SyncIntervalSec: 3,
		Postgres: PostgresStoreConfig{
			Port:            5432,
			SSLMode:         "disable",
			TablePrefix:     "cg_",
			MaxOpenConns:    10,
			MaxIdleConns:    4,
			ConnMaxLifeSecs: 300,
		},
		MySQL: MySQLStoreConfig{
			Port:            3306,
			TablePrefix:     "cg_",
			MaxOpenConns:    10,
			MaxIdleConns:    4,
			ConnMaxLifeSecs: 300,
		},
	}
}
