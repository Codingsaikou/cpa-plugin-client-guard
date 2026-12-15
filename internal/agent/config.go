package agent

import (
	"os"
	"strings"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
	"gopkg.in/yaml.v3"
)

// AgentConfig is the lean 8-field configuration stored in CPA's config.yaml under plugins.configs.client-guard.
type AgentConfig struct {
	Enabled           bool   `yaml:"enabled" json:"enabled"`
	Priority          int    `yaml:"priority" json:"priority"`
	NodeID            string `yaml:"node_id" json:"node_id"`
	ControlPlaneURL   string `yaml:"control_plane_url" json:"control_plane_url"`
	AgentToken        string `yaml:"agent_token,omitempty" json:"agent_token,omitempty"`
	AgentTokenEnv     string `yaml:"agent_token_env,omitempty" json:"agent_token_env,omitempty"`
	ConsolePublicURL  string `yaml:"console_public_url,omitempty" json:"console_public_url,omitempty"`
	FailOpen          *bool  `yaml:"fail_open,omitempty" json:"fail_open,omitempty"`
	LocalFallbackMode string `yaml:"local_fallback_mode,omitempty" json:"local_fallback_mode,omitempty"`
}

// DefaultAgentConfig returns safe defaults for the thin CPA agent plugin.
func DefaultAgentConfig() AgentConfig {
	host, _ := os.Hostname()
	if strings.TrimSpace(host) == "" {
		host = "cpa-node"
	}
	failOpen := true
	return AgentConfig{
		Enabled:           true,
		Priority:          20,
		NodeID:            host,
		ControlPlaneURL:   "http://127.0.0.1:9180",
		ConsolePublicURL:  "/guard/",
		FailOpen:          &failOpen,
		LocalFallbackMode: config.GlobalModeAudit,
	}
}

// ParseAgentConfig parses YAML into AgentConfig with safe fallback defaults.
func ParseAgentConfig(rawYAML []byte) (AgentConfig, error) {
	cfg := DefaultAgentConfig()
	if len(strings.TrimSpace(string(rawYAML))) > 0 {
		if err := yaml.Unmarshal(rawYAML, &cfg); err != nil {
			return cfg, err
		}
	}
	cfg.NodeID = strings.TrimSpace(cfg.NodeID)
	if cfg.NodeID == "" {
		host, _ := os.Hostname()
		if strings.TrimSpace(host) == "" {
			host = "cpa-node"
		}
		cfg.NodeID = host
	}
	cfg.ControlPlaneURL = strings.TrimRight(strings.TrimSpace(cfg.ControlPlaneURL), "/")
	cfg.ConsolePublicURL = strings.TrimSpace(cfg.ConsolePublicURL)
	if cfg.ConsolePublicURL == "" {
		cfg.ConsolePublicURL = "/guard/"
	}
	cfg.AgentToken = strings.TrimSpace(cfg.AgentToken)
	if cfg.AgentToken == "" && strings.TrimSpace(cfg.AgentTokenEnv) != "" {
		cfg.AgentToken = strings.TrimSpace(os.Getenv(strings.TrimSpace(cfg.AgentTokenEnv)))
	}
	if cfg.FailOpen == nil {
		t := true
		cfg.FailOpen = &t
	}
	cfg.LocalFallbackMode = config.NormalizeEnum(cfg.LocalFallbackMode, config.GlobalModeAudit)
	if cfg.LocalFallbackMode != config.GlobalModeAudit && cfg.LocalFallbackMode != config.GlobalModeEnforce && cfg.LocalFallbackMode != config.GlobalModeBypass {
		cfg.LocalFallbackMode = config.GlobalModeAudit
	}
	return cfg, nil
}

// IsFailOpen reports whether network/control-plane outages fail open (default true).
func (c AgentConfig) IsFailOpen() bool {
	if c.FailOpen == nil {
		return true
	}
	return *c.FailOpen
}

// AgentConfigFields describes the minimal v3 agent YAML fields for CPA management metadata.
func AgentConfigFields() []pluginapi.ConfigField {
	return []pluginapi.ConfigField{
		{Name: "enabled", Type: pluginapi.ConfigFieldTypeBoolean, Default: true, Description: "Enable Client Guard v3 thin agent"},
		{Name: "priority", Type: pluginapi.ConfigFieldTypeInteger, Default: 20, Description: "Interceptor execution priority"},
		{Name: "node_id", Type: pluginapi.ConfigFieldTypeString, Default: "cpa-node", Description: "Unique CPA node identifier reported to guard-control-plane"},
		{Name: "control_plane_url", Type: pluginapi.ConfigFieldTypeString, Default: "http://127.0.0.1:9180", Description: "Base URL of guard-control-plane"},
		{Name: "agent_token", Type: pluginapi.ConfigFieldTypeString, Description: "Shared bearer token for control plane communication"},
		{Name: "agent_token_env", Type: pluginapi.ConfigFieldTypeString, Description: "Environment variable name holding agent_token"},
		{Name: "console_public_url", Type: pluginapi.ConfigFieldTypeString, Default: "/guard/", Description: "Public URL of the unified 5-page Guard Console embedded by CPA menu bridge"},
		{Name: "fail_open", Type: pluginapi.ConfigFieldTypeBoolean, Default: true, Description: "Fail open when control plane is unreachable"},
		{Name: "local_fallback_mode", Type: pluginapi.ConfigFieldTypeEnum, Default: "audit", EnumValues: []string{"audit", "enforce", "bypass"}, Description: "Fallback mode (audit|enforce|bypass) before first snapshot arrives"},
	}
}
