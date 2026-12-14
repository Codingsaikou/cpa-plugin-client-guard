export type PageId =
  | 'dashboard'
  | 'risk'
  | 'global'
  | 'keys'
  | 'upstreams'
  | 'behavior'
  | 'logs'
  | 'simulator'
  | 'storage'
  | 'alerts'
  | 'access'
  | 'settings';

export type GlobalMode = 'audit' | 'enforce' | 'bypass';
export type DetectionLevel = '' | 'loose' | 'standard' | 'strict';
export type PolicyAction = 'allow' | 'audit' | 'reject' | 'fallback';
export type CredentialScope = 'oauth_only' | 'all' | 'off';
export type StorageDriver = 'sqlite' | 'postgres' | 'mysql' | 'memory';

export interface KeyPolicyRule {
  allowed_clients: string[];
  action: string;
}

export interface UpstreamPolicyRule {
  credential_scope: string;
  allowed_clients: string[];
  detection_level?: string;
  action: string;
}

export interface KeyGroupRule {
  name: string;
  prefixes: string[];
  keys: string[];
  allowed_clients: string[];
  detection_level: string;
  action: string;
  upstream_action_override: string;
  bypass_upstream_check: boolean;
}

export interface APIKeyRule {
  api_key: string;
  label: string;
  allowed_clients: string[];
  detection_level: string;
  action: string;
  upstream_action_override: string;
  bypass_upstream_check: boolean;
}

export interface CustomClientRule {
  client_type: string;
  user_agent_pattern: string;
  entry_protocols: string[];
}

export interface CustomConflictRule {
  claimed_client: string;
  contains_any: string[];
  reason: string;
}

export interface ConcurrencyConfig {
  enabled: boolean;
  caller_max_concurrency: number;
  degraded_max_concurrency: number;
  caller_max_rpm: number;
  caller_max_burst_10s: number;
  oauth_auth_max_concurrency: number;
  lease_ttl_seconds: number;
  retry_after_seconds: number;
}

export interface MultiIPConfig {
  enabled: boolean;
  window_minutes: number;
  overlap_seconds: number;
  warn_concurrent_subnets: number;
  abuse_concurrent_subnets: number;
}

export interface AntiProxyConfig {
  enabled: boolean;
  max_device_ids_24h: number;
  max_ua_variants_10m: number;
  detect_proxy_headers: boolean;
  datacenter_cidrs: string[];
}

export interface AntiDistillConfig {
  enabled: boolean;
  min_samples: number;
  window_size: number;
  low_cache_hit_ratio: number;
  high_single_turn_ratio: number;
  low_tool_usage_ratio: number;
  low_interval_cv: number;
  max_active_hours_24h: number;
  high_output_input_ratio: number;
}

export interface ThresholdsConfig {
  warn_score: number;
  degrade_score: number;
  block_score: number;
  auto_ban_minutes: number;
  score_decay_minutes: number;
}

export interface BehaviorGuardConfig {
  enabled: boolean;
  mode: string;
  caller_id_headers: string[];
  trusted_ip_headers: string[];
  whitelist_callers: string[];
  max_tracked_callers: number;
  concurrency: ConcurrencyConfig;
  multi_ip: MultiIPConfig;
  anti_proxy: AntiProxyConfig;
  anti_distill: AntiDistillConfig;
  thresholds: ThresholdsConfig;
}

export interface UpstreamMonitorConfig {
  enabled: boolean;
  alert_on_poison: boolean;
  auto_isolate_enabled: boolean;
  isolate_threshold_400: number;
  isolate_window_minutes: number;
  isolate_duration_minutes: number;
  poison_keywords: string[];
}

export interface AlertingConfig {
  enabled: boolean;
  webhook_url: string;
  min_level: string;
  cooldown_seconds: number;
}

export interface PostgresStorageConfig {
  dsn: string;
  host: string;
  port: number;
  user: string;
  password: string;
  password_env: string;
  database: string;
  schema: string;
  ssl_mode: string;
  table_prefix: string;
  max_open_conns: number;
  max_idle_conns: number;
  conn_max_life_seconds: number;
  params: string;
}

export interface MySQLStorageConfig {
  dsn: string;
  host: string;
  port: number;
  user: string;
  password: string;
  password_env: string;
  database: string;
  table_prefix: string;
  max_open_conns: number;
  max_idle_conns: number;
  conn_max_life_seconds: number;
  params: string;
}

export interface StorageConfig {
  driver: string;
  node_id: string;
  sqlite_path: string;
  retention_days: number;
  sync_interval_seconds: number;
  sync_policy: boolean;
  postgres: PostgresStorageConfig;
  mysql: MySQLStorageConfig;
}

export interface GuardConfig {
  enabled: boolean;
  priority: number;
  global_mode: string;
  detection_level: string;
  error_detail_mode: string;
  reject_status_code: number;
  audit_buffer_size: number;
  defaults: {
    key_policy: KeyPolicyRule;
    upstream_policy: UpstreamPolicyRule;
  };
  key_groups: KeyGroupRule[];
  api_key_rules: APIKeyRule[];
  upstream_rules: Record<string, UpstreamPolicyRule>;
  custom_clients: CustomClientRule[];
  custom_conflicts: CustomConflictRule[];
  behavior_guard: BehaviorGuardConfig;
  upstream_monitor: UpstreamMonitorConfig;
  alerting: AlertingConfig;
  storage: StorageConfig;
}

export interface SharedPolicyPayload {
  global_mode: string;
  detection_level: string;
  error_detail_mode: string;
  reject_status_code: number;
  audit_buffer_size: number;
  defaults: GuardConfig['defaults'];
  key_groups: KeyGroupRule[];
  api_key_rules: APIKeyRule[];
  upstream_rules: Record<string, UpstreamPolicyRule>;
  custom_clients: CustomClientRule[];
  custom_conflicts: CustomConflictRule[];
  behavior_guard: BehaviorGuardConfig;
  upstream_monitor: UpstreamMonitorConfig;
  alerting: AlertingConfig;
}

export interface AuditCounters {
  total?: number;
  allowed?: number;
  rejected?: number;
  audited?: number;
  fallback?: number;
  rate_limited?: number;
  risk_blocked?: number;
}

export interface NodeStats {
  node_id: string;
  is_self?: boolean;
  counters?: AuditCounters;
  updated_at?: string;
}

export interface ClusterStatusSummary {
  total_nodes?: number;
  nodes?: NodeStats[];
  counters?: AuditCounters;
  by_client?: Record<string, number>;
}

export interface StorageStatusSnapshot {
  active_driver?: string;
  target?: string;
  connected?: boolean;
  degraded?: boolean;
  last_error?: string;
  node_id?: string;
  cluster_nodes?: string[];
  persisted_events?: number;
  active_bans?: number;
  last_sync_at?: string;
  policy_revision?: number;
  policy_updated_by?: string;
  policy_updated_at?: string;
}

export interface RuntimeStatus {
  version?: string;
  counters?: AuditCounters;
  by_client?: Record<string, number>;
  in_flight_calls?: number;
  tracked_callers?: number;
  banned_callers?: number;
  high_risk_callers?: number;
  upstream_errors?: number;
  upstream_poisons?: number;
  storage?: StorageStatusSnapshot;
  cluster?: ClusterStatusSummary | null;
}

export interface CredPoolEntry {
  oauth: number;
  api_key: number;
  other: number;
  total: number;
}

export interface RiskBreakdownItem {
  tag: string;
  detail: string;
  points: number;
}

export interface RiskCallerSnapshot {
  caller_id: string;
  caller_display?: string;
  key_label?: string;
  last_client_type?: string;
  last_ip?: string;
  last_seen?: string;
  in_flight?: number;
  rpm?: number;
  active_subnets_10m?: number;
  overlap_subnets_10m?: number;
  device_ids_24h?: number;
  ua_variants_10m?: number;
  usage_sample_count?: number;
  cache_hit_ratio?: number;
  sample_count?: number;
  single_turn_ratio?: number;
  tool_usage_ratio?: number;
  output_input_ratio?: number;
  total_requests?: number;
  rate_limited_count?: number;
  risk_score?: number;
  risk_level?: string;
  risk_tags?: string[];
  breakdown?: RiskBreakdownItem[];
  banned?: boolean;
  banned_until?: string;
  ban_reason?: string;
}

export interface AuditEvent {
  id?: number | string;
  timestamp?: string;
  node_id?: string;
  phase?: string;
  effective_action?: string;
  key_mask?: string;
  key_label?: string;
  caller_id?: string;
  client_ip?: string;
  detected_client?: string;
  claimed_client?: string;
  confidence?: string;
  requested_model?: string;
  target_provider?: string;
  target_auth_type?: string;
  matched_rule?: string;
  reason?: string;
  risk_score?: number;
  risk_tags?: string[];
  matched_signals?: string[];
  conflict_signals?: string[];
}

export interface EventsResponse {
  events?: AuditEvent[];
  total?: number;
  storage_driver?: string;
  nodes?: string[];
}

export interface UpstreamIncident {
  timestamp?: string;
  category?: string;
  auto_isolated?: boolean;
  target_provider?: string;
  target_auth_id?: string;
  target_auth_type?: string;
  key_mask?: string;
  caller_id?: string;
  detected_client?: string;
  client_ip?: string;
  status_code?: number;
  upstream_model?: string;
  requested_model?: string;
  error_summary?: string;
}

export interface UpstreamIncidentsResponse {
  incidents?: UpstreamIncident[];
  total_errors?: number;
  total_poisons?: number;
}

export interface SimulateResponse {
  final_action?: string;
  terminated?: boolean;
  status_code?: number;
  client_profile?: {
    client_type?: string;
    claimed_client?: string;
    confidence?: string;
    matched_signals?: string[];
    conflict_signals?: string[];
  };
  before_auth?: {
    effective_action?: string;
    matched_rule?: string;
    reason?: string;
  };
  after_auth?: {
    effective_action?: string;
    target_provider?: string;
    target_auth_type?: string;
    matched_rule?: string;
    reason?: string;
  };
  behavior?: {
    evaluated?: boolean;
    risk_score?: number;
    risk_level?: string;
    risk_tags?: string[];
  };
}
