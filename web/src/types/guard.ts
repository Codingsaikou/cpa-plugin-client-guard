export type PageId =
  | 'dashboard'
  | 'upstreams_monitor'
  | 'risk'
  | 'logs'
  | 'policy_quota'
  | 'policy_traffic'
  | 'policy_risk'
  | 'settings';

export interface NavActions {
  goPage: (page: PageId) => void;
  goLogsForQuery: (q: string) => void;
  goRiskForSearch: (q: string) => void;
  goUpstreamsForSearch: (q: string) => void;
}

export type GlobalMode = 'audit' | 'enforce' | 'bypass';

export interface NodeStatus {
  node_id: string;
  agent_version: string;
  snapshot_revision: number;
  global_mode: string;
  in_flight_oauth: number;
  dropped_events: number;
  total_requests: number;
  total_blocked: number;
  total_fallbacks: number;
  total_audited: number;
  ts: string;
  last_seen: string;
  online: boolean;
}

export interface UnboundNewAPIChannel {
  channel_id: number;
  channel_name: string;
  provider: string;
  suggest_node: string;
  group?: string;
}

export interface AuthDailyUsageRow {
  day_cst: string;
  node_id: string;
  auth_id: string;
  provider: string;
  cost_usd: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_create_tokens: number;
  req_count: number;
  first_seen_ms: number;
  updated_at: number;
}

export interface AuthDailyUsageResponse {
  days: number;
  today_cst: string;
  rows: AuthDailyUsageRow[];
}

export interface OverviewPayload {
  version: string;
  global_mode: GlobalMode;
  policy_revision: number;
  snapshot_revision: number;
  store_driver: string;
  nodes: NodeStatus[];
  online_nodes: number;
  total_requests: number;
  total_blocked: number;
  total_audited: number;
  total_fallbacks: number;
  total_ingested: number;
  tracked_callers: number;
  high_risk_callers: number;
  active_bans: number;
  active_degrades: number;
  upstream_errors: number;
  upstream_poisons: number;
  by_client: Record<string, number>;
  enricher_enabled: boolean;
  mapped_tokens: number;
  mapped_users: number;
  enricher_last_sync?: string;
  enricher_error?: string;
  newapi_configured: boolean;
  trust_proxy_auth: boolean;
  unbound_channels?: UnboundNewAPIChannel[];
}

export interface RiskSignalScore {
  tag: string;
  points: number;
  detail: string;
}

export interface DecisionEntry {
  caller_id: string;
  user_id?: number;
  username?: string;
  action: 'block' | 'degrade';
  source: string;
  reason: string;
  created_by?: string;
  created_at: string;
  expires_at?: string;
  newapi_banned?: boolean;
  active: boolean;
}

export interface CallerProfileView {
  caller_id: string;
  caller_display: string;
  user_id?: number;
  username?: string;
  user_group?: string;
  token_names?: string[];
  active_nodes?: string[];
  last_client_type?: string;
  last_ip?: string;
  active_subnets_10m: number;
  overlap_subnets_10m: number;
  device_ids_24h: number;
  ua_variants_10m: number;
  sample_count: number;
  usage_sample_count: number;
  cache_hit_ratio: number;
  single_turn_ratio: number;
  tool_usage_ratio: number;
  output_input_ratio: number;
  active_hours_24h: number;
  risk_score: number;
  risk_level: 'normal' | 'warn' | 'degrade' | 'block';
  risk_tags?: string[];
  breakdown?: RiskSignalScore[];
  total_requests: number;
  blocked_count: number;
  decision?: DecisionEntry;
  last_seen: string;
}

export interface UpstreamGuardRule {
  credential_scope: 'oauth_only' | 'all' | 'off';
  allowed_clients: string[];
  action: 'reject' | 'fallback' | 'audit' | 'allow';
}

export type LimitScope = 'per_oauth_auth' | 'per_caller' | 'per_node';

export interface ModelRateLimitRule {
  id?: string;
  name?: string;
  model_pattern: string;
  scope: LimitScope;
  nodes?: string[];
  enabled: boolean;
  max_concurrency: number;
  max_rpm: number;
  max_rph: number;
  fallback_on_exceed: boolean;
}

export interface OAuthQuotaNodeOverride {
  enabled?: boolean;
  warn_5h_percent?: number;
  warn_7d_percent?: number;
  warn_1h_burn_percent?: number;
  protect_5h_percent?: number;
  protect_7d_percent?: number;
  block_single_on_protect?: boolean;
  max_concurrency?: number;
  daily_budget_usd?: number;
}

export interface OAuthQuotaGuardConfig {
  enabled: boolean;
  warn_5h_percent: number;
  warn_7d_percent: number;
  warn_1h_burn_percent: number;
  protect_5h_percent: number;
  protect_7d_percent: number;
  block_single_on_protect: boolean;
  overlap_alert_enabled?: boolean;
  overlap_warn_mins_1h?: number;
  overlap_warn_reqs_1h?: number;
  node_overrides?: Record<string, OAuthQuotaNodeOverride>;
}

export interface NewAPIChannelBinding {
  channel_id: number;
  channel_name?: string;
  node_id: string;
  provider: string;
  enabled: boolean;
}

export interface NewAPIChannelSyncConfig {
  enabled: boolean;
  pause_on_auth_dead?: boolean;
  bindings?: NewAPIChannelBinding[];
}

export interface NewAPIChannelInfo {
  id: number;
  name: string;
  type: number;
  status: number;
  group: string;
  base_url: string;
  provider?: string;
  suggest_node?: string;
}

export interface ChannelPauseEntry {
  channel_id: number;
  channel_name?: string;
  node_id: string;
  provider: string;
  auth_id?: string;
  reason?: string;
  paused_at: string;
  resume_at: string;
  active: boolean;
}

export interface AuthCallerUsage1h {
  caller_id: string;
  display: string;
  reqs_1h: number;
}

export interface OAuthAuthHealthView {
  node_id: string;
  provider: string;
  auth_id: string;
  health_status: 'healthy' | 'crowded' | 'overloaded' | 'poisoned';
  reqs_1m: number;
  reqs_1h: number;
  reqs_24h: number;
  active_callers_24h: number;
  caller_names?: string[];
  top_callers_1h?: AuthCallerUsage1h[];
  cap_hits_24h: number;
  rate_limit_429_24h: number;
  error_5xx_24h: number;
  content_filter_24h: number;
  poison_count_24h: number;
  last_error?: string;
  last_error_at?: string;
  last_seen: string;
  quota_source?: string;
  quota_5h_pct?: number;
  quota_5h_reset_at?: string;
  quota_5h_status?: string;
  quota_7d_pct?: number;
  quota_7d_reset_at?: string;
  quota_7d_status?: string;
  quota_1h_burn_pct?: number;
  quota_updated_at?: string;
  quota_level?: 'normal' | 'warn' | 'protect';
  quota_alert_reason?: string;
  today_cost_usd?: number;
  daily_limit_usd?: number;
  daily_budget_level?: 'normal' | 'warn' | 'protect';
  today_req_count?: number;
  overlap_mins_1h?: number;
  overlap_reqs_1h?: number;
  overlap_warned?: boolean;
  paused_channel_id?: number;
  paused_channel_name?: string;
  paused_resume_at?: string;
}

export interface CustomClientRule {
  client_type: string;
  user_agent_pattern?: string;
  required_headers?: Record<string, string>;
  entry_protocols?: string[];
}

export interface CustomConflictRule {
  claimed_client: string;
  contains_any: string[];
  reason?: string;
}

export interface PolicyConfig {
  global_mode: GlobalMode;
  node_modes?: Record<string, GlobalMode>;
  detection_level: 'loose' | 'standard' | 'strict';
  error_detail_mode: 'detailed' | 'generic';
  reject_status_code: number;
  upstream_rules: Record<string, UpstreamGuardRule>;
  oauth_auth_max_concurrency: number;
  oauth_lease_ttl_seconds: number;
  oauth_concurrency_fallback: boolean;
  oauth_quota_guard?: OAuthQuotaGuardConfig;
  newapi_channel_sync?: NewAPIChannelSyncConfig;
  model_rate_limits?: ModelRateLimitRule[];
  caller_id_headers?: string[];
  trusted_ip_headers?: string[];
  whitelist_callers?: string[];
  custom_clients?: CustomClientRule[];
  custom_conflicts?: CustomConflictRule[];
  multi_ip: {
    enabled: boolean;
    window_minutes: number;
    overlap_seconds: number;
    warn_concurrent_subnets: number;
    abuse_concurrent_subnets: number;
  };
  anti_proxy: {
    enabled: boolean;
    max_device_ids_24h: number;
    max_ua_variants_10m: number;
    detect_proxy_headers: boolean;
    datacenter_cidrs?: string[];
  };
  anti_distill: {
    enabled: boolean;
    min_samples: number;
    window_size: number;
    low_cache_hit_ratio: number;
    high_single_turn_ratio: number;
    low_tool_usage_ratio: number;
    low_interval_cv: number;
    max_active_hours_24h: number;
    high_output_input_ratio: number;
  };
  thresholds: {
    warn_score: number;
    degrade_score: number;
    block_score: number;
    auto_ban_minutes: number;
    score_decay_minutes: number;
  };
  upstream_monitor: {
    enabled: boolean;
    alert_on_poison: boolean;
    auto_isolate_enabled: boolean;
    isolate_threshold_400: number;
    isolate_window_minutes: number;
    isolate_duration_minutes: number;
    poison_keywords?: string[];
    content_filter_auto_ban_enabled?: boolean;
    content_filter_auto_ban_keywords?: string[];
    content_filter_auto_ban_threshold?: number;
    content_filter_auto_ban_minutes?: number;
    content_filter_auto_disable_newapi?: boolean;
  };
  alerting: {
    enabled: boolean;
    webhook_url?: string;
    min_level: string;
    cooldown_seconds: number;
  };
  retention_days: number;
}

export interface PolicyResponse {
  policy: PolicyConfig;
  revision: number;
  updated_by: string;
  updated_at: string;
}

export interface UpstreamIncident {
  id: number;
  node_id: string;
  timestamp: string;
  request_id?: string;
  trace_id?: string;
  category: string;
  status_code: number;
  outcome?: string;
  target_provider?: string;
  target_auth_id?: string;
  target_auth_type?: string;
  upstream_model?: string;
  requested_model?: string;
  caller_id?: string;
  key_mask?: string;
  client_ip?: string;
  detected_client?: string;
  error_summary: string;
  trigger_query?: string;
  auto_isolated?: boolean;
}

export interface TelemetryEvent {
  kind: string;
  node_id: string;
  ts: string;
  req_id?: string;
  trace_id?: string;
  caller_id?: string;
  caller_display?: string;
  client_ip?: string;
  subnet?: string;
  detected_client?: string;
  claimed_client?: string;
  conflict_signals?: string[];
  spoofed?: boolean;
  provider?: string;
  auth_id?: string;
  auth_type?: string;
  model?: string;
  action?: string;
  reason?: string;
  status_code?: number;
  error_summary?: string;
  trigger_query?: string;
}

export interface AuditEventPage {
  events: TelemetryEvent[];
  total: number;
  limit: number;
  offset: number;
  nodes?: string[];
}
