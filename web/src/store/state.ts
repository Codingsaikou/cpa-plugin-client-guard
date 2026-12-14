import {
  apiFetch,
  mgmtBase,
  v8AccessKeysURL,
  v8PluginConfigURL,
  v8ProviderAPIKeysURL,
} from '../api/client';
import { closeDrawer } from '../components/drawer';
import { openConfirm } from '../components/modal';
import { toast } from '../components/toast';
import type {
  AuditEvent,
  CredPoolEntry,
  EventsResponse,
  GuardConfig,
  PageId,
  RiskCallerSnapshot,
  RuntimeStatus,
  SharedPolicyPayload,
  UpstreamIncident,
  UpstreamIncidentsResponse,
} from '../types/guard';
import { $, $button, $el, $input, $select, deepClone } from '../utils/dom';
import { BUILTIN_CLIENTS } from '../utils/format';

export const LOG_PAGE_SIZE = 50;

export interface RenderHooks {
  renderAll: () => void;
  renderRiskTable: () => void;
  renderDashboardRiskPreview: () => void;
  renderLogs: () => void;
  renderUpstreamIncidents: () => void;
  switchPage: (page: PageId) => void;
}

const noop = (): void => {};
let hooks: RenderHooks = {
  renderAll: noop,
  renderRiskTable: noop,
  renderDashboardRiskPreview: noop,
  renderLogs: noop,
  renderUpstreamIncidents: noop,
  switchPage: noop,
};

export function registerRenderHooks(next: RenderHooks): void {
  hooks = next;
}

export function getHooks(): RenderHooks {
  return hooks;
}

export const store = {
  currentPage: 'dashboard' as PageId,
  keySubTab: 'exact' as 'exact' | 'group' | 'quick',
  currentConfig: null as GuardConfig | null,
  savedSnapshot: null as GuardConfig | null,
  currentStatus: null as RuntimeStatus | null,
  cpaKeys: [] as string[],
  credSummary: {} as Record<string, CredPoolEntry>,
  lastEvents: [] as AuditEvent[],
  lastEventsTotal: 0,
  lastEventsDriver: 'memory',
  lastEventsNodes: [] as string[],
  logPageOffset: 0,
  lastRiskCallers: [] as RiskCallerSnapshot[],
  riskLevelFilter: '',
  dashScope: 'cluster' as 'cluster' | 'node',
  lastUpstreamIncidents: [] as UpstreamIncident[],
  lastUpstreamTotals: { total_errors: 0, total_poisons: 0 },
  dirty: false,
  autoRefreshTimer: null as number | null,
};

export function setDirty(flag: boolean): void {
  store.dirty = !!flag;
  $el('saveBar').classList.toggle('show', store.dirty);
}

export function allClients(): string[] {
  const set = new Set<string>(BUILTIN_CLIENTS);
  if (store.currentConfig && Array.isArray(store.currentConfig.custom_clients)) {
    store.currentConfig.custom_clients.forEach((c) => {
      if (c && c.client_type) set.add(c.client_type.trim().toLowerCase());
    });
  }
  return Array.from(set);
}

export function defaultConfigClient(): GuardConfig {
  return {
    enabled: true,
    priority: 100,
    global_mode: 'audit',
    detection_level: 'standard',
    error_detail_mode: 'detailed',
    reject_status_code: 403,
    audit_buffer_size: 500,
    defaults: {
      key_policy: { allowed_clients: ['*'], action: 'allow' },
      upstream_policy: { credential_scope: 'oauth_only', allowed_clients: [], action: 'audit' },
    },
    key_groups: [],
    api_key_rules: [],
    upstream_rules: {},
    custom_clients: [],
    custom_conflicts: [],
    behavior_guard: {
      enabled: true,
      mode: 'audit',
      caller_id_headers: ['X-Guard-Caller-Id'],
      trusted_ip_headers: ['X-Guard-Real-IP', 'CF-Connecting-IP', 'X-Real-IP', 'X-Forwarded-For'],
      whitelist_callers: [],
      max_tracked_callers: 5000,
      concurrency: {
        enabled: true,
        caller_max_concurrency: 8,
        degraded_max_concurrency: 2,
        caller_max_rpm: 60,
        caller_max_burst_10s: 20,
        oauth_auth_max_concurrency: 4,
        lease_ttl_seconds: 900,
        retry_after_seconds: 5,
      },
      multi_ip: {
        enabled: true,
        window_minutes: 10,
        overlap_seconds: 60,
        warn_concurrent_subnets: 2,
        abuse_concurrent_subnets: 3,
      },
      anti_proxy: {
        enabled: true,
        max_device_ids_24h: 3,
        max_ua_variants_10m: 3,
        detect_proxy_headers: true,
        datacenter_cidrs: [],
      },
      anti_distill: {
        enabled: true,
        min_samples: 20,
        window_size: 50,
        low_cache_hit_ratio: 0.1,
        high_single_turn_ratio: 0.75,
        low_tool_usage_ratio: 0.15,
        low_interval_cv: 0.25,
        max_active_hours_24h: 18,
        high_output_input_ratio: 0.6,
      },
      thresholds: {
        warn_score: 40,
        degrade_score: 65,
        block_score: 85,
        auto_ban_minutes: 30,
        score_decay_minutes: 60,
      },
    },
    upstream_monitor: {
      enabled: true,
      alert_on_poison: true,
      auto_isolate_enabled: false,
      isolate_threshold_400: 3,
      isolate_window_minutes: 5,
      isolate_duration_minutes: 10,
      poison_keywords: [
        'thinking blocks cannot be modified',
        'invalid signature',
        'thinking signature',
        'revoked',
        'on_hold',
        'account_disabled',
        'organization_disabled',
        'invalid_grant',
        'unauthorized_client',
        'banned',
      ],
    },
    alerting: { enabled: false, webhook_url: '', min_level: 'degrade', cooldown_seconds: 300 },
    storage: {
      driver: 'sqlite',
      node_id: '',
      sqlite_path: './logs/client-guard.db',
      retention_days: 30,
      sync_interval_seconds: 3,
      sync_policy: false,
      postgres: {
        dsn: '',
        host: '',
        port: 5432,
        user: '',
        password: '',
        password_env: '',
        database: '',
        schema: '',
        ssl_mode: 'disable',
        table_prefix: 'cg_',
        max_open_conns: 10,
        max_idle_conns: 4,
        conn_max_life_seconds: 300,
        params: '',
      },
      mysql: {
        dsn: '',
        host: '',
        port: 3306,
        user: '',
        password: '',
        password_env: '',
        database: '',
        table_prefix: 'cg_',
        max_open_conns: 10,
        max_idle_conns: 4,
        conn_max_life_seconds: 300,
        params: '',
      },
    },
  };
}

export function normalizeConfig(cfg: Partial<GuardConfig> | null | undefined): GuardConfig {
  const d = defaultConfigClient();
  const c = Object.assign({}, d, cfg || {}) as GuardConfig;
  c.defaults = Object.assign({}, d.defaults, c.defaults || {});
  c.defaults.key_policy = Object.assign({}, d.defaults.key_policy, c.defaults.key_policy || {});
  c.defaults.upstream_policy = Object.assign({}, d.defaults.upstream_policy, c.defaults.upstream_policy || {});
  if (!Array.isArray(c.key_groups)) c.key_groups = [];
  if (!Array.isArray(c.api_key_rules)) c.api_key_rules = [];
  if (!c.upstream_rules || typeof c.upstream_rules !== 'object') c.upstream_rules = {};
  if (!Array.isArray(c.custom_clients)) c.custom_clients = [];
  if (!Array.isArray(c.custom_conflicts)) c.custom_conflicts = [];
  c.behavior_guard = Object.assign({}, d.behavior_guard, c.behavior_guard || {});
  c.behavior_guard.concurrency = Object.assign({}, d.behavior_guard.concurrency, c.behavior_guard.concurrency || {});
  c.behavior_guard.multi_ip = Object.assign({}, d.behavior_guard.multi_ip, c.behavior_guard.multi_ip || {});
  c.behavior_guard.anti_proxy = Object.assign({}, d.behavior_guard.anti_proxy, c.behavior_guard.anti_proxy || {});
  c.behavior_guard.anti_distill = Object.assign({}, d.behavior_guard.anti_distill, c.behavior_guard.anti_distill || {});
  c.behavior_guard.thresholds = Object.assign({}, d.behavior_guard.thresholds, c.behavior_guard.thresholds || {});
  c.upstream_monitor = Object.assign({}, d.upstream_monitor, c.upstream_monitor || {});
  if (!Array.isArray(c.upstream_monitor.poison_keywords)) {
    c.upstream_monitor.poison_keywords = d.upstream_monitor.poison_keywords.slice();
  }
  c.alerting = Object.assign({}, d.alerting, c.alerting || {});
  c.storage = Object.assign({}, d.storage, c.storage || {});
  c.storage.postgres = Object.assign({}, d.storage.postgres, c.storage.postgres || {});
  c.storage.mysql = Object.assign({}, d.storage.mysql, c.storage.mysql || {});
  return c;
}

export function extractSharedPolicyClient(cfg: GuardConfig): SharedPolicyPayload {
  return {
    global_mode: cfg.global_mode,
    detection_level: cfg.detection_level,
    error_detail_mode: cfg.error_detail_mode,
    reject_status_code: cfg.reject_status_code,
    audit_buffer_size: cfg.audit_buffer_size,
    defaults: cfg.defaults,
    key_groups: cfg.key_groups,
    api_key_rules: cfg.api_key_rules,
    upstream_rules: cfg.upstream_rules,
    custom_clients: cfg.custom_clients,
    custom_conflicts: cfg.custom_conflicts,
    behavior_guard: cfg.behavior_guard,
    upstream_monitor: cfg.upstream_monitor,
    alerting: cfg.alerting,
  };
}

interface ProviderKeyGroup {
  disabled?: boolean;
  keys?: unknown[];
  'api-key-entries'?: unknown[];
  'api-key'?: string;
}

function mergeCredSummary(
  baseSummary: Record<string, Partial<CredPoolEntry>>,
  cfgApiKeys: Record<string, ProviderKeyGroup[]> | null,
): Record<string, CredPoolEntry> {
  const out: Record<string, CredPoolEntry> = {};
  Object.keys(baseSummary || {}).forEach((p) => {
    out[p] = Object.assign({ oauth: 0, api_key: 0, other: 0, total: 0 }, baseSummary[p]);
  });
  if (cfgApiKeys && typeof cfgApiKeys === 'object') {
    Object.entries(cfgApiKeys).forEach(([provider, groups]) => {
      if (!Array.isArray(groups)) return;
      let count = 0;
      groups.forEach((g) => {
        if (!g || g.disabled) return;
        if (Array.isArray(g.keys)) count += g.keys.length;
        else if (Array.isArray(g['api-key-entries'])) count += g['api-key-entries'].length;
        else if (g['api-key']) count += 1;
      });
      if (count > 0) {
        const p = provider.toLowerCase();
        if (!out[p]) out[p] = { oauth: 0, api_key: 0, other: 0, total: 0 };
        out[p].api_key = Math.max(out[p].api_key, count);
        out[p].total = out[p].oauth + out[p].api_key + out[p].other;
      }
    });
  }
  return out;
}

export async function loadAll(preserveDraft: boolean): Promise<void> {
  const [status, liveCfg, creds, cfgApiKeys, accessKeys] = await Promise.all([
    apiFetch<RuntimeStatus>(mgmtBase + '/status'),
    apiFetch<Partial<GuardConfig>>(mgmtBase + '/config'),
    apiFetch<{ summary?: Record<string, Partial<CredPoolEntry>> }>(mgmtBase + '/credentials').catch(() => ({
      summary: {},
    })),
    apiFetch<Record<string, ProviderKeyGroup[]> | null>(v8ProviderAPIKeysURL).catch(() => null),
    apiFetch<string[]>(v8AccessKeysURL).catch(() => []),
  ]);

  store.currentStatus = status;
  store.credSummary = mergeCredSummary((creds && creds.summary) || {}, cfgApiKeys);
  store.cpaKeys = Array.isArray(accessKeys) ? accessKeys : [];
  if (!preserveDraft || !store.currentConfig) {
    store.currentConfig = normalizeConfig(liveCfg);
    store.savedSnapshot = deepClone(store.currentConfig);
    setDirty(false);
  }
  await Promise.all([loadRiskCallers(), loadEvents(), loadUpstreamIncidents()]);
  hooks.renderAll();
}

export async function loadUpstreamIncidents(): Promise<void> {
  const q = new URLSearchParams({ limit: '100' });
  const catEl = $('upIncCatFilter') as HTMLSelectElement | null;
  const cat = catEl ? catEl.value : '';
  if (cat) q.set('category', cat);
  const data = await apiFetch<UpstreamIncidentsResponse>(mgmtBase + '/upstream/incidents?' + q.toString()).catch(
    () => ({ incidents: [], total_errors: 0, total_poisons: 0 }),
  );
  store.lastUpstreamIncidents = (data && data.incidents) || [];
  store.lastUpstreamTotals = {
    total_errors: (data && data.total_errors) || 0,
    total_poisons: (data && data.total_poisons) || 0,
  };
  hooks.renderUpstreamIncidents();
}

export function buildLogQueryParams(forExport: boolean): URLSearchParams {
  const q = new URLSearchParams();
  if ($select('logFilterAction').value) q.set('action', $select('logFilterAction').value);
  if ($select('logFilterClient').value) q.set('client', $select('logFilterClient').value);
  if ($select('logFilterNode').value) q.set('node_id', $select('logFilterNode').value);
  if ($input('logFilterProvider').value.trim()) q.set('provider', $input('logFilterProvider').value.trim());
  if ($input('logFilterKey').value.trim()) q.set('key_fp', $input('logFilterKey').value.trim());
  const rng = $select('logFilterRange').value;
  if (rng) {
    const days = rng === '1d' ? 1 : rng === '7d' ? 7 : 30;
    q.set('since', String(Date.now() - days * 86400 * 1000));
  }
  if (!forExport) {
    q.set('limit', String(LOG_PAGE_SIZE));
    q.set('offset', String(store.logPageOffset));
  }
  return q;
}

export async function loadEvents(): Promise<void> {
  const q = buildLogQueryParams(false);
  const data = await apiFetch<EventsResponse>(mgmtBase + '/events?' + q.toString()).catch(
    (): EventsResponse => ({
      events: [],
      total: 0,
    }),
  );
  store.lastEvents = (data && data.events) || [];
  store.lastEventsTotal = data && typeof data.total === 'number' ? data.total : store.lastEvents.length;
  store.lastEventsDriver = (data && data.storage_driver) || 'memory';
  store.lastEventsNodes = (data && data.nodes) || [];
  hooks.renderLogs();
}

export async function loadRiskCallers(): Promise<void> {
  const q = new URLSearchParams();
  if (store.riskLevelFilter) q.set('level', store.riskLevelFilter);
  const searchVal = $input('riskSearchInput').value.trim();
  if (searchVal) q.set('search', searchVal);
  q.set('limit', '150');
  const data = await apiFetch<{ callers?: RiskCallerSnapshot[] }>(mgmtBase + '/risk/callers?' + q.toString()).catch(
    () => ({ callers: [] }),
  );
  store.lastRiskCallers = (data && data.callers) || [];
  hooks.renderRiskTable();
  hooks.renderDashboardRiskPreview();
}

export async function saveConfig(): Promise<void> {
  if (!store.currentConfig) return;
  const btn = $button('saveBtn');
  btn.disabled = true;
  btn.textContent = '保存中...';
  try {
    await apiFetch(v8PluginConfigURL, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(store.currentConfig),
    });
    store.savedSnapshot = deepClone(store.currentConfig);
    setDirty(false);
    if (store.currentConfig.storage && store.currentConfig.storage.driver !== 'memory' && store.currentConfig.storage.sync_policy) {
      try {
        const pushRes = await apiFetch<{ revision?: number }>(mgmtBase + '/storage/push-policy', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(extractSharedPolicyClient(store.currentConfig)),
        });
        toast('策略已保存并推送至全集群（版本 v' + (pushRes.revision || 1) + '）', 'ok');
      } catch (pushErr) {
        toast('本地已保存，但集群策略推送失败：' + (pushErr instanceof Error ? pushErr.message : String(pushErr)), 'warn');
      }
    } else {
      toast('策略已保存并立即生效', 'ok');
    }
    await loadAll(false);
  } catch (err) {
    toast('保存失败：' + (err instanceof Error ? err.message : String(err)), 'err');
  } finally {
    btn.disabled = false;
    btn.textContent = '保存生效';
  }
}

export function discardDraft(): void {
  if (!store.savedSnapshot) return;
  store.currentConfig = deepClone(store.savedSnapshot);
  setDirty(false);
  hooks.renderAll();
  toast('已还原未保存的改动', 'warn');
}

export function confirmRiskAction(
  callerID: string,
  action: 'ban' | 'unban' | 'reset',
  display: string,
  closeAfter: boolean,
): void {
  const cfgMap = {
    ban: {
      title: '封禁该用户',
      msg: '封禁后「' + display + '」的请求将被立即拒绝（默认 60 分钟）。',
      ok: '确认封禁',
      danger: true,
      dur: 60,
    },
    unban: {
      title: '解除封禁',
      msg: '立即恢复「' + display + '」的访问权限？',
      ok: '确认解封',
      danger: false,
      dur: 0,
    },
    reset: {
      title: '清零风险记录',
      msg: '清空「' + display + '」的风险评分、封禁状态与历史样本？',
      ok: '确认清零',
      danger: true,
      dur: 0,
    },
  };
  const cfg = cfgMap[action];
  openConfirm({
    title: cfg.title,
    message: cfg.msg,
    okText: cfg.ok,
    danger: cfg.danger,
    onConfirm: async () => {
      await apiFetch(mgmtBase + '/risk/action', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ caller_id: callerID, action, duration_minutes: cfg.dur }),
      });
      toast('操作已生效', 'ok');
      if (closeAfter) closeDrawer();
      await loadAll(store.dirty);
    },
  });
}
