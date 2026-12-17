import './styles/tokens.css';
import './styles/layout.css';
import './styles/components.css';
import './styles/overlays.css';

import { apiRequest, refreshNewAPIAdminSession, saveToken, UnauthorizedError } from './api/client';
import { initDrawerBindings, isDrawerOpen } from './components/drawer';
import { initModalBindings, isModalOpen } from './components/modal';
import { toast } from './components/toast';
import {
  renderDashboard,
  renderLogs,
  renderPolicyRisk,
  renderPolicyTraffic,
  renderRisk,
  renderSettings,
  renderUpstreamsMonitor,
} from './pages';
import { clearDirty, discardDraft, registerDirtyListener, setPolicyLoaded, state } from './store/state';
import type {
  AuditEventPage,
  CallerProfileView,
  NavActions,
  OAuthAuthHealthView,
  OverviewPayload,
  PageId,
  PolicyResponse,
  UpstreamIncident,
} from './types/guard';
import { $button, $el, $input } from './utils/dom';

const PAGE_META: Record<PageId, { group: string; title: string }> = {
  dashboard: { group: '监控与处置', title: '集群总览' },
  upstreams_monitor: { group: '监控与处置', title: '上游凭证监控' },
  risk: { group: '监控与处置', title: '风险用户与处置' },
  logs: { group: '监控与处置', title: '全集群审计日志' },
  policy_traffic: { group: '风控策略', title: '流量护栏与准入' },
  policy_risk: { group: '风控策略', title: '行为风控与溯源' },
  settings: { group: '系统设置', title: '系统与告警集成' },
};

function syncSaveBar(): void {
  $el('saveBar').classList.toggle('show', state.dirty);
}

function updateChrome(): void {
  const ov = state.overview;
  const meta = PAGE_META[state.currentPage];
  $el('bcGroup').textContent = meta.group;
  $el('bcPage').textContent = meta.title;

  document.querySelectorAll<HTMLButtonElement>('#sidebarNav .nav-item').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.page === state.currentPage);
  });

  if (state.focusNode) {
    const tag = $el('nodeFocusTag');
    tag.textContent = `来自节点：${state.focusNode}`;
    tag.classList.remove('hidden');
  }

  if (!ov) return;
  $el('brandVer').textContent = 'v' + ov.version;
  $el('topSnapPill').textContent = 'rev-' + ov.snapshot_revision;

  const pill = $el('topModePill');
  const txt = $el('topModeText');
  pill.className = 'mode-pill ' + (ov.global_mode === 'enforce' ? 'mp-enforce' : ov.global_mode === 'bypass' ? 'mp-bypass' : 'mp-audit');
  txt.textContent = ov.global_mode === 'enforce' ? '拦截生效' : ov.global_mode === 'bypass' ? '全局旁路' : '仅观察';

  const riskBadge = $el('navRiskBadge');
  const riskCount = ov.high_risk_callers + ov.active_bans;
  riskBadge.textContent = String(riskCount);
  riskBadge.classList.toggle('hidden', riskCount === 0);

  const poisonBadge = $el('navPoisonBadge');
  poisonBadge.textContent = String(ov.upstream_poisons);
  poisonBadge.classList.toggle('hidden', ov.upstream_poisons === 0);

  const banner = $el('globalNoticeBanner');
  if (ov.global_mode !== 'enforce') {
    $el('globalNoticeText').textContent =
      ov.global_mode === 'bypass'
        ? '当前处于「全局旁路」状态，所有拦截与降级均已暂停。'
        : '当前处于「仅观察」模式：全集群正常采集、打分与告警，但不会真实拦截请求。';
    banner.classList.remove('hidden');
  } else {
    banner.classList.add('hidden');
  }
}

const navActions: NavActions = {
  goPage: (p) => navigateTo(p),
  goLogsForQuery: (q) => {
    state.logFilterNode = '';
    state.logFilterAction = '';
    state.logFilterQuery = q.trim();
    state.logOffset = 0;
    navigateTo('logs');
  },
  goRiskForSearch: (q) => {
    state.riskFilterLevel = '';
    state.riskFilterSearch = q.trim();
    state.currentPage = 'risk';
    renderCurrentPage();
    void refreshAll();
  },
};

function renderCurrentPage(): void {
  updateChrome();
  const root = $el('pagesRoot');
  switch (state.currentPage) {
    case 'dashboard':
      renderDashboard(root, navActions);
      break;
    case 'upstreams_monitor':
      renderUpstreamsMonitor(root, renderCurrentPage, navActions);
      break;
    case 'risk':
      renderRisk(root, refreshAll, navActions);
      break;
    case 'logs':
      renderLogs(root, queryEvents, navActions);
      break;
    case 'policy_traffic':
      renderPolicyTraffic(root, renderCurrentPage);
      break;
    case 'policy_risk':
      renderPolicyRisk(root);
      break;
    case 'settings':
      renderSettings(root);
      break;
  }
}

function navigateTo(page: PageId): void {
  state.currentPage = page;
  renderCurrentPage();
  if (page === 'logs') {
    void queryEvents().then(renderCurrentPage);
  }
}

async function queryEvents(): Promise<void> {
  const q = new URLSearchParams();
  q.set('limit', '50');
  q.set('offset', String(state.logOffset));
  if (state.logFilterNode) q.set('node_id', state.logFilterNode);
  if (state.logFilterAction) q.set('action', state.logFilterAction);
  if (state.logFilterQuery) q.set('q', state.logFilterQuery);
  const page = await apiRequest<AuditEventPage>('/api/v1/admin/events?' + q.toString());
  state.eventsPage = page;
  if (state.currentPage === 'logs') {
    renderCurrentPage();
  }
}

const AUTO_REFRESH_KEY = 'cg_v3_auto_refresh_sec';
let autoRefreshSec = 10;
let autoRefreshTimer: number | null = null;
let refreshInFlight = false;

function loadAutoRefreshSec(): number {
  try {
    const raw = window.localStorage.getItem(AUTO_REFRESH_KEY);
    if (raw === null) return 10;
    const n = Number(raw);
    return n === 0 || n === 5 || n === 10 || n === 30 ? n : 10;
  } catch {
    return 10;
  }
}

function saveAutoRefreshSec(sec: number): void {
  try {
    window.localStorage.setItem(AUTO_REFRESH_KEY, String(sec));
  } catch {
    // ignore storage errors
  }
}

function isEditingInsidePages(): boolean {
  const active = document.activeElement;
  if (!active) return false;
  const root = document.getElementById('pagesRoot');
  if (!root || !root.contains(active)) return false;
  const tag = active.tagName;
  return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';
}

function shouldPauseAutoRefresh(): boolean {
  if (document.hidden) return true;
  if (!$el('authGate').classList.contains('hidden')) return true;
  if (state.dirty) return true;
  if (isDrawerOpen() || isModalOpen()) return true;
  if (isEditingInsidePages()) return true;
  return false;
}

function updateRefreshIndicator(paused = false): void {
  const dot = document.getElementById('autoRefreshDot');
  if (!dot) return;
  dot.classList.remove('active', 'paused');
  if (autoRefreshSec <= 0) return;
  dot.classList.add(paused ? 'paused' : 'active');
}

function markRefreshedNow(): void {
  const ts = document.getElementById('lastRefreshText');
  if (ts) {
    ts.textContent = new Date().toLocaleTimeString('zh-CN', { hour12: false });
  }
}

function restartAutoRefreshTimer(): void {
  if (autoRefreshTimer !== null) {
    window.clearInterval(autoRefreshTimer);
    autoRefreshTimer = null;
  }
  updateRefreshIndicator(false);
  if (autoRefreshSec <= 0) return;
  autoRefreshTimer = window.setInterval(() => {
    if (shouldPauseAutoRefresh()) {
      updateRefreshIndicator(true);
      return;
    }
    updateRefreshIndicator(false);
    void refreshAll(true);
  }, autoRefreshSec * 1000);
}

async function refreshAll(silent = false): Promise<void> {
  if (silent && refreshInFlight) return;
  refreshInFlight = true;
  try {
    const cq = new URLSearchParams({ limit: '150' });
    if (state.riskFilterLevel) cq.set('level', state.riskFilterLevel);
    if (state.riskFilterSearch) cq.set('search', state.riskFilterSearch);

    const refreshLogs = state.currentPage === 'logs' && state.logOffset === 0;
    const tasks: [
      Promise<OverviewPayload>,
      Promise<PolicyResponse>,
      Promise<{ callers: CallerProfileView[] }>,
      Promise<{ incidents: UpstreamIncident[] }>,
      Promise<{ auth_health: OAuthAuthHealthView[] }>,
      Promise<AuditEventPage | null>,
    ] = [
      apiRequest<OverviewPayload>('/api/v1/admin/overview'),
      apiRequest<PolicyResponse>('/api/v1/admin/policy'),
      apiRequest<{ callers: CallerProfileView[] }>('/api/v1/admin/callers?' + cq.toString()),
      apiRequest<{ incidents: UpstreamIncident[] }>('/api/v1/admin/incidents?limit=100'),
      apiRequest<{ auth_health: OAuthAuthHealthView[] }>('/api/v1/admin/auth-health'),
      refreshLogs
        ? (() => {
            const q = new URLSearchParams();
            q.set('limit', '50');
            q.set('offset', '0');
            if (state.logFilterNode) q.set('node_id', state.logFilterNode);
            if (state.logFilterAction) q.set('action', state.logFilterAction);
            if (state.logFilterQuery) q.set('q', state.logFilterQuery);
            return apiRequest<AuditEventPage>('/api/v1/admin/events?' + q.toString());
          })()
        : Promise.resolve(null),
    ];

    const [ov, polResp, callersResp, incResp, healthResp, evPage] = await Promise.all(tasks);

    // If user started editing or opened a drawer while silent refresh was in flight, avoid clobbering UI state.
    if (silent && (state.dirty || isDrawerOpen() || isModalOpen() || isEditingInsidePages())) {
      state.overview = ov;
      updateChrome();
      updateRefreshIndicator(true);
      return;
    }

    state.overview = ov;
    if (!state.dirty) {
      setPolicyLoaded(polResp.policy, polResp.revision, polResp.updated_by, polResp.updated_at);
    }
    state.callers = callersResp.callers || [];
    state.incidents = incResp.incidents || [];
    state.authHealth = healthResp.auth_health || [];
    if (evPage) {
      state.eventsPage = evPage;
    }
    markRefreshedNow();
    updateRefreshIndicator(false);
    renderCurrentPage();
  } catch (err) {
    if (!silent) throw err;
  } finally {
    refreshInFlight = false;
  }
}

async function savePolicy(): Promise<void> {
  if (!state.policyDraft) return;
  const btn = $button('saveBtn');
  btn.disabled = true;
  try {
    const res = await apiRequest<{ ok: boolean; revision: number; snapshot_revision: number }>('/api/v1/admin/policy', {
      method: 'PUT',
      body: state.policyDraft,
    });
    clearDirty();
    toast(`策略 v${res.revision} 已保存，并生成集群快照 rev-${res.snapshot_revision}（3 秒内同步全部 CPA）`, 'ok');
    await refreshAll();
  } catch (err) {
    toast(err instanceof Error ? err.message : '保存失败', 'err');
  } finally {
    btn.disabled = false;
  }
}

async function boot(): Promise<void> {
  initDrawerBindings();
  initModalBindings();
  registerDirtyListener(syncSaveBar);

  const params = new URLSearchParams(window.location.search);
  state.focusNode = params.get('node') || '';
  state.embedMode = params.get('embed') === '1';

  document.querySelectorAll<HTMLButtonElement>('#sidebarNav .nav-item').forEach((btn) => {
    btn.onclick = () => {
      const p = btn.dataset.page as PageId | undefined;
      if (p) navigateTo(p);
    };
  });

  $button('collapseBtn').onclick = () => {
    $el('app').classList.toggle('collapsed');
  };
  $button('topRefreshBtn').onclick = () => {
    void refreshAll().then(() => toast('已刷新全集群数据', 'ok')).catch((err) => toast(err instanceof Error ? err.message : '刷新失败', 'err'));
  };

  autoRefreshSec = loadAutoRefreshSec();
  const refreshSel = document.getElementById('autoRefreshSel') as HTMLSelectElement | null;
  if (refreshSel) {
    refreshSel.value = String(autoRefreshSec);
    refreshSel.onchange = () => {
      autoRefreshSec = Number(refreshSel.value) || 0;
      saveAutoRefreshSec(autoRefreshSec);
      restartAutoRefreshTimer();
      toast(autoRefreshSec > 0 ? `已开启每 ${autoRefreshSec} 秒自动刷新` : '已关闭自动刷新', 'ok');
    };
  }
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && autoRefreshSec > 0 && !shouldPauseAutoRefresh()) {
      void refreshAll(true);
    }
  });
  restartAutoRefreshTimer();
  $button('topModePill').onclick = () => {
    navigateTo('policy_traffic');
  };
  $button('bannerSwitchEnforce').onclick = async () => {
    if (!state.policyDraft) return;
    state.policyDraft.global_mode = 'enforce';
    await savePolicy();
  };
  $button('discardBtn').onclick = () => {
    discardDraft();
    renderCurrentPage();
    toast('已放弃未保存改动', 'warn');
  };
  $button('saveBtn').onclick = () => void savePolicy();

  $button('retrySsoBtn').onclick = async () => {
    const errBox = $el('authErr');
    errBox.classList.add('hidden');
    saveToken('');
    await refreshNewAPIAdminSession(true);
    try {
      await refreshAll();
      $el('authGate').classList.add('hidden');
      $el('app').classList.remove('hidden');
    } catch (err) {
      errBox.textContent = err instanceof Error ? err.message : '尚未检测到有效管理员登录态，请先点击上方按钮登录 NewAPI 管理后台';
      errBox.classList.remove('hidden');
    }
  };

  $button('loginBtn').onclick = async () => {
    const tok = $input('adminTokenInput').value.trim();
    const errBox = $el('authErr');
    errBox.classList.add('hidden');
    saveToken(tok);
    try {
      await refreshAll();
      $el('authGate').classList.add('hidden');
      $el('app').classList.remove('hidden');
    } catch (err) {
      saveToken('');
      errBox.textContent = err instanceof Error ? err.message : '认证失败';
      errBox.classList.remove('hidden');
    }
  };
  $input('adminTokenInput').onkeydown = (e) => {
    if (e.key === 'Enter') $button('loginBtn').click();
  };

  // Attempt seamless auto-login via same-origin NewAPI admin refresh cookie (/api/user/auth/refresh) or open dev mode.
  await refreshNewAPIAdminSession(false);
  try {
    await refreshAll();
    $el('authGate').classList.add('hidden');
    $el('app').classList.remove('hidden');
  } catch (err) {
    if (err instanceof UnauthorizedError) {
      $el('authGate').classList.remove('hidden');
      $el('app').classList.add('hidden');
    } else {
      $el('authGate').classList.remove('hidden');
      const errBox = $el('authErr');
      errBox.textContent = err instanceof Error ? err.message : '无法连接控制面';
      errBox.classList.remove('hidden');
    }
  }
}

void boot();
