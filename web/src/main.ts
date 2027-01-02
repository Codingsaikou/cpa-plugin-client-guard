import './styles/tokens.css';
import './styles/layout.css';
import './styles/components.css';
import './styles/overlays.css';

import { apiRequest, refreshNewAPIAdminSession, saveToken, UnauthorizedError } from './api/client';
import { closeDrawer, initDrawerBindings, isDrawerOpen } from './components/drawer';
import { closeModal, initModalBindings, isModalOpen, openConfirm } from './components/modal';
import { toast } from './components/toast';
import {
  renderDashboard,
  renderLogs,
  renderPolicyQuota,
  renderPolicyRisk,
  renderPolicyTraffic,
  renderRisk,
  renderSettings,
  renderUpstreamsMonitor,
} from './pages';
import { clearDirty, discardDraft, registerDirtyListener, setPolicyLoaded, state } from './store/state';
import type {
  AuditEventPage,
  AuthDailyUsageResponse,
  CallerProfileView,
  NavActions,
  OAuthAuthHealthView,
  OverviewPayload,
  PageId,
  PolicyConfig,
  PolicyResponse,
  UpstreamIncident,
} from './types/guard';
import { $button, $el, $input, deepClone } from './utils/dom';
import { modeLabel } from './utils/labels';

const PAGE_META: Record<PageId, { group: string; title: string }> = {
  dashboard: { group: '监控与处置', title: '集群总览' },
  upstreams_monitor: { group: '监控与处置', title: '上游凭证监控' },
  risk: { group: '监控与处置', title: '用户监控与处置' },
  logs: { group: '监控与处置', title: '全集群审计日志' },
  policy_quota: { group: '风控策略', title: '凭证保护与联动' },
  policy_traffic: { group: '风控策略', title: '流量限流与准入' },
  policy_risk: { group: '风控策略', title: '红线封禁与巡检' },
  settings: { group: '系统设置', title: '系统与告警集成' },
};

const VALID_PAGES = new Set<PageId>(Object.keys(PAGE_META) as PageId[]);

function isConfigPage(page: PageId): boolean {
  return page === 'policy_quota' || page === 'policy_traffic' || page === 'policy_risk' || page === 'settings';
}

function parseHashPage(): PageId {
  const raw = window.location.hash.replace(/^#\/?/, '').trim() as PageId;
  return VALID_PAGES.has(raw) ? raw : 'dashboard';
}

function syncSaveBar(): void {
  $el('saveBar').classList.toggle('show', state.dirty);
  const topSave = document.getElementById('topSaveBtn') as HTMLButtonElement | null;
  if (topSave) {
    topSave.disabled = !state.dirty;
    topSave.textContent = state.dirty ? (state.currentPage === 'settings' ? '保存并生效' : '保存并全集群生效') : '当前已生效';
    topSave.classList.toggle('btn-primary', state.dirty);
  }
  const bar = document.querySelector('.policy-action-bar');
  if (bar) {
    bar.classList.toggle('dirty', state.dirty);
  }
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
  const snapPill = $el('topSnapPill');
  snapPill.textContent = '策略 v' + ov.policy_revision;
  snapPill.title = `当前生效策略 v${ov.policy_revision}（内部广播快照 rev-${ov.snapshot_revision}）`;

  const pill = $el('topModePill');
  const txt = $el('topModeText');
  pill.className = 'mode-pill ' + (ov.global_mode === 'enforce' ? 'mp-enforce' : ov.global_mode === 'bypass' ? 'mp-bypass' : 'mp-audit');
  txt.textContent = modeLabel(ov.global_mode);

  const riskBadge = $el('navRiskBadge');
  const riskCount = ov.high_risk_callers + ov.active_bans;
  riskBadge.textContent = String(riskCount);
  riskBadge.classList.toggle('hidden', riskCount === 0);

  const severeHealthCount = (state.authHealth || []).filter(
    (h) => h.health_status === 'poisoned' || h.health_status === 'overloaded' || h.content_filter_24h > 0,
  ).length;
  const upstreamBadgeCount = Math.max(ov.upstream_poisons, severeHealthCount);
  const poisonBadge = $el('navPoisonBadge');
  poisonBadge.textContent = String(upstreamBadgeCount);
  poisonBadge.classList.toggle('hidden', upstreamBadgeCount === 0);

  const banner = $el('globalNoticeBanner');
  if (ov.global_mode !== 'enforce') {
    $el('globalNoticeText').textContent =
      ov.global_mode === 'bypass'
        ? '当前处于「全局旁路」状态，所有拦截与限流均已暂停。'
        : '当前处于「仅观察」模式：全集群正常采集、巡检与告警，但不会真实拦截请求。';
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
    navigateTo('risk');
    void queryCallers();
  },
  goUpstreamsForSearch: (q) => {
    state.healthFilterStatus = '';
    state.healthFilterSearch = q.trim();
    state.incidentFilterCat = '';
    state.incidentFilterSearch = q.trim();
    navigateTo('upstreams_monitor');
  },
};

function handleDiscardDraft(): void {
  discardDraft();
  renderCurrentPage();
  toast('已放弃未保存改动', 'warn');
}

function renderCurrentPage(): void {
  updateChrome();
  syncSaveBar();
  const root = $el('pagesRoot');
  switch (state.currentPage) {
    case 'dashboard':
      renderDashboard(root, navActions);
      break;
    case 'upstreams_monitor':
      renderUpstreamsMonitor(root, refreshAll, navActions);
      break;
    case 'risk':
      renderRisk(root, queryCallers, refreshAll, navActions);
      break;
    case 'logs':
      renderLogs(root, queryEvents, navActions);
      break;
    case 'policy_quota':
      renderPolicyQuota(root, renderCurrentPage, requestSavePolicy, handleDiscardDraft);
      break;
    case 'policy_traffic':
      renderPolicyTraffic(root, renderCurrentPage, requestSavePolicy, handleDiscardDraft);
      break;
    case 'policy_risk':
      renderPolicyRisk(root, renderCurrentPage, requestSavePolicy, handleDiscardDraft);
      break;
    case 'settings':
      renderSettings(root, renderCurrentPage, requestSavePolicy, handleDiscardDraft);
      break;
  }
}

function navigateTo(page: PageId, updateHash = true): void {
  state.currentPage = page;
  if (updateHash && window.location.hash !== '#' + page) {
    window.location.hash = '#' + page;
  }
  window.scrollTo({ top: 0, behavior: 'auto' });
  renderCurrentPage();
  if (page === 'logs') {
    void queryEvents();
  }
}

let logsQuerySeq = 0;
let callersQuerySeq = 0;

async function queryEvents(): Promise<void> {
  const seq = ++logsQuerySeq;
  state.logsLoading = true;
  if (state.currentPage === 'logs') {
    renderCurrentPage();
  }
  const q = new URLSearchParams();
  q.set('limit', String(state.logLimit || 50));
  q.set('offset', String(state.logOffset));
  if (state.logFilterNode) q.set('node_id', state.logFilterNode);
  if (state.logFilterAction) q.set('action', state.logFilterAction);
  if (state.logFilterQuery) q.set('q', state.logFilterQuery);
  try {
    const page = await apiRequest<AuditEventPage>('/api/v1/admin/events?' + q.toString());
    if (seq !== logsQuerySeq) return;
    state.eventsPage = page;
  } finally {
    if (seq === logsQuerySeq) {
      state.logsLoading = false;
      if (state.currentPage === 'logs') {
        renderCurrentPage();
      }
    }
  }
}

async function queryCallers(): Promise<void> {
  const seq = ++callersQuerySeq;
  state.riskLoading = true;
  if (state.currentPage === 'risk') {
    renderCurrentPage();
  }
  const cq = new URLSearchParams({ limit: '150' });
  if (state.riskFilterLevel) cq.set('level', state.riskFilterLevel);
  if (state.riskFilterSearch) cq.set('search', state.riskFilterSearch);
  try {
    const resp = await apiRequest<{ callers: CallerProfileView[] }>('/api/v1/admin/callers?' + cq.toString());
    if (seq !== callersQuerySeq) return;
    state.callers = resp.callers || [];
  } finally {
    if (seq === callersQuerySeq) {
      state.riskLoading = false;
      if (state.currentPage === 'risk') {
        renderCurrentPage();
      }
    }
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

function getAutoRefreshPauseReason(): string {
  if (document.hidden) return '当前标签页在后台，切回时自动恢复刷新';
  if (!$el('authGate').classList.contains('hidden')) return '等待登录';
  if (isDrawerOpen() || isModalOpen()) return '正在查看详情或弹窗，自动刷新已暂停';
  if (isEditingInsidePages()) return '正在输入搜索词或编辑参数，自动刷新已暂停';
  if (state.dirty && isConfigPage(state.currentPage)) return '策略页有未保存改动，自动刷新已暂停（监控看板仍会正常刷新）';
  return '';
}

function shouldPauseAutoRefresh(): boolean {
  return getAutoRefreshPauseReason() !== '';
}

function updateRefreshIndicator(paused = false, reason = ''): void {
  const dot = document.getElementById('autoRefreshDot');
  const wrap = dot?.closest('.refresh-ctrl') as HTMLElement | null;
  if (dot) {
    dot.classList.remove('active', 'paused');
    if (autoRefreshSec > 0) {
      dot.classList.add(paused ? 'paused' : 'active');
    }
  }
  if (wrap) {
    wrap.title =
      autoRefreshSec <= 0
        ? '自动刷新已关闭，可点击右侧刷新图标手动更新'
        : paused && reason
          ? reason
          : `每 ${autoRefreshSec} 秒自动刷新全集群监控数据（查看详情或输入时自动暂停）`;
  }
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
    const pauseReason = getAutoRefreshPauseReason();
    if (pauseReason) {
      updateRefreshIndicator(true, pauseReason);
      return;
    }
    updateRefreshIndicator(false);
    void refreshAll(true);
  }, autoRefreshSec * 1000);
}

async function refreshAll(silent = false): Promise<void> {
  if (silent && (refreshInFlight || state.logsLoading || state.riskLoading)) return;
  refreshInFlight = true;
  try {
    const cq = new URLSearchParams({ limit: '150' });
    if (state.riskFilterLevel) cq.set('level', state.riskFilterLevel);
    if (state.riskFilterSearch) cq.set('search', state.riskFilterSearch);

    // During silent background auto-refresh, only fetch endpoints needed by the active page
    // (+ lightweight /overview for top-bar badges) to cut cross-region auth & bandwidth overhead.
    const page = state.currentPage;
    const needPolicy = !silent || isConfigPage(page);
    const needCallers = !silent || page === 'dashboard' || page === 'risk';
    const needIncidents = !silent || page === 'upstreams_monitor';
    const needAuthHealth = !silent || page === 'dashboard' || page === 'upstreams_monitor';
    const needDailyUsage = !silent || page === 'upstreams_monitor';
    const needLogs = page === 'logs' && state.logOffset === 0;

    const tasks: [
      Promise<OverviewPayload>,
      Promise<PolicyResponse | null>,
      Promise<{ callers: CallerProfileView[] } | null>,
      Promise<{ incidents: UpstreamIncident[] } | null>,
      Promise<{ auth_health: OAuthAuthHealthView[] } | null>,
      Promise<AuthDailyUsageResponse | null>,
      Promise<AuditEventPage | null>,
    ] = [
      apiRequest<OverviewPayload>('/api/v1/admin/overview'),
      needPolicy ? apiRequest<PolicyResponse>('/api/v1/admin/policy') : Promise.resolve(null),
      needCallers ? apiRequest<{ callers: CallerProfileView[] }>('/api/v1/admin/callers?' + cq.toString()) : Promise.resolve(null),
      needIncidents ? apiRequest<{ incidents: UpstreamIncident[] }>('/api/v1/admin/incidents?limit=100') : Promise.resolve(null),
      needAuthHealth ? apiRequest<{ auth_health: OAuthAuthHealthView[] }>('/api/v1/admin/auth-health') : Promise.resolve(null),
      needDailyUsage ? apiRequest<AuthDailyUsageResponse>('/api/v1/admin/auth-daily-usage?days=7') : Promise.resolve(null),
      needLogs
        ? (() => {
            const q = new URLSearchParams();
            q.set('limit', String(state.logLimit || 50));
            q.set('offset', '0');
            if (state.logFilterNode) q.set('node_id', state.logFilterNode);
            if (state.logFilterAction) q.set('action', state.logFilterAction);
            if (state.logFilterQuery) q.set('q', state.logFilterQuery);
            return apiRequest<AuditEventPage>('/api/v1/admin/events?' + q.toString());
          })()
        : Promise.resolve(null),
    ];

    const [ov, polResp, callersResp, incResp, healthResp, dailyResp, evPage] = await Promise.all(tasks);

    // Avoid clobbering active typing, open drawers, or unsaved edits on policy pages.
    if (silent) {
      const pauseReason = getAutoRefreshPauseReason();
      if (pauseReason) {
        state.overview = ov;
        if (healthResp) state.authHealth = healthResp.auth_health || [];
        if (dailyResp) {
          state.dailyUsageRows = dailyResp.rows || [];
          state.dailyUsageTodayCST = dailyResp.today_cst || '';
        }
        updateChrome();
        updateRefreshIndicator(true, pauseReason);
        return;
      }
    }

    state.overview = ov;
    if (polResp && !state.dirty) {
      setPolicyLoaded(polResp.policy, polResp.revision, polResp.updated_by, polResp.updated_at);
    }
    if (callersResp) state.callers = callersResp.callers || [];
    if (incResp) state.incidents = incResp.incidents || [];
    if (healthResp) state.authHealth = healthResp.auth_health || [];
    if (dailyResp) {
      state.dailyUsageRows = dailyResp.rows || [];
      state.dailyUsageTodayCST = dailyResp.today_cst || '';
    }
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

async function commitPolicy(payload: PolicyConfig, clearLocalDraft: boolean): Promise<void> {
  const btn = $button('saveBtn');
  const topSave = document.getElementById('topSaveBtn') as HTMLButtonElement | null;
  btn.disabled = true;
  if (topSave) topSave.disabled = true;
  try {
    const res = await apiRequest<{ ok: boolean; revision: number; snapshot_revision: number }>('/api/v1/admin/policy', {
      method: 'PUT',
      body: payload,
    });
    if (clearLocalDraft) {
      clearDirty();
    }
    toast(`策略 v${res.revision} 已保存，3 秒内同步全部在线 CPA 节点`, 'ok');
    await refreshAll();
  } catch (err) {
    toast(err instanceof Error ? err.message : '保存失败', 'err');
  } finally {
    btn.disabled = false;
    syncSaveBar();
  }
}

async function requestSavePolicy(): Promise<void> {
  if (!state.policyDraft) return;
  const draft = state.policyDraft;
  const prevMode = state.policy?.global_mode;
  const modeChanged = Boolean(prevMode && draft.global_mode !== prevMode);

  if (modeChanged && (draft.global_mode === 'enforce' || draft.global_mode === 'bypass')) {
    const isBypass = draft.global_mode === 'bypass';
    openConfirm({
      title: isBypass ? '确认切换全集群为「全局紧急旁路」？' : '确认切换全集群为「拦截生效模式」？',
      danger: isBypass,
      okText: isBypass ? '确认开启旁路' : '确认开启拦截生效',
      message: isBypass
        ? '开启后，全集群所有 CPA 节点将暂停客户端检测、模型限流与自动风控拦截（仅保留心跳监控），确定继续？'
        : '开启后，全集群所有未单独覆写的 CPA 节点将在 3 秒内开始真实执行客户端校验、模型/并发限流与红线封禁。请确认下方策略配置已检查无误。',
      onConfirm: async () => {
        await commitPolicy(draft, true);
      },
    });
    return;
  }

  await commitPolicy(draft, true);
}

async function boot(): Promise<void> {
  initDrawerBindings();
  initModalBindings();
  registerDirtyListener(syncSaveBar);

  const params = new URLSearchParams(window.location.search);
  state.focusNode = params.get('node') || '';
  state.embedMode = params.get('embed') === '1';
  state.currentPage = parseHashPage();

  window.addEventListener('hashchange', () => {
    const nextPage = parseHashPage();
    if (nextPage !== state.currentPage) {
      navigateTo(nextPage, false);
    }
  });

  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    if (isModalOpen()) {
      closeModal();
    } else if (isDrawerOpen()) {
      closeDrawer();
    }
  });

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
    void refreshAll()
      .then(() => toast('已刷新全集群数据', 'ok'))
      .catch((err) => toast(err instanceof Error ? err.message : '刷新失败', 'err'));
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
  $button('bannerSwitchEnforce').onclick = () => {
    const basePol = state.policy;
    if (!basePol) return;
    const dirtyHint = state.dirty
      ? '（注意：你当前在策略页有未保存草稿，本次快捷切换只会修改生效模式，不会顺带提交未保存的草稿改动。）'
      : '';
    openConfirm({
      title: '确认切为全集群「拦截生效模式」？',
      okText: '确认开启拦截',
      message: `确认后，全集群 CPA 节点将在 3 秒内从「${modeLabel(basePol.global_mode)}」切为「拦截生效」，开始真实执行限流、客户端准入与红线封禁。${dirtyHint}`,
      onConfirm: async () => {
        const nextPol = deepClone(basePol);
        nextPol.global_mode = 'enforce';
        await commitPolicy(nextPol, !state.dirty);
        if (state.policyDraft) {
          state.policyDraft.global_mode = 'enforce';
        }
      },
    });
  };
  $button('discardBtn').onclick = handleDiscardDraft;
  $button('saveBtn').onclick = () => void requestSavePolicy();

  $button('retrySsoBtn').onclick = async () => {
    const errBox = $el('authErr');
    errBox.classList.add('hidden');
    saveToken('');
    await refreshNewAPIAdminSession(true);
    try {
      await refreshAll();
      $el('authGate').classList.add('hidden');
      $el('app').classList.remove('hidden');
      if (state.currentPage === 'logs') void queryEvents();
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
      if (state.currentPage === 'logs') void queryEvents();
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
    if (state.currentPage === 'logs') {
      void queryEvents();
    }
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
