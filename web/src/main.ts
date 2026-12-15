import './styles/tokens.css';
import './styles/layout.css';
import './styles/components.css';
import './styles/overlays.css';

import { apiRequest, refreshNewAPIAdminSession, saveToken, UnauthorizedError } from './api/client';
import { initDrawerBindings } from './components/drawer';
import { initModalBindings } from './components/modal';
import { toast } from './components/toast';
import { renderDashboard, renderRisk, renderRulesLogs, renderSettings, renderUpstreams } from './pages';
import { clearDirty, discardDraft, registerDirtyListener, setPolicyLoaded, state } from './store/state';
import type {
  AuditEventPage,
  CallerProfileView,
  OverviewPayload,
  PageId,
  PolicyResponse,
  UpstreamIncident,
} from './types/guard';
import { $button, $el, $input } from './utils/dom';

const PAGE_META: Record<PageId, { group: string; title: string }> = {
  dashboard: { group: '全集群监控与处置', title: '全集群大盘' },
  risk: { group: '全集群监控与处置', title: '风险用户与处置' },
  upstreams: { group: '全集群监控与处置', title: '上游 OAuth 守护' },
  rules_logs: { group: '策略与系统', title: '风控策略与日志' },
  settings: { group: '策略与系统', title: '系统集成设置' },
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

function renderCurrentPage(): void {
  updateChrome();
  const root = $el('pagesRoot');
  switch (state.currentPage) {
    case 'dashboard':
      renderDashboard(root, navigateTo);
      break;
    case 'risk':
      renderRisk(root, refreshAll);
      break;
    case 'upstreams':
      renderUpstreams(root, renderCurrentPage);
      break;
    case 'rules_logs':
      renderRulesLogs(root, renderCurrentPage, queryEvents);
      break;
    case 'settings':
      renderSettings(root);
      break;
  }
}

function navigateTo(page: PageId): void {
  state.currentPage = page;
  renderCurrentPage();
  if (page === 'rules_logs' && state.rulesLogsTab === 'logs') {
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
  if (state.currentPage === 'rules_logs' && state.rulesLogsTab === 'logs') {
    renderCurrentPage();
  }
}

async function refreshAll(): Promise<void> {
  const cq = new URLSearchParams({ limit: '150' });
  if (state.riskFilterLevel) cq.set('level', state.riskFilterLevel);
  if (state.riskFilterSearch) cq.set('search', state.riskFilterSearch);

  const [ov, polResp, callersResp, incResp] = await Promise.all([
    apiRequest<OverviewPayload>('/api/v1/admin/overview'),
    apiRequest<PolicyResponse>('/api/v1/admin/policy'),
    apiRequest<{ callers: CallerProfileView[] }>('/api/v1/admin/callers?' + cq.toString()),
    apiRequest<{ incidents: UpstreamIncident[] }>('/api/v1/admin/incidents?limit=100'),
  ]);

  state.overview = ov;
  setPolicyLoaded(polResp.policy, polResp.revision, polResp.updated_by, polResp.updated_at);
  state.callers = callersResp.callers || [];
  state.incidents = incResp.incidents || [];
  renderCurrentPage();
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
    document.querySelector('.sidebar')?.classList.toggle('collapsed');
  };
  $button('topRefreshBtn').onclick = () => {
    void refreshAll().then(() => toast('已刷新全集群数据', 'ok'));
  };
  $button('topModePill').onclick = () => {
    state.rulesLogsTab = 'rules';
    navigateTo('rules_logs');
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
