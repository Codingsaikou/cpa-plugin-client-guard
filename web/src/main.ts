import './styles/tokens.css';
import './styles/layout.css';
import './styles/components.css';
import './styles/overlays.css';

import { clearMgmtKey, getMgmtKey, setMgmtKey } from './api/client';
import { syncChipGroupVisual } from './components/clientChips';
import { closeDrawer, initDrawerBindings, isDrawerOpen } from './components/drawer';
import { closeModal, initModalBindings, isModalOpen, openConfirm } from './components/modal';
import { toast } from './components/toast';
import { openBehaviorDrawer, renderBehaviorModules } from './pages/behavior';
import { renderDashboard, renderDashboardRiskPreview } from './pages/dashboard';
import { mountPages, renderAccessPage, renderAllPageContents, renderKeyBindings, renderLogs, renderRiskTable, renderUpstreamIncidents, renderUpstreams } from './pages';
import { openExactKeyDrawer, openGroupDrawer } from './pages/keys';
import { openLogDrawer } from './pages/logs';
import { openCallerDrawer } from './pages/risk';
import { applySimPreset } from './pages/simulator';
import { openUpstreamDrawer } from './pages/upstreams';
import {
  confirmRiskAction,
  discardDraft,
  loadAll,
  loadEvents,
  loadRiskCallers,
  registerRenderHooks,
  saveConfig,
  setDirty,
  store,
} from './store/state';
import type { PageId } from './types/guard';
import { $button, $el, $input, $select } from './utils/dom';
import { PAGE_META, POLICY_PAGES, fmtClient, maskKey } from './utils/format';

function renderGlobalNoticeBanner(): void {
  const banner = $el('globalNoticeBanner');
  if (!store.currentConfig || !POLICY_PAGES.has(store.currentPage) || store.currentConfig.global_mode === 'enforce') {
    banner.classList.add('hidden');
    return;
  }
  banner.classList.remove('hidden');
  if (store.currentConfig.global_mode === 'bypass') {
    banner.className = 'global-banner banner-bypass';
    $el('globalNoticeText').textContent = '当前全局处于「已暂停」状态，所有防护规则暂不执行';
  } else {
    banner.className = 'global-banner';
    $el('globalNoticeText').textContent = '当前全局处于「仅观察」模式，以下拦截规则仅记录日志不阻断请求';
  }
}

function switchPage(page: PageId): void {
  const meta = PAGE_META[page];
  if (!meta) return;
  store.currentPage = page;
  document.querySelectorAll<HTMLButtonElement>('#sidebarNav .nav-item').forEach((el) => {
    el.classList.toggle('active', el.dataset.page === page);
  });
  document.querySelectorAll<HTMLElement>('.page').forEach((sec) => {
    sec.classList.toggle('hidden', sec.id !== 'page-' + page);
  });
  const [grp, title] = meta;
  $el('bcGroup').textContent = grp;
  $el('bcPage').textContent = title;
  renderGlobalNoticeBanner();
}

function renderAll(): void {
  if (!store.currentConfig) return;
  $el('brandVer').textContent = 'v' + (store.currentStatus && store.currentStatus.version ? store.currentStatus.version : '2.5.0');
  const mode = store.currentConfig.global_mode || 'audit';
  const pill = $el('topModePill');
  pill.className = 'mode-pill mp-' + mode;
  $el('topModeText').textContent = mode === 'enforce' ? '拦截生效' : mode === 'audit' ? '仅观察' : '已暂停';

  const riskCount = store.currentStatus ? (store.currentStatus.banned_callers || 0) + (store.currentStatus.high_risk_callers || 0) : 0;
  const badge = $el('navRiskBadge');
  badge.textContent = String(riskCount);
  badge.classList.toggle('hidden', riskCount === 0);

  renderGlobalNoticeBanner();
  renderAllPageContents();
}

function bindShellControls(): void {
  $el('sidebarNav').addEventListener('click', (e) => {
    const item = (e.target as HTMLElement).closest<HTMLButtonElement>('.nav-item');
    if (item && item.dataset.page) switchPage(item.dataset.page as PageId);
  });
  $button('collapseBtn').onclick = () => $el('app').classList.toggle('collapsed');
  $button('topModePill').onclick = () => switchPage('global');
  $button('topRefreshBtn').onclick = () => {
    void loadAll(store.dirty)
      .then(() => toast('数据已刷新', 'ok'))
      .catch((e) => toast(e instanceof Error ? e.message : String(e), 'err'));
  };
  $button('topAuthBtn').onclick = () => switchPage('settings');

  $button('bannerSwitchEnforce').onclick = () => {
    openConfirm({
      title: '切换为全局拦截生效',
      message: '切换后所有违例与高危规则将立即执行拦截（需点击底部「保存生效」写入配置）。',
      okText: '确认切换',
      onConfirm: () => {
        if (!store.currentConfig) return;
        store.currentConfig.global_mode = 'enforce';
        setDirty(true);
        renderAll();
        toast('已切换为拦截模式，请点击保存生效', 'warn');
      },
    });
  };

  $button('saveBtn').onclick = () => {
    void saveConfig();
  };
  $button('discardBtn').onclick = discardDraft;

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      if (isModalOpen()) closeModal();
      else if (isDrawerOpen()) closeDrawer();
    }
  });
}

function bindDelegatedEvents(): void {
  document.addEventListener('click', (e) => {
    const target = e.target as HTMLElement;

    const jumpEl = target.closest<HTMLElement>('[data-jump]');
    if (jumpEl && jumpEl.dataset.jump) {
      const dest = jumpEl.dataset.jump as PageId;
      if (jumpEl.dataset.filterAction) {
        $select('logFilterAction').value = jumpEl.dataset.filterAction;
        void loadEvents();
      }
      if (jumpEl.dataset.filterLevel) {
        store.riskLevelFilter = jumpEl.dataset.filterLevel;
        document.querySelectorAll<HTMLButtonElement>('#riskLevelSeg .seg-btn').forEach((b) => {
          b.classList.toggle('active', b.dataset.rlevel === store.riskLevelFilter);
        });
        void loadRiskCallers();
      }
      switchPage(dest);
      return;
    }

    const qRisk = target.closest<HTMLElement>('[data-quick-risk]');
    if (qRisk && qRisk.dataset.cid && qRisk.dataset.quickRisk) {
      e.stopPropagation();
      const cid = qRisk.dataset.cid;
      const item = store.lastRiskCallers.find((x) => x.caller_id === cid);
      confirmRiskAction(cid, qRisk.dataset.quickRisk as 'ban' | 'unban' | 'reset', (item && item.caller_display) || cid, false);
      return;
    }

    const openCaller = target.closest<HTMLElement>('[data-open-caller]');
    if (openCaller && openCaller.dataset.openCaller) {
      openCallerDrawer(openCaller.dataset.openCaller);
      return;
    }

    const openLog = target.closest<HTMLElement>('[data-open-log]');
    if (openLog && openLog.dataset.openLog) {
      openLogDrawer(parseInt(openLog.dataset.openLog, 10));
      return;
    }

    const editExact = target.closest<HTMLElement>('[data-edit-exact]');
    if (editExact && editExact.dataset.editExact) {
      openExactKeyDrawer(parseInt(editExact.dataset.editExact, 10));
      return;
    }

    const delExact = target.closest<HTMLElement>('[data-del-exact]');
    if (delExact && delExact.dataset.delExact && store.currentConfig) {
      const idx = parseInt(delExact.dataset.delExact, 10);
      const item = store.currentConfig.api_key_rules[idx];
      if (!item) return;
      openConfirm({
        title: '删除单密钥规则',
        message: '确认移除「' + maskKey(item.api_key) + '」的独立绑定规则？',
        okText: '删除',
        danger: true,
        onConfirm: () => {
          if (!store.currentConfig) return;
          store.currentConfig.api_key_rules.splice(idx, 1);
          setDirty(true);
          renderKeyBindings();
          toast('已删除规则', 'ok');
        },
      });
      return;
    }

    const editGrp = target.closest<HTMLElement>('[data-edit-group]');
    if (editGrp && editGrp.dataset.editGroup) {
      openGroupDrawer(parseInt(editGrp.dataset.editGroup, 10));
      return;
    }

    const delGrp = target.closest<HTMLElement>('[data-del-group]');
    if (delGrp && delGrp.dataset.delGroup && store.currentConfig) {
      const idx = parseInt(delGrp.dataset.delGroup, 10);
      const item = store.currentConfig.key_groups[idx];
      if (!item) return;
      openConfirm({
        title: '删除分组规则',
        message: '确认删除分组「' + (item.name || '未命名') + '」？',
        okText: '删除',
        danger: true,
        onConfirm: () => {
          if (!store.currentConfig) return;
          store.currentConfig.key_groups.splice(idx, 1);
          setDirty(true);
          renderKeyBindings();
          toast('已删除分组', 'ok');
        },
      });
      return;
    }

    const qbind = target.closest<HTMLElement>('[data-qbind]');
    if (qbind && qbind.dataset.qbind && qbind.dataset.tpl && store.currentConfig) {
      const k = store.cpaKeys[parseInt(qbind.dataset.qbind, 10)];
      const tpl = qbind.dataset.tpl;
      if (!k) return;
      const idx = store.currentConfig.api_key_rules.findIndex((r) => r.api_key === k);
      const item =
        tpl === 'whitelist'
          ? {
              api_key: k,
              label: '白名单密钥',
              allowed_clients: ['*'],
              detection_level: 'loose',
              action: 'allow',
              upstream_action_override: '',
              bypass_upstream_check: true,
            }
          : {
              api_key: k,
              label: '限 ' + fmtClient(tpl),
              allowed_clients: [tpl],
              detection_level: 'strict',
              action: 'reject',
              upstream_action_override: '',
              bypass_upstream_check: false,
            };
      if (idx >= 0) store.currentConfig.api_key_rules[idx] = item;
      else store.currentConfig.api_key_rules.unshift(item);
      setDirty(true);
      renderKeyBindings();
      toast('已应用绑定模板，记得保存生效', 'ok');
      return;
    }

    const editUp = target.closest<HTMLElement>('[data-edit-up]');
    if (editUp && editUp.dataset.editUp) {
      openUpstreamDrawer(editUp.dataset.editUp);
      return;
    }

    const delUp = target.closest<HTMLElement>('[data-del-up]');
    if (delUp && delUp.dataset.delUp) {
      const p = delUp.dataset.delUp;
      openConfirm({
        title: '删除渠道保护规则',
        message: '确认删除「' + p + '」专属规则？删除后该渠道回退至全局默认上游策略。',
        okText: '删除',
        danger: true,
        onConfirm: () => {
          if (!store.currentConfig) return;
          delete store.currentConfig.upstream_rules[p];
          setDirty(true);
          renderUpstreams();
          renderDashboard();
          toast('已删除渠道规则', 'ok');
        },
      });
      return;
    }

    const modEdit = target.closest<HTMLElement>('[data-mod-edit]');
    if (modEdit && modEdit.dataset.modEdit) {
      openBehaviorDrawer(modEdit.dataset.modEdit);
      return;
    }

    const preset = target.closest<HTMLElement>('[data-preset]');
    if (preset && preset.dataset.preset) {
      applySimPreset(preset.dataset.preset);
      toast('已填充场景模板', 'ok');
      return;
    }

    const delCC = target.closest<HTMLElement>('[data-del-cc]');
    if (delCC && delCC.dataset.delCc && store.currentConfig) {
      store.currentConfig.custom_clients.splice(parseInt(delCC.dataset.delCc, 10), 1);
      setDirty(true);
      renderAccessPage();
      return;
    }

    const delCF = target.closest<HTMLElement>('[data-del-cf]');
    if (delCF && delCF.dataset.delCf && store.currentConfig) {
      store.currentConfig.custom_conflicts.splice(parseInt(delCF.dataset.delCf, 10), 1);
      setDirty(true);
      renderAccessPage();
    }
  });

  document.addEventListener('change', (e) => {
    const t = e.target as HTMLInputElement | HTMLSelectElement;
    const cfg = store.currentConfig;
    if (!cfg) return;

    if (t instanceof HTMLInputElement) {
      syncChipGroupVisual(t);

      if (t.dataset.gDkClient) {
        const vals = Array.from(document.querySelectorAll<HTMLInputElement>('#gDefaultKeyClients input:checked'))
          .map((el) => el.dataset.gDkClient || '')
          .filter(Boolean);
        cfg.defaults.key_policy.allowed_clients = vals.includes('*') ? [] : vals;
        setDirty(true);
        return;
      }
      if (t.dataset.gUpClient) {
        const vals = Array.from(document.querySelectorAll<HTMLInputElement>('#gDefaultUpClients input:checked'))
          .map((el) => el.dataset.gUpClient || '')
          .filter(Boolean);
        cfg.defaults.upstream_policy.allowed_clients = vals.includes('*') ? [] : vals;
        setDirty(true);
        return;
      }
      if (t.dataset.modToggle) {
        const mod = t.dataset.modToggle as 'concurrency' | 'multi_ip' | 'anti_proxy' | 'anti_distill';
        cfg.behavior_guard[mod].enabled = t.checked;
        setDirty(true);
        renderBehaviorModules();
        return;
      }
    }

    switch (t.id) {
      case 'gDetectionLevel':
        cfg.detection_level = t.value;
        setDirty(true);
        renderKeyBindings();
        renderUpstreams();
        return;
      case 'gDefaultKeyAction':
        cfg.defaults.key_policy.action = t.value;
        setDirty(true);
        return;
      case 'gDefaultUpScope':
        cfg.defaults.upstream_policy.credential_scope = t.value;
        setDirty(true);
        renderDashboard();
        return;
      case 'gDefaultUpAction':
        cfg.defaults.upstream_policy.action = t.value;
        setDirty(true);
        return;
      case 'sysAlertEnabled':
        cfg.alerting.enabled = (t as HTMLInputElement).checked;
        setDirty(true);
        return;
      case 'sysAlertUrl':
        cfg.alerting.webhook_url = t.value.trim();
        setDirty(true);
        return;
      case 'sysAlertMinLevel':
        cfg.alerting.min_level = t.value;
        setDirty(true);
        return;
      case 'sysAlertCooldown':
        cfg.alerting.cooldown_seconds = parseInt(t.value, 10) || 300;
        setDirty(true);
        return;
      case 'sysMaxTracked':
        cfg.behavior_guard.max_tracked_callers = parseInt(t.value, 10) || 5000;
        setDirty(true);
        return;
      case 'sysRejectStatus':
        cfg.reject_status_code = parseInt(t.value, 10) || 403;
        setDirty(true);
        return;
      case 'sysErrorDetail':
        cfg.error_detail_mode = t.value;
        setDirty(true);
        return;
      case 'sysAuditBuffer':
        cfg.audit_buffer_size = parseInt(t.value, 10) || 500;
        setDirty(true);
        return;
      case 'stNodeID':
        cfg.storage.node_id = t.value.trim();
        setDirty(true);
        return;
      case 'stRetentionDays':
        cfg.storage.retention_days = Math.max(0, parseInt(t.value, 10) || 0);
        setDirty(true);
        return;
      case 'stSQLitePath':
        cfg.storage.sqlite_path = t.value.trim();
        setDirty(true);
        return;
      case 'stPgHost':
        cfg.storage.postgres.host = t.value.trim();
        setDirty(true);
        return;
      case 'stPgPort':
        cfg.storage.postgres.port = parseInt(t.value, 10) || 5432;
        setDirty(true);
        return;
      case 'stPgDB':
        cfg.storage.postgres.database = t.value.trim();
        setDirty(true);
        return;
      case 'stPgUser':
        cfg.storage.postgres.user = t.value.trim();
        setDirty(true);
        return;
      case 'stPgPass':
        cfg.storage.postgres.password = t.value;
        setDirty(true);
        return;
      case 'stPgPassEnv':
        cfg.storage.postgres.password_env = t.value.trim();
        setDirty(true);
        return;
      case 'stPgSSLMode':
        cfg.storage.postgres.ssl_mode = t.value;
        setDirty(true);
        return;
      case 'stPgPrefix':
        cfg.storage.postgres.table_prefix = t.value.trim() || 'cg_';
        setDirty(true);
        return;
      case 'stPgSchema':
        cfg.storage.postgres.schema = t.value.trim();
        setDirty(true);
        return;
      case 'stPgSyncSec':
        cfg.storage.sync_interval_seconds = Math.max(1, parseInt(t.value, 10) || 3);
        setDirty(true);
        return;
      case 'stPgParams':
        cfg.storage.postgres.params = t.value.trim();
        setDirty(true);
        return;
      case 'stPgDSN':
        cfg.storage.postgres.dsn = t.value.trim();
        setDirty(true);
        return;
      case 'stMyHost':
        cfg.storage.mysql.host = t.value.trim();
        setDirty(true);
        return;
      case 'stMyPort':
        cfg.storage.mysql.port = parseInt(t.value, 10) || 3306;
        setDirty(true);
        return;
      case 'stMyDB':
        cfg.storage.mysql.database = t.value.trim();
        setDirty(true);
        return;
      case 'stMyUser':
        cfg.storage.mysql.user = t.value.trim();
        setDirty(true);
        return;
      case 'stMyPass':
        cfg.storage.mysql.password = t.value;
        setDirty(true);
        return;
      case 'stMyPassEnv':
        cfg.storage.mysql.password_env = t.value.trim();
        setDirty(true);
        return;
      case 'stMyPrefix':
        cfg.storage.mysql.table_prefix = t.value.trim() || 'cg_';
        setDirty(true);
        return;
      case 'stMySyncSec':
        cfg.storage.sync_interval_seconds = Math.max(1, parseInt(t.value, 10) || 3);
        setDirty(true);
        return;
      case 'stMyParams':
        cfg.storage.mysql.params = t.value.trim();
        setDirty(true);
        return;
      case 'stMyDSN':
        cfg.storage.mysql.dsn = t.value.trim();
        setDirty(true);
        return;
    }
  });
}

async function attemptLogin(key: string): Promise<void> {
  const trimmed = (key || '').trim();
  if (!trimmed) {
    $el('authErr').textContent = '请输入管理密钥';
    $el('authErr').classList.remove('hidden');
    return;
  }
  setMgmtKey(trimmed, false);
  $button('loginBtn').disabled = true;
  $el('authErr').classList.add('hidden');
  try {
    await loadAll(false);
    setMgmtKey(trimmed, true);
    $el('authGate').classList.add('hidden');
    $el('app').classList.remove('hidden');
    applySimPreset('spoofed_claude');
    switchPage('dashboard');
  } catch (err) {
    clearMgmtKey();
    $el('authErr').textContent = '认证失败：' + (err instanceof Error ? err.message : String(err));
    $el('authErr').classList.remove('hidden');
  } finally {
    $button('loginBtn').disabled = false;
  }
}

function bootstrap(): void {
  mountPages();
  initDrawerBindings();
  initModalBindings();
  registerRenderHooks({
    renderAll,
    renderRiskTable,
    renderDashboardRiskPreview,
    renderLogs,
    renderUpstreamIncidents,
    switchPage,
  });
  bindShellControls();
  bindDelegatedEvents();

  $button('loginBtn').onclick = () => {
    void attemptLogin($input('mgmtKeyInput').value);
  };
  $input('mgmtKeyInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') void attemptLogin($input('mgmtKeyInput').value);
  });

  const existing = getMgmtKey();
  if (existing) void attemptLogin(existing);
}

bootstrap();
