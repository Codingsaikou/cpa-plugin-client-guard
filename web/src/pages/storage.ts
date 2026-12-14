import { apiFetch, mgmtBase } from '../api/client';
import { openConfirm } from '../components/modal';
import { toast } from '../components/toast';
import { extractSharedPolicyClient, loadAll, setDirty, store } from '../store/state';
import { $button, $el, $input, $select, esc } from '../utils/dom';
import { DRIVER_LABELS, fmtTime } from '../utils/format';

export function storageTemplate(): string {
  return `
<section id="page-storage" class="page hidden">
  <div id="stErrorBanner" class="global-banner banner-bypass hidden">
    <div class="global-banner-left"><span id="stErrorText"></span></div>
  </div>

  <div class="grid-4">
    <div class="kpi-card" style="cursor:default;">
      <div class="kpi-label"><span>当前生效引擎</span><span id="stConnBadge" class="badge b-ok">正常</span></div>
      <div id="stActiveDriver" class="kpi-val" style="font-size:22px;">SQLite</div>
      <div id="stTargetSub" class="kpi-sub mono">-</div>
    </div>
    <div class="kpi-card" style="cursor:default;">
      <div class="kpi-label"><span>当前节点标识</span><span class="badge b-muted">Node</span></div>
      <div id="stNodeVal" class="kpi-val mono" style="font-size:20px;">-</div>
      <div id="stClusterNodes" class="kpi-sub">单节点</div>
    </div>
    <div class="kpi-card" data-jump="logs">
      <div class="kpi-label"><span>已持久化日志</span><span class="badge b-primary">可导出</span></div>
      <div id="stEventsCount" class="kpi-val">0</div>
      <div id="stRetentionSub" class="kpi-sub">自动保留 30 天</div>
    </div>
    <div class="kpi-card" data-jump="risk" data-filter-level="banned">
      <div class="kpi-label"><span>共享生效封禁</span><span class="badge b-danger">同步</span></div>
      <div id="stBansCount" class="kpi-val">0</div>
      <div id="stSyncSub" class="kpi-sub">最近同步：-</div>
    </div>
  </div>

  <div class="card">
    <div class="card-head">
      <h2 class="card-title">存储引擎与连接配置</h2>
      <div class="toolbar">
        <button id="stSyncBansBtn" type="button" class="btn btn-sm">同步当前封禁到库</button>
        <button id="stTestBtn" type="button" class="btn btn-primary btn-sm">测试连接</button>
      </div>
    </div>
    <div class="card-body">
      <div class="mode-grid" id="stDriverGrid" style="margin-bottom:18px;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));">
        <button type="button" class="mode-opt" data-sdriver="sqlite">
          <div class="mode-opt-head"><span class="mode-opt-title">本地 SQLite</span><span class="badge b-ok">单机默认</span></div>
          <p class="mode-opt-desc">零配置单文件落盘，重启保留全部日志、计数与封禁名单</p>
        </button>
        <button type="button" class="mode-opt" data-sdriver="postgres">
          <div class="mode-opt-head"><span class="mode-opt-title">PostgreSQL</span><span class="badge b-primary">推荐集群</span></div>
          <p class="mode-opt-desc">多台 CPA 共享 PostgreSQL 审计日志、按节点筛选与 3 秒封禁同步</p>
        </button>
        <button type="button" class="mode-opt" data-sdriver="mysql">
          <div class="mode-opt-head"><span class="mode-opt-title">MySQL 数据库</span><span class="badge b-primary">多台 CPA 集群</span></div>
          <p class="mode-opt-desc">多台 CPA 共享 MySQL 审计日志、按节点筛选与 3 秒封禁同步</p>
        </button>
        <button type="button" class="mode-opt" data-sdriver="memory">
          <div class="mode-opt-head"><span class="mode-opt-title">纯内存</span><span class="badge b-muted">不落盘</span></div>
          <p class="mode-opt-desc">仅内存保存最近日志，重启后清空（极简无磁盘环境使用）</p>
        </button>
      </div>

      <div class="form-grid" style="margin-bottom:14px;">
        <div class="field">
          <label>节点标识 (Node ID) <span class="tip" data-tip="多台 CPA 接入同一 PostgreSQL / MySQL 时用于区分来源，例如 cpa-a / cpa-b；留空默认取主机名">?</span></label>
          <input id="stNodeID" type="text" class="mono" placeholder="留空自动使用服务器主机名" />
        </div>
        <div class="field">
          <label>日志保留天数 <span class="tip" data-tip="超期日志后台自动清理，填 0 表示永久保留">?</span></label>
          <input id="stRetentionDays" type="number" min="0" max="3650" />
        </div>
      </div>

      <div id="stSQLitePanel" class="form-grid">
        <div class="field full">
          <label>SQLite 文件路径</label>
          <input id="stSQLitePath" type="text" class="mono" placeholder="./logs/client-guard.db" />
        </div>
      </div>

      <div id="stPgPanel" class="form-stack hidden">
        <div class="form-grid">
          <div class="field"><label>PostgreSQL 主机地址</label><input id="stPgHost" type="text" class="mono" placeholder="如 127.0.0.1 或 100.111.106.46" /></div>
          <div class="field"><label>端口</label><input id="stPgPort" type="number" min="1" max="65535" placeholder="5432" /></div>
          <div class="field"><label>数据库名</label><input id="stPgDB" type="text" class="mono" placeholder="如 client_guard（请先建好空库）" /></div>
          <div class="field"><label>用户名</label><input id="stPgUser" type="text" class="mono" placeholder="client_guard" /></div>
          <div class="field"><label>密码</label><input id="stPgPass" type="password" placeholder="直接填写或留空改用环境变量" /></div>
          <div class="field"><label>密码环境变量名（可选） <span class="tip" data-tip="填环境变量名如 CG_PG_PASSWORD，可避免密码明文写入 config.yaml">?</span></label><input id="stPgPassEnv" type="text" class="mono" placeholder="如 CG_PG_PASSWORD" /></div>
          <div class="field">
            <label>SSL 模式</label>
            <select id="stPgSSLMode">
              <option value="disable">disable（本机 / Tailscale 内网推荐）</option>
              <option value="prefer">prefer（优先 TLS）</option>
              <option value="require">require（强制 TLS）</option>
              <option value="verify-ca">verify-ca</option>
              <option value="verify-full">verify-full</option>
            </select>
          </div>
          <div class="field"><label>表前缀</label><input id="stPgPrefix" type="text" class="mono" placeholder="cg_" /></div>
          <div class="field"><label>Schema（可选，留空默认 public）</label><input id="stPgSchema" type="text" class="mono" placeholder="如 public 或 client_guard" /></div>
          <div class="field"><label>多节点封禁同步间隔（秒）</label><input id="stPgSyncSec" type="number" min="1" max="300" /></div>
        </div>
        <details class="adv-details">
          <summary>高级连接选项（可选参数 / 自定义 DSN）</summary>
          <div class="form-grid">
            <div class="field"><label>附加连接参数</label><input id="stPgParams" type="text" class="mono" placeholder="如 connect_timeout=5" /></div>
            <div class="field"><label>自定义完整 DSN（留空按上方字段拼装）</label><input id="stPgDSN" type="password" class="mono" placeholder="postgres://user:pass@host:5432/db?sslmode=disable" /></div>
          </div>
        </details>
      </div>

      <div id="stMySQLPanel" class="form-stack hidden">
        <div class="form-grid">
          <div class="field"><label>MySQL 主机地址</label><input id="stMyHost" type="text" class="mono" placeholder="如 100.64.0.10 或 127.0.0.1" /></div>
          <div class="field"><label>端口</label><input id="stMyPort" type="number" min="1" max="65535" placeholder="3306" /></div>
          <div class="field"><label>数据库名</label><input id="stMyDB" type="text" class="mono" placeholder="如 client_guard（请先建好空库）" /></div>
          <div class="field"><label>用户名</label><input id="stMyUser" type="text" class="mono" placeholder="root" /></div>
          <div class="field"><label>密码</label><input id="stMyPass" type="password" placeholder="直接填写或留空改用环境变量" /></div>
          <div class="field"><label>密码环境变量名（可选） <span class="tip" data-tip="填环境变量名如 CG_MYSQL_PASSWORD，可避免密码明文写入 config.yaml">?</span></label><input id="stMyPassEnv" type="text" class="mono" placeholder="如 CG_MYSQL_PASSWORD" /></div>
          <div class="field"><label>表前缀</label><input id="stMyPrefix" type="text" class="mono" placeholder="cg_" /></div>
          <div class="field"><label>多节点封禁同步间隔（秒）</label><input id="stMySyncSec" type="number" min="1" max="300" /></div>
        </div>
        <details class="adv-details">
          <summary>高级连接选项（可选参数 / 自定义 DSN）</summary>
          <div class="form-grid">
            <div class="field"><label>附加连接参数</label><input id="stMyParams" type="text" class="mono" placeholder="如 tls=skip-verify" /></div>
            <div class="field"><label>自定义完整 DSN（留空按上方字段拼装）</label><input id="stMyDSN" type="password" class="mono" placeholder="user:pass@tcp(host:3306)/db?charset=utf8mb4" /></div>
          </div>
        </details>
      </div>

      <div class="drawer-intro" style="margin:16px 0 0;">
        配置保存在 CPA 的 <code>config.yaml</code> 中永久生效，支持在 SQLite / PostgreSQL / MySQL 之间免重启热切换（旧数据安全保留在原库，不会覆盖；外部数据库临时中断时自动降级内存运行，绝不阻塞代理转发）。
      </div>
    </div>
  </div>

  <div id="stPolicySyncCard" class="card">
    <div class="card-head">
      <div class="toolbar">
        <h2 class="card-title">多节点策略统一同步</h2>
        <span id="stPolicyRevBadge" class="badge b-muted">未推送</span>
      </div>
      <div class="toolbar">
        <label class="switch"><input id="stSyncPolicyToggle" type="checkbox" /><span class="switch-track"></span><span>开启全集群策略同步</span></label>
        <button id="stPullPolicyBtn" type="button" class="btn btn-sm">从集群拉取</button>
        <button id="stPushPolicyBtn" type="button" class="btn btn-primary btn-sm">立即推送到全集群</button>
      </div>
    </div>
    <div class="card-body">
      <div id="stPolicyMeta" class="muted" style="font-size:13px; line-height:1.6;">
        开启后，在本控制台点击「保存生效」会自动把风控策略写入共享数据库（<code>cg_shared_policy</code>），集群内所有 CPA 节点在 3 秒内自动热生效，无需逐台修改（各节点的 <code>node_id</code> 与数据库连接保持各自独立）。
      </div>
    </div>
  </div>
</section>`;
}

export function renderStoragePage(): void {
  const cfg = store.currentConfig;
  if (!cfg) return;
  const st = (store.currentStatus && store.currentStatus.storage) || {};
  const sc = cfg.storage;
  const p = sc.postgres;
  const m = sc.mysql;

  const activeDrv = st.active_driver || 'memory';
  $el('stActiveDriver').textContent = DRIVER_LABELS[activeDrv] || activeDrv;
  $el('stTargetSub').textContent = st.target || (activeDrv === 'memory' ? '进程内存（重启清空）' : '-');
  const cb = $el('stConnBadge');
  if (st.degraded) {
    cb.className = 'badge b-danger';
    cb.textContent = '已降级内存';
  } else if (st.connected) {
    cb.className = 'badge b-ok';
    cb.textContent = '已连接';
  } else {
    cb.className = 'badge b-muted';
    cb.textContent = '纯内存';
  }
  $el('stErrorBanner').classList.toggle('hidden', !st.last_error);
  $el('stErrorText').textContent = st.last_error ? '存储连接异常（已自动降级内存保转发）：' + st.last_error : '';

  $el('stNodeVal').textContent = st.node_id || sc.node_id || '-';
  const nodes = st.cluster_nodes || [];
  $el('stClusterNodes').textContent = nodes.length > 1 ? '集群 ' + nodes.length + ' 节点：' + nodes.join(', ') : '单节点运行';
  $el('stEventsCount').textContent = String(st.persisted_events || 0);
  $el('stRetentionSub').textContent = sc.retention_days > 0 ? '自动保留 ' + sc.retention_days + ' 天' : '永久保留';
  $el('stBansCount').textContent = String(st.active_bans || 0);
  $el('stSyncSub').textContent = '最近同步：' + (st.last_sync_at ? fmtTime(st.last_sync_at) : '-');
  $el('stSyncBansBtn').classList.toggle('hidden', activeDrv === 'memory');

  const drv = sc.driver || 'sqlite';
  document.querySelectorAll<HTMLButtonElement>('#stDriverGrid .mode-opt').forEach((btn) => {
    const d = btn.dataset.sdriver;
    btn.className =
      'mode-opt' +
      (d === drv
        ? d === 'sqlite'
          ? ' selected-enforce'
          : d === 'postgres' || d === 'mysql'
            ? ' selected-audit'
            : ' selected-bypass'
        : '');
  });
  $el('stSQLitePanel').classList.toggle('hidden', drv !== 'sqlite');
  $el('stPgPanel').classList.toggle('hidden', drv !== 'postgres');
  $el('stMySQLPanel').classList.toggle('hidden', drv !== 'mysql');

  $input('stNodeID').value = sc.node_id || '';
  $input('stRetentionDays').value = String(sc.retention_days != null ? sc.retention_days : 30);
  $input('stSQLitePath').value = sc.sqlite_path || './logs/client-guard.db';
  $input('stPgHost').value = p.host || '';
  $input('stPgPort').value = String(p.port || 5432);
  $input('stPgDB').value = p.database || '';
  $input('stPgUser').value = p.user || '';
  $input('stPgPass').value = p.password || '';
  $input('stPgPassEnv').value = p.password_env || '';
  $select('stPgSSLMode').value = p.ssl_mode || 'disable';
  $input('stPgPrefix').value = p.table_prefix || 'cg_';
  $input('stPgSchema').value = p.schema || '';
  $input('stPgSyncSec').value = String(sc.sync_interval_seconds || 3);
  $input('stPgParams').value = p.params || '';
  $input('stPgDSN').value = p.dsn || '';
  $input('stMyHost').value = m.host || '';
  $input('stMyPort').value = String(m.port || 3306);
  $input('stMyDB').value = m.database || '';
  $input('stMyUser').value = m.user || '';
  $input('stMyPass').value = m.password || '';
  $input('stMyPassEnv').value = m.password_env || '';
  $input('stMyPrefix').value = m.table_prefix || 'cg_';
  $input('stMySyncSec').value = String(sc.sync_interval_seconds || 3);
  $input('stMyParams').value = m.params || '';
  $input('stMyDSN').value = m.dsn || '';

  const canSync = activeDrv !== 'memory';
  $el('stPolicySyncCard').classList.toggle('hidden', drv === 'memory' && !canSync);
  $input('stSyncPolicyToggle').checked = !!sc.sync_policy;
  $button('stPushPolicyBtn').disabled = !canSync;
  $button('stPullPolicyBtn').disabled = !canSync;
  const pBadge = $el('stPolicyRevBadge');
  if ((st.policy_revision || 0) > 0) {
    pBadge.className = 'badge b-ok';
    pBadge.textContent = '集群版本 v' + st.policy_revision;
    $el('stPolicyMeta').innerHTML =
      '当前集群共享策略版本 <strong>v' +
      st.policy_revision +
      '</strong>（由节点 <code>' +
      esc(st.policy_updated_by || '-') +
      '</code> 于 ' +
      esc(fmtTime(st.policy_updated_at)) +
      ' 发布）。开启自动同步后，保存策略会自动广播至所有连接同一数据库的 CPA 节点，3 秒内热生效。';
  } else {
    pBadge.className = 'badge b-muted';
    pBadge.textContent = '尚未推送';
    $el('stPolicyMeta').innerHTML =
      '开启后，在本控制台点击「保存生效」会自动把风控策略写入共享数据库（<code>cg_shared_policy</code>），集群内所有 CPA 节点在 3 秒内自动热生效，无需逐台修改（各节点的 <code>node_id</code> 与数据库连接保持各自独立）。';
  }
}

export function bindStorage(): void {
  $el('stDriverGrid').addEventListener('click', (e) => {
    const btn = (e.target as HTMLElement).closest<HTMLButtonElement>('.mode-opt');
    if (!btn || !store.currentConfig || !btn.dataset.sdriver) return;
    store.currentConfig.storage.driver = btn.dataset.sdriver;
    setDirty(true);
    renderStoragePage();
  });

  $button('stTestBtn').onclick = async () => {
    if (!store.currentConfig) return;
    const btn = $button('stTestBtn');
    btn.disabled = true;
    btn.textContent = '测试中...';
    try {
      const res = await apiFetch<{ driver: string; latency_ms: number; existing_events?: number }>(mgmtBase + '/storage/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(store.currentConfig.storage),
      });
      toast(
        '连接成功（' +
          (DRIVER_LABELS[res.driver] || res.driver) +
          ' · ' +
          res.latency_ms +
          'ms · 已有 ' +
          (res.existing_events || 0) +
          ' 条日志）',
        'ok',
      );
    } catch (err) {
      toast('连接失败：' + (err instanceof Error ? err.message : String(err)), 'err');
    } finally {
      btn.disabled = false;
      btn.textContent = '测试连接';
    }
  };

  $button('stSyncBansBtn').onclick = async () => {
    const btn = $button('stSyncBansBtn');
    btn.disabled = true;
    btn.textContent = '同步中...';
    try {
      const res = await apiFetch<{ pushed?: number; pulled?: number }>(mgmtBase + '/storage/sync-bans', { method: 'POST' });
      toast('封禁同步完成：上传 ' + (res.pushed || 0) + ' 条，拉取 ' + (res.pulled || 0) + ' 条', 'ok');
      await loadAll(store.dirty);
    } catch (err) {
      toast('同步失败：' + (err instanceof Error ? err.message : String(err)), 'err');
    } finally {
      btn.disabled = false;
      btn.textContent = '同步当前封禁到库';
    }
  };

  $input('stSyncPolicyToggle').onchange = (e) => {
    if (!store.currentConfig) return;
    store.currentConfig.storage.sync_policy = (e.target as HTMLInputElement).checked;
    setDirty(true);
  };

  $button('stPushPolicyBtn').onclick = () => {
    openConfirm({
      title: '推送当前策略到全集群',
      message: '将把当前所有风控规则与阈值写入共享数据库，所有开启同步的 CPA 节点将在 3 秒内热更新生效。',
      okText: '立即推送',
      onConfirm: async () => {
        if (!store.currentConfig) return;
        const res = await apiFetch<{ revision?: number }>(mgmtBase + '/storage/push-policy', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(extractSharedPolicyClient(store.currentConfig)),
        });
        toast('已推送集群策略版本 v' + (res.revision || 1), 'ok');
        await loadAll(store.dirty);
      },
    });
  };

  $button('stPullPolicyBtn').onclick = async () => {
    const btn = $button('stPullPolicyBtn');
    btn.disabled = true;
    btn.textContent = '拉取中...';
    try {
      const res = await apiFetch<{ found?: boolean; revision?: number }>(mgmtBase + '/storage/pull-policy', { method: 'POST' });
      if (!res.found) {
        toast('共享数据库中暂无已发布的集群策略', 'warn');
      } else {
        toast('已拉取并应用集群策略版本 v' + res.revision, 'ok');
        await loadAll(false);
      }
    } catch (err) {
      toast('拉取失败：' + (err instanceof Error ? err.message : String(err)), 'err');
    } finally {
      btn.disabled = false;
      btn.textContent = '从集群拉取';
    }
  };
}
