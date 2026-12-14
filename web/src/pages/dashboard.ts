import { store } from '../store/state';
import { $el, esc } from '../utils/dom';
import { RISK_LEVEL_LABELS, SCOPE_LABELS, actionBadgeClass, fmtClient, fmtTime } from '../utils/format';

export function dashboardTemplate(): string {
  return `
<section id="page-dashboard" class="page">
  <div id="dashScopeBar" class="toolbar hidden" style="justify-content:space-between; margin-bottom:14px;">
    <div class="seg-bar" id="dashScopeSeg">
      <button type="button" class="seg-btn active" data-dscope="cluster" id="dashScopeClusterBtn">全集群汇总</button>
      <button type="button" class="seg-btn" data-dscope="node" id="dashScopeNodeBtn">当前节点</button>
    </div>
    <div class="toolbar">
      <span id="dashPoisonPill" class="badge b-muted" style="cursor:pointer;" data-jump="upstreams">上游投毒/异常 0</span>
      <span id="dashPolicyRevPill" class="badge b-primary hidden" style="cursor:pointer;" data-jump="storage">集群策略 v0</span>
    </div>
  </div>

  <div class="grid-4">
    <div class="kpi-card" data-jump="logs">
      <div class="kpi-label"><span>请求总数</span><span class="badge b-muted">放行 <b id="kpiAllow" class="num">0</b></span></div>
      <div id="kpiTotal" class="kpi-val">0</div>
      <div class="kpi-sub">在途并发 <b id="kpiInFlight" class="num">0</b> · 已追踪 <b id="kpiTracked" class="num">0</b> 人</div>
    </div>
    <div class="kpi-card" data-jump="logs" data-filter-action="reject">
      <div class="kpi-label"><span>拦截阻断</span><span class="badge b-danger">403</span></div>
      <div id="kpiReject" class="kpi-val" style="color:var(--danger);">0</div>
      <div class="kpi-sub">仅观察记录 <b id="kpiAudit" class="num">0</b> · 切备用 <b id="kpiFallback" class="num">0</b></div>
    </div>
    <div class="kpi-card" data-jump="logs" data-filter-action="rate_limit">
      <div class="kpi-label"><span>并发限流</span><span class="badge b-warn">429</span></div>
      <div id="kpiRateLimit" class="kpi-val" style="color:var(--warn);">0</div>
      <div class="kpi-sub">风险封禁拦截 <b id="kpiRiskBlock" class="num">0</b></div>
    </div>
    <div class="kpi-card" data-jump="risk" data-filter-level="banned">
      <div class="kpi-label"><span>封禁用户</span><span class="badge b-danger">高危</span></div>
      <div id="kpiBanned" class="kpi-val" style="color:var(--danger);">0</div>
      <div class="kpi-sub">当前高危用户 <b id="kpiHighRisk" class="num">0</b> 人</div>
    </div>
  </div>

  <div class="grid-2">
    <div class="card">
      <div class="card-head">
        <h2 class="card-title">客户端来源分布</h2>
        <span class="faint" style="font-size:12px;">实时统计</span>
      </div>
      <div class="card-body">
        <div id="dashClientDist" class="bar-list"></div>
      </div>
    </div>
    <div class="card">
      <div class="card-head">
        <h2 class="card-title">上游凭证池</h2>
        <button type="button" class="btn btn-ghost btn-sm" data-jump="upstreams">管理保护 →</button>
      </div>
      <div class="card-body flush">
        <div class="table-wrap">
          <table>
            <thead><tr><th>渠道</th><th>OAuth</th><th>API Key</th><th>保护范围</th></tr></thead>
            <tbody id="dashCredBody"></tbody>
          </table>
        </div>
      </div>
    </div>
  </div>

  <div id="dashClusterCard" class="card hidden">
    <div class="card-head">
      <h2 class="card-title">集群节点明细</h2>
      <button type="button" class="btn btn-ghost btn-sm" data-jump="storage">集群与同步 →</button>
    </div>
    <div class="card-body flush">
      <div class="table-wrap">
        <table>
          <thead><tr><th>节点标识</th><th>请求总数</th><th>放行</th><th>拦截 (403)</th><th>限流 (429)</th><th>最近上报</th></tr></thead>
          <tbody id="dashClusterBody"></tbody>
        </table>
      </div>
    </div>
  </div>

  <div class="card">
    <div class="card-head">
      <h2 class="card-title">近期风险用户</h2>
      <button type="button" class="btn btn-ghost btn-sm" data-jump="risk">查看全部 →</button>
    </div>
    <div class="card-body flush">
      <div class="table-wrap">
        <table>
          <thead><tr><th>调用方</th><th>客户端 / IP</th><th>并发 / 频率</th><th>风险评分</th><th>状态</th><th style="text-align:right;">操作</th></tr></thead>
          <tbody id="dashRiskBody"></tbody>
        </table>
      </div>
    </div>
  </div>
</section>`;
}

export function renderDashboard(): void {
  const cfg = store.currentConfig;
  if (!cfg) return;
  const st = store.currentStatus || {};
  const cluster = st.cluster || null;
  const hasCluster = !!(cluster && Array.isArray(cluster.nodes) && cluster.nodes.length > 0);
  const useCluster = hasCluster && store.dashScope === 'cluster';

  $el('dashScopeBar').classList.remove('hidden');
  $el('dashScopeSeg').classList.toggle('hidden', !hasCluster);
  if (hasCluster && cluster && cluster.nodes) {
    $el('dashScopeClusterBtn').textContent = '全集群汇总 (' + (cluster.total_nodes || cluster.nodes.length) + ' 节点)';
    $el('dashScopeNodeBtn').textContent = '当前节点 (' + ((st.storage && st.storage.node_id) || 'local') + ')';
    document.querySelectorAll<HTMLButtonElement>('#dashScopeSeg .seg-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.dscope === (useCluster ? 'cluster' : 'node'));
    });
  }

  const poisonCnt = st.upstream_poisons || 0;
  const upErrCnt = st.upstream_errors || 0;
  const pp = $el('dashPoisonPill');
  pp.className = 'badge ' + (poisonCnt > 0 ? 'b-danger' : upErrCnt > 0 ? 'b-warn' : 'b-muted');
  pp.textContent = poisonCnt > 0 ? '上游投毒/吊销 ' + poisonCnt + ' · 异常 ' + upErrCnt : '上游异常 ' + upErrCnt;

  const rev = (st.storage && st.storage.policy_revision) || 0;
  const rp = $el('dashPolicyRevPill');
  rp.classList.toggle('hidden', rev <= 0);
  if (rev > 0) rp.textContent = '集群策略 v' + rev;

  const c = (useCluster && cluster ? cluster.counters : st.counters) || {};
  $el('kpiTotal').textContent = String(c.total || 0);
  $el('kpiAllow').textContent = String(c.allowed || 0);
  $el('kpiInFlight').textContent = String(st.in_flight_calls || 0);
  $el('kpiTracked').textContent = String(st.tracked_callers || 0);
  $el('kpiReject').textContent = String(c.rejected || 0);
  $el('kpiAudit').textContent = String(c.audited || 0);
  $el('kpiFallback').textContent = String(c.fallback || 0);
  $el('kpiRateLimit').textContent = String(c.rate_limited || 0);
  $el('kpiRiskBlock').textContent = String(c.risk_blocked || 0);
  $el('kpiBanned').textContent = String(st.banned_callers || 0);
  $el('kpiHighRisk').textContent = String(st.high_risk_callers || 0);

  $el('dashClusterCard').classList.toggle('hidden', !useCluster);
  if (useCluster && cluster && cluster.nodes) {
    $el('dashClusterBody').innerHTML = cluster.nodes
      .map((n) => {
        const nc = n.counters || {};
        return (
          '<tr>' +
          '<td class="mono" style="font-weight:700;">' +
          esc(n.node_id) +
          (n.is_self ? ' <span class="badge b-primary">本节点</span>' : '') +
          '</td>' +
          '<td class="num"><b>' +
          (nc.total || 0) +
          '</b></td>' +
          '<td class="num">' +
          (nc.allowed || 0) +
          '</td>' +
          '<td class="num" style="color:' +
          ((nc.rejected || 0) > 0 ? 'var(--danger)' : 'inherit') +
          ';">' +
          (nc.rejected || 0) +
          '</td>' +
          '<td class="num" style="color:' +
          ((nc.rate_limited || 0) > 0 ? 'var(--warn)' : 'inherit') +
          ';">' +
          (nc.rate_limited || 0) +
          '</td>' +
          '<td class="faint">' +
          esc(fmtTime(n.updated_at)) +
          '</td>' +
          '</tr>'
        );
      })
      .join('');
  }

  const byClient = (useCluster && cluster ? cluster.by_client : st.by_client) || {};
  const entries = Object.entries(byClient).sort((a, b) => b[1] - a[1]);
  const sum = entries.reduce((a, b) => a + b[1], 0) || 1;
  const max = entries.length ? Math.max(...entries.map((e) => e[1]), 1) : 1;
  $el('dashClientDist').innerHTML = !entries.length
    ? '<div class="empty">暂无请求数据</div>'
    : entries
        .map(([name, cnt]) => {
          const pct = Math.round((cnt / sum) * 100);
          return (
            '<div class="bar-row">' +
            '<div class="bar-name">' +
            esc(fmtClient(name)) +
            '</div>' +
            '<div class="bar-track"><div class="bar-fill" style="width:' +
            Math.round((cnt / max) * 100) +
            '%"></div></div>' +
            '<div class="bar-val">' +
            cnt +
            ' (' +
            pct +
            '%)</div>' +
            '</div>'
          );
        })
        .join('');

  const providers = Object.keys(store.credSummary).sort();
  $el('dashCredBody').innerHTML = !providers.length
    ? '<tr><td colspan="4" class="empty">暂无上游凭证</td></tr>'
    : providers
        .map((p) => {
          const s = store.credSummary[p];
          const rule = cfg.upstream_rules[p];
          const scope = rule ? rule.credential_scope : cfg.defaults.upstream_policy.credential_scope;
          const scopeTag = rule
            ? '<span class="mini-tag t-override">' + esc(SCOPE_LABELS[scope] || scope) + '</span>'
            : '<span class="mini-tag">' + esc(SCOPE_LABELS[scope] || scope) + ' · 默认</span>';
          return (
            '<tr>' +
            '<td class="mono" style="font-weight:700;">' +
            esc(p) +
            '</td>' +
            '<td class="num"><span class="badge b-info">' +
            (s.oauth || 0) +
            '</span></td>' +
            '<td class="num"><span class="badge b-muted">' +
            (s.api_key || 0) +
            '</span></td>' +
            '<td>' +
            scopeTag +
            '</td>' +
            '</tr>'
          );
        })
        .join('');

  renderDashboardRiskPreview();
}

export function renderDashboardRiskPreview(): void {
  const top = store.lastRiskCallers.slice(0, 5);
  $el('dashRiskBody').innerHTML = !top.length
    ? '<tr><td colspan="6" class="empty">当前无活跃风险用户</td></tr>'
    : top
        .map((r) => {
          const lvl = r.banned ? 'banned' : r.risk_level || 'normal';
          return (
            '<tr class="clickable" data-open-caller="' +
            esc(r.caller_id) +
            '">' +
            '<td><strong class="mono">' +
            esc(r.caller_display || r.caller_id) +
            '</strong>' +
            (r.key_label ? '<div class="faint" style="font-size:11px;">' + esc(r.key_label) + '</div>' : '') +
            '</td>' +
            '<td><span>' +
            esc(fmtClient(r.last_client_type)) +
            '</span><div class="mono faint" style="font-size:11px;">' +
            esc(r.last_ip || '-') +
            '</div></td>' +
            '<td class="mono num">' +
            (r.in_flight || 0) +
            ' 并发 · ' +
            (r.rpm || 0) +
            '/分</td>' +
            '<td><div class="score-inline"><div class="score-bar"><div class="score-fill sf-' +
            esc(r.risk_level || 'normal') +
            '" style="width:' +
            Math.min(100, r.risk_score || 0) +
            '%"></div></div><b class="num">' +
            (r.risk_score || 0) +
            '</b></div></td>' +
            '<td><span class="badge ' +
            actionBadgeClass(lvl) +
            '">' +
            esc(RISK_LEVEL_LABELS[lvl] || lvl) +
            '</span></td>' +
            '<td style="text-align:right;"><button type="button" class="btn btn-sm" data-open-caller="' +
            esc(r.caller_id) +
            '">查看</button></td>' +
            '</tr>'
          );
        })
        .join('');
}

export function bindDashboard(): void {
  $el('dashScopeSeg').addEventListener('click', (e) => {
    const btn = (e.target as HTMLElement).closest<HTMLButtonElement>('.seg-btn');
    if (!btn) return;
    store.dashScope = btn.dataset.dscope === 'node' ? 'node' : 'cluster';
    renderDashboard();
  });
}
