import { openDrawer } from '../components/drawer';
import { toast } from '../components/toast';
import { confirmRiskAction, loadRiskCallers, store } from '../store/state';
import { $, $button, $el, $input, esc } from '../utils/dom';
import { RISK_LEVEL_LABELS, actionBadgeClass, fmtClient, fmtTag, fmtTime } from '../utils/format';

export function riskTemplate(): string {
  return `
<section id="page-risk" class="page hidden">
  <div class="card">
    <div class="filter-bar">
      <div class="seg-bar" id="riskLevelSeg">
        <button type="button" class="seg-btn active" data-rlevel="">全部</button>
        <button type="button" class="seg-btn" data-rlevel="banned">已封禁</button>
        <button type="button" class="seg-btn" data-rlevel="block">阻断级</button>
        <button type="button" class="seg-btn" data-rlevel="degrade">降级</button>
        <button type="button" class="seg-btn" data-rlevel="warn">关注</button>
        <button type="button" class="seg-btn" data-rlevel="normal">正常</button>
      </div>
      <input id="riskSearchInput" type="text" placeholder="搜索用户 / IP / 标签" style="min-width:200px;" />
      <button id="riskReloadBtn" type="button" class="btn btn-sm">查询</button>
    </div>
    <div class="card-body flush">
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>调用方</th>
              <th>并发 / 频率</th>
              <th>IP 网段</th>
              <th>设备 / UA</th>
              <th>缓存 / 单轮</th>
              <th>风险评分</th>
              <th style="text-align:right;">操作</th>
            </tr>
          </thead>
          <tbody id="riskTableBody"></tbody>
        </table>
      </div>
    </div>
  </div>
</section>`;
}

export function renderRiskTable(): void {
  $el('riskTableBody').innerHTML = !store.lastRiskCallers.length
    ? '<tr><td colspan="7" class="empty">暂无匹配用户</td></tr>'
    : store.lastRiskCallers
        .map((r) => {
          const lvl = r.banned ? 'banned' : r.risk_level || 'normal';
          const cacheStr = (r.usage_sample_count || 0) > 0 ? Math.round((r.cache_hit_ratio || 0) * 100) + '%' : '-';
          const singleStr = (r.sample_count || 0) > 0 ? Math.round((r.single_turn_ratio || 0) * 100) + '%' : '-';
          const rTags = r.risk_tags || [];
          const tags = rTags
            .slice(0, 2)
            .map((t) => '<span class="mini-tag t-risk">' + esc(fmtTag(t)) + '</span>')
            .join('');
          const more = rTags.length > 2 ? '<span class="mini-tag">+' + (rTags.length - 2) + '</span>' : '';
          const actBtn = r.banned
            ? '<button type="button" class="btn btn-sm" data-quick-risk="unban" data-cid="' + esc(r.caller_id) + '">解封</button>'
            : '<button type="button" class="btn btn-danger-ghost btn-sm" data-quick-risk="ban" data-cid="' + esc(r.caller_id) + '">封禁</button>';
          return (
            '<tr class="clickable" data-open-caller="' +
            esc(r.caller_id) +
            '">' +
            '<td><strong class="mono">' +
            esc(r.caller_display || r.caller_id) +
            '</strong><div class="faint" style="font-size:11px;">' +
            esc(fmtClient(r.last_client_type)) +
            ' · ' +
            esc(r.last_ip || '-') +
            '</div></td>' +
            '<td class="mono num"><b>' +
            (r.in_flight || 0) +
            '</b> / ' +
            (r.rpm || 0) +
            '分</td>' +
            '<td class="mono num">' +
            (r.active_subnets_10m || 0) +
            ((r.overlap_subnets_10m || 0) >= 2 ? ' <span class="badge b-danger">重叠 ' + r.overlap_subnets_10m + '</span>' : '') +
            '</td>' +
            '<td class="mono num">' +
            (r.device_ids_24h || 0) +
            ' / ' +
            (r.ua_variants_10m || 0) +
            '</td>' +
            '<td class="mono num">' +
            cacheStr +
            ' / ' +
            singleStr +
            '</td>' +
            '<td><div class="score-inline"><div class="score-bar"><div class="score-fill sf-' +
            esc(r.risk_level || 'normal') +
            '" style="width:' +
            Math.min(100, r.risk_score || 0) +
            '%"></div></div><b class="num">' +
            (r.risk_score || 0) +
            '</b><span class="badge ' +
            actionBadgeClass(lvl) +
            '">' +
            esc(RISK_LEVEL_LABELS[lvl] || lvl) +
            '</span></div>' +
            (tags ? '<div class="tag-row" style="margin-top:4px;">' + tags + more + '</div>' : '') +
            '</td>' +
            '<td style="text-align:right; white-space:nowrap;"><div class="toolbar" style="justify-content:flex-end;">' +
            actBtn +
            '<button type="button" class="btn btn-sm" data-open-caller="' +
            esc(r.caller_id) +
            '">详情</button></div></td>' +
            '</tr>'
          );
        })
        .join('');
}

export function openCallerDrawer(callerID: string): void {
  const r = store.lastRiskCallers.find((x) => x.caller_id === callerID);
  if (!r) return;
  const lvl = r.banned ? 'banned' : r.risk_level || 'normal';
  const cacheStr = (r.usage_sample_count || 0) > 0 ? Math.round((r.cache_hit_ratio || 0) * 100) + '%' : '暂无';
  const singleStr = (r.sample_count || 0) > 0 ? Math.round((r.single_turn_ratio || 0) * 100) + '%' : '暂无';
  const toolStr = (r.sample_count || 0) > 0 ? Math.round((r.tool_usage_ratio || 0) * 100) + '%' : '暂无';
  const outIn = (r.usage_sample_count || 0) > 0 ? (r.output_input_ratio || 0).toFixed(2) : '暂无';

  const breakdownHTML =
    r.breakdown && r.breakdown.length
      ? r.breakdown
          .map(
            (b) =>
              '<div class="breakdown-item"><div><strong>' +
              esc(fmtTag(b.tag)) +
              '</strong><div class="muted" style="font-size:11px;">' +
              esc(b.detail) +
              '</div></div><span class="badge b-danger">+' +
              b.points +
              ' 分</span></div>',
          )
          .join('')
      : '<div class="empty" style="padding:18px;">当前无异常风险项</div>';

  const body =
    '<div style="display:flex; align-items:center; justify-content:space-between; margin-bottom:16px;">' +
    '<div><div class="mono" style="font-size:15px; font-weight:700;">' +
    esc(r.caller_display || r.caller_id) +
    '</div><div class="faint" style="font-size:12px;">' +
    esc(r.key_label || r.caller_id) +
    ' · 最近活跃 ' +
    esc(fmtTime(r.last_seen)) +
    '</div></div>' +
    '<span class="badge ' +
    actionBadgeClass(lvl) +
    '" style="font-size:12px; padding:4px 10px;">' +
    esc(RISK_LEVEL_LABELS[lvl] || lvl) +
    ' · ' +
    (r.risk_score || 0) +
    '分</span>' +
    '</div>' +
    (r.banned
      ? '<div class="global-banner banner-bypass" style="margin-bottom:14px;"><span>封禁至 ' +
        esc(fmtTime(r.banned_until)) +
        (r.ban_reason ? ' · ' + esc(r.ban_reason) : '') +
        '</span></div>'
      : '') +
    '<div class="detail-metrics">' +
    '<div class="dm-item"><div class="dm-k">在途并发 / 频率</div><div class="dm-v">' +
    (r.in_flight || 0) +
    ' / ' +
    (r.rpm || 0) +
    '分</div></div>' +
    '<div class="dm-item"><div class="dm-k">网段 / 并发重叠</div><div class="dm-v">' +
    (r.active_subnets_10m || 0) +
    ' / ' +
    (r.overlap_subnets_10m || 0) +
    '</div></div>' +
    '<div class="dm-item"><div class="dm-k">24h 设备 / UA</div><div class="dm-v">' +
    (r.device_ids_24h || 0) +
    ' / ' +
    (r.ua_variants_10m || 0) +
    '</div></div>' +
    '<div class="dm-item"><div class="dm-k">缓存命中率</div><div class="dm-v">' +
    cacheStr +
    '</div></div>' +
    '<div class="dm-item"><div class="dm-k">单轮 / 工具占比</div><div class="dm-v">' +
    singleStr +
    ' / ' +
    toolStr +
    '</div></div>' +
    '<div class="dm-item"><div class="dm-k">输出输入比</div><div class="dm-v">' +
    outIn +
    '</div></div>' +
    '</div>' +
    '<div class="section-label"><span>风险扣分明细</span><span class="faint">累计请求 ' +
    (r.total_requests || 0) +
    ' · 限流 ' +
    (r.rate_limited_count || 0) +
    '</span></div>' +
    breakdownHTML;

  const foot =
    '<button type="button" class="btn" id="drwRiskReset">清零记录</button>' +
    (r.banned
      ? '<button type="button" class="btn btn-primary" id="drwRiskUnban">解除封禁</button>'
      : '<button type="button" class="btn btn-danger" id="drwRiskBan">封禁用户</button>');

  openDrawer('用户风险详情', body, foot);
  $button('drwRiskReset').onclick = () => confirmRiskAction(r.caller_id, 'reset', r.caller_display || r.caller_id, true);
  const unbanBtn = $('drwRiskUnban');
  if (unbanBtn) unbanBtn.onclick = () => confirmRiskAction(r.caller_id, 'unban', r.caller_display || r.caller_id, true);
  const banBtn = $('drwRiskBan');
  if (banBtn) banBtn.onclick = () => confirmRiskAction(r.caller_id, 'ban', r.caller_display || r.caller_id, true);
}

export function bindRisk(): void {
  $el('riskLevelSeg').addEventListener('click', (e) => {
    const btn = (e.target as HTMLElement).closest<HTMLButtonElement>('.seg-btn');
    if (!btn) return;
    store.riskLevelFilter = btn.dataset.rlevel || '';
    document.querySelectorAll<HTMLButtonElement>('#riskLevelSeg .seg-btn').forEach((b) => {
      b.classList.toggle('active', b === btn);
    });
    void loadRiskCallers();
  });
  $button('riskReloadBtn').onclick = () => {
    void loadRiskCallers().then(() => toast('已刷新风险列表', 'ok'));
  };
  $input('riskSearchInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') void loadRiskCallers();
  });
}
