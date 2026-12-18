import { apiRequest } from '../api/client';
import { closeDrawer, openDrawer } from '../components/drawer';
import { openConfirm } from '../components/modal';
import { toast } from '../components/toast';
import { state } from '../store/state';
import type { CallerProfileView, NavActions } from '../types/guard';
import { esc } from '../utils/dom';
import { decisionSourceLabel, riskTagLabel } from '../utils/labels';

function statusBadge(c: CallerProfileView): string {
  if (c.decision?.active && c.decision.action === 'block') {
    if (c.decision.newapi_banned) {
      return '<span class="badge badge-danger">NewAPI 已封号</span>';
    }
    return c.decision.expires_at
      ? '<span class="badge badge-danger">CPA 临时隔离中</span>'
      : '<span class="badge badge-danger">CPA 已封禁</span>';
  }
  if (c.decision?.active && c.decision.action === 'degrade') {
    return '<span class="badge badge-warn">已禁 OAuth 账号</span>';
  }
  if (c.risk_level === 'warn' || (c.risk_tags && c.risk_tags.length > 0)) {
    return '<span class="badge badge-warn">异常提醒</span>';
  }
  return '<span class="badge badge-ok">正常</span>';
}

function renderTagPills(c: CallerProfileView): string {
  const tags = c.risk_tags || [];
  if (tags.length === 0) {
    return '<span style="color:var(--text-3);font-size:12px;">无</span>';
  }
  return `<div class="tag-row">${tags
    .map((t) => {
      const cls = t === 'content_safety_violation' ? 'badge-danger' : 'badge-warn';
      return `<span class="badge ${cls}">${esc(riskTagLabel(t))}</span>`;
    })
    .join('')}</div>`;
}

export function renderRisk(
  container: HTMLElement,
  onQueryCallers: () => Promise<void>,
  onRefreshAll: () => Promise<void>,
  nav: NavActions,
): void {
  const newapiReady = Boolean(state.overview?.newapi_configured);
  const rows = state.callers;
  const hasFilters = Boolean(state.riskFilterLevel || state.riskFilterSearch);
  const busy = state.riskLoading;

  container.innerHTML = `
    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">全集群用户监控与处置</h3>
          <p class="card-desc">跨全部 CPA 节点按 NewAPI 用户聚合运行统计。仅「高危内容安全拒答」会自动封禁；其余异常仅标黄提醒，由管理员核实后再手动封禁或临时隔离。</p>
        </div>
        <span class="badge badge-neutral">当前展示 ${rows.length} 位用户</span>
      </div>

      <div class="filter-bar">
        <select id="riskLevelSel" style="min-width:140px;">
          <option value="">全部用户</option>
          <option value="banned"${state.riskFilterLevel === 'banned' ? ' selected' : ''}>封禁与隔离中</option>
          <option value="warn"${state.riskFilterLevel === 'warn' ? ' selected' : ''}>有异常提醒</option>
          <option value="normal"${state.riskFilterLevel === 'normal' ? ' selected' : ''}>正常</option>
        </select>
        <input id="riskSearchInp" type="text" placeholder="搜索用户名 / IP / 提醒标签..." value="${esc(state.riskFilterSearch)}" style="min-width:220px;" />
        <button type="button" class="btn btn-sm btn-primary" id="riskQueryBtn" ${busy ? 'disabled' : ''}>${busy ? '筛选中...' : '筛选'}</button>
        ${hasFilters ? `<button type="button" class="btn btn-sm" id="riskResetBtn" ${busy ? 'disabled' : ''}>重置筛选</button>` : ''}
        ${busy ? '<span class="loading-hint">正在刷新列表...</span>' : ''}
      </div>

      ${
        rows.length === 0
          ? `<div class="empty-state ${busy ? 'table-loading' : ''}">
              <div>当前筛选条件下暂无用户记录${state.riskFilterSearch ? `（关键词：${esc(state.riskFilterSearch)}）` : ''}</div>
              ${hasFilters && !busy ? '<button type="button" class="btn btn-sm" id="riskEmptyResetBtn" style="margin-top:10px;">清空筛选查看全部用户</button>' : ''}
            </div>`
          : `<div class="table-wrap ${busy ? 'table-loading' : ''}"><table>
              <thead>
                <tr>
                  <th>用户 / 调用方</th>
                  <th>状态</th>
                  <th>异常提醒项</th>
                  <th>同时网段 / 24h 活跃</th>
                  <th>缓存命中率</th>
                  <th>活跃 CPA 节点</th>
                  <th>请求 / 拦截</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                ${rows
                  .map(
                    (c, idx) => `<tr class="clickable" data-risk-row="${idx}">
                      <td>
                        <div><strong>${esc(c.username || c.caller_display)}</strong>${c.user_group ? ` <span class="badge badge-neutral">${esc(c.user_group)}</span>` : ''}</div>
                        <div class="mono" style="font-size:11px;color:var(--text-3);">${esc(c.caller_id)}${c.user_id ? ` · uid=${c.user_id}` : ''}${c.last_ip ? ` · ${esc(c.last_ip)}` : ''}</div>
                      </td>
                      <td>${statusBadge(c)}</td>
                      <td>${renderTagPills(c)}</td>
                      <td class="mono">${c.overlap_subnets_10m} 网段 / ${c.active_hours_24h}h</td>
                      <td class="mono">${c.usage_sample_count > 0 ? `${Math.round((c.cache_hit_ratio || 0) * 100)}% <span style="color:var(--text-3);font-size:11px;">(${c.usage_sample_count})</span>` : '—'}</td>
                      <td class="mono">${esc((c.active_nodes || []).join(', ') || '—')}</td>
                      <td class="mono">${c.total_requests} / ${c.blocked_count}</td>
                      <td><button type="button" class="btn btn-sm" data-risk-idx="${idx}">详情与处置</button></td>
                    </tr>`,
                  )
                  .join('')}
              </tbody>
            </table></div>`
      }
    </div>
  `;

  const applyFilter = async (): Promise<void> => {
    state.riskFilterLevel = (container.querySelector('#riskLevelSel') as HTMLSelectElement).value;
    state.riskFilterSearch = (container.querySelector('#riskSearchInp') as HTMLInputElement).value.trim();
    try {
      await onQueryCallers();
    } catch (err) {
      toast(err instanceof Error ? err.message : '筛选失败', 'err');
    }
  };
  const resetFilter = async (): Promise<void> => {
    state.riskFilterLevel = '';
    state.riskFilterSearch = '';
    try {
      await onQueryCallers();
    } catch (err) {
      toast(err instanceof Error ? err.message : '重置失败', 'err');
    }
  };

  (container.querySelector('#riskLevelSel') as HTMLSelectElement).onchange = () => void applyFilter();
  (container.querySelector('#riskQueryBtn') as HTMLButtonElement).onclick = () => void applyFilter();
  (container.querySelector('#riskSearchInp') as HTMLInputElement).onkeydown = (e) => {
    if (e.key === 'Enter') void applyFilter();
  };
  const resetBtn = container.querySelector('#riskResetBtn') as HTMLButtonElement | null;
  if (resetBtn) resetBtn.onclick = () => void resetFilter();
  const emptyResetBtn = container.querySelector('#riskEmptyResetBtn') as HTMLButtonElement | null;
  if (emptyResetBtn) emptyResetBtn.onclick = () => void resetFilter();

  container.querySelectorAll<HTMLElement>('[data-risk-row]').forEach((row) => {
    row.onclick = () => {
      const c = rows[Number(row.dataset.riskRow)];
      if (c) openCallerDrawer(c, newapiReady, onRefreshAll, nav);
    };
  });
  container.querySelectorAll<HTMLButtonElement>('[data-risk-idx]').forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      const c = rows[Number(btn.dataset.riskIdx)];
      if (c) openCallerDrawer(c, newapiReady, onRefreshAll, nav);
    };
  });
}

function openCallerDrawer(c: CallerProfileView, newapiReady: boolean, onRefresh: () => Promise<void>, nav: NavActions): void {
  const isBanned = Boolean(c.decision?.active && c.decision.action === 'block');
  const isDegraded = Boolean(c.decision?.active && c.decision.action === 'degrade');

  const findingsHTML =
    (c.breakdown || []).length > 0
      ? (c.breakdown || [])
          .map((b) => {
            const isRedline = b.tag === 'content_safety_violation';
            return `<div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;padding:9px 11px;border:1px solid var(--border);border-radius:8px;margin-bottom:6px;background:#fafbfd;">
              <div><strong>${esc(riskTagLabel(b.tag))}</strong><div style="font-size:12px;color:var(--text-3);margin-top:2px;">${esc(b.detail)}</div></div>
              <span class="badge ${isRedline ? 'badge-danger' : 'badge-warn'}">${isRedline ? '保号红线' : '巡检提醒'}</span>
            </div>`;
          })
          .join('')
      : '<div style="color:var(--text-3);font-size:13px;">当前无异常巡检提醒或红线命中</div>';

  const cacheText =
    c.usage_sample_count > 0
      ? `${Math.round((c.cache_hit_ratio || 0) * 100)}%（近 ${c.usage_sample_count} 次）`
      : '暂无样本';

  const body = `
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;">
      <div>
        <div style="font-size:16px;font-weight:700;">${esc(c.username || c.caller_display)}</div>
        <div class="mono" style="font-size:12px;color:var(--text-3);">${esc(c.caller_id)}${c.user_id ? ` · NewAPI UID #${c.user_id}` : ''}</div>
      </div>
      ${statusBadge(c)}
    </div>

    ${
      c.decision?.active
        ? `<div class="advice-box danger">
            <div class="advice-title">当前生效处置：${esc(c.decision.reason)}</div>
            <div>来源：${esc(decisionSourceLabel(c.decision.source))} · 操作人：${esc(c.decision.created_by || '自动风控')}${c.decision.expires_at ? ` · 截止：${esc(new Date(c.decision.expires_at).toLocaleString('zh-CN', { hour12: false }))}` : ' · 长期有效（需人工解封）'}</div>
          </div>`
        : ''
    }

    <div class="kv-grid" style="margin-bottom:16px;">
      <div class="kv-item"><span>累计请求 / 拦截</span><strong class="mono">${c.total_requests} / ${c.blocked_count}</strong></div>
      <div class="kv-item"><span>活跃 CPA 节点</span><strong class="mono">${esc((c.active_nodes || []).join(', ') || '—')}</strong></div>
      <div class="kv-item"><span>关联密钥名</span><strong>${esc((c.token_names || []).join(', ') || '—')}</strong></div>
      <div class="kv-item"><span>最近 IP / 客户端</span><strong class="mono">${esc(c.last_ip || '—')} / ${esc(c.last_client_type || '—')}</strong></div>
      <div class="kv-item"><span>同时在线网段 / 24h 设备</span><strong class="mono">${c.overlap_subnets_10m} 网段 / ${c.device_ids_24h} 设备</strong></div>
      <div class="kv-item"><span>24h 活跃时长</span><strong class="mono">${c.active_hours_24h} 小时</strong></div>
      <div class="kv-item"><span>缓存命中率</span><strong class="mono">${cacheText}</strong></div>
      <div class="kv-item"><span>单轮 / 工具调用占比</span><strong class="mono">${Math.round((c.single_turn_ratio || 0) * 100)}% / ${Math.round((c.tool_usage_ratio || 0) * 100)}%</strong></div>
    </div>

    <h4 style="margin:0 0 8px;font-size:13px;color:var(--text-2);">异常巡检与红线记录</h4>
    <div style="margin-bottom:18px;">${findingsHTML}</div>

    <h4 style="margin:0 0 8px;font-size:13px;color:var(--text-2);">CPA 侧快捷处置（点击即生效，3 秒内同步全部节点）</h4>
    <div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:18px;">
      <button type="button" class="btn btn-sm btn-danger" id="actBanPerm">CPA 长期封禁</button>
      <button type="button" class="btn btn-sm btn-danger" id="actBan60">CPA 临时隔离 1 小时</button>
      <button type="button" class="btn btn-sm" id="actDegrade">禁止使用 OAuth 账号</button>
      ${isBanned || isDegraded ? '<button type="button" class="btn btn-sm btn-primary" id="actUnban">解除 CPA 封禁/限制</button>' : ''}
      <button type="button" class="btn btn-sm" id="actReset">清空统计记录</button>
      <button type="button" class="btn btn-sm" id="actViewLogs">查看该用户审计日志 →</button>
    </div>

    <div style="padding:12px;border-radius:10px;border:1px solid #fecaca;background:#fff5f5;">
      <div style="font-weight:600;color:#991b1b;font-size:13px;margin-bottom:6px;">NewAPI 源头永久封号（人工二次确认）</div>
      ${
        !c.user_id
          ? '<div style="font-size:12px;color:var(--text-3);">该调用方尚未映射至 NewAPI 用户 ID（请确认透传与 app 只读库同步正常）。</div>'
          : !newapiReady
            ? '<div style="font-size:12px;color:var(--text-3);">尚未配置控制面 NewAPI 管理员令牌，当前可直接使用上方「CPA 长期封禁」或临时隔离。</div>'
            : `<div style="font-size:12px;color:#7f1d1d;margin-bottom:10px;">将直接调用 NewAPI 禁用用户 <strong>${esc(c.username || '')}</strong> (UID #${c.user_id}) 并同步全集群 CPA 封禁。</div>
               <div style="display:flex;gap:8px;">
                 <button type="button" class="btn btn-sm btn-danger" id="actNewAPIDisable">人工确认：NewAPI 源头封号</button>
                 <button type="button" class="btn btn-sm" id="actNewAPIEnable">NewAPI 源头解封</button>
               </div>`
      }
    </div>
  `;

  openDrawer('用户详情与处置', body, '<button type="button" class="btn" id="drawerCloseOk">关闭</button>');
  const closeBtn = document.getElementById('drawerCloseOk');
  if (closeBtn) closeBtn.onclick = closeDrawer;

  const runAction = async (action: string, durationMinutes: number, reason: string, msg: string): Promise<void> => {
    try {
      await apiRequest('/api/v1/admin/decisions/action', {
        method: 'POST',
        body: { caller_id: c.caller_id, action, duration_minutes: durationMinutes, reason },
      });
      toast(msg, 'ok');
      closeDrawer();
      await onRefresh();
    } catch (err) {
      toast(err instanceof Error ? err.message : '操作失败', 'err');
    }
  };

  const bPerm = document.getElementById('actBanPerm');
  if (bPerm) {
    bPerm.onclick = () => {
      openConfirm({
        title: '确认对用户执行 CPA 长期封禁？',
        danger: true,
        okText: '确认长期封禁',
        message: `确认后，全集群所有 CPA 节点将在 3 秒内拒绝用户 ${c.username || c.caller_display} 的全部请求，直到管理员手动解封。`,
        onConfirm: async () => {
          await runAction('ban', 0, '管理员手动 CPA 长期封禁', '已生效：CPA 长期封禁（3 秒内同步全部节点）');
        },
      });
    };
  }
  const b60 = document.getElementById('actBan60');
  if (b60) b60.onclick = () => runAction('ban', 60, '管理员手动 CPA 临时隔离 1 小时', '已生效：CPA 临时隔离 1 小时（3 秒内同步全部节点）');
  const deg = document.getElementById('actDegrade');
  if (deg) deg.onclick = () => runAction('degrade', 120, '管理员手动禁止使用 OAuth 账号', '已生效：已禁止该用户使用 OAuth 账号（2 小时）');
  const unb = document.getElementById('actUnban');
  if (unb) unb.onclick = () => runAction('unban', 0, '管理员手动解封', '已解除 CPA 侧封禁与限制');
  const rst = document.getElementById('actReset');
  if (rst) rst.onclick = () => runAction('reset', 0, '管理员清空统计记录', '已清空该用户统计记录');
  const viewLogs = document.getElementById('actViewLogs');
  if (viewLogs) {
    viewLogs.onclick = () => {
      closeDrawer();
      nav.goLogsForQuery(c.username || c.caller_display || c.caller_id);
    };
  }

  const btnDisable = document.getElementById('actNewAPIDisable');
  if (btnDisable && c.user_id) {
    btnDisable.onclick = () => {
      openConfirm({
        title: '确认执行 NewAPI 源头永久封号？',
        danger: true,
        okText: '确认永久封号',
        html: `<p>此操作将立即禁用 NewAPI 账号 <strong>${esc(c.username || c.caller_display)}</strong>（UID <code>#${c.user_id}</code>），该用户旗下所有 API Key 将同时失效，且全集群 CPA 会同步封禁。</p>
               <div class="field" style="margin-top:10px;"><label>封号原因（记入审计）</label><input id="newapiReasonInp" type="text" value="管理员核实高危滥用，确认源头封号" /></div>`,
        onConfirm: async () => {
          const reason = (document.getElementById('newapiReasonInp') as HTMLInputElement | null)?.value.trim() || '管理员手动确认封号';
          await apiRequest('/api/v1/admin/newapi/user-action', {
            method: 'POST',
            body: { user_id: c.user_id, action: 'disable', reason, confirm: true },
          });
          toast(`已在 NewAPI 源头禁用用户 ${c.username || c.user_id}`, 'ok');
          closeDrawer();
          await onRefresh();
        },
      });
    };
  }

  const btnEnable = document.getElementById('actNewAPIEnable');
  if (btnEnable && c.user_id) {
    btnEnable.onclick = () => {
      openConfirm({
        title: '确认解封 NewAPI 账号？',
        okText: '确认解封',
        message: `将恢复 NewAPI 用户 ${c.username || c.caller_display} (UID #${c.user_id}) 的正常状态，并同步解除 CPA 侧封禁。`,
        onConfirm: async () => {
          await apiRequest('/api/v1/admin/newapi/user-action', {
            method: 'POST',
            body: { user_id: c.user_id, action: 'enable', reason: '管理员手动解封', confirm: true },
          });
          toast(`已在 NewAPI 源头恢复用户 ${c.username || c.user_id}`, 'ok');
          closeDrawer();
          await onRefresh();
        },
      });
    };
  }
}
