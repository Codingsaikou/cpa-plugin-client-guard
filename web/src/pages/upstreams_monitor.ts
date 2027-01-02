import { apiRequest } from '../api/client';
import { closeDrawer, openDrawer } from '../components/drawer';
import { openConfirm } from '../components/modal';
import { toast } from '../components/toast';
import { state } from '../store/state';
import type { AuthDailyUsageRow, NavActions, OAuthAuthHealthView, UpstreamIncident } from '../types/guard';
import { copyToClipboard, esc, fmtDateTime, fmtResetRemain, formatCallerDisplay } from '../utils/dom';
import {
  diagnoseAuthHealth,
  diagnoseIncident,
  healthStatusBadge,
  incidentCategoryBadge,
  renderHealthSignalPills,
  renderQuotaBars,
} from '../utils/labels';

function shortAuthName(authId?: string): string {
  const s = (authId || '').trim();
  if (!s) return '—';
  return s.replace(/^claude-[0-9a-f]{8}-/i, 'claude-…-').replace(/^codex-[0-9a-f]{8}-/i, 'codex-…-');
}

function fmtCompactTokens(n: number): string {
  if (!n || n <= 0) return '0';
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return String(n);
}

function buildLastNDaysCST(todayCST: string, n: number): string[] {
  const base = todayCST && /^\d{4}-\d{2}-\d{2}$/.test(todayCST)
    ? new Date(`${todayCST}T00:00:00Z`)
    : new Date(Date.now() + 8 * 3600 * 1000);
  const out: string[] = [];
  for (let i = n - 1; i >= 0; i--) {
    const d = new Date(base.getTime() - i * 86400 * 1000);
    const yyyy = d.getUTCFullYear();
    const mm = String(d.getUTCMonth() + 1).padStart(2, '0');
    const dd = String(d.getUTCDate()).padStart(2, '0');
    out.push(`${yyyy}-${mm}-${dd}`);
  }
  return out;
}

function getFilteredHealth(): OAuthAuthHealthView[] {
  const allHealth = state.authHealth || [];
  const hStatus = state.healthFilterStatus;
  const hQuery = state.healthFilterSearch.toLowerCase();
  return allHealth.filter((h) => {
    if (hStatus === 'alert' && h.health_status !== 'poisoned' && h.health_status !== 'overloaded') return false;
    if (hStatus && hStatus !== 'alert' && h.health_status !== hStatus) return false;
    if (hQuery) {
      const hay = `${h.node_id} ${h.provider} ${h.auth_id} ${(h.caller_names || []).join(' ')} ${h.last_error || ''}`.toLowerCase();
      if (!hay.includes(hQuery)) return false;
    }
    return true;
  });
}

function getFilteredIncidents(): UpstreamIncident[] {
  const allIncidents = state.incidents || [];
  const iCat = state.incidentFilterCat;
  const iQuery = state.incidentFilterSearch.toLowerCase();
  return allIncidents.filter((inc) => {
    if (iCat && inc.category !== iCat) return false;
    if (iQuery) {
      const hay = `${inc.node_id} ${inc.target_provider || ''} ${inc.target_auth_id || ''} ${inc.caller_id || ''} ${inc.key_mask || ''} ${inc.error_summary || ''} ${inc.trigger_query || ''} ${inc.upstream_model || ''}`.toLowerCase();
      if (!hay.includes(iQuery)) return false;
    }
    return true;
  });
}

export function renderUpstreamsMonitor(container: HTMLElement, onRefresh: () => Promise<void>, nav: NavActions): void {
  const allHealth = state.authHealth || [];
  const allIncidents = state.incidents || [];
  const alertHealthCount = allHealth.filter(
    (h) => h.health_status === 'poisoned' || h.health_status === 'overloaded',
  ).length;

  container.innerHTML = `
    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">上游 OAuth 账号健康与负载看板（近 24h）</h3>
          <p class="card-desc">一眼看清每张订阅号的共用人数、请求量与异常信号（封停、内容安全、429 限流、代理故障）。点击任意一行可查看完整详情与处理建议。</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
          <span class="badge ${alertHealthCount > 0 ? 'badge-danger' : 'badge-ok'}">活跃账号 ${allHealth.length} 张${alertHealthCount > 0 ? ` · ${alertHealthCount} 张需关注` : ''}</span>
          <button type="button" class="btn btn-sm" id="goQuotaPolicyBtn">凭证保护与联动 →</button>
          <button type="button" class="btn btn-sm btn-ghost" id="goTrafficPolicyBtn">流量限流 →</button>
        </div>
      </div>
      <div class="filter-bar">
        <select id="healthStatusSel">
          <option value=""${state.healthFilterStatus === '' ? ' selected' : ''}>全部状态</option>
          <option value="alert"${state.healthFilterStatus === 'alert' ? ' selected' : ''}>仅失效 / 压力预警</option>
          <option value="crowded"${state.healthFilterStatus === 'crowded' ? ' selected' : ''}>共用偏拥挤</option>
          <option value="healthy"${state.healthFilterStatus === 'healthy' ? ' selected' : ''}>运行正常</option>
        </select>
        <input id="healthSearchInp" type="text" placeholder="输入即搜：节点 / 账号邮箱 / 用户名..." value="${esc(state.healthFilterSearch)}" style="min-width:250px;" />
        <button type="button" class="btn btn-sm${state.healthFilterStatus || state.healthFilterSearch ? '' : ' hidden'}" id="healthResetBtn">重置筛选</button>
      </div>
      <div id="healthTableBox"></div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">近 7 天单号官方等效算力明细（CST 自然日）</h3>
          <p class="card-desc">被动按官方标准价折算每张订阅号的每日算力消耗，便于对比单日烧量趋势与评估是否设置单日封顶（悬浮单元格可看请求数与 Token 构成）。</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
          <span class="badge badge-neutral" id="dailyUsageTotalBadge">近 7 天合计 $0.00</span>
        </div>
      </div>
      <div id="dailyUsageBox"></div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">上游账号异常与故障溯源（全集群汇总）</h3>
          <p class="card-desc">实时捕获官方封号、内容安全审查、代理断连、429 限流与 5xx 故障。点击任意一条展开完整错误原文、处理建议并一键复制。</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
          <span class="badge badge-neutral" id="incCountBadge">共 ${allIncidents.length} 条</span>
          <button type="button" class="btn btn-sm" id="goRiskPolicyBtn">红线封禁与巡检 →</button>
        </div>
      </div>
      <div class="filter-bar">
        <select id="incCatSel">
          <option value=""${state.incidentFilterCat === '' ? ' selected' : ''}>全部类别</option>
          <option value="poison"${state.incidentFilterCat === 'poison' ? ' selected' : ''}>账号被封 / 失效</option>
          <option value="content_filter"${state.incidentFilterCat === 'content_filter' ? ' selected' : ''}>内容安全审查</option>
          <option value="rate_limit"${state.incidentFilterCat === 'rate_limit' ? ' selected' : ''}>官方 429 限流</option>
          <option value="client_400"${state.incidentFilterCat === 'client_400' ? ' selected' : ''}>请求异常 400</option>
          <option value="server_5xx"${state.incidentFilterCat === 'server_5xx' ? ' selected' : ''}>上游 / 代理故障</option>
        </select>
        <input id="incSearchInp" type="text" placeholder="输入即搜：节点 / 用户名 / 凭证 / 错误关键词..." value="${esc(state.incidentFilterSearch)}" style="min-width:270px;" />
        <button type="button" class="btn btn-sm${state.incidentFilterCat || state.incidentFilterSearch ? '' : ' hidden'}" id="incResetBtn">重置筛选</button>
      </div>
      <div id="incTableBox"></div>
    </div>
  `;

  const healthBox = container.querySelector('#healthTableBox') as HTMLElement;
  const dailyUsageBox = container.querySelector('#dailyUsageBox') as HTMLElement;
  const dailyUsageTotalBadge = container.querySelector('#dailyUsageTotalBadge') as HTMLElement;
  const incBox = container.querySelector('#incTableBox') as HTMLElement;
  const healthResetBtn = container.querySelector('#healthResetBtn') as HTMLButtonElement;
  const incResetBtn = container.querySelector('#incResetBtn') as HTMLButtonElement;
  const incCountBadge = container.querySelector('#incCountBadge') as HTMLElement;

  const paintHealthTable = (): void => {
    const filtered = getFilteredHealth();
    healthResetBtn.classList.toggle('hidden', !(state.healthFilterStatus || state.healthFilterSearch));
    if (filtered.length === 0) {
      healthBox.innerHTML = `<div class="empty-state">
        <div>当前筛选条件下暂无 OAuth 账号记录</div>
        ${state.healthFilterStatus || state.healthFilterSearch ? '<button type="button" class="btn btn-sm" id="healthEmptyReset" style="margin-top:10px;">清空筛选查看全部账号</button>' : ''}
      </div>`;
      const er = healthBox.querySelector('#healthEmptyReset') as HTMLButtonElement | null;
      if (er) er.onclick = () => healthResetBtn.click();
      return;
    }

    healthBox.innerHTML = `<div class="table-wrap"><table>
      <thead>
        <tr>
          <th>节点</th>
          <th>OAuth 订阅账号</th>
          <th>健康状态</th>
          <th style="min-width:195px;">水位 & 今日算力</th>
          <th>24h 共用人数</th>
          <th>请求量（1m / 1h / 24h）</th>
          <th style="min-width:160px;">24h 异常信号</th>
          <th style="min-width:200px;">最近一次异常</th>
          <th></th>
        </tr>
      </thead>
      <tbody>
        ${filtered
          .map((h, idx) => {
            const callers = h.caller_names || [];
            const callerPreview = callers.slice(0, 2).join(', ') + (callers.length > 2 ? ` 等 ${callers.length} 人` : '');
            return `<tr class="clickable" data-health-row="${idx}">
              <td class="mono" style="white-space:nowrap;"><strong>${esc(h.node_id)}</strong></td>
              <td>
                <div class="mono" style="font-size:12px;font-weight:600;color:var(--text);word-break:break-all;max-width:220px;">${esc(shortAuthName(h.auth_id))}</div>
                ${h.provider ? `<div class="caller-sub">${esc(h.provider)}</div>` : ''}
              </td>
              <td>${healthStatusBadge(h.health_status)}</td>
              <td>${renderQuotaBars(h, state.policy)}</td>
              <td>
                <strong style="color:${h.active_callers_24h >= 3 ? 'var(--warn)' : 'var(--text)'};">${h.active_callers_24h} 人</strong>
                ${callerPreview ? `<div class="caller-sub" style="max-width:170px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(callerPreview)}</div>` : ''}
              </td>
              <td class="mono">${h.reqs_1m} / ${h.reqs_1h} / ${h.reqs_24h}</td>
              <td>${renderHealthSignalPills(h)}</td>
              <td style="max-width:280px;"><div class="clamp-2">${esc(h.last_error || '—')}</div></td>
              <td><button type="button" class="btn btn-sm btn-ghost" data-health-btn="${idx}">详情</button></td>
            </tr>`;
          })
          .join('')}
      </tbody>
    </table></div>`;

    const openHealth = (idx: number): void => {
      const h = filtered[idx];
      if (h) openAuthHealthDrawer(h, allIncidents, nav, onRefresh);
    };
    healthBox.querySelectorAll<HTMLElement>('[data-health-row]').forEach((row) => {
      row.onclick = () => openHealth(Number(row.dataset.healthRow));
    });
    healthBox.querySelectorAll<HTMLButtonElement>('[data-health-btn]').forEach((btn) => {
      btn.onclick = (e) => {
        e.stopPropagation();
        openHealth(Number(btn.dataset.healthBtn));
      };
    });
  };

  const paintIncidentsTable = (): void => {
    const filtered = getFilteredIncidents();
    incResetBtn.classList.toggle('hidden', !(state.incidentFilterCat || state.incidentFilterSearch));
    incCountBadge.textContent =
      filtered.length === allIncidents.length
        ? `共 ${allIncidents.length} 条`
        : `筛选 ${filtered.length} / ${allIncidents.length} 条`;

    if (filtered.length === 0) {
      incBox.innerHTML = `<div class="empty-state">
        <div>当前筛选条件下无上游异常事件</div>
        ${state.incidentFilterCat || state.incidentFilterSearch ? '<button type="button" class="btn btn-sm" id="incEmptyReset" style="margin-top:10px;">清空筛选查看全部事件</button>' : ''}
      </div>`;
      const er = incBox.querySelector('#incEmptyReset') as HTMLButtonElement | null;
      if (er) er.onclick = () => incResetBtn.click();
      return;
    }

    incBox.innerHTML = `<div class="table-wrap"><table>
      <thead>
        <tr>
          <th>时间</th>
          <th>节点</th>
          <th>异常类型 / 状态码</th>
          <th>上游账号 / 模型</th>
          <th>触发用户</th>
          <th style="min-width:260px;">错误摘要</th>
          <th></th>
        </tr>
      </thead>
      <tbody>
        ${filtered
          .map((inc, idx) => {
            const who = formatCallerDisplay(inc.key_mask, inc.caller_id);
            return `<tr class="clickable" data-inc-row="${idx}">
              <td class="mono" style="white-space:nowrap;">${esc(fmtDateTime(inc.timestamp))}</td>
              <td class="mono" style="white-space:nowrap;"><strong>${esc(inc.node_id)}</strong></td>
              <td style="white-space:nowrap;">
                ${incidentCategoryBadge(inc.category)}
                <span class="mono" style="font-size:12px;color:var(--text-2);margin-left:4px;">${inc.status_code || '—'}</span>
                ${inc.auto_isolated ? ' <span class="badge badge-danger">已隔离</span>' : ''}
              </td>
              <td>
                <div class="mono" style="font-size:12px;max-width:200px;word-break:break-all;">${esc(shortAuthName(inc.target_auth_id))}</div>
                <div class="caller-sub">${esc(inc.target_provider || '—')}${inc.upstream_model ? ` · ${esc(inc.upstream_model)}` : ''}</div>
              </td>
              <td>
                <div class="caller-primary">${esc(who.primary)}</div>
                ${who.secondary ? `<div class="caller-sub">${esc(who.secondary)}</div>` : ''}
              </td>
              <td style="max-width:360px;"><div class="clamp-2">${esc(inc.error_summary || '—')}</div></td>
              <td><button type="button" class="btn btn-sm btn-ghost" data-inc-btn="${idx}">详情</button></td>
            </tr>`;
          })
          .join('')}
      </tbody>
    </table></div>`;

    const openInc = (idx: number): void => {
      const inc = filtered[idx];
      if (inc) openIncidentDrawer(inc, nav);
    };
    incBox.querySelectorAll<HTMLElement>('[data-inc-row]').forEach((row) => {
      row.onclick = () => openInc(Number(row.dataset.incRow));
    });
    incBox.querySelectorAll<HTMLButtonElement>('[data-inc-btn]').forEach((btn) => {
      btn.onclick = (e) => {
        e.stopPropagation();
        openInc(Number(btn.dataset.incBtn));
      };
    });
  };

  const paintDailyUsageTable = (): void => {
    const rawRows = state.dailyUsageRows || [];
    const hQuery = state.healthFilterSearch.toLowerCase();
    const filteredRows = hQuery
      ? rawRows.filter((r) => `${r.node_id} ${r.provider} ${r.auth_id}`.toLowerCase().includes(hQuery))
      : rawRows;

    const grandTotal = filteredRows.reduce((acc, r) => acc + (r.cost_usd || 0), 0);
    dailyUsageTotalBadge.textContent = `近 7 天合计 $${grandTotal.toFixed(2)}`;

    if (filteredRows.length === 0) {
      dailyUsageBox.innerHTML = '<div class="empty-state">近 7 天暂无 OAuth 算力消耗记录（有流量后自动按北京时间自然日累计）</div>';
      return;
    }

    const days = buildLastNDaysCST(state.dailyUsageTodayCST, 7);
    const todayKey = days[days.length - 1];

    interface AuthGroup {
      node_id: string;
      auth_id: string;
      provider: string;
      total_usd: number;
      total_reqs: number;
      byDay: Record<string, AuthDailyUsageRow>;
    }
    const groupMap = new Map<string, AuthGroup>();
    for (const r of filteredRows) {
      const k = `${r.node_id}|${r.auth_id}`;
      let g = groupMap.get(k);
      if (!g) {
        g = {
          node_id: r.node_id,
          auth_id: r.auth_id,
          provider: r.provider,
          total_usd: 0,
          total_reqs: 0,
          byDay: {},
        };
        groupMap.set(k, g);
      }
      g.total_usd += r.cost_usd || 0;
      g.total_reqs += r.req_count || 0;
      g.byDay[r.day_cst] = r;
    }
    const groups = Array.from(groupMap.values()).sort((a, b) => b.total_usd - a.total_usd);

    dailyUsageBox.innerHTML = `<div class="table-wrap"><table>
      <thead>
        <tr>
          <th>节点</th>
          <th>OAuth 订阅账号</th>
          ${days
            .map((d) => `<th style="text-align:right;white-space:nowrap;">${esc(d.slice(5))}${d === todayKey ? ' <span class="badge badge-info" style="font-size:10px;padding:1px 4px;">今日</span>' : ''}</th>`)
            .join('')}
          <th style="text-align:right;white-space:nowrap;">7 日合计</th>
        </tr>
      </thead>
      <tbody>
        ${groups
          .map((g) => {
            const cells = days
              .map((d) => {
                const row = g.byDay[d];
                if (!row || (row.cost_usd <= 0 && row.req_count <= 0)) {
                  return '<td class="mono" style="text-align:right;color:var(--text-3);">—</td>';
                }
                const color =
                  row.cost_usd >= 200
                    ? 'var(--danger)'
                    : row.cost_usd >= 100
                      ? 'var(--warn)'
                      : 'var(--text)';
                const tip = `${d} CST\n等效算力：$${row.cost_usd.toFixed(2)}\n请求数：${row.req_count}\n输出 Token：${fmtCompactTokens(row.output_tokens)}\n缓存读取：${fmtCompactTokens(row.cache_read_tokens)}\n缓存写入：${fmtCompactTokens(row.cache_create_tokens)}`;
                return `<td class="mono" style="text-align:right;white-space:nowrap;" title="${esc(tip)}">
                  <div style="font-weight:${row.cost_usd >= 50 ? '700' : '600'};color:${color};">$${row.cost_usd.toFixed(2)}</div>
                  <div style="font-size:11px;color:var(--text-3);">${row.req_count} 次</div>
                </td>`;
              })
              .join('');
            return `<tr>
              <td class="mono" style="white-space:nowrap;"><strong>${esc(g.node_id)}</strong></td>
              <td>
                <div class="mono" style="font-size:12px;font-weight:600;max-width:220px;word-break:break-all;">${esc(shortAuthName(g.auth_id))}</div>
                ${g.provider ? `<div class="caller-sub">${esc(g.provider)}</div>` : ''}
              </td>
              ${cells}
              <td class="mono" style="text-align:right;white-space:nowrap;">
                <div style="font-weight:700;color:var(--text);">$${g.total_usd.toFixed(2)}</div>
                <div style="font-size:11px;color:var(--text-3);">${g.total_reqs} 次</div>
              </td>
            </tr>`;
          })
          .join('')}
      </tbody>
    </table></div>`;
  };

  paintHealthTable();
  paintDailyUsageTable();
  paintIncidentsTable();

  (container.querySelector('#goQuotaPolicyBtn') as HTMLButtonElement).onclick = () => nav.goPage('policy_quota');
  (container.querySelector('#goTrafficPolicyBtn') as HTMLButtonElement).onclick = () => nav.goPage('policy_traffic');
  (container.querySelector('#goRiskPolicyBtn') as HTMLButtonElement).onclick = () => nav.goPage('policy_risk');

  const healthStatusSel = container.querySelector('#healthStatusSel') as HTMLSelectElement;
  const healthSearchInp = container.querySelector('#healthSearchInp') as HTMLInputElement;
  healthStatusSel.onchange = () => {
    state.healthFilterStatus = healthStatusSel.value;
    paintHealthTable();
  };
  healthSearchInp.oninput = () => {
    state.healthFilterSearch = healthSearchInp.value.trim();
    paintHealthTable();
    paintDailyUsageTable();
  };
  healthResetBtn.onclick = () => {
    state.healthFilterStatus = '';
    state.healthFilterSearch = '';
    healthStatusSel.value = '';
    healthSearchInp.value = '';
    paintHealthTable();
    paintDailyUsageTable();
  };

  const incCatSel = container.querySelector('#incCatSel') as HTMLSelectElement;
  const incSearchInp = container.querySelector('#incSearchInp') as HTMLInputElement;
  incCatSel.onchange = () => {
    state.incidentFilterCat = incCatSel.value;
    paintIncidentsTable();
  };
  incSearchInp.oninput = () => {
    state.incidentFilterSearch = incSearchInp.value.trim();
    paintIncidentsTable();
  };
  incResetBtn.onclick = () => {
    state.incidentFilterCat = '';
    state.incidentFilterSearch = '';
    incCatSel.value = '';
    incSearchInp.value = '';
    paintIncidentsTable();
  };
}

function openAuthHealthDrawer(
  h: OAuthAuthHealthView,
  allIncidents: UpstreamIncident[],
  nav: NavActions,
  onRefresh: () => Promise<void>,
): void {
  const callers = h.caller_names || [];
  const related = allIncidents
    .filter((inc) => inc.node_id === h.node_id && inc.target_auth_id === h.auth_id)
    .slice(0, 8);
  const advice = diagnoseAuthHealth(h);

  const body = `
    <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;margin-bottom:14px;">
      <div style="min-width:0;">
        <div class="mono" style="font-size:14px;font-weight:700;word-break:break-all;">${esc(h.auth_id)}</div>
        <div style="font-size:12px;color:var(--text-3);margin-top:3px;">节点 <strong class="mono">${esc(h.node_id)}</strong> · 渠道 <strong class="mono">${esc(h.provider || '—')}</strong></div>
      </div>
      ${healthStatusBadge(h.health_status)}
    </div>

    <div class="advice-box ${advice.tone}">
      <div class="advice-title">${esc(advice.title)}</div>
      <div>${esc(advice.body)}</div>
    </div>

    ${
      h.paused_channel_id
        ? `<div class="advice-box danger" style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
            <div>
              <div class="advice-title">New API 渠道已自动暂停：#${h.paused_channel_id} ${esc(h.paused_channel_name || '')}</div>
              <div>预计自动恢复时间：<strong class="mono">${esc(h.paused_resume_at ? fmtDateTime(h.paused_resume_at) : '—')}</strong>${h.paused_resume_at ? `（${esc(fmtResetRemain(h.paused_resume_at))}）` : ''}</div>
            </div>
            <button type="button" class="btn btn-sm btn-primary" id="manualResumeChannelBtn">立即恢复渠道</button>
          </div>`
        : ''
    }

    ${
      typeof h.quota_5h_pct === 'number' || typeof h.quota_7d_pct === 'number' || (h.today_cost_usd || 0) > 0 || (h.daily_limit_usd || 0) > 0
        ? `<div class="kv-grid" style="margin-bottom:14px;">
            <div class="kv-item">
              <span>5h 官方水位${h.quota_5h_reset_at ? `（${esc(fmtResetRemain(h.quota_5h_reset_at))}）` : ''}</span>
              <strong class="mono">${typeof h.quota_5h_pct === 'number' ? `${h.quota_5h_pct.toFixed(1)}%` : '—'}${typeof h.quota_1h_burn_pct === 'number' ? ` · 近 1h +${h.quota_1h_burn_pct.toFixed(1)}%` : ''}</strong>
            </div>
            <div class="kv-item">
              <span>7d 官方水位${h.quota_7d_reset_at ? `（${esc(fmtResetRemain(h.quota_7d_reset_at))}）` : ''}</span>
              <strong class="mono">${typeof h.quota_7d_pct === 'number' ? `${h.quota_7d_pct.toFixed(1)}%` : '—'}</strong>
            </div>
            <div class="kv-item">
              <span>今日官方等效算力（CST 自然日）</span>
              <strong class="mono">$${(h.today_cost_usd || 0).toFixed(2)}${h.daily_limit_usd ? ` / $${h.daily_limit_usd.toFixed(0)} (${Math.round(((h.today_cost_usd || 0) / h.daily_limit_usd) * 100)}%)` : '（未设封顶）'}</strong>
            </div>
            <div class="kv-item">
              <span>近 1h 多人同分钟交错</span>
              <strong class="mono" style="color:${h.overlap_warned ? 'var(--warn)' : 'var(--text)'};">${h.overlap_mins_1h || 0} 分钟 / ${h.overlap_reqs_1h || 0} 次${h.overlap_warned ? '（高危撞车）' : ''}</strong>
            </div>
            ${h.quota_5h_reset_at ? `<div class="kv-item"><span>5h 重置时间</span><strong class="mono">${esc(fmtDateTime(h.quota_5h_reset_at))}</strong></div>` : ''}
            ${h.quota_updated_at ? `<div class="kv-item"><span>水位更新时间</span><strong class="mono">${esc(fmtDateTime(h.quota_updated_at))}</strong></div>` : ''}
          </div>`
        : ''
    }

    ${
      (h.top_callers_1h || []).length > 0
        ? `<h4 style="margin:0 0 8px;font-size:13px;color:var(--text-2);">近 1h 活跃用户请求分布（Top ${(h.top_callers_1h || []).length}）</h4>
           <div class="chip-list" style="margin-bottom:16px;">
             ${(h.top_callers_1h || [])
               .map((tc) => `<button type="button" class="chip-btn" data-jump-user="${esc(tc.display)}">${esc(tc.display)} <strong>(${tc.reqs_1h}次)</strong> →</button>`)
               .join('')}
           </div>`
        : ''
    }

    ${
      h.last_error
        ? `<div class="text-detail-box ${h.health_status === 'poisoned' || h.health_status === 'overloaded' ? 'danger' : ''}">
            <div class="text-detail-head">
              <span>最近一次上游异常原文${h.last_error_at ? `（${esc(fmtDateTime(h.last_error_at))}）` : ''}</span>
              <button type="button" class="btn btn-sm" id="copyHealthErrBtn">一键复制</button>
            </div>
            <pre class="text-detail-pre">${esc(h.last_error)}</pre>
          </div>`
        : ''
    }

    <div class="kv-grid" style="margin-bottom:16px;">
      <div class="kv-item"><span>请求量（1m / 1h / 24h）</span><strong class="mono">${h.reqs_1m} / ${h.reqs_1h} / ${h.reqs_24h}</strong></div>
      <div class="kv-item"><span>24h 共用人数</span><strong>${h.active_callers_24h} 人</strong></div>
      <div class="kv-item"><span>24h 官方 429 / 并发或限流触顶</span><strong class="mono">${h.rate_limit_429_24h} / ${h.cap_hits_24h}</strong></div>
      <div class="kv-item"><span>24h 故障 5xx / 内容安全 / 封停</span><strong class="mono">${h.error_5xx_24h} / ${h.content_filter_24h} / ${h.poison_count_24h}</strong></div>
      <div class="kv-item"><span>最近活跃时间</span><strong class="mono">${esc(fmtDateTime(h.last_seen))}</strong></div>
      <div class="kv-item"><span>完整凭证文件</span><button type="button" class="btn btn-sm" id="copyAuthIdBtn" style="align-self:flex-start;margin-top:2px;">复制凭证文件名</button></div>
    </div>

    <h4 style="margin:0 0 8px;font-size:13px;color:var(--text-2);">近 24h 共用该账号的用户（${callers.length} 人，点击查其审计日志）</h4>
    ${
      callers.length === 0
        ? '<div style="font-size:12.5px;color:var(--text-3);margin-bottom:16px;">暂无活跃用户记录</div>'
        : `<div class="chip-list" style="margin-bottom:16px;">
            ${callers.map((name) => `<button type="button" class="chip-btn" data-jump-user="${esc(name)}">${esc(name)} →</button>`).join('')}
          </div>`
    }

    <h4 style="margin:0 0 8px;font-size:13px;color:var(--text-2);">该账号近期关联异常（最多 8 条）</h4>
    ${
      related.length === 0
        ? '<div style="font-size:12.5px;color:var(--text-3);">近期无关联异常记录</div>'
        : related
            .map((inc) => {
              const who = formatCallerDisplay(inc.key_mask, inc.caller_id);
              return `<div style="padding:10px 12px;border:1px solid var(--border);border-radius:8px;margin-bottom:8px;background:var(--surface-subtle);">
                <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:4px;flex-wrap:wrap;">
                  <span>${incidentCategoryBadge(inc.category)} <strong class="mono" style="font-size:12px;">HTTP ${inc.status_code || '—'}</strong> · <strong>${esc(who.primary)}</strong></span>
                  <span class="mono" style="font-size:11.5px;color:var(--text-3);">${esc(fmtDateTime(inc.timestamp))}</span>
                </div>
                <div style="font-family:var(--mono);font-size:11.5px;color:var(--text-2);white-space:pre-wrap;word-break:break-word;">${esc(inc.error_summary)}</div>
              </div>`;
            })
            .join('')
    }
  `;

  openDrawer(
    'OAuth 账号健康详情',
    body,
    '<button type="button" class="btn btn-danger-ghost" id="dismissHealthBtn" style="margin-right:auto;">移除已下线旧号</button><button type="button" class="btn" id="drawerCloseOk">关闭</button>',
  );
  const closeBtn = document.getElementById('drawerCloseOk');
  if (closeBtn) closeBtn.onclick = closeDrawer;

  const dismissBtn = document.getElementById('dismissHealthBtn');
  if (dismissBtn) {
    dismissBtn.onclick = () => {
      openConfirm({
        title: '确认从看板移除该 OAuth 账号记录？',
        danger: true,
        okText: '确认移除',
        message: `适用于已重建渠道或已更换新凭证后清理旧号告警（${h.node_id} / ${h.auth_id}）。此操作仅清空 24h 健康看板与异常缓存，不影响历史审计日志；若该凭证之后仍有新流量，会自动重新出现在看板中。`,
        onConfirm: async () => {
          const q = new URLSearchParams({ node_id: h.node_id, auth_id: h.auth_id });
          await apiRequest('/api/v1/admin/auth-health?' + q.toString(), { method: 'DELETE' });
          toast(`已从看板移除旧号记录（${h.node_id}）`, 'ok');
          closeDrawer();
          await onRefresh();
        },
      });
    };
  }

  const copyErrBtn = document.getElementById('copyHealthErrBtn');
  if (copyErrBtn) {
    copyErrBtn.onclick = async () => {
      const ok = await copyToClipboard(h.last_error || '');
      toast(ok ? '已复制完整异常原文' : '复制失败，请手动选中复制', ok ? 'ok' : 'warn');
    };
  }
  const resumeChBtn = document.getElementById('manualResumeChannelBtn') as HTMLButtonElement | null;
  if (resumeChBtn && h.paused_channel_id) {
    const chId = h.paused_channel_id;
    const chName = h.paused_channel_name || `Channel #${chId}`;
    resumeChBtn.onclick = () => {
      openConfirm({
        title: `确认提前恢复 New API 渠道 #${chId}（${chName}）？`,
        okText: '确认立即恢复',
        message: '将立即把该 New API 渠道重新设为启用状态，并清除当前自动暂停计划。请确认该账号额度已恢复或可承接流量。',
        onConfirm: async () => {
          await apiRequest('/api/v1/admin/newapi/channels/resume', {
            method: 'POST',
            body: { channel_id: chId },
          });
          toast(`已恢复 New API 渠道 #${chId}（${chName}）`, 'ok');
          closeDrawer();
          await onRefresh();
        },
      });
    };
  }
  const copyAuthBtn = document.getElementById('copyAuthIdBtn');
  if (copyAuthBtn) {
    copyAuthBtn.onclick = async () => {
      const ok = await copyToClipboard(h.auth_id);
      toast(ok ? '已复制凭证文件名' : '复制失败', ok ? 'ok' : 'warn');
    };
  }
  document.querySelectorAll<HTMLButtonElement>('[data-jump-user]').forEach((btn) => {
    btn.onclick = () => {
      const u = btn.dataset.jumpUser || '';
      closeDrawer();
      nav.goLogsForQuery(u);
    };
  });
}

function openIncidentDrawer(inc: UpstreamIncident, nav: NavActions): void {
  const who = formatCallerDisplay(inc.key_mask, inc.caller_id);
  const jumpKey = inc.key_mask || inc.caller_id || '';
  const advice = diagnoseIncident(inc);
  const isSevere = advice.tone === 'danger';

  const body = `
    <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:14px;flex-wrap:wrap;">
      <div style="display:flex;align-items:center;gap:8px;">
        ${incidentCategoryBadge(inc.category)}
        <strong class="mono" style="font-size:14px;">HTTP ${inc.status_code || '—'}</strong>
        ${inc.auto_isolated ? '<span class="badge badge-danger">已触发 CPA 自动隔离</span>' : ''}
      </div>
      <span class="mono" style="font-size:12px;color:var(--text-3);">${esc(fmtDateTime(inc.timestamp))}</span>
    </div>

    <div class="advice-box ${advice.tone}">
      <div class="advice-title">${esc(advice.title)}</div>
      <div>${esc(advice.body)}</div>
    </div>

    <div class="text-detail-box ${isSevere ? 'danger' : ''}">
      <div class="text-detail-head">
        <span>上游完整错误原文</span>
        <button type="button" class="btn btn-sm" id="copyIncErrBtn">一键复制</button>
      </div>
      <pre class="text-detail-pre">${esc(inc.error_summary || '—')}</pre>
    </div>

    ${
      inc.trigger_query
        ? `<div class="text-detail-box danger">
            <div class="text-detail-head">
              <span>触发内容安全的用户提问（≤500字 · 仅拒答时留证）</span>
              <button type="button" class="btn btn-sm" id="copyIncQueryBtn">一键复制</button>
            </div>
            <pre class="text-detail-pre">${esc(inc.trigger_query)}</pre>
          </div>`
        : ''
    }

    <div class="kv-grid" style="margin-bottom:14px;">
      <div class="kv-item"><span>触发用户</span><strong>${esc(who.primary)}${who.secondary ? ` <span class="mono" style="font-size:11.5px;color:var(--text-3);">(${esc(who.secondary)})</span>` : ''}</strong></div>
      <div class="kv-item"><span>CPA 节点</span><strong class="mono">${esc(inc.node_id)}</strong></div>
      <div class="kv-item"><span>上游渠道 / 凭证类型</span><strong class="mono">${esc(inc.target_provider || '—')} / ${esc(inc.target_auth_type || '—')}</strong></div>
      <div class="kv-item"><span>客户端 IP / 指纹</span><strong class="mono">${esc(inc.client_ip || '—')} / ${esc(inc.detected_client || '—')}</strong></div>
      <div class="kv-item"><span>请求模型 / 上游模型</span><strong class="mono">${esc(inc.requested_model || '—')} → ${esc(inc.upstream_model || '—')}</strong></div>
      <div class="kv-item"><span>Trace ID</span><strong class="mono">${esc(inc.trace_id || '—')}</strong></div>
      <div class="kv-item" style="grid-column:1 / -1;"><span>完整 OAuth 凭证文件</span><strong class="mono">${esc(inc.target_auth_id || '—')}</strong></div>
      ${inc.request_id ? `<div class="kv-item" style="grid-column:1 / -1;"><span>Request ID</span><strong class="mono">${esc(inc.request_id)}</strong></div>` : ''}
    </div>

    ${
      jumpKey
        ? `<div class="drawer-actions">
            <button type="button" class="btn btn-sm btn-primary" id="incGoRiskBtn">查看该用户详情与处置 →</button>
            <button type="button" class="btn btn-sm" id="incGoLogsBtn">查看该用户审计日志 →</button>
          </div>`
        : ''
    }
  `;

  openDrawer('上游异常溯源详情', body, '<button type="button" class="btn" id="drawerCloseOk">关闭</button>');
  const closeBtn = document.getElementById('drawerCloseOk');
  if (closeBtn) closeBtn.onclick = closeDrawer;

  const copyBtn = document.getElementById('copyIncErrBtn');
  if (copyBtn) {
    copyBtn.onclick = async () => {
      const ok = await copyToClipboard(inc.error_summary || '');
      toast(ok ? '已复制完整错误原文' : '复制失败，请手动选中复制', ok ? 'ok' : 'warn');
    };
  }
  const copyQueryBtn = document.getElementById('copyIncQueryBtn');
  if (copyQueryBtn) {
    copyQueryBtn.onclick = async () => {
      const ok = await copyToClipboard(inc.trigger_query || '');
      toast(ok ? '已复制触发提问内容' : '复制失败，请手动选中复制', ok ? 'ok' : 'warn');
    };
  }
  const goRiskBtn = document.getElementById('incGoRiskBtn');
  if (goRiskBtn) {
    goRiskBtn.onclick = () => {
      closeDrawer();
      nav.goRiskForSearch(jumpKey);
    };
  }
  const goLogsBtn = document.getElementById('incGoLogsBtn');
  if (goLogsBtn) {
    goLogsBtn.onclick = () => {
      closeDrawer();
      nav.goLogsForQuery(jumpKey);
    };
  }
}
