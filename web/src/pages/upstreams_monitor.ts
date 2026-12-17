import { closeDrawer, openDrawer } from '../components/drawer';
import { toast } from '../components/toast';
import { state } from '../store/state';
import type { NavActions, OAuthAuthHealthView, UpstreamIncident } from '../types/guard';
import { copyToClipboard, esc, fmtDateTime, formatCallerDisplay } from '../utils/dom';

function healthBadge(h: OAuthAuthHealthView): string {
  switch (h.health_status) {
    case 'poisoned':
      return '<span class="badge badge-danger">已封禁/投毒</span>';
    case 'overloaded':
      return '<span class="badge badge-danger">过载预警</span>';
    case 'crowded':
      return '<span class="badge badge-warn">偏拥挤</span>';
    default:
      return '<span class="badge badge-ok">健康</span>';
  }
}

function incidentCategoryBadge(cat: string): string {
  switch (cat) {
    case 'poison':
      return '<span class="badge badge-danger">投毒/封禁</span>';
    case 'content_filter':
      return '<span class="badge badge-danger">内容安全</span>';
    case 'rate_limit':
      return '<span class="badge badge-warn">429 限流</span>';
    case 'client_400':
      return '<span class="badge badge-warn">400 异常</span>';
    case 'server_5xx':
      return '<span class="badge badge-danger">5xx 故障</span>';
    default:
      return `<span class="badge badge-neutral">${esc(cat)}</span>`;
  }
}

function shortAuthName(authId?: string): string {
  const s = (authId || '').trim();
  if (!s) return '—';
  // Highlight email or tail when long, full text always available in drawer
  return s.replace(/^claude-[0-9a-f]{8}-/i, 'claude-…-').replace(/^codex-[0-9a-f]{8}-/i, 'codex-…-');
}

export function renderUpstreamsMonitor(container: HTMLElement, onRerender: () => void, nav: NavActions): void {
  const allHealth = state.authHealth || [];
  const allIncidents = state.incidents || [];

  const hStatus = state.healthFilterStatus;
  const hQuery = state.healthFilterSearch.toLowerCase();
  const filteredHealth = allHealth.filter((h) => {
    if (hStatus === 'alert' && h.health_status !== 'poisoned' && h.health_status !== 'overloaded') return false;
    if (hStatus && hStatus !== 'alert' && h.health_status !== hStatus) return false;
    if (hQuery) {
      const hay = `${h.node_id} ${h.provider} ${h.auth_id} ${(h.caller_names || []).join(' ')} ${h.last_error || ''}`.toLowerCase();
      if (!hay.includes(hQuery)) return false;
    }
    return true;
  });

  const iCat = state.incidentFilterCat;
  const iQuery = state.incidentFilterSearch.toLowerCase();
  const filteredIncidents = allIncidents.filter((inc) => {
    if (iCat && inc.category !== iCat) return false;
    if (iQuery) {
      const hay = `${inc.node_id} ${inc.target_provider || ''} ${inc.target_auth_id || ''} ${inc.caller_id || ''} ${inc.key_mask || ''} ${inc.error_summary || ''} ${inc.upstream_model || ''}`.toLowerCase();
      if (!hay.includes(iQuery)) return false;
    }
    return true;
  });

  const alertHealthCount = allHealth.filter((h) => h.health_status === 'poisoned' || h.health_status === 'overloaded').length;

  container.innerHTML = `
    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">上游 OAuth 凭证健康度与拥挤度看板（近 24h）</h3>
          <p class="card-desc">实时监测每张 OAuth 账号的共用人数、请求强度、429 限流、并发顶满与内容安全拦截。点击任意行查看完整凭证详情与共号名单。</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
          <span class="badge ${alertHealthCount > 0 ? 'badge-danger' : 'badge-ok'}">活跃凭证 ${allHealth.length} 张${alertHealthCount > 0 ? ` · ${alertHealthCount} 张告警` : ''}</span>
          <button type="button" class="btn btn-sm" id="goTrafficPolicyBtn">配置限流护栏 →</button>
        </div>
      </div>
      <div class="filter-bar">
        <select id="healthStatusSel">
          <option value=""${hStatus === '' ? ' selected' : ''}>全部状态</option>
          <option value="alert"${hStatus === 'alert' ? ' selected' : ''}>仅封禁 / 过载预警</option>
          <option value="crowded"${hStatus === 'crowded' ? ' selected' : ''}>偏拥挤</option>
          <option value="healthy"${hStatus === 'healthy' ? ' selected' : ''}>健康</option>
        </select>
        <input id="healthSearchInp" type="text" placeholder="搜索节点 / 凭证邮箱 / 共用用户名..." value="${esc(state.healthFilterSearch)}" style="min-width:240px;" />
        ${hStatus || state.healthFilterSearch ? '<button type="button" class="btn btn-sm" id="healthResetBtn">重置</button>' : ''}
      </div>
      ${
        filteredHealth.length === 0
          ? '<div class="empty-state">暂无匹配的 OAuth 凭证记录（新流量进入后自动汇总）</div>'
          : `<div class="table-wrap"><table>
              <thead>
                <tr>
                  <th>节点</th>
                  <th>OAuth 凭证</th>
                  <th>健康状态</th>
                  <th>24h 共用人数</th>
                  <th>1m / 1h / 24h 请求</th>
                  <th>429 / 并发满 / 5xx</th>
                  <th>内容安全 / 封号</th>
                  <th style="min-width:220px;">最近异常</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                ${filteredHealth
                  .map((h, idx) => {
                    const callers = h.caller_names || [];
                    const callerPreview = callers.slice(0, 2).join(', ') + (callers.length > 2 ? ` 等 ${callers.length} 人` : '');
                    return `<tr class="clickable" data-health-row="${idx}">
                      <td class="mono"><strong>${esc(h.node_id)}</strong></td>
                      <td>
                        <div class="mono" style="font-size:12px;font-weight:600;color:var(--text);word-break:break-all;max-width:220px;">${esc(shortAuthName(h.auth_id))}</div>
                        ${h.provider ? `<div class="caller-sub">${esc(h.provider)}</div>` : ''}
                      </td>
                      <td>${healthBadge(h)}</td>
                      <td>
                        <strong style="color:${h.active_callers_24h >= 3 ? 'var(--warn)' : 'var(--text)'};">${h.active_callers_24h} 人</strong>
                        ${callerPreview ? `<div class="caller-sub" style="max-width:170px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(callerPreview)}</div>` : ''}
                      </td>
                      <td class="mono">${h.reqs_1m} / ${h.reqs_1h} / ${h.reqs_24h}</td>
                      <td class="mono">
                        <span style="color:${h.rate_limit_429_24h > 0 ? 'var(--danger)' : 'inherit'};font-weight:${h.rate_limit_429_24h > 0 ? '700' : '400'};">${h.rate_limit_429_24h}</span> /
                        <span style="color:${h.cap_hits_24h > 0 ? 'var(--warn)' : 'inherit'};">${h.cap_hits_24h}</span> /
                        <span style="color:${h.error_5xx_24h > 0 ? 'var(--danger)' : 'inherit'};">${h.error_5xx_24h}</span>
                      </td>
                      <td class="mono">
                        <span style="color:${h.content_filter_24h > 0 ? 'var(--danger)' : 'inherit'};font-weight:${h.content_filter_24h > 0 ? '700' : '400'};">${h.content_filter_24h}</span> /
                        <span style="color:${h.poison_count_24h > 0 ? 'var(--danger)' : 'inherit'};font-weight:${h.poison_count_24h > 0 ? '700' : '400'};">${h.poison_count_24h}</span>
                      </td>
                      <td style="max-width:280px;"><div class="clamp-2">${esc(h.last_error || '—')}</div></td>
                      <td><button type="button" class="btn btn-sm btn-ghost" data-health-btn="${idx}">详情</button></td>
                    </tr>`;
                  })
                  .join('')}
              </tbody>
            </table></div>`
      }
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">上游 OAuth 异常与投毒事件流（全集群汇总）</h3>
          <p class="card-desc">实时捕获 401/403 封号、内容安全审查、代理故障、429 限流与 5xx 异常。点击任意事件展开完整错误原文并一键复制排查。</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
          <span class="badge badge-neutral">共 ${filteredIncidents.length} / ${allIncidents.length} 条</span>
          <button type="button" class="btn btn-sm" id="goRiskPolicyBtn">溯源隔离策略 →</button>
        </div>
      </div>
      <div class="filter-bar">
        <select id="incCatSel">
          <option value=""${iCat === '' ? ' selected' : ''}>全部类别</option>
          <option value="poison"${iCat === 'poison' ? ' selected' : ''}>投毒 / 封禁</option>
          <option value="content_filter"${iCat === 'content_filter' ? ' selected' : ''}>内容安全</option>
          <option value="rate_limit"${iCat === 'rate_limit' ? ' selected' : ''}>429 限流</option>
          <option value="client_400"${iCat === 'client_400' ? ' selected' : ''}>400 异常</option>
          <option value="server_5xx"${iCat === 'server_5xx' ? ' selected' : ''}>5xx 故障</option>
        </select>
        <input id="incSearchInp" type="text" placeholder="搜索节点 / 用户名 / 凭证 / 错误关键词..." value="${esc(state.incidentFilterSearch)}" style="min-width:260px;" />
        ${iCat || state.incidentFilterSearch ? '<button type="button" class="btn btn-sm" id="incResetBtn">重置</button>' : ''}
      </div>
      ${
        filteredIncidents.length === 0
          ? '<div class="empty-state">当前筛选条件下无上游异常或投毒事件</div>'
          : `<div class="table-wrap"><table>
              <thead>
                <tr>
                  <th>时间</th>
                  <th>节点</th>
                  <th>类别 / 状态码</th>
                  <th>上游凭证</th>
                  <th>归因用户</th>
                  <th style="min-width:260px;">错误摘要</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                ${filteredIncidents
                  .map((inc, idx) => {
                    const who = formatCallerDisplay(inc.key_mask, inc.caller_id);
                    return `<tr class="clickable" data-inc-row="${idx}">
                      <td class="mono" style="white-space:nowrap;">${esc(fmtDateTime(inc.timestamp))}</td>
                      <td class="mono"><strong>${esc(inc.node_id)}</strong></td>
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
            </table></div>`
      }
    </div>
  `;

  (container.querySelector('#goTrafficPolicyBtn') as HTMLButtonElement).onclick = () => nav.goPage('policy_traffic');
  (container.querySelector('#goRiskPolicyBtn') as HTMLButtonElement).onclick = () => nav.goPage('policy_risk');

  (container.querySelector('#healthStatusSel') as HTMLSelectElement).onchange = (e) => {
    state.healthFilterStatus = (e.target as HTMLSelectElement).value;
    onRerender();
  };
  const hInp = container.querySelector('#healthSearchInp') as HTMLInputElement;
  hInp.onkeydown = (e) => {
    if (e.key === 'Enter') {
      state.healthFilterSearch = hInp.value.trim();
      onRerender();
    }
  };
  hInp.onchange = () => {
    state.healthFilterSearch = hInp.value.trim();
    onRerender();
  };
  const hReset = container.querySelector('#healthResetBtn') as HTMLButtonElement | null;
  if (hReset) {
    hReset.onclick = () => {
      state.healthFilterStatus = '';
      state.healthFilterSearch = '';
      onRerender();
    };
  }

  (container.querySelector('#incCatSel') as HTMLSelectElement).onchange = (e) => {
    state.incidentFilterCat = (e.target as HTMLSelectElement).value;
    onRerender();
  };
  const iInp = container.querySelector('#incSearchInp') as HTMLInputElement;
  iInp.onkeydown = (e) => {
    if (e.key === 'Enter') {
      state.incidentFilterSearch = iInp.value.trim();
      onRerender();
    }
  };
  iInp.onchange = () => {
    state.incidentFilterSearch = iInp.value.trim();
    onRerender();
  };
  const iReset = container.querySelector('#incResetBtn') as HTMLButtonElement | null;
  if (iReset) {
    iReset.onclick = () => {
      state.incidentFilterCat = '';
      state.incidentFilterSearch = '';
      onRerender();
    };
  }

  const openHealth = (idx: number): void => {
    const h = filteredHealth[idx];
    if (h) openAuthHealthDrawer(h, allIncidents, nav);
  };
  container.querySelectorAll<HTMLElement>('[data-health-row]').forEach((row) => {
    row.onclick = () => openHealth(Number(row.dataset.healthRow));
  });
  container.querySelectorAll<HTMLButtonElement>('[data-health-btn]').forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      openHealth(Number(btn.dataset.healthBtn));
    };
  });

  const openInc = (idx: number): void => {
    const inc = filteredIncidents[idx];
    if (inc) openIncidentDrawer(inc, nav);
  };
  container.querySelectorAll<HTMLElement>('[data-inc-row]').forEach((row) => {
    row.onclick = () => openInc(Number(row.dataset.incRow));
  });
  container.querySelectorAll<HTMLButtonElement>('[data-inc-btn]').forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      openInc(Number(btn.dataset.incBtn));
    };
  });
}

function openAuthHealthDrawer(h: OAuthAuthHealthView, allIncidents: UpstreamIncident[], nav: NavActions): void {
  const callers = h.caller_names || [];
  const related = allIncidents
    .filter((inc) => inc.node_id === h.node_id && inc.target_auth_id === h.auth_id)
    .slice(0, 8);

  const body = `
    <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;margin-bottom:14px;">
      <div style="min-width:0;">
        <div class="mono" style="font-size:14px;font-weight:700;word-break:break-all;">${esc(h.auth_id)}</div>
        <div style="font-size:12px;color:var(--text-3);margin-top:3px;">节点 <strong class="mono">${esc(h.node_id)}</strong> · 渠道 <strong class="mono">${esc(h.provider || '—')}</strong></div>
      </div>
      ${healthBadge(h)}
    </div>

    ${
      h.last_error
        ? `<div class="text-detail-box ${h.health_status === 'poisoned' || h.health_status === 'overloaded' ? 'danger' : ''}">
            <div class="text-detail-head">
              <span>最近一次上游异常原文${h.last_error_at ? `（${esc(fmtDateTime(h.last_error_at))}）` : ''}</span>
              <button type="button" class="btn btn-sm" id="copyHealthErrBtn">复制全文</button>
            </div>
            <pre class="text-detail-pre">${esc(h.last_error)}</pre>
          </div>`
        : ''
    }

    <div class="kv-grid" style="margin-bottom:16px;">
      <div class="kv-item"><span>请求量（1m / 1h / 24h）</span><strong class="mono">${h.reqs_1m} / ${h.reqs_1h} / ${h.reqs_24h}</strong></div>
      <div class="kv-item"><span>24h 共用人数</span><strong>${h.active_callers_24h} 人</strong></div>
      <div class="kv-item"><span>24h 429 限流 / 并发顶满</span><strong class="mono">${h.rate_limit_429_24h} / ${h.cap_hits_24h}</strong></div>
      <div class="kv-item"><span>24h 5xx / 内容安全 / 封号</span><strong class="mono">${h.error_5xx_24h} / ${h.content_filter_24h} / ${h.poison_count_24h}</strong></div>
      <div class="kv-item"><span>最近活跃时间</span><strong class="mono">${esc(fmtDateTime(h.last_seen))}</strong></div>
      <div class="kv-item"><span>完整凭证标识</span><button type="button" class="btn btn-sm" id="copyAuthIdBtn" style="align-self:flex-start;margin-top:2px;">复制凭证文件名</button></div>
    </div>

    <h4 style="margin:0 0 8px;font-size:13px;color:var(--text-2);">近 24h 共用该凭证的用户（${callers.length} 人，点击查其日志）</h4>
    ${
      callers.length === 0
        ? '<div style="font-size:12.5px;color:var(--text-3);margin-bottom:16px;">暂无活跃用户记录</div>'
        : `<div class="chip-list" style="margin-bottom:16px;">
            ${callers.map((name) => `<button type="button" class="chip-btn" data-jump-user="${esc(name)}">${esc(name)} →</button>`).join('')}
          </div>`
    }

    <h4 style="margin:0 0 8px;font-size:13px;color:var(--text-2);">该凭证近期关联异常（最多 8 条）</h4>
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

  openDrawer('OAuth 凭证健康详情', body, '<button type="button" class="btn" id="drawerCloseOk">关闭</button>');
  const closeBtn = document.getElementById('drawerCloseOk');
  if (closeBtn) closeBtn.onclick = closeDrawer;

  const copyErrBtn = document.getElementById('copyHealthErrBtn');
  if (copyErrBtn) {
    copyErrBtn.onclick = async () => {
      const ok = await copyToClipboard(h.last_error || '');
      toast(ok ? '已复制完整异常原文' : '复制失败，请手动选中复制', ok ? 'ok' : 'warn');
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
  const isSevere = inc.category === 'poison' || inc.category === 'content_filter' || inc.category === 'server_5xx';

  const body = `
    <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:14px;flex-wrap:wrap;">
      <div style="display:flex;align-items:center;gap:8px;">
        ${incidentCategoryBadge(inc.category)}
        <strong class="mono" style="font-size:14px;">HTTP ${inc.status_code || '—'}</strong>
        ${inc.auto_isolated ? '<span class="badge badge-danger">已触发 CPA 自动隔离</span>' : ''}
      </div>
      <span class="mono" style="font-size:12px;color:var(--text-3);">${esc(fmtDateTime(inc.timestamp))}</span>
    </div>

    <div class="text-detail-box ${isSevere ? 'danger' : ''}">
      <div class="text-detail-head">
        <span>完整错误原文</span>
        <button type="button" class="btn btn-sm" id="copyIncErrBtn">一键复制</button>
      </div>
      <pre class="text-detail-pre">${esc(inc.error_summary || '—')}</pre>
    </div>

    <div class="kv-grid" style="margin-bottom:14px;">
      <div class="kv-item"><span>归因用户</span><strong>${esc(who.primary)}${who.secondary ? ` <span class="mono" style="font-size:11.5px;color:var(--text-3);">(${esc(who.secondary)})</span>` : ''}</strong></div>
      <div class="kv-item"><span>CPA 节点</span><strong class="mono">${esc(inc.node_id)}</strong></div>
      <div class="kv-item"><span>上游渠道 / 凭证类型</span><strong class="mono">${esc(inc.target_provider || '—')} / ${esc(inc.target_auth_type || '—')}</strong></div>
      <div class="kv-item"><span>客户端 IP / 指纹</span><strong class="mono">${esc(inc.client_ip || '—')} / ${esc(inc.detected_client || '—')}</strong></div>
      <div class="kv-item"><span>请求模型 / 上游模型</span><strong class="mono">${esc(inc.requested_model || '—')} → ${esc(inc.upstream_model || '—')}</strong></div>
      <div class="kv-item"><span>Trace ID</span><strong class="mono">${esc(inc.trace_id || '—')}</strong></div>
      <div class="kv-item" style="grid-column:1 / -1;"><span>完整 OAuth 凭证文件名</span><strong class="mono">${esc(inc.target_auth_id || '—')}</strong></div>
      ${inc.request_id ? `<div class="kv-item" style="grid-column:1 / -1;"><span>Request ID</span><strong class="mono">${esc(inc.request_id)}</strong></div>` : ''}
    </div>

    ${
      jumpKey
        ? `<div class="drawer-actions">
            <button type="button" class="btn btn-sm btn-primary" id="incGoRiskBtn">查看该用户风险画像 →</button>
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
