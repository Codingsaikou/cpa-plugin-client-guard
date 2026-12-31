import { downloadExport } from '../api/client';
import { closeDrawer, openDrawer } from '../components/drawer';
import { toast } from '../components/toast';
import { state } from '../store/state';
import type { NavActions, TelemetryEvent } from '../types/guard';
import { copyToClipboard, esc, fmtDateTime, formatCallerDisplay } from '../utils/dom';
import { auditActionBadge } from '../utils/labels';

export function renderLogs(
  container: HTMLElement,
  onQueryEvents: () => Promise<void>,
  nav: NavActions,
): void {
  const page = state.eventsPage;
  const pageLimit = state.logLimit > 0 ? state.logLimit : page.limit > 0 ? page.limit : 50;
  const pageOffset = typeof page.offset === 'number' && Number.isFinite(page.offset) ? page.offset : state.logOffset;
  const totalPages = Math.max(1, Math.ceil((page.total || 0) / pageLimit));
  const currentPageNum = Math.min(totalPages, Math.floor(pageOffset / pageLimit) + 1);
  const hasFilters = Boolean(state.logFilterNode || state.logFilterAction || state.logFilterQuery);
  const busy = state.logsLoading;
  const nodes = Array.from(
    new Set([
      ...(state.overview?.nodes || []).map((n) => n.node_id),
      ...(page.nodes || []),
    ]),
  ).sort();

  container.innerHTML = `
    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">全集群拦截与审计日志</h3>
          <p class="card-desc">持久化存储于控制面数据库，支持跨所有 CPA 节点统一检索与导出（不区分大小写）。点击任意记录展开完整原因与原始事件。</p>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
          <button type="button" class="btn btn-sm" id="logExportCsv">导出 CSV</button>
          <button type="button" class="btn btn-sm" id="logExportJsonl">导出 JSONL</button>
        </div>
      </div>

      <div class="filter-bar">
        <select id="logNodeSel" style="min-width:120px;">
          <option value="">全部节点</option>
          ${nodes.map((nid) => `<option value="${esc(nid)}"${state.logFilterNode === nid ? ' selected' : ''}>${esc(nid)}</option>`).join('')}
        </select>
        <select id="logActSel" style="min-width:140px;">
          <option value="">全部动作</option>
          <option value="reject"${state.logFilterAction === 'reject' ? ' selected' : ''}>已拦截</option>
          <option value="rate_limit"${state.logFilterAction === 'rate_limit' ? ' selected' : ''}>已限流 (429)</option>
          <option value="fallback"${state.logFilterAction === 'fallback' ? ' selected' : ''}>自动切备用号</option>
          <option value="audit"${state.logFilterAction === 'audit' ? ' selected' : ''}>仅记录（观察）</option>
          <option value="upstream_poison"${state.logFilterAction === 'upstream_poison' ? ' selected' : ''}>账号被封 / 失效</option>
          <option value="upstream_content_filter"${state.logFilterAction === 'upstream_content_filter' ? ' selected' : ''}>内容安全审查</option>
          <option value="upstream_content_filter_banned"${state.logFilterAction === 'upstream_content_filter_banned' ? ' selected' : ''}>内容安全·已自动封禁</option>
          <option value="upstream_error"${state.logFilterAction === 'upstream_error' ? ' selected' : ''}>上游 / 代理故障</option>
          <option value="channel_auto_paused"${state.logFilterAction === 'channel_auto_paused' ? ' selected' : ''}>渠道自动休眠</option>
          <option value="channel_dead_paused"${state.logFilterAction === 'channel_dead_paused' ? ' selected' : ''}>渠道熔断停用</option>
          <option value="channel_auto_resumed"${state.logFilterAction === 'channel_auto_resumed' ? ' selected' : ''}>渠道自动恢复</option>
        </select>
        <input id="logQueryInp" type="text" placeholder="搜索用户名 / IP / 原因 / 凭证..." value="${esc(state.logFilterQuery)}" style="min-width:230px;" />
        <button type="button" class="btn btn-sm btn-primary" id="logSearchBtn" ${busy ? 'disabled' : ''}>${busy ? '查询中...' : '查询'}</button>
        ${hasFilters ? `<button type="button" class="btn btn-sm" id="logResetBtn" ${busy ? 'disabled' : ''}>重置筛选</button>` : ''}
        ${busy ? '<span class="loading-hint">正在加载数据...</span>' : ''}
      </div>

      ${
        page.events.length === 0
          ? `<div class="empty-state ${busy ? 'table-loading' : ''}">
              <div>${busy ? '正在查询审计日志...' : '暂无符合条件的审计日志记录'}</div>
              ${hasFilters && !busy ? '<button type="button" class="btn btn-sm" id="logEmptyResetBtn" style="margin-top:10px;">清空筛选查看全部日志</button>' : ''}
            </div>`
          : `<div class="table-wrap ${busy ? 'table-loading' : ''}"><table>
              <thead>
                <tr>
                  <th>时间</th>
                  <th>节点</th>
                  <th>用户 / 调用方</th>
                  <th>客户端</th>
                  <th>上游渠道</th>
                  <th>动作</th>
                  <th style="min-width:260px;">原因摘要</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                ${page.events
                  .map((ev, idx) => {
                    const who = formatCallerDisplay(ev.caller_display, ev.caller_id);
                    const summary = ev.reason || ev.error_summary || '—';
                    return `<tr class="clickable" data-ev-row="${idx}">
                      <td class="mono" style="white-space:nowrap;">${esc(fmtDateTime(ev.ts))}</td>
                      <td class="mono" style="white-space:nowrap;"><strong>${esc(ev.node_id)}</strong></td>
                      <td>
                        <div class="caller-primary">${esc(who.primary)}</div>
                        ${who.secondary ? `<div class="caller-sub">${esc(who.secondary)}</div>` : ''}
                      </td>
                      <td style="white-space:nowrap;">${esc(ev.detected_client || '—')}${ev.spoofed ? ' <span class="badge badge-danger">伪造</span>' : ''}</td>
                      <td class="mono">${esc(ev.provider || '—')}</td>
                      <td style="white-space:nowrap;">${auditActionBadge(ev.action || ev.kind)}</td>
                      <td style="max-width:340px;"><div class="clamp-2">${esc(summary)}</div></td>
                      <td><button type="button" class="btn btn-sm btn-ghost" data-ev-idx="${idx}">详情</button></td>
                    </tr>`;
                  })
                  .join('')}
              </tbody>
            </table></div>
            <div class="pager-bar">
              <span>共 ${page.total} 条记录 · 第 ${currentPageNum} / ${totalPages} 页（第 ${pageOffset + 1} ~ ${Math.min(pageOffset + page.events.length, page.total)} 条）</span>
              <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                <select id="logLimitSel" style="width:auto;height:30px;padding:0 8px;font-size:12px;" ${busy ? 'disabled' : ''}>
                  <option value="50"${pageLimit === 50 ? ' selected' : ''}>50 条/页</option>
                  <option value="100"${pageLimit === 100 ? ' selected' : ''}>100 条/页</option>
                  <option value="200"${pageLimit === 200 ? ' selected' : ''}>200 条/页</option>
                </select>
                <button type="button" class="btn btn-sm" id="logFirstBtn" ${busy || pageOffset <= 0 ? 'disabled' : ''}>首页</button>
                <button type="button" class="btn btn-sm" id="logPrevBtn" ${busy || pageOffset <= 0 ? 'disabled' : ''}>上一页</button>
                <button type="button" class="btn btn-sm" id="logNextBtn" ${busy || pageOffset + pageLimit >= page.total ? 'disabled' : ''}>下一页</button>
                <button type="button" class="btn btn-sm" id="logLastBtn" ${busy || pageOffset + pageLimit >= page.total ? 'disabled' : ''}>末页</button>
              </div>
            </div>`
      }
    </div>
  `;

  const exportParams: Record<string, string> = {};
  if (state.logFilterNode) exportParams.node_id = state.logFilterNode;
  if (state.logFilterAction) exportParams.action = state.logFilterAction;
  if (state.logFilterQuery) exportParams.q = state.logFilterQuery;
  (container.querySelector('#logExportCsv') as HTMLButtonElement).onclick = () => {
    void downloadExport({ ...exportParams, format: 'csv' }, 'client-guard-v3-audit.csv').catch((err) =>
      toast(err instanceof Error ? err.message : '导出失败', 'err'),
    );
  };
  (container.querySelector('#logExportJsonl') as HTMLButtonElement).onclick = () => {
    void downloadExport({ ...exportParams, format: 'jsonl' }, 'client-guard-v3-audit.jsonl').catch((err) =>
      toast(err instanceof Error ? err.message : '导出失败', 'err'),
    );
  };

  const doSearch = async (): Promise<void> => {
    state.logFilterNode = (container.querySelector('#logNodeSel') as HTMLSelectElement).value;
    state.logFilterAction = (container.querySelector('#logActSel') as HTMLSelectElement).value;
    state.logFilterQuery = (container.querySelector('#logQueryInp') as HTMLInputElement).value.trim();
    state.logOffset = 0;
    try {
      await onQueryEvents();
    } catch (err) {
      toast(err instanceof Error ? err.message : '查询日志失败', 'err');
    }
  };
  const doReset = async (): Promise<void> => {
    state.logFilterNode = '';
    state.logFilterAction = '';
    state.logFilterQuery = '';
    state.logOffset = 0;
    try {
      await onQueryEvents();
    } catch (err) {
      toast(err instanceof Error ? err.message : '重置失败', 'err');
    }
  };

  (container.querySelector('#logNodeSel') as HTMLSelectElement).onchange = () => void doSearch();
  (container.querySelector('#logActSel') as HTMLSelectElement).onchange = () => void doSearch();
  (container.querySelector('#logSearchBtn') as HTMLButtonElement).onclick = () => void doSearch();
  (container.querySelector('#logQueryInp') as HTMLInputElement).onkeydown = (e) => {
    if (e.key === 'Enter') void doSearch();
  };
  const resetBtn = container.querySelector('#logResetBtn') as HTMLButtonElement | null;
  if (resetBtn) resetBtn.onclick = () => void doReset();
  const emptyResetBtn = container.querySelector('#logEmptyResetBtn') as HTMLButtonElement | null;
  if (emptyResetBtn) emptyResetBtn.onclick = () => void doReset();

  const goOffset = async (nextOffset: number): Promise<void> => {
    state.logOffset = Math.max(0, nextOffset);
    try {
      await onQueryEvents();
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } catch (err) {
      toast(err instanceof Error ? err.message : '翻页失败', 'err');
    }
  };
  const limitSel = container.querySelector('#logLimitSel') as HTMLSelectElement | null;
  if (limitSel) {
    limitSel.onchange = () => {
      state.logLimit = Number(limitSel.value) || 50;
      void goOffset(0);
    };
  }
  const first = container.querySelector('#logFirstBtn') as HTMLButtonElement | null;
  if (first) first.onclick = () => void goOffset(0);
  const prev = container.querySelector('#logPrevBtn') as HTMLButtonElement | null;
  if (prev) prev.onclick = () => void goOffset(Math.max(0, pageOffset - pageLimit));
  const next = container.querySelector('#logNextBtn') as HTMLButtonElement | null;
  if (next) next.onclick = () => void goOffset(pageOffset + pageLimit);
  const last = container.querySelector('#logLastBtn') as HTMLButtonElement | null;
  if (last) last.onclick = () => void goOffset(Math.max(0, (totalPages - 1) * pageLimit));

  const openEv = (idx: number): void => {
    const ev = page.events[idx];
    if (ev) openEventDrawer(ev, nav);
  };
  container.querySelectorAll<HTMLElement>('[data-ev-row]').forEach((row) => {
    row.onclick = () => openEv(Number(row.dataset.evRow));
  });
  container.querySelectorAll<HTMLButtonElement>('[data-ev-idx]').forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      openEv(Number(btn.dataset.evIdx));
    };
  });
}

function openEventDrawer(ev: TelemetryEvent, nav: NavActions): void {
  const who = formatCallerDisplay(ev.caller_display, ev.caller_id);
  const fullReason = ev.reason || ev.error_summary || '';
  const isDanger =
    ev.action === 'reject' ||
    ev.action === 'rate_limit' ||
    ev.action === 'upstream_poison' ||
    ev.action === 'upstream_content_filter' ||
    ev.action === 'upstream_content_filter_banned';
  const rawJSON = JSON.stringify(ev, null, 2);
  const jumpKey = ev.caller_display || ev.caller_id || '';

  const body = `
    <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:14px;flex-wrap:wrap;">
      <div style="display:flex;align-items:center;gap:8px;">
        ${auditActionBadge(ev.action || ev.kind)}
        ${ev.status_code ? `<strong class="mono" style="font-size:13px;">HTTP ${ev.status_code}</strong>` : ''}
        ${ev.spoofed ? '<span class="badge badge-danger">疑似伪造客户端</span>' : ''}
      </div>
      <span class="mono" style="font-size:12px;color:var(--text-3);">${esc(fmtDateTime(ev.ts))}</span>
    </div>

    ${
      fullReason
        ? `<div class="text-detail-box ${isDanger ? 'danger' : ''}">
            <div class="text-detail-head">
              <span>完整原因 / 错误全文</span>
              <button type="button" class="btn btn-sm" id="copyEvReasonBtn">一键复制</button>
            </div>
            <pre class="text-detail-pre">${esc(fullReason)}</pre>
          </div>`
        : ''
    }

    ${
      ev.trigger_query
        ? `<div class="text-detail-box danger">
            <div class="text-detail-head">
              <span>触发内容安全的用户提问（≤500字 · 仅拒答时留证）</span>
              <button type="button" class="btn btn-sm" id="copyEvQueryBtn">一键复制</button>
            </div>
            <pre class="text-detail-pre">${esc(ev.trigger_query)}</pre>
          </div>`
        : ''
    }

    <div class="kv-grid" style="margin-bottom:14px;">
      <div class="kv-item"><span>调用方</span><strong>${esc(who.primary)}${who.secondary ? ` <span class="mono" style="font-size:11.5px;color:var(--text-3);">(${esc(who.secondary)})</span>` : ''}</strong></div>
      <div class="kv-item"><span>CPA 节点</span><strong class="mono">${esc(ev.node_id)}</strong></div>
      <div class="kv-item"><span>客户端 IP / 网段</span><strong class="mono">${esc(ev.client_ip || '—')}${ev.subnet ? ` (${esc(ev.subnet)})` : ''}</strong></div>
      <div class="kv-item"><span>识别客户端</span><strong>${esc(ev.detected_client || '—')}</strong></div>
      <div class="kv-item"><span>上游渠道 / 模型</span><strong class="mono">${esc(ev.provider || '—')} · ${esc(ev.model || '—')}</strong></div>
      <div class="kv-item"><span>Trace ID</span><strong class="mono">${esc(ev.trace_id || '—')}</strong></div>
      ${ev.auth_id ? `<div class="kv-item" style="grid-column:1 / -1;"><span>上游凭证</span><strong class="mono">${esc(ev.auth_id)}</strong></div>` : ''}
    </div>

    ${
      jumpKey
        ? `<div class="drawer-actions" style="margin-bottom:14px;">
            <button type="button" class="btn btn-sm btn-primary" id="evGoRiskBtn">查看该用户详情与处置 →</button>
          </div>`
        : ''
    }

    <details class="adv-details">
      <summary>展开完整原始 JSON 事件</summary>
      <div style="display:flex;justify-content:flex-end;margin-bottom:6px;">
        <button type="button" class="btn btn-sm" id="copyEvJsonBtn">复制 JSON</button>
      </div>
      <pre class="code-box" style="margin-top:0;max-height:320px;">${esc(rawJSON)}</pre>
    </details>
  `;

  openDrawer('审计事件详情', body, '<button type="button" class="btn" id="drawerCloseOk">关闭</button>');
  const closeBtn = document.getElementById('drawerCloseOk');
  if (closeBtn) closeBtn.onclick = closeDrawer;

  const copyReasonBtn = document.getElementById('copyEvReasonBtn');
  if (copyReasonBtn) {
    copyReasonBtn.onclick = async () => {
      const ok = await copyToClipboard(fullReason);
      toast(ok ? '已复制完整原因全文' : '复制失败', ok ? 'ok' : 'warn');
    };
  }
  const copyQueryBtn = document.getElementById('copyEvQueryBtn');
  if (copyQueryBtn) {
    copyQueryBtn.onclick = async () => {
      const ok = await copyToClipboard(ev.trigger_query || '');
      toast(ok ? '已复制触发提问内容' : '复制失败', ok ? 'ok' : 'warn');
    };
  }
  const copyJsonBtn = document.getElementById('copyEvJsonBtn');
  if (copyJsonBtn) {
    copyJsonBtn.onclick = async () => {
      const ok = await copyToClipboard(rawJSON);
      toast(ok ? '已复制原始 JSON' : '复制失败', ok ? 'ok' : 'warn');
    };
  }
  const goRiskBtn = document.getElementById('evGoRiskBtn');
  if (goRiskBtn) {
    goRiskBtn.onclick = () => {
      closeDrawer();
      nav.goRiskForSearch(jumpKey);
    };
  }
}
