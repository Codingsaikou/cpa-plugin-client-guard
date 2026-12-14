import { apiFetch, apiFetchBlob, mgmtBase } from '../api/client';
import { openDrawer } from '../components/drawer';
import { openConfirm } from '../components/modal';
import { toast } from '../components/toast';
import { LOG_PAGE_SIZE, buildLogQueryParams, loadAll, loadEvents, store } from '../store/state';
import { $button, $el, $input, $select, esc } from '../utils/dom';
import { ACTION_LABELS, DRIVER_LABELS, actionBadgeClass, fmtClient, fmtTag, fmtTime } from '../utils/format';

export function logsTemplate(): string {
  return `
<section id="page-logs" class="page hidden">
  <div class="card">
    <div class="filter-bar">
      <select id="logFilterRange" style="min-width:100px;">
        <option value="">全部时间</option>
        <option value="1d">近 24 小时</option>
        <option value="7d">近 7 天</option>
        <option value="30d">近 30 天</option>
      </select>
      <select id="logFilterNode" style="min-width:110px;">
        <option value="">全部节点</option>
      </select>
      <select id="logFilterAction">
        <option value="">全部动作</option>
        <option value="reject">拒绝 (403)</option>
        <option value="rate_limit">限流 (429)</option>
        <option value="degrade">降级</option>
        <option value="fallback">切备用</option>
        <option value="audit">仅记录</option>
        <option value="upstream_poison">上游投毒/吊销</option>
        <option value="upstream_error">上游异常</option>
      </select>
      <select id="logFilterClient">
        <option value="">全部客户端</option>
        <option value="claude-code">Claude Code</option>
        <option value="codex">Codex</option>
        <option value="gemini-cli">Gemini CLI</option>
        <option value="generic">通用/未知</option>
      </select>
      <input id="logFilterProvider" type="text" placeholder="渠道 (claude)" style="width:120px; min-width:100px;" />
      <input id="logFilterKey" type="text" placeholder="关键词 / 密钥 / 用户" style="width:165px;" />
      <button id="logQueryBtn" type="button" class="btn btn-primary btn-sm">查询</button>
      <div style="margin-left:auto;" class="toolbar">
        <span id="logStorageBadge" class="badge b-muted">内存</span>
        <button id="logExportCSV" type="button" class="btn btn-sm">导出 CSV</button>
        <button id="logExportJSONL" type="button" class="btn btn-sm">导出 JSONL</button>
        <label class="switch"><input id="logAutoRefresh" type="checkbox" /><span class="switch-track"></span><span>自动刷新</span></label>
        <button id="logClearBtn" type="button" class="btn btn-danger-ghost btn-sm">清空</button>
      </div>
    </div>
    <div class="card-body flush">
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>时间</th>
              <th>节点</th>
              <th>阶段</th>
              <th>动作</th>
              <th>密钥 / 用户</th>
              <th>识别客户端</th>
              <th>目标渠道</th>
              <th>命中规则</th>
            </tr>
          </thead>
          <tbody id="logsTableBody"></tbody>
        </table>
      </div>
      <div class="pager-bar">
        <span id="logPagerInfo">共 0 条</span>
        <div class="toolbar">
          <button id="logPrevBtn" type="button" class="btn btn-sm">上一页</button>
          <button id="logNextBtn" type="button" class="btn btn-sm">下一页</button>
        </div>
      </div>
    </div>
  </div>
</section>`;
}

export function renderLogs(): void {
  const badge = $el('logStorageBadge');
  badge.className =
    'badge ' +
    (store.lastEventsDriver === 'postgres' || store.lastEventsDriver === 'mysql'
      ? 'b-primary'
      : store.lastEventsDriver === 'sqlite'
        ? 'b-ok'
        : 'b-muted');
  badge.textContent = DRIVER_LABELS[store.lastEventsDriver] || store.lastEventsDriver;

  const nodeSel = $select('logFilterNode');
  const curNode = nodeSel.value;
  const nodeOpts = ['<option value="">全部节点</option>'].concat(
    (store.lastEventsNodes || []).map(
      (n) => '<option value="' + esc(n) + '"' + (n === curNode ? ' selected' : '') + '>' + esc(n) + '</option>',
    ),
  );
  nodeSel.innerHTML = nodeOpts.join('');

  $el('logsTableBody').innerHTML = !store.lastEvents.length
    ? '<tr><td colspan="8" class="empty">暂无匹配的拦截或审计日志</td></tr>'
    : store.lastEvents
        .map((ev, i) => {
          const spoof = !!(ev.claimed_client && ev.claimed_client !== ev.detected_client);
          const phase = ev.phase === 'before_auth' ? '准入' : ev.phase === 'after_auth' ? '出口' : ev.phase || '-';
          const act = ev.effective_action || '';
          return (
            '<tr class="clickable" data-open-log="' +
            i +
            '">' +
            '<td class="mono faint" style="white-space:nowrap; font-size:12px;">' +
            esc(fmtTime(ev.timestamp)) +
            '</td>' +
            '<td><span class="mini-tag mono">' +
            esc(ev.node_id || '-') +
            '</span></td>' +
            '<td><span class="mini-tag">' +
            esc(phase) +
            '</span></td>' +
            '<td><span class="badge ' +
            actionBadgeClass(act) +
            '">' +
            esc(ACTION_LABELS[act] || act) +
            '</span></td>' +
            '<td><span class="mono">' +
            esc(ev.key_mask || '-') +
            '</span>' +
            (ev.key_label ? '<div class="faint" style="font-size:11px;">' + esc(ev.key_label) + '</div>' : '') +
            '</td>' +
            '<td><strong>' +
            esc(fmtClient(ev.detected_client)) +
            '</strong>' +
            (spoof ? ' <span class="badge b-danger">伪造</span>' : '') +
            '</td>' +
            '<td class="mono">' +
            esc(ev.target_provider || '-') +
            (ev.target_auth_type ? ' <span class="mini-tag">' + esc(ev.target_auth_type) + '</span>' : '') +
            '</td>' +
            '<td style="max-width:240px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">' +
            esc(ev.matched_rule || '-') +
            '</td>' +
            '</tr>'
          );
        })
        .join('');

  const totalPages = Math.max(1, Math.ceil(store.lastEventsTotal / LOG_PAGE_SIZE));
  const curPage = Math.floor(store.logPageOffset / LOG_PAGE_SIZE) + 1;
  $el('logPagerInfo').textContent = '共 ' + store.lastEventsTotal + ' 条 · 第 ' + curPage + ' / ' + totalPages + ' 页';
  $button('logPrevBtn').disabled = store.logPageOffset <= 0;
  $button('logNextBtn').disabled = store.logPageOffset + LOG_PAGE_SIZE >= store.lastEventsTotal;
}

export function openLogDrawer(idx: number): void {
  const ev = store.lastEvents[idx];
  if (!ev) return;
  const sigs = (ev.matched_signals || []).map((s) => '<span class="mini-tag mono">' + esc(s) + '</span>').join('') || '<span class="faint">无</span>';
  const confs = (ev.conflict_signals || []).map((s) => '<span class="mini-tag t-risk mono">' + esc(s) + '</span>').join('');
  const rtags = (ev.risk_tags || []).map((t) => '<span class="mini-tag t-risk">' + esc(fmtTag(t)) + '</span>').join('');
  const act = ev.effective_action || '';
  const body =
    '<div style="display:flex; align-items:center; justify-content:space-between; margin-bottom:14px;">' +
    '<span class="badge ' +
    actionBadgeClass(act) +
    '" style="font-size:12px; padding:4px 10px;">' +
    esc(ACTION_LABELS[act] || act) +
    '</span>' +
    '<span class="mono faint" style="font-size:12px;">' +
    esc(fmtTime(ev.timestamp)) +
    '</span>' +
    '</div>' +
    '<dl class="sim-kv" style="gap:10px 12px;">' +
    '<dt>所属节点</dt><dd class="mono">' +
    esc(ev.node_id || '-') +
    '</dd>' +
    '<dt>触发阶段</dt><dd>' +
    esc(ev.phase === 'before_auth' ? '准入阶段' : '上游出口阶段') +
    '</dd>' +
    '<dt>命中规则</dt><dd class="mono">' +
    esc(ev.matched_rule || '-') +
    '</dd>' +
    '<dt>判定原因</dt><dd>' +
    esc(ev.reason || '-') +
    '</dd>' +
    '<dt>请求密钥</dt><dd class="mono">' +
    esc(ev.key_mask || '-') +
    (ev.key_label ? '（' + esc(ev.key_label) + '）' : '') +
    '</dd>' +
    '<dt>调用方 / IP</dt><dd class="mono">' +
    esc(ev.caller_id || '-') +
    (ev.client_ip ? ' · ' + esc(ev.client_ip) : '') +
    '</dd>' +
    '<dt>识别客户端</dt><dd><strong>' +
    esc(fmtClient(ev.detected_client)) +
    '</strong>（可信度：' +
    esc(ev.confidence || '-') +
    '）' +
    (ev.claimed_client && ev.claimed_client !== ev.detected_client
      ? ' <span class="badge b-danger">伪造声称 ' + esc(ev.claimed_client) + '</span>'
      : '') +
    '</dd>' +
    '<dt>请求模型</dt><dd class="mono">' +
    esc(ev.requested_model || '-') +
    '</dd>' +
    '<dt>目标上游</dt><dd class="mono">' +
    esc(ev.target_provider || '-') +
    (ev.target_auth_type ? ' · ' + esc(ev.target_auth_type) : '') +
    '</dd>' +
    (ev.risk_score
      ? '<dt>行为风险分</dt><dd><strong>' +
        ev.risk_score +
        '</strong> · <div class="tag-row" style="margin-top:4px;">' +
        rtags +
        '</div></dd>'
      : '') +
    '</dl>' +
    '<div class="section-label"><span>识别特征</span></div><div class="tag-row">' +
    sigs +
    '</div>' +
    (confs ? '<div class="section-label"><span style="color:var(--danger);">伪造冲突证据</span></div><div class="tag-row">' + confs + '</div>' : '');
  openDrawer('事件详情 #' + (ev.id || ''), body);
}

async function downloadLogsExport(format: 'csv' | 'jsonl'): Promise<void> {
  const q = buildLogQueryParams(true);
  q.set('format', format);
  try {
    const blob = await apiFetchBlob(mgmtBase + '/events/export?' + q.toString());
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'client-guard-audit.' + format;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(a.href);
    toast('已导出 ' + format.toUpperCase() + ' 审计日志', 'ok');
  } catch (err) {
    toast('导出失败：' + (err instanceof Error ? err.message : String(err)), 'err');
  }
}

export function bindLogs(): void {
  $button('logQueryBtn').onclick = () => {
    store.logPageOffset = 0;
    void loadEvents().then(() => toast('日志已更新', 'ok'));
  };
  (['logFilterAction', 'logFilterClient', 'logFilterRange', 'logFilterNode'] as const).forEach((id) => {
    $select(id).addEventListener('change', () => {
      store.logPageOffset = 0;
      void loadEvents();
    });
  });
  (['logFilterProvider', 'logFilterKey'] as const).forEach((id) => {
    $input(id).addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        store.logPageOffset = 0;
        void loadEvents();
      }
    });
  });
  $button('logPrevBtn').onclick = () => {
    store.logPageOffset = Math.max(0, store.logPageOffset - LOG_PAGE_SIZE);
    void loadEvents();
  };
  $button('logNextBtn').onclick = () => {
    if (store.logPageOffset + LOG_PAGE_SIZE < store.lastEventsTotal) {
      store.logPageOffset += LOG_PAGE_SIZE;
      void loadEvents();
    }
  };
  $button('logExportCSV').onclick = () => {
    void downloadLogsExport('csv');
  };
  $button('logExportJSONL').onclick = () => {
    void downloadLogsExport('jsonl');
  };
  $input('logAutoRefresh').onchange = (e) => {
    if (store.autoRefreshTimer !== null) {
      window.clearInterval(store.autoRefreshTimer);
      store.autoRefreshTimer = null;
    }
    if ((e.target as HTMLInputElement).checked) {
      store.autoRefreshTimer = window.setInterval(() => {
        if (store.currentPage === 'logs') void loadEvents();
      }, 10000);
      toast('已开启每 10 秒自动刷新', 'ok');
    }
  };
  $button('logClearBtn').onclick = () => {
    openConfirm({
      title: '清空审计日志与统计',
      message: '该操作会清空当前存储中的审计日志与本节点统计计数（不影响生效中的封禁名单），且无法撤销。',
      okText: '确认清空',
      danger: true,
      onConfirm: async () => {
        await apiFetch(mgmtBase + '/events/clear', { method: 'POST' });
        store.logPageOffset = 0;
        await loadAll(store.dirty);
        toast('日志与统计已清空', 'ok');
      },
    });
  };
}
