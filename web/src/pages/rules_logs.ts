import { downloadExport } from '../api/client';
import { closeDrawer, openDrawer } from '../components/drawer';
import { toast } from '../components/toast';
import { markDirty, state } from '../store/state';
import type { GlobalMode, TelemetryEvent } from '../types/guard';
import { esc } from '../utils/dom';

export function renderRulesLogs(
  container: HTMLElement,
  onRerender: () => void,
  onQueryEvents: () => Promise<void>,
): void {
  const tab = state.rulesLogsTab;
  container.innerHTML = `
    <div style="display:flex;gap:8px;margin-bottom:16px;">
      <button type="button" class="btn ${tab === 'rules' ? 'btn-primary' : ''}" id="tabRulesBtn">风控策略配置</button>
      <button type="button" class="btn ${tab === 'logs' ? 'btn-primary' : ''}" id="tabLogsBtn">全集群审计日志 (${state.eventsPage.total})</button>
    </div>
    <div id="rulesLogsBody"></div>
  `;

  (container.querySelector('#tabRulesBtn') as HTMLButtonElement).onclick = () => {
    state.rulesLogsTab = 'rules';
    onRerender();
  };
  (container.querySelector('#tabLogsBtn') as HTMLButtonElement).onclick = async () => {
    state.rulesLogsTab = 'logs';
    await onQueryEvents();
    onRerender();
  };

  const body = container.querySelector('#rulesLogsBody') as HTMLElement;
  if (tab === 'rules') {
    renderPolicyEditor(body, onRerender);
  } else {
    renderLogsView(body, onQueryEvents);
  }
}

function renderPolicyEditor(container: HTMLElement, onRerender: () => void): void {
  const pol = state.policyDraft;
  if (!pol) {
    container.innerHTML = '<div class="empty-state">策略加载中...</div>';
    return;
  }

  const modeCards: Array<{ val: GlobalMode; title: string; desc: string }> = [
    { val: 'audit', title: '仅观察模式（首周推荐）', desc: '全集群照常采集、评分与告警，但不执行任何拦截或降级，零业务风险。' },
    { val: 'enforce', title: '拦截生效模式', desc: '命中隔离、伪造客户端、上游不匹配或 OAuth 满载时立即生效处置。' },
    { val: 'bypass', title: '全局紧急旁路', desc: '一键放行全部流量，仅保留心跳状态，用于极端故障演练或排查。' },
  ];

  const knownNodes = Array.from(
    new Set([
      ...(state.overview?.nodes || []).map((n) => n.node_id),
      ...Object.keys(pol.node_modes || {}),
    ]),
  ).sort();
  const nodeModes = pol.node_modes || {};
  const overrideCount = Object.keys(nodeModes).length;

  container.innerHTML = `
    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">全集群总阀门</h3>
          <p class="card-desc">默认对全部在线 CPA 节点生效；也支持下方按节点/渠道单独覆盖（例如仅对 <code>cpa-i</code> 开启拦截），保存后 3 秒内广播（当前策略版本 v${state.policyRev}）</p>
        </div>
        <button type="button" class="btn btn-sm" id="openWhitelistBtn">白名单与自定义规则 (${(pol.whitelist_callers || []).length})</button>
      </div>
      <div class="mode-grid">
        ${modeCards
          .map(
            (m) => `<button type="button" class="mode-card ${pol.global_mode === m.val ? 'active' : ''}" data-set-mode="${m.val}">
              <div class="mode-card-title">${m.title}</div>
              <div class="mode-card-desc">${m.desc}</div>
            </button>`,
          )
          .join('')}
      </div>
      <div style="margin-top:16px;padding:14px;border-radius:10px;border:1px solid var(--border);background:var(--surface-subtle);">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:10px;flex-wrap:wrap;">
          <div>
            <div style="font-size:13px;font-weight:600;color:var(--text);">分节点 / 分渠道独立模式覆盖（灰度拦截）${overrideCount > 0 ? ` <span class="badge badge-info">已覆盖 ${overrideCount} 个节点</span>` : ''}</div>
            <div style="font-size:12px;color:var(--text-3);margin-top:2px;">未单独设置的节点自动跟随上方全局模式；可先挑单个渠道节点（如 <code>cpa-i</code>）切为「拦截生效」做灰度验证，其他节点不受影响。</div>
          </div>
          ${overrideCount > 0 ? '<button type="button" class="btn btn-sm" id="clearNodeModesBtn">全部恢复跟随全局</button>' : ''}
        </div>
        ${
          knownNodes.length === 0
            ? '<div style="font-size:12px;color:var(--text-3);">暂无在线 CPA 节点</div>'
            : `<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:8px;">
                ${knownNodes
                  .map((nid) => {
                    const ov: string = nodeModes[nid] || '';
                    const borderStyle =
                      ov === 'enforce'
                        ? 'border-color:#fca5a5;background:#fff5f5;'
                        : ov === 'audit'
                          ? 'border-color:#93c5fd;background:#eff6ff;'
                          : ov === 'bypass'
                            ? 'border-color:#cbd5e1;background:#f8fafc;'
                            : 'border-color:var(--border);background:#fff;';
                    return `<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding:7px 10px;border-radius:8px;border:1px solid;${borderStyle}">
                      <span class="mono" style="font-size:12px;font-weight:600;color:var(--text);">${esc(nid)}</span>
                      <select data-node-mode="${esc(nid)}" style="width:auto;min-width:102px;height:28px;padding:0 6px;font-size:12px;">
                        <option value=""${ov === '' ? ' selected' : ''}>跟随全局</option>
                        <option value="audit"${ov === 'audit' ? ' selected' : ''}>仅观察</option>
                        <option value="enforce"${ov === 'enforce' ? ' selected' : ''}>拦截生效</option>
                        <option value="bypass"${ov === 'bypass' ? ' selected' : ''}>全局旁路</option>
                      </select>
                    </div>`;
                  })
                  .join('')}
              </div>`
        }
      </div>
      <div class="form-row-3" style="margin-top:16px;">
        <div class="field">
          <label>客户端伪造检测严格度</label>
          <select id="polDetLevel">
            <option value="strict"${pol.detection_level === 'strict' ? ' selected' : ''}>严格（校验 Header + Body 冲突，推荐）</option>
            <option value="standard"${pol.detection_level === 'standard' ? ' selected' : ''}>标准（校验官方 Header + UserID 格式）</option>
            <option value="loose"${pol.detection_level === 'loose' ? ' selected' : ''}>宽松（仅 UA 前缀）</option>
          </select>
        </div>
        <div class="field">
          <label>拦截返回详情</label>
          <select id="polErrDetail">
            <option value="detailed"${pol.error_detail_mode === 'detailed' ? ' selected' : ''}>详细原因（便于排查）</option>
            <option value="generic"${pol.error_detail_mode === 'generic' ? ' selected' : ''}>通用脱敏文案</option>
          </select>
        </div>
        <div class="field">
          <label>拦截 HTTP 状态码</label>
          <input id="polRejectCode" type="number" min="400" max="499" value="${pol.reject_status_code}" />
        </div>
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-head">
          <div>
            <h3 class="card-title">多 IP 并发共享检测（反拼车 / 反多人共用）</h3>
            <p class="card-desc">仅惩罚“短时间跨网段同时并发”，不误伤出差/手机切 Wi-Fi 的串行漫游</p>
          </div>
          <label style="font-size:13px;"><input id="miEn" type="checkbox" ${pol.multi_ip.enabled ? 'checked' : ''} /> 启用</label>
        </div>
        <div class="form-row-2">
          <div class="field"><label>并发重叠判定窗口（秒）</label><input id="miOverlap" type="number" min="5" value="${pol.multi_ip.overlap_seconds}" /></div>
          <div class="field"><label>统计滑动窗口（分钟）</label><input id="miWin" type="number" min="1" value="${pol.multi_ip.window_minutes}" /></div>
          <div class="field"><label>关注级并发网段数（+20分）</label><input id="miWarn" type="number" min="2" value="${pol.multi_ip.warn_concurrent_subnets}" /></div>
          <div class="field"><label>滥用级并发网段数（+40分）</label><input id="miAbuse" type="number" min="2" value="${pol.multi_ip.abuse_concurrent_subnets}" /></div>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <h3 class="card-title">二次反代 / 号商中转识别</h3>
            <p class="card-desc">通过设备 ID 爆炸、UA 漂移、代理透传头与云机房 IP 捕捉外部中转站</p>
          </div>
          <label style="font-size:13px;"><input id="apEn" type="checkbox" ${pol.anti_proxy.enabled ? 'checked' : ''} /> 启用</label>
        </div>
        <div class="form-row-2">
          <div class="field"><label>24h 最大不同设备 ID 数（+35分）</label><input id="apDev" type="number" min="1" value="${pol.anti_proxy.max_device_ids_24h}" /></div>
          <div class="field"><label>10m 最大 UA 变体数（+25分）</label><input id="apUA" type="number" min="1" value="${pol.anti_proxy.max_ua_variants_10m}" /></div>
        </div>
        <div class="field" style="margin-top:8px;">
          <label><input id="apHdr" type="checkbox" ${pol.anti_proxy.detect_proxy_headers ? 'checked' : ''} /> 检测代理透传头（Via / Forwarded / 多跳公网 XFF，+30分）</label>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <h3 class="card-title">被动反蒸馏与自动化脚本识别</h3>
            <p class="card-desc">零额外 LLM 成本，基于多节点聚合的缓存命中率、单轮占比、工具占比和节奏 CV 综合打分</p>
          </div>
          <label style="font-size:13px;"><input id="adEn" type="checkbox" ${pol.anti_distill.enabled ? 'checked' : ''} /> 启用</label>
        </div>
        <div class="form-row-3">
          <div class="field"><label>最少样本数</label><input id="adMin" type="number" min="3" value="${pol.anti_distill.min_samples}" /></div>
          <div class="field"><label>低缓存命中红线</label><input id="adCache" type="number" step="0.05" min="0" max="1" value="${pol.anti_distill.low_cache_hit_ratio}" /></div>
          <div class="field"><label>高单轮占比红线</label><input id="adSingle" type="number" step="0.05" min="0" max="1" value="${pol.anti_distill.high_single_turn_ratio}" /></div>
          <div class="field"><label>低工具调用红线</label><input id="adTool" type="number" step="0.05" min="0" max="1" value="${pol.anti_distill.low_tool_usage_ratio}" /></div>
          <div class="field"><label>机械节奏 CV 红线</label><input id="adCV" type="number" step="0.05" min="0" max="1" value="${pol.anti_distill.low_interval_cv}" /></div>
          <div class="field"><label>24h 活跃小时红线</label><input id="adHrs" type="number" min="6" max="24" value="${pol.anti_distill.max_active_hours_24h}" /></div>
          <div class="field"><label>高输出/输入比红线（含缓存总 Prompt）</label><input id="adOutIn" type="number" step="0.05" min="0.05" max="10" value="${pol.anti_distill.high_output_input_ratio}" /></div>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <h3 class="card-title">自动风险评分处置阈值（仅作用于 CPA 侧）</h3>
            <p class="card-desc">达标后自动下发 CPA 侧降级/临时隔离快照；NewAPI 永久封号始终由管理员人工点击确认</p>
          </div>
        </div>
        <div class="form-row-2">
          <div class="field"><label>关注分数线</label><input id="thWarn" type="number" min="1" max="100" value="${pol.thresholds.warn_score}" /></div>
          <div class="field"><label>CPA 自动降级避让 OAuth 分数线</label><input id="thDeg" type="number" min="1" max="100" value="${pol.thresholds.degrade_score}" /></div>
          <div class="field"><label>CPA 自动临时隔离分数线</label><input id="thBlk" type="number" min="1" max="100" value="${pol.thresholds.block_score}" /></div>
          <div class="field"><label>自动临时隔离时长（分钟）</label><input id="thBanMin" type="number" min="5" value="${pol.thresholds.auto_ban_minutes}" /></div>
        </div>
      </div>
    </div>
  `;

  container.querySelectorAll<HTMLButtonElement>('[data-set-mode]').forEach((btn) => {
    btn.onclick = () => {
      pol.global_mode = btn.dataset.setMode as GlobalMode;
      markDirty();
      onRerender();
    };
  });

  container.querySelectorAll<HTMLSelectElement>('[data-node-mode]').forEach((sel) => {
    sel.onchange = () => {
      const nid = sel.dataset.nodeMode || '';
      if (!nid) return;
      if (!pol.node_modes) pol.node_modes = {};
      const val = sel.value as GlobalMode | '';
      if (!val) {
        delete pol.node_modes[nid];
      } else {
        pol.node_modes[nid] = val;
      }
      markDirty();
      onRerender();
    };
  });
  const clearNmBtn = container.querySelector('#clearNodeModesBtn') as HTMLButtonElement | null;
  if (clearNmBtn) {
    clearNmBtn.onclick = () => {
      pol.node_modes = {};
      markDirty();
      onRerender();
    };
  }

  const bindNum = (id: string, cb: (n: number) => void): void => {
    (container.querySelector('#' + id) as HTMLInputElement).onchange = (e) => {
      cb(Number((e.target as HTMLInputElement).value));
      markDirty();
    };
  };
  const bindChk = (id: string, cb: (b: boolean) => void): void => {
    (container.querySelector('#' + id) as HTMLInputElement).onchange = (e) => {
      cb((e.target as HTMLInputElement).checked);
      markDirty();
    };
  };

  (container.querySelector('#polDetLevel') as HTMLSelectElement).onchange = (e) => {
    pol.detection_level = (e.target as HTMLSelectElement).value as typeof pol.detection_level;
    markDirty();
  };
  (container.querySelector('#polErrDetail') as HTMLSelectElement).onchange = (e) => {
    pol.error_detail_mode = (e.target as HTMLSelectElement).value as typeof pol.error_detail_mode;
    markDirty();
  };
  bindNum('polRejectCode', (v) => (pol.reject_status_code = v || 403));

  bindChk('miEn', (b) => (pol.multi_ip.enabled = b));
  bindNum('miOverlap', (v) => (pol.multi_ip.overlap_seconds = Math.max(5, v || 60)));
  bindNum('miWin', (v) => (pol.multi_ip.window_minutes = Math.max(1, v || 10)));
  bindNum('miWarn', (v) => (pol.multi_ip.warn_concurrent_subnets = Math.max(2, v || 2)));
  bindNum('miAbuse', (v) => (pol.multi_ip.abuse_concurrent_subnets = Math.max(2, v || 3)));

  bindChk('apEn', (b) => (pol.anti_proxy.enabled = b));
  bindNum('apDev', (v) => (pol.anti_proxy.max_device_ids_24h = Math.max(1, v || 4)));
  bindNum('apUA', (v) => (pol.anti_proxy.max_ua_variants_10m = Math.max(1, v || 3)));
  bindChk('apHdr', (b) => (pol.anti_proxy.detect_proxy_headers = b));

  bindChk('adEn', (b) => (pol.anti_distill.enabled = b));
  bindNum('adMin', (v) => (pol.anti_distill.min_samples = Math.max(3, v || 12)));
  bindNum('adCache', (v) => (pol.anti_distill.low_cache_hit_ratio = v));
  bindNum('adSingle', (v) => (pol.anti_distill.high_single_turn_ratio = v));
  bindNum('adTool', (v) => (pol.anti_distill.low_tool_usage_ratio = v));
  bindNum('adCV', (v) => (pol.anti_distill.low_interval_cv = v));
  bindNum('adHrs', (v) => (pol.anti_distill.max_active_hours_24h = Math.max(6, v || 18)));
  bindNum('adOutIn', (v) => (pol.anti_distill.high_output_input_ratio = v || 0.6));

  bindNum('thWarn', (v) => (pol.thresholds.warn_score = Math.max(1, v || 40)));
  bindNum('thDeg', (v) => (pol.thresholds.degrade_score = Math.max(1, v || 60)));
  bindNum('thBlk', (v) => (pol.thresholds.block_score = Math.max(1, v || 80)));
  bindNum('thBanMin', (v) => (pol.thresholds.auto_ban_minutes = Math.max(5, v || 60)));

  (container.querySelector('#openWhitelistBtn') as HTMLButtonElement).onclick = () => openWhitelistDrawer(onRerender);
}

function openWhitelistDrawer(onRerender: () => void): void {
  const pol = state.policyDraft;
  if (!pol) return;
  const body = `
    <div class="field">
      <label>免检白名单调用方（每行一个，支持 <code>user:42</code> 或 <code>tk_xxx</code>）</label>
      <textarea id="wlCallers" rows="5" placeholder="user:1">${esc((pol.whitelist_callers || []).join('\n'))}</textarea>
    </div>
    <div class="field">
      <label>云机房 CIDR 列表（命中加 +20 反代风险分，每行一个 CIDR）</label>
      <textarea id="wlCIDRs" rows="4" placeholder="198.51.100.0/24">${esc((pol.anti_proxy.datacenter_cidrs || []).join('\n'))}</textarea>
    </div>
    <div class="field">
      <label>调用方身份透传 Header 优先级（每行一个）</label>
      <textarea id="wlCallerHdrs" rows="3">${esc((pol.caller_id_headers || ['X-Guard-Caller-Id']).join('\n'))}</textarea>
    </div>
    <div class="field">
      <label>客户端真实 IP Header 优先级（每行一个）</label>
      <textarea id="wlIPHdrs" rows="3">${esc((pol.trusted_ip_headers || ['X-Guard-Real-IP', 'CF-Connecting-IP', 'X-Real-IP', 'X-Forwarded-For']).join('\n'))}</textarea>
    </div>
  `;
  openDrawer(
    '白名单与接入透传配置',
    body,
    '<button type="button" class="btn" id="wlCancel">取消</button><button type="button" class="btn btn-primary" id="wlSave">应用到草稿</button>',
  );
  (document.getElementById('wlCancel') as HTMLButtonElement).onclick = closeDrawer;
  (document.getElementById('wlSave') as HTMLButtonElement).onclick = () => {
    const parseLines = (id: string): string[] =>
      (document.getElementById(id) as HTMLTextAreaElement).value
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean);
    pol.whitelist_callers = parseLines('wlCallers');
    pol.anti_proxy.datacenter_cidrs = parseLines('wlCIDRs');
    pol.caller_id_headers = parseLines('wlCallerHdrs');
    pol.trusted_ip_headers = parseLines('wlIPHdrs');
    markDirty();
    closeDrawer();
    onRerender();
    toast('已更新白名单与透传配置，请保存生效', 'ok');
  };
}

function renderLogsView(container: HTMLElement, onQueryEvents: () => Promise<void>): void {
  const page = state.eventsPage;
  const pageLimit = page.limit > 0 ? page.limit : 50;
  const pageOffset = typeof page.offset === 'number' && Number.isFinite(page.offset) ? page.offset : state.logOffset;
  const totalPages = Math.max(1, Math.ceil((page.total || 0) / pageLimit));
  const currentPageNum = Math.min(totalPages, Math.floor(pageOffset / pageLimit) + 1);
  const hasFilters = Boolean(state.logFilterNode || state.logFilterAction || state.logFilterQuery);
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
          <p class="card-desc">持久化存储于控制面数据库，支持跨所有 CPA 节点统一检索与导出（大小写不敏感）</p>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
          <select id="logNodeSel" style="width:120px;">
            <option value="">全部节点</option>
            ${nodes.map((nid) => `<option value="${esc(nid)}"${state.logFilterNode === nid ? ' selected' : ''}>${esc(nid)}</option>`).join('')}
          </select>
          <select id="logActSel" style="width:130px;">
            <option value="">全部动作</option>
            <option value="reject"${state.logFilterAction === 'reject' ? ' selected' : ''}>拒绝拦截</option>
            <option value="rate_limit"${state.logFilterAction === 'rate_limit' ? ' selected' : ''}>429 限流</option>
            <option value="fallback"${state.logFilterAction === 'fallback' ? ' selected' : ''}>平滑回退</option>
            <option value="audit"${state.logFilterAction === 'audit' ? ' selected' : ''}>仅记录</option>
            <option value="upstream_poison"${state.logFilterAction === 'upstream_poison' ? ' selected' : ''}>上游投毒</option>
            <option value="upstream_content_filter"${state.logFilterAction === 'upstream_content_filter' ? ' selected' : ''}>内容安全</option>
            <option value="upstream_error"${state.logFilterAction === 'upstream_error' ? ' selected' : ''}>上游异常</option>
          </select>
          <input id="logQueryInp" type="text" placeholder="搜索用户 / IP / 原因..." value="${esc(state.logFilterQuery)}" style="width:190px;" />
          <button type="button" class="btn btn-sm btn-primary" id="logSearchBtn">查询</button>
          ${hasFilters ? '<button type="button" class="btn btn-sm" id="logResetBtn">重置</button>' : ''}
          <button type="button" class="btn btn-sm" id="logExportCsv">导出 CSV</button>
          <button type="button" class="btn btn-sm" id="logExportJsonl">导出 JSONL</button>
        </div>
      </div>

      ${
        page.events.length === 0
          ? '<div class="empty-state">暂无符合条件的审计日志记录</div>'
          : `<div class="table-wrap"><table>
              <thead>
                <tr><th>时间</th><th>节点</th><th>用户 / 调用方</th><th>客户端</th><th>上游渠道</th><th>动作</th><th>说明</th><th></th></tr>
              </thead>
              <tbody>
                ${page.events
                  .map(
                    (ev, idx) => `<tr>
                      <td class="mono">${esc(new Date(ev.ts).toLocaleString('zh-CN', { hour12: false }))}</td>
                      <td class="mono">${esc(ev.node_id)}</td>
                      <td class="mono">${esc(ev.caller_display || ev.caller_id || '—')}</td>
                      <td>${esc(ev.detected_client || '—')}${ev.spoofed ? ' <span class="badge badge-danger">伪造</span>' : ''}</td>
                      <td class="mono">${esc(ev.provider || '—')}</td>
                      <td><span class="badge ${ev.action === 'reject' || ev.action === 'rate_limit' || ev.action === 'upstream_poison' || ev.action === 'upstream_content_filter' ? 'badge-danger' : ev.action === 'fallback' || ev.action === 'audit' ? 'badge-warn' : 'badge-neutral'}">${esc(ev.action || ev.kind)}</span></td>
                      <td style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(ev.reason || ev.error_summary || '')}">${esc(ev.reason || ev.error_summary || '—')}</td>
                      <td><button type="button" class="btn btn-sm btn-ghost" data-ev-idx="${idx}">详情</button></td>
                    </tr>`,
                  )
                  .join('')}
              </tbody>
            </table></div>
            <div style="display:flex;justify-content:space-between;align-items:center;margin-top:12px;font-size:13px;color:var(--text-3);">
              <span>共 ${page.total} 条记录 · 第 ${currentPageNum} / ${totalPages} 页（第 ${pageOffset + 1} ~ ${Math.min(pageOffset + page.events.length, page.total)} 条）</span>
              <div style="display:flex;gap:8px;">
                <button type="button" class="btn btn-sm" id="logPrevBtn" ${pageOffset <= 0 ? 'disabled' : ''}>上一页</button>
                <button type="button" class="btn btn-sm" id="logNextBtn" ${pageOffset + pageLimit >= page.total ? 'disabled' : ''}>下一页</button>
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
  (container.querySelector('#logNodeSel') as HTMLSelectElement).onchange = () => void doSearch();
  (container.querySelector('#logActSel') as HTMLSelectElement).onchange = () => void doSearch();
  (container.querySelector('#logSearchBtn') as HTMLButtonElement).onclick = () => void doSearch();
  (container.querySelector('#logQueryInp') as HTMLInputElement).onkeydown = (e) => {
    if (e.key === 'Enter') void doSearch();
  };
  const resetBtn = container.querySelector('#logResetBtn') as HTMLButtonElement | null;
  if (resetBtn) {
    resetBtn.onclick = async () => {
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
  }

  const prev = container.querySelector('#logPrevBtn') as HTMLButtonElement | null;
  if (prev) {
    prev.onclick = async () => {
      state.logOffset = Math.max(0, pageOffset - pageLimit);
      try {
        await onQueryEvents();
      } catch (err) {
        toast(err instanceof Error ? err.message : '翻页失败', 'err');
      }
    };
  }
  const next = container.querySelector('#logNextBtn') as HTMLButtonElement | null;
  if (next) {
    next.onclick = async () => {
      state.logOffset = pageOffset + pageLimit;
      try {
        await onQueryEvents();
      } catch (err) {
        toast(err instanceof Error ? err.message : '翻页失败', 'err');
      }
    };
  }

  container.querySelectorAll<HTMLButtonElement>('[data-ev-idx]').forEach((btn) => {
    btn.onclick = () => {
      const ev = page.events[Number(btn.dataset.evIdx)];
      if (ev) openEventDrawer(ev);
    };
  });
}

function openEventDrawer(ev: TelemetryEvent): void {
  const body = `
    <div class="kv-grid" style="margin-bottom:14px;">
      <div class="kv-item"><span>时间</span><strong class="mono">${esc(ev.ts)}</strong></div>
      <div class="kv-item"><span>CPA 节点</span><strong class="mono">${esc(ev.node_id)}</strong></div>
      <div class="kv-item"><span>调用方</span><strong class="mono">${esc(ev.caller_display || ev.caller_id || '—')}</strong></div>
      <div class="kv-item"><span>客户端 IP / 网段</span><strong class="mono">${esc(ev.client_ip || '—')} (${esc(ev.subnet || '—')})</strong></div>
      <div class="kv-item"><span>识别客户端</span><strong>${esc(ev.detected_client || '—')}</strong></div>
      <div class="kv-item"><span>上游渠道 / 凭证</span><strong class="mono">${esc(ev.provider || '—')} / ${esc(ev.auth_id || '—')}</strong></div>
      <div class="kv-item"><span>模型</span><strong class="mono">${esc(ev.model || '—')}</strong></div>
      <div class="kv-item"><span>执行动作</span><strong>${esc(ev.action || ev.kind)}</strong></div>
    </div>
    <div style="font-size:12px;color:var(--text-3);margin-bottom:6px;">完整原始 JSON 事件</div>
    <pre style="margin:0;padding:12px;border-radius:8px;background:#0f172a;color:#e2e8f0;font-size:12px;overflow:auto;max-height:360px;">${esc(JSON.stringify(ev, null, 2))}</pre>
  `;
  openDrawer('审计事件详情', body);
}
