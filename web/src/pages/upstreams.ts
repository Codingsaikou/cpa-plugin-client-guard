import { renderClientChipsHTML } from '../components/clientChips';
import { closeDrawer, openDrawer } from '../components/drawer';
import { mountTagEditor } from '../components/tagEditor';
import { toast } from '../components/toast';
import { allClients, loadUpstreamIncidents, setDirty, store } from '../store/state';
import type { UpstreamPolicyRule } from '../types/guard';
import { $button, $el, $input, $select, deepClone, esc } from '../utils/dom';
import { ACTION_LABELS, LEVEL_LABELS, SCOPE_LABELS, UP_CAT_LABELS, actionBadgeClass, fmtClient, fmtTime } from '../utils/format';
import { renderDashboard } from './dashboard';

export function upstreamsTemplate(): string {
  return `
<section id="page-upstreams" class="page hidden">
  <div class="cascade-strip">
    <span class="muted">生效逻辑：</span>
    <span class="cascade-node"><span class="cascade-num">1</span>单密钥「免检上游 / 上游覆盖」优先</span>
    <span class="cascade-arrow">→</span>
    <span class="cascade-node active"><span class="cascade-num">2</span>渠道专属规则</span>
    <span class="cascade-arrow">→</span>
    <span class="cascade-node"><span class="cascade-num">3</span>全局上游默认</span>
  </div>

  <div class="info-strip">
    <strong>最后一道保险丝：</strong>不管前面哪把密钥进来，发往 OAuth 订阅渠道前必须匹配对应客户端（防止漏配密钥绑定，或支持一把全能密钥同时使用多种客户端而不串号）。
  </div>

  <div class="card">
    <div class="card-head">
      <h2 class="card-title">上游渠道保护规则</h2>
      <button id="addUpstreamBtn" type="button" class="btn btn-primary">+ 新增渠道规则</button>
    </div>
    <div class="card-body flush">
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>上游渠道</th>
              <th>凭证池</th>
              <th>保护范围</th>
              <th>允许客户端</th>
              <th>检测强度</th>
              <th>违例动作</th>
              <th style="text-align:right;">操作</th>
            </tr>
          </thead>
          <tbody id="upstreamBody"></tbody>
        </table>
      </div>
    </div>
  </div>

  <div class="card">
    <div class="card-head">
      <div class="toolbar">
        <h2 class="card-title">上游 OAuth 异常溯源与防投毒</h2>
        <span id="upPoisonBadge" class="badge b-muted">正常</span>
      </div>
      <div class="toolbar">
        <label class="switch"><input id="upMonEnabled" type="checkbox" /><span class="switch-track"></span><span id="upMonEnabledLabel">已开启</span></label>
        <button id="upMonEditBtn" type="button" class="btn btn-sm">配置参数</button>
        <button id="upIncReloadBtn" type="button" class="btn btn-sm">刷新</button>
      </div>
    </div>
    <div class="filter-bar" style="justify-content:space-between;">
      <div class="toolbar" id="upMonSummaryPills">
        <span class="mini-tag" id="upMonAlertTag">投毒秒告警：开启</span>
        <span class="mini-tag" id="upMonIsoTag">自动隔离：关闭</span>
        <span class="mini-tag" id="upMonErrCount">累计错误：0</span>
        <span class="mini-tag" id="upMonPoisonCount">疑似投毒/吊销：0</span>
      </div>
      <select id="upIncCatFilter" style="min-width:120px;">
        <option value="">全部分类</option>
        <option value="poison">投毒 / 吊销</option>
        <option value="client_400">客户端 4xx</option>
        <option value="rate_limit">上游 429</option>
        <option value="server_5xx">上游 5xx</option>
      </select>
    </div>
    <div class="card-body flush">
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>时间</th>
              <th>分类</th>
              <th>受害凭证</th>
              <th>肇事调用方</th>
              <th>客户端 / IP</th>
              <th>HTTP / 模型</th>
              <th>报错摘要</th>
              <th style="text-align:right;">操作</th>
            </tr>
          </thead>
          <tbody id="upIncidentsBody"></tbody>
        </table>
      </div>
    </div>
  </div>

  <details class="adv-details">
    <summary>术语速查：两道关口与 OAuth 保护说明</summary>
    <div class="guide-grid">
      <div class="guide-item">
        <div class="guide-item-title">进门关 vs 出门关</div>
        <p class="guide-item-desc">「密钥绑定」是进门关，管用户拿的密钥配不配他的工具；「上游保护」是出门关，在发往上游账号前一刻兜底保护珍贵的订阅号。</p>
      </div>
      <div class="guide-item">
        <div class="guide-item-title">仅 OAuth vs 全部凭证</div>
        <p class="guide-item-desc">如果你后台全是 OAuth 订阅号，两者效果一致；若混放了按量付费 API Key / 兼容中转 Key，选「仅 OAuth」可只保护易封号的订阅号。</p>
      </div>
      <div class="guide-item">
        <div class="guide-item-title">免检上游 / 上游单独动作</div>
        <p class="guide-item-desc">收在单密钥抽屉的「高级选项」里。「免检」给内部调试密钥发通行证；「单独动作」可让指定大客户密钥违例时切备用号而非直接拒绝。</p>
      </div>
    </div>
  </details>
</section>`;
}

export function renderUpstreams(): void {
  const cfg = store.currentConfig;
  if (!cfg) return;
  const providers = Object.keys(cfg.upstream_rules).sort();
  const gLvl = cfg.detection_level || 'standard';
  $el('upstreamBody').innerHTML = !providers.length
    ? '<tr><td colspan="7" class="empty">暂无渠道规则，所有渠道均沿用全局上游默认策略</td></tr>'
    : providers
        .map((p) => {
          const r = cfg.upstream_rules[p];
          const s = store.credSummary[p] || { oauth: 0, api_key: 0 };
          const clients =
            (r.allowed_clients || []).map((c) => '<span class="mini-tag">' + esc(fmtClient(c)) + '</span>').join('') ||
            '<span class="mini-tag">不限</span>';
          const lvlHTML =
            r.detection_level && r.detection_level !== gLvl
              ? '<span class="mini-tag t-override">覆盖：' + esc(LEVEL_LABELS[r.detection_level] || r.detection_level) + '</span>'
              : '<span class="mini-tag">同全局（' + esc(LEVEL_LABELS[gLvl] || gLvl) + '）</span>';
          return (
            '<tr>' +
            '<td class="mono" style="font-weight:700;">' +
            esc(p) +
            '</td>' +
            '<td><span class="badge b-info">OAuth ' +
            (s.oauth || 0) +
            '</span> <span class="badge b-muted">Key ' +
            (s.api_key || 0) +
            '</span></td>' +
            '<td><span class="mini-tag">' +
            esc(SCOPE_LABELS[r.credential_scope] || r.credential_scope) +
            '</span></td>' +
            '<td><div class="tag-row">' +
            clients +
            '</div></td>' +
            '<td>' +
            lvlHTML +
            '</td>' +
            '<td><span class="badge ' +
            actionBadgeClass(r.action) +
            '">' +
            esc(ACTION_LABELS[r.action] || r.action) +
            '</span></td>' +
            '<td style="text-align:right; white-space:nowrap;"><div class="toolbar" style="justify-content:flex-end;">' +
            '<button type="button" class="btn btn-sm" data-edit-up="' +
            esc(p) +
            '">编辑</button>' +
            '<button type="button" class="btn btn-danger-ghost btn-sm" data-del-up="' +
            esc(p) +
            '">删除</button>' +
            '</div></td>' +
            '</tr>'
          );
        })
        .join('');
  renderUpstreamIncidents();
}

export function renderUpstreamIncidents(): void {
  const cfg = store.currentConfig;
  if (!cfg) return;
  const um = cfg.upstream_monitor;
  $input('upMonEnabled').checked = !!um.enabled;
  $el('upMonEnabledLabel').textContent = um.enabled ? '已开启' : '已关闭';
  $el('upMonAlertTag').textContent = '投毒秒告警：' + (um.alert_on_poison ? '开启' : '关闭');
  $el('upMonIsoTag').textContent = um.auto_isolate_enabled
    ? '自动隔离：开启（' +
      (um.isolate_window_minutes || 5) +
      '分钟 ' +
      (um.isolate_threshold_400 || 3) +
      '次 → 封 ' +
      (um.isolate_duration_minutes || 10) +
      'm）'
    : '自动隔离：关闭（仅记录与告警）';

  const totalErr = store.lastUpstreamTotals.total_errors || (store.currentStatus && store.currentStatus.upstream_errors) || 0;
  const totalPoison = store.lastUpstreamTotals.total_poisons || (store.currentStatus && store.currentStatus.upstream_poisons) || 0;
  $el('upMonErrCount').textContent = '累计错误：' + totalErr;
  $el('upMonPoisonCount').textContent = '疑似投毒/吊销：' + totalPoison;
  const pb = $el('upPoisonBadge');
  if (totalPoison > 0) {
    pb.className = 'badge b-danger';
    pb.textContent = '发现 ' + totalPoison + ' 次高危异常';
  } else if (totalErr > 0) {
    pb.className = 'badge b-warn';
    pb.textContent = '累计异常 ' + totalErr;
  } else {
    pb.className = 'badge b-ok';
    pb.textContent = '运行健康';
  }

  $el('upIncidentsBody').innerHTML = !store.lastUpstreamIncidents.length
    ? '<tr><td colspan="8" class="empty">暂无上游异常记录（发生上游 4xx / 5xx / OAuth 吊销或 Thinking 签名破坏时自动归因定位）</td></tr>'
    : store.lastUpstreamIncidents
        .map((inc) => {
          const catLbl = (inc.category && UP_CAT_LABELS[inc.category]) || inc.category || '-';
          const authTxt = (inc.target_provider || '-') + (inc.target_auth_id ? ' / ' + inc.target_auth_id : '');
          const callerDisp = inc.key_mask || inc.caller_id || '-';
          const banBtn = inc.caller_id
            ? '<button type="button" class="btn btn-danger-ghost btn-sm" data-quick-risk="ban" data-cid="' + esc(inc.caller_id) + '">封禁</button>'
            : '<span class="faint">-</span>';
          return (
            '<tr>' +
            '<td class="faint" style="white-space:nowrap;">' +
            esc(fmtTime(inc.timestamp)) +
            '</td>' +
            '<td><span class="badge ' +
            actionBadgeClass(inc.category) +
            '">' +
            esc(catLbl) +
            '</span>' +
            (inc.auto_isolated ? ' <span class="badge b-danger">已隔离</span>' : '') +
            '</td>' +
            '<td class="mono" style="font-size:12px;">' +
            esc(authTxt) +
            (inc.target_auth_type ? '<div class="faint">' + esc(inc.target_auth_type) + '</div>' : '') +
            '</td>' +
            '<td class="mono" style="font-size:12px;"><strong>' +
            esc(callerDisp) +
            '</strong>' +
            (inc.caller_id && inc.caller_id !== callerDisp ? '<div class="faint">' + esc(inc.caller_id) + '</div>' : '') +
            '</td>' +
            '<td><span>' +
            esc(fmtClient(inc.detected_client)) +
            '</span><div class="mono faint" style="font-size:11px;">' +
            esc(inc.client_ip || '-') +
            '</div></td>' +
            '<td class="mono" style="font-size:12px;"><b>HTTP ' +
            (inc.status_code || 0) +
            '</b><div class="faint">' +
            esc(inc.upstream_model || inc.requested_model || '-') +
            '</div></td>' +
            '<td style="max-width:260px; font-size:12px; word-break:break-word;">' +
            esc(inc.error_summary || '-') +
            '</td>' +
            '<td style="text-align:right; white-space:nowrap;">' +
            banBtn +
            '</td>' +
            '</tr>'
          );
        })
        .join('');
}

export function openUpstreamMonitorDrawer(): void {
  const cfg = store.currentConfig;
  if (!cfg) return;
  const um = cfg.upstream_monitor;
  let kws = (um.poison_keywords || []).slice();
  const body =
    '<div class="drawer-intro">监控上游返回 4xx/5xx、Thinking 签名破坏或 OAuth 吊销事件，秒级精准定位「受害凭证 + 肇事调用方 + 来源 IP」，可选触发飞书秒告警与全集群自动临时隔离。</div>' +
    '<div class="form-stack">' +
    '<div class="field"><label class="switch"><input id="umAlertPoison" type="checkbox"' +
    (um.alert_on_poison ? ' checked' : '') +
    ' /><span class="switch-track"></span><span>发现疑似投毒 / OAuth 吊销立即发飞书/Webhook 溯源告警</span></label></div>' +
    '<div class="field"><label class="switch"><input id="umAutoIso" type="checkbox"' +
    (um.auto_isolate_enabled ? ' checked' : '') +
    ' /><span class="switch-track"></span><span>开启高频 4xx/投毒调用方自动临时隔离（仅全局与风控均为拦截生效时触发）</span></label></div>' +
    '<div class="form-grid">' +
    '<div class="field"><label>触发隔离次数阈值</label><input id="umThresh" type="number" min="1" max="100" value="' +
    (um.isolate_threshold_400 || 3) +
    '" /></div>' +
    '<div class="field"><label>统计窗口（分钟）</label><input id="umWin" type="number" min="1" max="120" value="' +
    (um.isolate_window_minutes || 5) +
    '" /></div>' +
    '<div class="field full"><label>自动隔离时长（分钟，全集群 3 秒同步）</label><input id="umDur" type="number" min="1" max="1440" value="' +
    (um.isolate_duration_minutes || 10) +
    '" /></div>' +
    '</div>' +
    '<div class="field"><label>投毒 / 吊销判定关键词（命中即标红溯源，回车添加）</label><div id="umKeywords" class="tag-editor"></div></div>' +
    '</div>';

  openDrawer(
    '配置上游 OAuth 异常溯源',
    body,
    '<button type="button" class="btn" id="drwCancel">取消</button><button type="button" class="btn btn-primary" id="drwSave">确定</button>',
  );
  mountTagEditor($el('umKeywords'), kws, '输入错误关键词按回车', (next) => {
    kws = next;
  });
  $button('drwCancel').onclick = closeDrawer;
  $button('drwSave').onclick = () => {
    um.alert_on_poison = $input('umAlertPoison').checked;
    um.auto_isolate_enabled = $input('umAutoIso').checked;
    um.isolate_threshold_400 = Math.max(1, parseInt($input('umThresh').value, 10) || 3);
    um.isolate_window_minutes = Math.max(1, parseInt($input('umWin').value, 10) || 5);
    um.isolate_duration_minutes = Math.max(1, parseInt($input('umDur').value, 10) || 10);
    um.poison_keywords = kws;
    setDirty(true);
    renderUpstreamIncidents();
    closeDrawer();
    toast('溯源参数已暂存，记得保存生效', 'ok');
  };
}

export function openUpstreamDrawer(provider: string): void {
  const cfg = store.currentConfig;
  if (!cfg) return;
  const isNew = !provider;
  const r: UpstreamPolicyRule = isNew
    ? { credential_scope: 'oauth_only', allowed_clients: ['claude-code'], detection_level: '', action: 'reject' }
    : deepClone(cfg.upstream_rules[provider]);

  const body =
    '<div class="form-stack">' +
    '<div class="field"><label>上游渠道标识</label><input id="duProvider" type="text" class="mono" value="' +
    esc(provider || '') +
    '" placeholder="如 claude / codex / gemini" ' +
    (isNew ? '' : 'disabled') +
    ' /></div>' +
    '<div class="form-grid">' +
    '<div class="field"><label>保护范围</label><select id="duScope"><option value="oauth_only"' +
    (r.credential_scope === 'oauth_only' ? ' selected' : '') +
    '>仅保护 OAuth 账号</option><option value="all"' +
    (r.credential_scope === 'all' ? ' selected' : '') +
    '>保护全部凭证</option><option value="off"' +
    (r.credential_scope === 'off' ? ' selected' : '') +
    '>关闭</option></select></div>' +
    '<div class="field"><label>违例动作</label><select id="duAction"><option value="reject"' +
    (r.action === 'reject' ? ' selected' : '') +
    '>直接拒绝</option><option value="fallback"' +
    (r.action === 'fallback' ? ' selected' : '') +
    '>切换备用凭证</option><option value="audit"' +
    (r.action === 'audit' ? ' selected' : '') +
    '>仅记录</option><option value="allow"' +
    (r.action === 'allow' ? ' selected' : '') +
    '>放行</option></select></div>' +
    '</div>' +
    '<div class="field"><label>允许客户端</label><div id="duClients" class="chip-group">' +
    renderClientChipsHTML(allClients(), r.allowed_clients, 'data-du-cl') +
    '</div></div>' +
    '<div class="field"><label>检测强度</label><select id="duLevel"><option value="">继承全局（' +
    esc(LEVEL_LABELS[cfg.detection_level] || '标准') +
    '）</option><option value="loose"' +
    (r.detection_level === 'loose' ? ' selected' : '') +
    '>宽松</option><option value="standard"' +
    (r.detection_level === 'standard' ? ' selected' : '') +
    '>标准</option><option value="strict"' +
    (r.detection_level === 'strict' ? ' selected' : '') +
    '>严格</option></select></div>' +
    '</div>';

  openDrawer(
    isNew ? '新增上游保护规则' : '编辑上游规则 · ' + provider,
    body,
    '<button type="button" class="btn" id="drwCancel">取消</button><button type="button" class="btn btn-primary" id="drwSave">确定</button>',
  );
  $button('drwCancel').onclick = closeDrawer;
  $button('drwSave').onclick = () => {
    const p = (isNew ? $input('duProvider').value : provider).trim().toLowerCase();
    if (!p) {
      toast('请填写渠道标识', 'err');
      return;
    }
    const selected = Array.from(document.querySelectorAll<HTMLInputElement>('#duClients input:checked'))
      .map((el) => el.dataset.duCl || '')
      .filter(Boolean);
    cfg.upstream_rules[p] = {
      credential_scope: $select('duScope').value,
      allowed_clients: selected,
      detection_level: $select('duLevel').value,
      action: $select('duAction').value,
    };
    setDirty(true);
    renderUpstreams();
    renderDashboard();
    closeDrawer();
    toast('已更新上游保护规则', 'ok');
  };
}

export function bindUpstreams(): void {
  $button('addUpstreamBtn').onclick = () => openUpstreamDrawer('');
  $input('upMonEnabled').onchange = (e) => {
    if (!store.currentConfig) return;
    store.currentConfig.upstream_monitor.enabled = (e.target as HTMLInputElement).checked;
    setDirty(true);
    renderUpstreamIncidents();
  };
  $button('upMonEditBtn').onclick = openUpstreamMonitorDrawer;
  $button('upIncReloadBtn').onclick = () => {
    void loadUpstreamIncidents().then(() => toast('已刷新上游异常记录', 'ok'));
  };
  $select('upIncCatFilter').addEventListener('change', () => {
    void loadUpstreamIncidents();
  });
}
