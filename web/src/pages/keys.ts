import { apiFetch, v8AccessKeysURL } from '../api/client';
import { renderClientChipsHTML } from '../components/clientChips';
import { closeDrawer, openDrawer } from '../components/drawer';
import { mountTagEditor } from '../components/tagEditor';
import { toast } from '../components/toast';
import { allClients, setDirty, store } from '../store/state';
import type { APIKeyRule, KeyGroupRule } from '../types/guard';
import { $button, $el, $input, $select, deepClone, esc } from '../utils/dom';
import { ACTION_LABELS, LEVEL_LABELS, actionBadgeClass, fmtClient, maskKey } from '../utils/format';

export function keysTemplate(): string {
  return `
<section id="page-keys" class="page hidden">
  <div class="cascade-strip">
    <span class="muted">匹配顺序：</span>
    <span class="cascade-node active"><span class="cascade-num">1</span>单密钥精确规则</span>
    <span class="cascade-arrow">→</span>
    <span class="cascade-node"><span class="cascade-num">2</span>前缀分组规则</span>
    <span class="cascade-arrow">→</span>
    <span class="cascade-node"><span class="cascade-num">3</span>全局默认兜底</span>
  </div>

  <div class="card">
    <div class="card-head">
      <div class="seg-bar" id="keySubSeg">
        <button type="button" class="seg-btn active" data-ksub="exact">单密钥规则 <span id="exactCountBadge" class="badge b-muted">0</span></button>
        <button type="button" class="seg-btn" data-ksub="group">分组规则 <span id="groupCountBadge" class="badge b-muted">0</span></button>
        <button type="button" class="seg-btn" data-ksub="quick">快速绑定 CPA 密钥</button>
      </div>
      <div class="toolbar">
        <button id="addExactKeyBtn" type="button" class="btn btn-primary">+ 新增单密钥规则</button>
        <button id="addGroupBtn" type="button" class="btn btn-primary hidden">+ 新增分组规则</button>
        <button id="syncCpaKeysBtn" type="button" class="btn hidden">同步密钥列表</button>
      </div>
    </div>

    <div id="ksub-exact" class="card-body flush">
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>密钥 / 名称</th>
              <th>允许客户端</th>
              <th>检测强度</th>
              <th>违例动作</th>
              <th>上游覆盖</th>
              <th style="text-align:right;">操作</th>
            </tr>
          </thead>
          <tbody id="exactKeysBody"></tbody>
        </table>
      </div>
    </div>

    <div id="ksub-group" class="card-body flush hidden">
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>分组名称</th>
              <th>密钥前缀</th>
              <th>允许客户端</th>
              <th>检测强度</th>
              <th>违例动作</th>
              <th>上游覆盖</th>
              <th style="text-align:right;">操作</th>
            </tr>
          </thead>
          <tbody id="groupKeysBody"></tbody>
        </table>
      </div>
    </div>

    <div id="ksub-quick" class="card-body flush hidden">
      <div class="filter-bar">
        <input id="quickKeySearch" type="text" placeholder="搜索已有密钥或备注" style="min-width:240px;" />
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>CPA 下发密钥</th><th>绑定状态</th><th style="text-align:right;">一键配置</th></tr></thead>
          <tbody id="quickKeysBody"></tbody>
        </table>
      </div>
    </div>
  </div>
</section>`;
}

export function renderKeyBindings(): void {
  const cfg = store.currentConfig;
  if (!cfg) return;
  $el('exactCountBadge').textContent = String(cfg.api_key_rules.length);
  $el('groupCountBadge').textContent = String(cfg.key_groups.length);

  const gLvl = cfg.detection_level || 'standard';
  $el('exactKeysBody').innerHTML = !cfg.api_key_rules.length
    ? '<tr><td colspan="6" class="empty">暂无单密钥规则，点击右上角「新增单密钥规则」或使用「快速绑定」</td></tr>'
    : cfg.api_key_rules
        .map((r, i) => {
          const clients =
            r.allowed_clients && r.allowed_clients.length
              ? r.allowed_clients.map((c) => '<span class="mini-tag">' + esc(fmtClient(c)) + '</span>').join('')
              : '<span class="mini-tag">不限</span>';
          const lvlHTML =
            r.detection_level && r.detection_level !== gLvl
              ? '<span class="mini-tag t-override">覆盖：' + esc(LEVEL_LABELS[r.detection_level] || r.detection_level) + '</span>'
              : '<span class="mini-tag">同全局（' + esc(LEVEL_LABELS[gLvl] || gLvl) + '）</span>';
          const upHTML = r.bypass_upstream_check
            ? '<span class="badge b-warn">免检上游</span>'
            : r.upstream_action_override
              ? '<span class="mini-tag t-override">覆盖：' + esc(ACTION_LABELS[r.upstream_action_override] || r.upstream_action_override) + '</span>'
              : '<span class="mini-tag">继承上游</span>';
          return (
            '<tr>' +
            '<td><strong class="mono">' +
            esc(maskKey(r.api_key)) +
            '</strong>' +
            (r.label ? '<div class="muted" style="font-size:12px;">' + esc(r.label) + '</div>' : '') +
            '</td>' +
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
            '<td>' +
            upHTML +
            '</td>' +
            '<td style="text-align:right; white-space:nowrap;"><div class="toolbar" style="justify-content:flex-end;">' +
            '<button type="button" class="btn btn-sm" data-edit-exact="' +
            i +
            '">编辑</button>' +
            '<button type="button" class="btn btn-danger-ghost btn-sm" data-del-exact="' +
            i +
            '">删除</button>' +
            '</div></td>' +
            '</tr>'
          );
        })
        .join('');

  $el('groupKeysBody').innerHTML = !cfg.key_groups.length
    ? '<tr><td colspan="7" class="empty">暂无前缀分组规则</td></tr>'
    : cfg.key_groups
        .map((g, i) => {
          const prefixes = (g.prefixes || []).map((p) => '<span class="mini-tag mono">' + esc(p) + '</span>').join('') || '<span class="faint">-</span>';
          const clients = (g.allowed_clients || []).map((c) => '<span class="mini-tag">' + esc(fmtClient(c)) + '</span>').join('') || '<span class="mini-tag">不限</span>';
          const lvlHTML =
            g.detection_level && g.detection_level !== gLvl
              ? '<span class="mini-tag t-override">覆盖：' + esc(LEVEL_LABELS[g.detection_level] || g.detection_level) + '</span>'
              : '<span class="mini-tag">同全局（' + esc(LEVEL_LABELS[gLvl] || gLvl) + '）</span>';
          const upHTML = g.bypass_upstream_check
            ? '<span class="badge b-warn">免检上游</span>'
            : g.upstream_action_override
              ? '<span class="mini-tag t-override">覆盖：' + esc(ACTION_LABELS[g.upstream_action_override] || g.upstream_action_override) + '</span>'
              : '<span class="mini-tag">继承上游</span>';
          return (
            '<tr>' +
            '<td><strong>' +
            esc(g.name || '未命名分组') +
            '</strong></td>' +
            '<td><div class="tag-row">' +
            prefixes +
            '</div></td>' +
            '<td><div class="tag-row">' +
            clients +
            '</div></td>' +
            '<td>' +
            lvlHTML +
            '</td>' +
            '<td><span class="badge ' +
            actionBadgeClass(g.action) +
            '">' +
            esc(ACTION_LABELS[g.action] || g.action) +
            '</span></td>' +
            '<td>' +
            upHTML +
            '</td>' +
            '<td style="text-align:right; white-space:nowrap;"><div class="toolbar" style="justify-content:flex-end;">' +
            '<button type="button" class="btn btn-sm" data-edit-group="' +
            i +
            '">编辑</button>' +
            '<button type="button" class="btn btn-danger-ghost btn-sm" data-del-group="' +
            i +
            '">删除</button>' +
            '</div></td>' +
            '</tr>'
          );
        })
        .join('');

  renderQuickBindKeys();
}

export function renderQuickBindKeys(): void {
  const cfg = store.currentConfig;
  if (!cfg) return;
  const boundMap = new Map<string, APIKeyRule>();
  cfg.api_key_rules.forEach((r) => boundMap.set(r.api_key, r));
  const kw = ($input('quickKeySearch').value || '').trim().toLowerCase();
  const rows = store.cpaKeys
    .map((k, idx) => ({ k, idx, rule: boundMap.get(k) }))
    .filter(({ k, rule }) => {
      if (!kw) return true;
      return k.toLowerCase().includes(kw) || maskKey(k).toLowerCase().includes(kw) || !!(rule && rule.label && rule.label.toLowerCase().includes(kw));
    });
  $el('quickKeysBody').innerHTML = !rows.length
    ? '<tr><td colspan="3" class="empty">未读取到 CPA 已下发密钥</td></tr>'
    : rows
        .map(({ k, idx, rule }) => {
          const st = rule
            ? '<span class="badge b-ok">已绑定：' +
              esc((rule.allowed_clients || []).map(fmtClient).join(' / ') || '不限') +
              '</span>' +
              (rule.label ? ' <span class="muted" style="font-size:12px;">' + esc(rule.label) + '</span>' : '')
            : '<span class="badge b-muted">未单独绑定</span>';
          return (
            '<tr>' +
            '<td class="mono" style="font-weight:600;">' +
            esc(maskKey(k)) +
            '</td>' +
            '<td>' +
            st +
            '</td>' +
            '<td style="text-align:right;"><div class="toolbar" style="justify-content:flex-end;">' +
            '<button type="button" class="btn btn-sm" data-qbind="' +
            idx +
            '" data-tpl="claude-code">限 Claude Code</button>' +
            '<button type="button" class="btn btn-sm" data-qbind="' +
            idx +
            '" data-tpl="codex">限 Codex</button>' +
            '<button type="button" class="btn btn-sm" data-qbind="' +
            idx +
            '" data-tpl="whitelist">设为白名单</button>' +
            '</div></td>' +
            '</tr>'
          );
        })
        .join('');
}

export function openExactKeyDrawer(idx: number): void {
  const cfg = store.currentConfig;
  if (!cfg) return;
  const isNew = idx < 0;
  const r: APIKeyRule = isNew
    ? {
        api_key: '',
        label: '',
        allowed_clients: ['claude-code'],
        detection_level: '',
        action: 'reject',
        upstream_action_override: '',
        bypass_upstream_check: false,
      }
    : deepClone(cfg.api_key_rules[idx]);

  const hasAdv = !!(r.detection_level || r.upstream_action_override || r.bypass_upstream_check);
  const body =
    '<div class="form-stack">' +
    '<div class="field"><label>API Key</label><div class="input-group"><input id="dkApiKey" type="' +
    (isNew ? 'text' : 'password') +
    '" class="mono" value="' +
    esc(r.api_key) +
    '" placeholder="sk-..." /><button type="button" class="btn btn-sm" id="dkToggleEye">' +
    (isNew ? '隐藏' : '查看') +
    '</button></div></div>' +
    '<div class="field"><label>名称备注</label><input id="dkLabel" type="text" value="' +
    esc(r.label || '') +
    '" placeholder="如：研发组专用密钥" /></div>' +
    '<div class="field"><label>允许客户端</label><div id="dkClients" class="chip-group">' +
    renderClientChipsHTML(allClients(), r.allowed_clients, 'data-dk-cl') +
    '</div></div>' +
    '<div class="field"><label>违例动作</label><select id="dkAction"><option value="reject"' +
    (r.action === 'reject' ? ' selected' : '') +
    '>拒绝</option><option value="audit"' +
    (r.action === 'audit' ? ' selected' : '') +
    '>仅记录</option><option value="allow"' +
    (r.action === 'allow' ? ' selected' : '') +
    '>放行</option></select></div>' +
    '<details class="adv-details"' +
    (hasAdv ? ' open' : '') +
    '><summary>高级选项（默认继承，一般无需修改）</summary><div class="form-stack">' +
    '<div class="field"><label>检测强度覆盖</label><select id="dkLevel"><option value="">继承全局（' +
    esc(LEVEL_LABELS[cfg.detection_level] || '标准') +
    '）</option><option value="loose"' +
    (r.detection_level === 'loose' ? ' selected' : '') +
    '>宽松</option><option value="standard"' +
    (r.detection_level === 'standard' ? ' selected' : '') +
    '>标准</option><option value="strict"' +
    (r.detection_level === 'strict' ? ' selected' : '') +
    '>严格</option></select></div>' +
    '<div class="field"><label>上游单独动作 <span class="tip" data-tip="仅在希望此密钥违例时覆盖上游默认动作（如切备用）时设置">?</span></label><select id="dkUpOverride"><option value="">继承上游规则</option><option value="reject"' +
    (r.upstream_action_override === 'reject' ? ' selected' : '') +
    '>覆盖为拒绝</option><option value="fallback"' +
    (r.upstream_action_override === 'fallback' ? ' selected' : '') +
    '>覆盖为切备用</option><option value="audit"' +
    (r.upstream_action_override === 'audit' ? ' selected' : '') +
    '>覆盖为仅记录</option><option value="allow"' +
    (r.upstream_action_override === 'allow' ? ' selected' : '') +
    '>覆盖为放行</option></select></div>' +
    '<div class="field"><label class="switch"><input id="dkBypass" type="checkbox"' +
    (r.bypass_upstream_check ? ' checked' : '') +
    ' /><span class="switch-track"></span><span>免检上游（内部调试/白名单通行证）</span></label></div>' +
    '</div></details>' +
    '</div>';

  openDrawer(
    isNew ? '新增单密钥规则' : '编辑单密钥规则',
    body,
    '<button type="button" class="btn" id="drwCancel">取消</button><button type="button" class="btn btn-primary" id="drwSave">确定</button>',
  );
  $button('drwCancel').onclick = closeDrawer;
  $button('dkToggleEye').onclick = () => {
    const inp = $input('dkApiKey');
    const show = inp.type === 'password';
    inp.type = show ? 'text' : 'password';
    $button('dkToggleEye').textContent = show ? '隐藏' : '查看';
  };
  $button('drwSave').onclick = () => {
    const apiKey = $input('dkApiKey').value.trim();
    if (!apiKey) {
      toast('请填写 API Key', 'err');
      return;
    }
    const selected = Array.from(document.querySelectorAll<HTMLInputElement>('#dkClients input:checked'))
      .map((el) => el.dataset.dkCl || '')
      .filter(Boolean);
    const item: APIKeyRule = {
      api_key: apiKey,
      label: $input('dkLabel').value.trim(),
      allowed_clients: selected,
      detection_level: $select('dkLevel').value,
      action: $select('dkAction').value,
      upstream_action_override: $select('dkUpOverride').value,
      bypass_upstream_check: $input('dkBypass').checked,
    };
    if (isNew) cfg.api_key_rules.unshift(item);
    else cfg.api_key_rules[idx] = item;
    setDirty(true);
    renderKeyBindings();
    closeDrawer();
    toast(isNew ? '已添加单密钥规则，记得点击底部「保存生效」' : '已更新规则', 'ok');
  };
}

export function openGroupDrawer(idx: number): void {
  const cfg = store.currentConfig;
  if (!cfg) return;
  const isNew = idx < 0;
  const g: KeyGroupRule = isNew
    ? {
        name: '',
        prefixes: [],
        keys: [],
        allowed_clients: ['claude-code'],
        detection_level: '',
        action: 'reject',
        upstream_action_override: '',
        bypass_upstream_check: false,
      }
    : deepClone(cfg.key_groups[idx]);
  let prefixes = (g.prefixes || []).slice();

  const hasAdv = !!(g.detection_level || g.upstream_action_override || g.bypass_upstream_check);
  const body =
    '<div class="form-stack">' +
    '<div class="field"><label>分组名称</label><input id="dgName" type="text" value="' +
    esc(g.name) +
    '" placeholder="如：claude-专用组" /></div>' +
    '<div class="field"><label>密钥前缀 <span class="tip" data-tip="输入前缀后按回车添加，例如 sk-cc-">?</span></label><div id="dgPrefixes" class="tag-editor"></div></div>' +
    '<div class="field"><label>允许客户端</label><div id="dgClients" class="chip-group">' +
    renderClientChipsHTML(allClients(), g.allowed_clients, 'data-dg-cl') +
    '</div></div>' +
    '<div class="field"><label>违例动作</label><select id="dgAction"><option value="reject"' +
    (g.action === 'reject' ? ' selected' : '') +
    '>拒绝</option><option value="audit"' +
    (g.action === 'audit' ? ' selected' : '') +
    '>仅记录</option><option value="allow"' +
    (g.action === 'allow' ? ' selected' : '') +
    '>放行</option></select></div>' +
    '<details class="adv-details"' +
    (hasAdv ? ' open' : '') +
    '><summary>高级选项（默认继承，一般无需修改）</summary><div class="form-stack">' +
    '<div class="field"><label>检测强度覆盖</label><select id="dgLevel"><option value="">继承全局（' +
    esc(LEVEL_LABELS[cfg.detection_level] || '标准') +
    '）</option><option value="loose"' +
    (g.detection_level === 'loose' ? ' selected' : '') +
    '>宽松</option><option value="standard"' +
    (g.detection_level === 'standard' ? ' selected' : '') +
    '>标准</option><option value="strict"' +
    (g.detection_level === 'strict' ? ' selected' : '') +
    '>严格</option></select></div>' +
    '<div class="field"><label>上游单独动作</label><select id="dgUpOverride"><option value="">继承上游规则</option><option value="reject"' +
    (g.upstream_action_override === 'reject' ? ' selected' : '') +
    '>覆盖为拒绝</option><option value="fallback"' +
    (g.upstream_action_override === 'fallback' ? ' selected' : '') +
    '>覆盖为切备用</option><option value="audit"' +
    (g.upstream_action_override === 'audit' ? ' selected' : '') +
    '>覆盖为仅记录</option><option value="allow"' +
    (g.upstream_action_override === 'allow' ? ' selected' : '') +
    '>覆盖为放行</option></select></div>' +
    '<div class="field"><label class="switch"><input id="dgBypass" type="checkbox"' +
    (g.bypass_upstream_check ? ' checked' : '') +
    ' /><span class="switch-track"></span><span>免检上游</span></label></div>' +
    '</div></details>' +
    '</div>';

  openDrawer(
    isNew ? '新增分组规则' : '编辑分组规则',
    body,
    '<button type="button" class="btn" id="drwCancel">取消</button><button type="button" class="btn btn-primary" id="drwSave">确定</button>',
  );
  mountTagEditor($el('dgPrefixes'), prefixes, '输入前缀按回车', (next) => {
    prefixes = next;
  });
  $button('drwCancel').onclick = closeDrawer;
  $button('drwSave').onclick = () => {
    const name = $input('dgName').value.trim();
    if (!name) {
      toast('请填写分组名称', 'err');
      return;
    }
    const selected = Array.from(document.querySelectorAll<HTMLInputElement>('#dgClients input:checked'))
      .map((el) => el.dataset.dgCl || '')
      .filter(Boolean);
    const item: KeyGroupRule = {
      name,
      prefixes,
      keys: g.keys || [],
      allowed_clients: selected,
      detection_level: $select('dgLevel').value,
      action: $select('dgAction').value,
      upstream_action_override: $select('dgUpOverride').value,
      bypass_upstream_check: $input('dgBypass').checked,
    };
    if (isNew) cfg.key_groups.push(item);
    else cfg.key_groups[idx] = item;
    setDirty(true);
    renderKeyBindings();
    closeDrawer();
    toast(isNew ? '已添加分组规则' : '已更新分组规则', 'ok');
  };
}

export function bindKeyBindings(): void {
  $el('keySubSeg').addEventListener('click', (e) => {
    const btn = (e.target as HTMLElement).closest<HTMLButtonElement>('.seg-btn');
    if (!btn || !btn.dataset.ksub) return;
    store.keySubTab = btn.dataset.ksub as 'exact' | 'group' | 'quick';
    document.querySelectorAll<HTMLButtonElement>('#keySubSeg .seg-btn').forEach((b) => {
      b.classList.toggle('active', b === btn);
    });
    (['exact', 'group', 'quick'] as const).forEach((k) => {
      $el('ksub-' + k).classList.toggle('hidden', k !== store.keySubTab);
    });
    $el('addExactKeyBtn').classList.toggle('hidden', store.keySubTab !== 'exact');
    $el('addGroupBtn').classList.toggle('hidden', store.keySubTab !== 'group');
    $el('syncCpaKeysBtn').classList.toggle('hidden', store.keySubTab !== 'quick');
  });
  $button('addExactKeyBtn').onclick = () => openExactKeyDrawer(-1);
  $button('addGroupBtn').onclick = () => openGroupDrawer(-1);
  $button('syncCpaKeysBtn').onclick = () => {
    void apiFetch<string[]>(v8AccessKeysURL).then((list) => {
      store.cpaKeys = Array.isArray(list) ? list : [];
      renderQuickBindKeys();
      toast('已同步密钥列表', 'ok');
    });
  };
  $input('quickKeySearch').addEventListener('input', renderQuickBindKeys);
}
