import { closeDrawer, openDrawer } from '../components/drawer';
import { mountTagEditor } from '../components/tagEditor';
import { toast } from '../components/toast';
import { allClients, setDirty, store } from '../store/state';
import { $button, $el, $input, $select, esc } from '../utils/dom';
import { fmtClient } from '../utils/format';

export function accessTemplate(): string {
  return `
<section id="page-access" class="page hidden">
  <div class="card">
    <div class="card-head">
      <h2 class="card-title">请求头与白名单</h2>
    </div>
    <div class="card-body">
      <div class="form-grid">
        <div class="field">
          <label>用户身份请求头 <span class="tip" data-tip="上游网关（如 NewAPI）透传终端用户 ID 的请求头，回车添加">?</span></label>
          <div id="tagCallerHeaders" class="tag-editor"></div>
        </div>
        <div class="field">
          <label>可信真实 IP 头 <span class="tip" data-tip="按优先顺序提取真实客户端 IP 的请求头，回车添加">?</span></label>
          <div id="tagIPHeaders" class="tag-editor"></div>
        </div>
        <div class="field">
          <label>风控免检白名单 <span class="tip" data-tip="填入免检的调用方 ID 或密钥，回车添加">?</span></label>
          <div id="tagWhitelist" class="tag-editor"></div>
        </div>
        <div class="field">
          <label>最大追踪用户数</label>
          <input id="sysMaxTracked" type="number" min="100" max="100000" />
        </div>
      </div>
    </div>
  </div>

  <div class="grid-2">
    <div class="card">
      <div class="card-head">
        <h2 class="card-title">自定义客户端</h2>
        <button id="addCustomClientBtn" type="button" class="btn btn-sm btn-primary">+ 新增</button>
      </div>
      <div class="card-body flush">
        <div class="table-wrap">
          <table>
            <thead><tr><th>类型名</th><th>UA 匹配正则</th><th>协议</th><th style="text-align:right;">操作</th></tr></thead>
            <tbody id="customClientsBody"></tbody>
          </table>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <h2 class="card-title">自定义伪造冲突词</h2>
        <button id="addCustomConflictBtn" type="button" class="btn btn-sm btn-primary">+ 新增</button>
      </div>
      <div class="card-body flush">
        <div class="table-wrap">
          <table>
            <thead><tr><th>声称客户端</th><th>冲突关键词</th><th style="text-align:right;">操作</th></tr></thead>
            <tbody id="customConflictsBody"></tbody>
          </table>
        </div>
      </div>
    </div>
  </div>
</section>`;
}

export function renderAccessPage(): void {
  const cfg = store.currentConfig;
  if (!cfg) return;
  const bg = cfg.behavior_guard;
  mountTagEditor($el('tagCallerHeaders'), bg.caller_id_headers, '回车添加头名', (next) => {
    bg.caller_id_headers = next;
    setDirty(true);
  });
  mountTagEditor($el('tagIPHeaders'), bg.trusted_ip_headers, '回车添加头名', (next) => {
    bg.trusted_ip_headers = next;
    setDirty(true);
  });
  mountTagEditor($el('tagWhitelist'), bg.whitelist_callers, '回车添加免检项', (next) => {
    bg.whitelist_callers = next;
    setDirty(true);
  });
  $input('sysMaxTracked').value = String(bg.max_tracked_callers || 5000);

  $el('customClientsBody').innerHTML = !cfg.custom_clients.length
    ? '<tr><td colspan="4" class="empty">暂无自定义客户端</td></tr>'
    : cfg.custom_clients
        .map(
          (c, i) =>
            '<tr>' +
            '<td class="mono" style="font-weight:700;">' +
            esc(c.client_type) +
            '</td>' +
            '<td class="mono">' +
            esc(c.user_agent_pattern || '-') +
            '</td>' +
            '<td class="mono">' +
            esc((c.entry_protocols || []).join(', ') || '全部') +
            '</td>' +
            '<td style="text-align:right;"><button type="button" class="btn btn-danger-ghost btn-sm" data-del-cc="' +
            i +
            '">删除</button></td>' +
            '</tr>',
        )
        .join('');

  $el('customConflictsBody').innerHTML = !cfg.custom_conflicts.length
    ? '<tr><td colspan="3" class="empty">暂无自定义冲突词</td></tr>'
    : cfg.custom_conflicts
        .map(
          (c, i) =>
            '<tr>' +
            '<td class="mono" style="font-weight:700;">' +
            esc(fmtClient(c.claimed_client)) +
            '</td>' +
            '<td><div class="tag-row">' +
            (c.contains_any || []).map((w) => '<span class="mini-tag mono">' + esc(w) + '</span>').join('') +
            '</div></td>' +
            '<td style="text-align:right;"><button type="button" class="btn btn-danger-ghost btn-sm" data-del-cf="' +
            i +
            '">删除</button></td>' +
            '</tr>',
        )
        .join('');
}

export function bindAccess(): void {
  $button('addCustomClientBtn').onclick = () => {
    openDrawer(
      '新增自定义客户端',
      '<div class="form-stack">' +
        '<div class="field"><label>客户端类型名</label><input id="dccName" type="text" class="mono" placeholder="如 cursor / pi" /></div>' +
        '<div class="field"><label>User-Agent 正则</label><input id="dccUA" type="text" class="mono" placeholder="如 (?i)cursor/" /></div>' +
        '<div class="field"><label>限定协议（逗号分隔，可留空）</label><input id="dccProto" type="text" class="mono" placeholder="claude, openai" /></div>' +
        '</div>',
      '<button type="button" class="btn" id="drwCancel">取消</button><button type="button" class="btn btn-primary" id="drwSave">确定</button>',
    );
    $button('drwCancel').onclick = closeDrawer;
    $button('drwSave').onclick = () => {
      if (!store.currentConfig) return;
      const ct = $input('dccName').value.trim().toLowerCase();
      if (!ct) {
        toast('请填写客户端类型名', 'err');
        return;
      }
      store.currentConfig.custom_clients.push({
        client_type: ct,
        user_agent_pattern: $input('dccUA').value.trim(),
        entry_protocols: $input('dccProto')
          .value.split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      });
      setDirty(true);
      renderAccessPage();
      closeDrawer();
      toast('已添加自定义客户端', 'ok');
    };
  };

  $button('addCustomConflictBtn').onclick = () => {
    let words: string[] = [];
    openDrawer(
      '新增自定义冲突词',
      '<div class="form-stack">' +
        '<div class="field"><label>声称客户端</label><select id="dcfClient">' +
        allClients()
          .map((c) => '<option value="' + esc(c) + '">' + esc(fmtClient(c)) + '</option>')
          .join('') +
        '</select></div>' +
        '<div class="field"><label>命中冲突关键词（回车添加）</label><div id="dcfWords" class="tag-editor"></div></div>' +
        '<div class="field"><label>判定说明</label><input id="dcfReason" type="text" placeholder="如：夹带其他客户端特征词" /></div>' +
        '</div>',
      '<button type="button" class="btn" id="drwCancel">取消</button><button type="button" class="btn btn-primary" id="drwSave">确定</button>',
    );
    mountTagEditor($el('dcfWords'), words, '输入关键词按回车', (next) => {
      words = next;
    });
    $button('drwCancel').onclick = closeDrawer;
    $button('drwSave').onclick = () => {
      if (!store.currentConfig) return;
      if (!words.length) {
        toast('请至少添加一个关键词', 'err');
        return;
      }
      store.currentConfig.custom_conflicts.push({
        claimed_client: $select('dcfClient').value,
        contains_any: words,
        reason: $input('dcfReason').value.trim(),
      });
      setDirty(true);
      renderAccessPage();
      closeDrawer();
      toast('已添加冲突规则', 'ok');
    };
  };
}
