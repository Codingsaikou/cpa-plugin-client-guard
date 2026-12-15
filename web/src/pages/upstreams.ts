import { closeDrawer, openDrawer } from '../components/drawer';
import { toast } from '../components/toast';
import { markDirty, state } from '../store/state';
import type { UpstreamGuardRule } from '../types/guard';
import { esc } from '../utils/dom';

const CLIENT_OPTIONS = ['claude-code', 'codex', 'gemini-cli', 'generic'];

export function renderUpstreams(container: HTMLElement, onRerender: () => void): void {
  const pol = state.policyDraft;
  if (!pol) {
    container.innerHTML = '<div class="empty-state">策略加载中...</div>';
    return;
  }

  const rules = pol.upstream_rules || {};
  const ruleEntries = Object.entries(rules).sort((a, b) => a[0].localeCompare(b[0]));
  const incidents = state.incidents || [];

  container.innerHTML = `
    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">单 OAuth 账号并发槽位保护（CPA 进程内强一致）</h3>
          <p class="card-desc">Nginx 无法知道请求具体被 CPA 分配给了哪个 OAuth 账号；开启此保护可在单 OAuth 满载时自动平滑切换至池内其他账号。</p>
        </div>
      </div>
      <div class="form-row-3">
        <div class="field">
          <label>单 OAuth 账号最大同时在途并发</label>
          <input id="upOAuthMax" type="number" min="0" max="50" value="${pol.oauth_auth_max_concurrency}" />
          <div class="hint">建议设为 3～5；填 0 表示关闭槽位上限</div>
        </div>
        <div class="field">
          <label>在途租约兜底超时（秒）</label>
          <input id="upOAuthTTL" type="number" min="30" max="1800" value="${pol.oauth_lease_ttl_seconds}" />
          <div class="hint">防止异常断流导致槽位泄漏，默认 300 秒</div>
        </div>
        <div class="field">
          <label>槽位满载时的动作</label>
          <select id="upOAuthFallback">
            <option value="true"${pol.oauth_concurrency_fallback ? ' selected' : ''}>平滑切到同池其他 OAuth 账号（推荐）</option>
            <option value="false"${!pol.oauth_concurrency_fallback ? ' selected' : ''}>直接返回 429 限流</option>
          </select>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">上游渠道客户端一致性规则（防伪造 / 防错用 OAuth 池）</h3>
          <p class="card-desc">在 CPA 选定具体上游凭证后校验真实客户端指纹，防止通用脚本或伪造客户端耗损订阅 OAuth 账号。</p>
        </div>
        <button type="button" class="btn btn-sm btn-primary" id="addUpstreamRuleBtn">+ 新增渠道规则</button>
      </div>
      <div class="table-wrap"><table>
        <thead>
          <tr><th>上游渠道</th><th>保护范围</th><th>允许的客户端</th><th>违例动作</th><th>操作</th></tr>
        </thead>
        <tbody>
          ${
            ruleEntries.length === 0
              ? '<tr><td colspan="5" style="text-align:center;color:var(--text-3);padding:20px;">暂无上游保护规则</td></tr>'
              : ruleEntries
                  .map(
                    ([prov, r]) => `<tr>
                      <td><strong>${esc(prov)}</strong></td>
                      <td><span class="badge ${r.credential_scope === 'oauth_only' ? 'badge-info' : r.credential_scope === 'all' ? 'badge-warn' : 'badge-neutral'}">${r.credential_scope === 'oauth_only' ? '仅保护 OAuth 账号' : r.credential_scope === 'all' ? '全部凭证' : '已关闭'}</span></td>
                      <td>${(r.allowed_clients || []).map((c) => `<span class="badge badge-neutral" style="margin-right:4px;">${esc(c)}</span>`).join('') || '不限'}</td>
                      <td><span class="badge ${r.action === 'reject' ? 'badge-danger' : r.action === 'fallback' ? 'badge-warn' : 'badge-info'}">${r.action === 'reject' ? '拒绝请求' : r.action === 'fallback' ? '切换其他凭证' : r.action === 'audit' ? '仅记录' : '放行'}</span></td>
                      <td>
                        <button type="button" class="btn btn-sm" data-edit-prov="${esc(prov)}">编辑</button>
                        <button type="button" class="btn btn-sm btn-ghost" data-del-prov="${esc(prov)}">删除</button>
                      </td>
                    </tr>`,
                  )
                  .join('')
          }
        </tbody>
      </table></div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">上游 OAuth 投毒与异常溯源（全集群汇总）</h3>
          <p class="card-desc">实时捕获上游返回的 401/403 封号、权限撤销或连续 400 污染事件，自动反查始作俑者并可配置自动临时隔离。</p>
        </div>
        <button type="button" class="btn btn-sm" id="cfgMonitorBtn">溯源与自动隔离设置</button>
      </div>
      ${
        incidents.length === 0
          ? '<div class="empty-state">近期无上游 OAuth 异常或投毒事件</div>'
          : `<div class="table-wrap"><table>
              <thead>
                <tr><th>时间</th><th>节点</th><th>类别</th><th>状态码</th><th>上游渠道 / 凭证</th><th>归因用户</th><th>错误摘要</th></tr>
              </thead>
              <tbody>
                ${incidents
                  .map(
                    (inc) => `<tr>
                      <td class="mono">${esc(new Date(inc.timestamp).toLocaleString('zh-CN', { hour12: false }))}</td>
                      <td class="mono">${esc(inc.node_id)}</td>
                      <td><span class="badge ${inc.category === 'poison' ? 'badge-danger' : inc.category === 'client_400' ? 'badge-warn' : 'badge-neutral'}">${inc.category === 'poison' ? '投毒/封禁' : esc(inc.category)}</span>${inc.auto_isolated ? ' <span class="badge badge-danger">已隔离</span>' : ''}</td>
                      <td class="mono">${inc.status_code}</td>
                      <td class="mono">${esc(inc.target_provider || '—')} / ${esc(inc.target_auth_id || '—')}</td>
                      <td class="mono">${esc(inc.caller_id || '—')}</td>
                      <td style="max-width:320px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(inc.error_summary)}">${esc(inc.error_summary)}</td>
                    </tr>`,
                  )
                  .join('')}
              </tbody>
            </table></div>`
      }
    </div>
  `;

  (container.querySelector('#upOAuthMax') as HTMLInputElement).onchange = (e) => {
    pol.oauth_auth_max_concurrency = Math.max(0, Number((e.target as HTMLInputElement).value) || 0);
    markDirty();
  };
  (container.querySelector('#upOAuthTTL') as HTMLInputElement).onchange = (e) => {
    pol.oauth_lease_ttl_seconds = Math.max(30, Number((e.target as HTMLInputElement).value) || 300);
    markDirty();
  };
  (container.querySelector('#upOAuthFallback') as HTMLSelectElement).onchange = (e) => {
    pol.oauth_concurrency_fallback = (e.target as HTMLSelectElement).value === 'true';
    markDirty();
  };

  (container.querySelector('#addUpstreamRuleBtn') as HTMLButtonElement).onclick = () =>
    openUpstreamRuleDrawer('', { credential_scope: 'oauth_only', allowed_clients: ['claude-code'], action: 'reject' }, onRerender);

  container.querySelectorAll<HTMLButtonElement>('[data-edit-prov]').forEach((btn) => {
    btn.onclick = () => {
      const prov = btn.dataset.editProv || '';
      const r = rules[prov];
      if (r) openUpstreamRuleDrawer(prov, r, onRerender);
    };
  });
  container.querySelectorAll<HTMLButtonElement>('[data-del-prov]').forEach((btn) => {
    btn.onclick = () => {
      const prov = btn.dataset.delProv || '';
      if (prov && pol.upstream_rules) {
        delete pol.upstream_rules[prov];
        markDirty();
        onRerender();
      }
    };
  });

  (container.querySelector('#cfgMonitorBtn') as HTMLButtonElement).onclick = () => openMonitorDrawer();
}

function openUpstreamRuleDrawer(prov: string, rule: UpstreamGuardRule, onRerender: () => void): void {
  const pol = state.policyDraft;
  if (!pol) return;
  const isNew = !prov;
  const body = `
    <div class="field">
      <label>上游渠道名（如 claude、codex、gemini）</label>
      <input id="drProv" type="text" value="${esc(prov)}" ${isNew ? '' : 'readonly'} placeholder="claude" />
    </div>
    <div class="field">
      <label>保护范围</label>
      <select id="drScope">
        <option value="oauth_only"${rule.credential_scope === 'oauth_only' ? ' selected' : ''}>仅保护 OAuth 账号（推荐）</option>
        <option value="all"${rule.credential_scope === 'all' ? ' selected' : ''}>保护全部凭证（含 API Key）</option>
        <option value="off"${rule.credential_scope === 'off' ? ' selected' : ''}>关闭</option>
      </select>
    </div>
    <div class="field">
      <label>允许的客户端类型（可多选，逗号分隔自定义类型）</label>
      <div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
        ${CLIENT_OPTIONS.map(
          (ct) => `<label style="display:inline-flex;align-items:center;gap:4px;font-weight:500;">
            <input type="checkbox" name="drClient" value="${ct}" ${(rule.allowed_clients || []).includes(ct) ? 'checked' : ''} /> ${ct}
          </label>`,
        ).join('')}
      </div>
      <input id="drExtraClients" type="text" placeholder="其他自定义客户端名（逗号分隔，可选）" value="${esc((rule.allowed_clients || []).filter((c) => !CLIENT_OPTIONS.includes(c)).join(', '))}" />
    </div>
    <div class="field">
      <label>检测到不匹配客户端时的动作</label>
      <select id="drAction">
        <option value="reject"${rule.action === 'reject' ? ' selected' : ''}>直接拒绝请求（403）</option>
        <option value="fallback"${rule.action === 'fallback' ? ' selected' : ''}>跳过该 OAuth 凭证，切换其他可用凭证</option>
        <option value="audit"${rule.action === 'audit' ? ' selected' : ''}>仅记录审计日志</option>
        <option value="allow"${rule.action === 'allow' ? ' selected' : ''}>放行</option>
      </select>
    </div>
  `;
  openDrawer(
    isNew ? '新增上游渠道保护规则' : `编辑上游规则：${prov}`,
    body,
    '<button type="button" class="btn" id="drCancel">取消</button><button type="button" class="btn btn-primary" id="drOk">确定</button>',
  );
  (document.getElementById('drCancel') as HTMLButtonElement).onclick = closeDrawer;
  (document.getElementById('drOk') as HTMLButtonElement).onclick = () => {
    const pName = (document.getElementById('drProv') as HTMLInputElement).value.trim().toLowerCase();
    if (!pName) {
      toast('请填写上游渠道名', 'warn');
      return;
    }
    const checked = Array.from(document.querySelectorAll<HTMLInputElement>('input[name="drClient"]:checked')).map((el) => el.value);
    const extras = (document.getElementById('drExtraClients') as HTMLInputElement).value
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    pol.upstream_rules = pol.upstream_rules || {};
    pol.upstream_rules[pName] = {
      credential_scope: (document.getElementById('drScope') as HTMLSelectElement).value as UpstreamGuardRule['credential_scope'],
      allowed_clients: Array.from(new Set([...checked, ...extras])),
      action: (document.getElementById('drAction') as HTMLSelectElement).value as UpstreamGuardRule['action'],
    };
    markDirty();
    closeDrawer();
    onRerender();
  };
}

function openMonitorDrawer(): void {
  const pol = state.policyDraft;
  if (!pol) return;
  const m = pol.upstream_monitor;
  const body = `
    <div class="field"><label><input id="umEn" type="checkbox" ${m.enabled ? 'checked' : ''} /> 启用上游 OAuth 投毒与异常溯源</label></div>
    <div class="field"><label><input id="umAlert" type="checkbox" ${m.alert_on_poison ? 'checked' : ''} /> 命中 OAuth 投毒/封禁关键词时立即推送告警</label></div>
    <div class="field"><label><input id="umIso" type="checkbox" ${m.auto_isolate_enabled ? 'checked' : ''} /> 命中投毒或频繁 400 时在 CPA 侧自动临时隔离始作俑者</label></div>
    <div class="form-row-2">
      <div class="field"><label>400 错误隔离阈值（次）</label><input id="umTh" type="number" min="1" value="${m.isolate_threshold_400}" /></div>
      <div class="field"><label>统计时间窗口（分钟）</label><input id="umWin" type="number" min="1" value="${m.isolate_window_minutes}" /></div>
    </div>
    <div class="field"><label>CPA 自动临时隔离时长（分钟）</label><input id="umDur" type="number" min="5" value="${m.isolate_duration_minutes}" /></div>
    <div class="field">
      <label>投毒判定关键词（每行一个，命中即标红并溯源）</label>
      <textarea id="umKw" rows="5">${esc((m.poison_keywords || []).join('\n'))}</textarea>
    </div>
  `;
  openDrawer(
    '上游 OAuth 溯源设置',
    body,
    '<button type="button" class="btn" id="umCancel">取消</button><button type="button" class="btn btn-primary" id="umSave">应用到草稿</button>',
  );
  (document.getElementById('umCancel') as HTMLButtonElement).onclick = closeDrawer;
  (document.getElementById('umSave') as HTMLButtonElement).onclick = () => {
    m.enabled = (document.getElementById('umEn') as HTMLInputElement).checked;
    m.alert_on_poison = (document.getElementById('umAlert') as HTMLInputElement).checked;
    m.auto_isolate_enabled = (document.getElementById('umIso') as HTMLInputElement).checked;
    m.isolate_threshold_400 = Math.max(1, Number((document.getElementById('umTh') as HTMLInputElement).value) || 3);
    m.isolate_window_minutes = Math.max(1, Number((document.getElementById('umWin') as HTMLInputElement).value) || 5);
    m.isolate_duration_minutes = Math.max(5, Number((document.getElementById('umDur') as HTMLInputElement).value) || 30);
    m.poison_keywords = (document.getElementById('umKw') as HTMLTextAreaElement).value
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean);
    markDirty();
    closeDrawer();
    toast('已更新草稿，请点击底部「保存并全集群广播」生效', 'ok');
  };
}
