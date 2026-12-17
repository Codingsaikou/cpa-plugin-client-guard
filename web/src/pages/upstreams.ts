import { closeDrawer, openDrawer } from '../components/drawer';
import { toast } from '../components/toast';
import { markDirty, state } from '../store/state';
import type { LimitScope, ModelRateLimitRule, OAuthAuthHealthView, UpstreamGuardRule } from '../types/guard';
import { esc } from '../utils/dom';

const CLIENT_OPTIONS = ['claude-code', 'codex', 'gemini-cli', 'generic'];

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

function scopeLabel(scope: LimitScope | string): string {
  switch (scope) {
    case 'per_caller':
      return '单用户防独占';
    case 'per_node':
      return '单节点总量';
    default:
      return '单 OAuth 凭证';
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
    default:
      return `<span class="badge badge-neutral">${esc(cat)}</span>`;
  }
}

export function renderUpstreams(container: HTMLElement, onRerender: () => void): void {
  const pol = state.policyDraft;
  if (!pol) {
    container.innerHTML = '<div class="empty-state">策略加载中...</div>';
    return;
  }

  const rules = pol.upstream_rules || {};
  const ruleEntries = Object.entries(rules).sort((a, b) => a[0].localeCompare(b[0]));
  const modelLimits = pol.model_rate_limits || [];
  const authHealth = state.authHealth || [];
  const incidents = state.incidents || [];

  container.innerHTML = `
    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">上游 OAuth 凭证健康度与拥挤度看板（近 24h）</h3>
          <p class="card-desc">实时监控每张 OAuth 账号的共号人数、请求强度、429 限流、并发顶满与内容安全拦截，提前发现过载号并及时拆人保号。</p>
        </div>
        <span class="badge ${authHealth.some((h) => h.health_status === 'poisoned' || h.health_status === 'overloaded') ? 'badge-danger' : 'badge-ok'}">活跃凭证 ${authHealth.length} 张</span>
      </div>
      ${
        authHealth.length === 0
          ? '<div class="empty-state">近 24h 暂无 OAuth 凭证流量统计（新流量进入后自动汇总）</div>'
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
                  <th>最近异常</th>
                </tr>
              </thead>
              <tbody>
                ${authHealth
                  .map((h) => {
                    const callers = h.caller_names || [];
                    const callerPreview = callers.slice(0, 3).join(', ') + (callers.length > 3 ? ` 等 ${callers.length} 人` : '');
                    return `<tr>
                      <td class="mono"><strong>${esc(h.node_id)}</strong></td>
                      <td class="mono" style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(h.auth_id)}">${esc(h.auth_id)}</td>
                      <td>${healthBadge(h)}</td>
                      <td>
                        <strong style="color:${h.active_callers_24h >= 3 ? 'var(--warn)' : 'var(--text)'};">${h.active_callers_24h} 人</strong>
                        ${callerPreview ? `<div style="font-size:11px;color:var(--text-3);max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(callers.join(', '))}">${esc(callerPreview)}</div>` : ''}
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
                      <td style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:12px;color:var(--text-3);" title="${esc(h.last_error || '')}">${esc(h.last_error || '—')}</td>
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
          <h3 class="card-title">通用按模型并发与速率闸门（model_rate_limits）</h3>
          <p class="card-desc">支持通配符模型匹配（如 <code>claude-fable-5*</code>、<code>claude-opus-*</code>、<code>*</code>），同作用域按顺序命中首条规则；在撞上游 429 前主动温和削峰或平滑切换凭证（需节点升级至 v3.1.0）。</p>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button type="button" class="btn btn-sm" id="presetHeavyAuthBtn">+ 预设：重模型单号防 429</button>
          <button type="button" class="btn btn-sm" id="presetScarceCallerBtn">+ 预设：稀缺模型单人防独占</button>
          <button type="button" class="btn btn-sm btn-primary" id="addModelLimitBtn">+ 新增模型闸门</button>
        </div>
      </div>
      <div class="table-wrap"><table>
        <thead>
          <tr><th>规则名称</th><th>模型通配符</th><th>作用域</th><th>并发 / RPM / RPH</th><th>超限动作</th><th>状态</th><th>操作</th></tr>
        </thead>
        <tbody>
          ${
            modelLimits.length === 0
              ? '<tr><td colspan="7" style="text-align:center;color:var(--text-3);padding:20px;">暂未配置按模型闸门（可点击右上角一键添加预设或自定义通配符规则）</td></tr>'
              : modelLimits
                  .map(
                    (r, idx) => `<tr>
                      <td><strong>${esc(r.name || r.id || `规则 #${idx + 1}`)}</strong></td>
                      <td class="mono">${esc(r.model_pattern)}</td>
                      <td><span class="badge ${r.scope === 'per_oauth_auth' ? 'badge-info' : r.scope === 'per_caller' ? 'badge-warn' : 'badge-neutral'}">${scopeLabel(r.scope)}</span></td>
                      <td class="mono">${r.max_concurrency || '不限'} / ${r.max_rpm || '不限'} / ${r.max_rph || '不限'}</td>
                      <td>${r.scope === 'per_oauth_auth' && r.fallback_on_exceed ? '<span class="badge badge-info">优先切备用号</span>' : '<span class="badge badge-warn">返回 429 削峰</span>'}</td>
                      <td><span class="badge ${r.enabled ? 'badge-ok' : 'badge-neutral'}">${r.enabled ? '启用' : '停用'}</span></td>
                      <td>
                        <button type="button" class="btn btn-sm" data-edit-mrl="${idx}">编辑</button>
                        <button type="button" class="btn btn-sm btn-ghost" data-del-mrl="${idx}">删除</button>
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
          <h3 class="card-title">单 OAuth 账号兜底并发槽位保护（CPA 进程内强一致）</h3>
          <p class="card-desc">不区分模型的外层硬并发上限；满载时自动平滑切换至池内其他账号或返回 429。</p>
        </div>
      </div>
      <div class="form-row-3">
        <div class="field">
          <label>单 OAuth 账号最大同时在途并发</label>
          <input id="upOAuthMax" type="number" min="0" max="50" value="${pol.oauth_auth_max_concurrency}" />
          <div class="hint">单号多用户建议设 4～6；填 0 表示仅由上方模型闸门控制</div>
        </div>
        <div class="field">
          <label>在途租约兜底超时（秒）</label>
          <input id="upOAuthTTL" type="number" min="30" max="1800" value="${pol.oauth_lease_ttl_seconds}" />
          <div class="hint">防止异常断流导致槽位泄漏，默认 900 秒</div>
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
          <p class="card-desc">实时捕获上游返回的 401/403 封号、内容安全审查、代理断连、429 限流与 5xx 异常，自动反查触发用户并推送飞书告警。</p>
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
                      <td>${incidentCategoryBadge(inc.category)}${inc.auto_isolated ? ' <span class="badge badge-danger">已隔离</span>' : ''}</td>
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

  (container.querySelector('#addModelLimitBtn') as HTMLButtonElement).onclick = () =>
    openModelLimitDrawer(
      -1,
      {
        name: '',
        model_pattern: 'claude-fable-5*',
        scope: 'per_oauth_auth',
        enabled: true,
        max_concurrency: 2,
        max_rpm: 12,
        max_rph: 150,
        fallback_on_exceed: true,
      },
      onRerender,
    );

  (container.querySelector('#presetHeavyAuthBtn') as HTMLButtonElement).onclick = () => {
    pol.model_rate_limits = pol.model_rate_limits || [];
    pol.model_rate_limits.push({
      id: 'heavy-oauth-' + Date.now().toString(36),
      name: '重模型单号防 429 保护',
      model_pattern: 'claude-fable-5*,claude-opus-*',
      scope: 'per_oauth_auth',
      enabled: true,
      max_concurrency: 3,
      max_rpm: 15,
      max_rph: 200,
      fallback_on_exceed: true,
    });
    markDirty();
    onRerender();
    toast('已加入「重模型单号防 429 保护」草稿，点击底部保存即广播生效', 'ok');
  };

  (container.querySelector('#presetScarceCallerBtn') as HTMLButtonElement).onclick = () => {
    pol.model_rate_limits = pol.model_rate_limits || [];
    pol.model_rate_limits.push({
      id: 'scarce-caller-' + Date.now().toString(36),
      name: '稀缺模型单人防独占',
      model_pattern: 'claude-fable-5*',
      scope: 'per_caller',
      enabled: true,
      max_concurrency: 1,
      max_rpm: 6,
      max_rph: 60,
      fallback_on_exceed: false,
    });
    markDirty();
    onRerender();
    toast('已加入「稀缺模型单人防独占」草稿，点击底部保存即广播生效', 'ok');
  };

  container.querySelectorAll<HTMLButtonElement>('[data-edit-mrl]').forEach((btn) => {
    btn.onclick = () => {
      const idx = Number(btn.dataset.editMrl);
      const r = (pol.model_rate_limits || [])[idx];
      if (r) openModelLimitDrawer(idx, r, onRerender);
    };
  });
  container.querySelectorAll<HTMLButtonElement>('[data-del-mrl]').forEach((btn) => {
    btn.onclick = () => {
      const idx = Number(btn.dataset.delMrl);
      if (pol.model_rate_limits && idx >= 0 && idx < pol.model_rate_limits.length) {
        pol.model_rate_limits.splice(idx, 1);
        markDirty();
        onRerender();
      }
    };
  });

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

function openModelLimitDrawer(idx: number, rule: ModelRateLimitRule, onRerender: () => void): void {
  const pol = state.policyDraft;
  if (!pol) return;
  const isNew = idx < 0;
  const body = `
    <div class="field">
      <label>规则名称</label>
      <input id="mrlName" type="text" value="${esc(rule.name || '')}" placeholder="例如：Fable 稀缺模型保护" />
    </div>
    <div class="field">
      <label>模型匹配通配符（支持 * / ?，多个用英文逗号分隔）</label>
      <input id="mrlPattern" type="text" value="${esc(rule.model_pattern)}" placeholder="claude-fable-5*,claude-opus-*" />
      <div class="hint">同作用域下按列表顺序匹配第一条启用规则；填 <code>*</code> 可作为兜底规则</div>
    </div>
    <div class="field">
      <label>限流作用域</label>
      <select id="mrlScope">
        <option value="per_oauth_auth"${rule.scope === 'per_oauth_auth' ? ' selected' : ''}>单 OAuth 凭证（保护单张账号防撞 429，推荐）</option>
        <option value="per_caller"${rule.scope === 'per_caller' ? ' selected' : ''}>单用户防独占（白名单用户自动免检）</option>
        <option value="per_node"${rule.scope === 'per_node' ? ' selected' : ''}>单 CPA 节点总量</option>
      </select>
    </div>
    <div class="form-row-3">
      <div class="field"><label>并发上限（0=不限）</label><input id="mrlConc" type="number" min="0" value="${rule.max_concurrency}" /></div>
      <div class="field"><label>每分钟 RPM（0=不限）</label><input id="mrlRpm" type="number" min="0" value="${rule.max_rpm}" /></div>
      <div class="field"><label>每小时 RPH（0=不限）</label><input id="mrlRph" type="number" min="0" value="${rule.max_rph}" /></div>
    </div>
    <div class="field">
      <label><input id="mrlFb" type="checkbox" ${rule.fallback_on_exceed ? 'checked' : ''} /> 仅对「单 OAuth 凭证」生效：超限时优先平滑切换同池其他凭证（无备用号则返回 429）</label>
    </div>
    <div class="field">
      <label><input id="mrlEn" type="checkbox" ${rule.enabled ? 'checked' : ''} /> 启用此规则</label>
    </div>
  `;
  openDrawer(
    isNew ? '新增按模型并发/速率闸门' : `编辑模型闸门：${rule.name || rule.model_pattern}`,
    body,
    '<button type="button" class="btn" id="mrlCancel">取消</button><button type="button" class="btn btn-primary" id="mrlOk">确定</button>',
  );
  (document.getElementById('mrlCancel') as HTMLButtonElement).onclick = closeDrawer;
  (document.getElementById('mrlOk') as HTMLButtonElement).onclick = () => {
    const pattern = (document.getElementById('mrlPattern') as HTMLInputElement).value.trim();
    if (!pattern) {
      toast('请填写模型匹配通配符', 'warn');
      return;
    }
    const nextRule: ModelRateLimitRule = {
      id: rule.id || 'mrl-' + Date.now().toString(36),
      name: (document.getElementById('mrlName') as HTMLInputElement).value.trim() || pattern,
      model_pattern: pattern,
      scope: (document.getElementById('mrlScope') as HTMLSelectElement).value as LimitScope,
      enabled: (document.getElementById('mrlEn') as HTMLInputElement).checked,
      max_concurrency: Math.max(0, Number((document.getElementById('mrlConc') as HTMLInputElement).value) || 0),
      max_rpm: Math.max(0, Number((document.getElementById('mrlRpm') as HTMLInputElement).value) || 0),
      max_rph: Math.max(0, Number((document.getElementById('mrlRph') as HTMLInputElement).value) || 0),
      fallback_on_exceed: (document.getElementById('mrlFb') as HTMLInputElement).checked,
    };
    pol.model_rate_limits = pol.model_rate_limits || [];
    if (isNew) {
      pol.model_rate_limits.push(nextRule);
    } else {
      pol.model_rate_limits[idx] = nextRule;
    }
    markDirty();
    closeDrawer();
    onRerender();
  };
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
    <div class="field"><label><input id="umAlert" type="checkbox" ${m.alert_on_poison ? 'checked' : ''} /> 命中封号、代理故障、内容安全或 429/5xx 时推送飞书告警</label></div>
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
    m.isolate_duration_minutes = Math.max(5, Number((document.getElementById('umDur') as HTMLInputElement).value) || 10);
    m.poison_keywords = (document.getElementById('umKw') as HTMLTextAreaElement).value
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean);
    markDirty();
    closeDrawer();
    toast('已更新上游溯源设置，请保存生效', 'ok');
  };
}
