import { apiRequest } from '../api/client';
import { closeDrawer, openDrawer } from '../components/drawer';
import { toast } from '../components/toast';
import { markDirty, state } from '../store/state';
import type {
  GlobalMode,
  LimitScope,
  ModelRateLimitRule,
  NewAPIChannelBinding,
  NewAPIChannelInfo,
  NewAPIChannelSyncConfig,
  OAuthQuotaGuardConfig,
  UpstreamGuardRule,
} from '../types/guard';
import { esc } from '../utils/dom';

const CLIENT_OPTIONS = ['claude-code', 'codex', 'gemini-cli', 'generic'];

function ensureChannelSync(raw?: NewAPIChannelSyncConfig): NewAPIChannelSyncConfig {
  return {
    enabled: raw?.enabled ?? false,
    bindings: raw?.bindings ? raw.bindings : [],
  };
}

function ensureQuotaGuard(raw?: OAuthQuotaGuardConfig): OAuthQuotaGuardConfig {
  return {
    enabled: raw?.enabled ?? true,
    warn_5h_percent: raw?.warn_5h_percent ?? 70,
    warn_7d_percent: raw?.warn_7d_percent ?? 80,
    warn_1h_burn_percent: raw?.warn_1h_burn_percent ?? 35,
    protect_5h_percent: raw?.protect_5h_percent ?? 85,
    protect_7d_percent: raw?.protect_7d_percent ?? 90,
    block_single_on_protect: raw?.block_single_on_protect ?? false,
  };
}

function scopeLabel(scope: LimitScope | string): string {
  switch (scope) {
    case 'per_caller':
      return '人维度 · 单用户限流';
    case 'per_node':
      return '节点维度 · 单节点总量';
    default:
      return '账号维度 · 单 OAuth 号';
  }
}

export function renderPolicyTraffic(
  container: HTMLElement,
  onRerender: () => void,
  onSave: () => Promise<void>,
  onDiscard: () => void,
): void {
  const pol = state.policyDraft;
  if (!pol) {
    container.innerHTML = '<div class="empty-state">策略加载中...</div>';
    return;
  }

  const modeCards: Array<{ val: GlobalMode; title: string; desc: string }> = [
    { val: 'audit', title: '仅观察模式（首周推荐）', desc: '全集群正常采集、巡检与发告警，但不执行任何拦截或限流，零业务风险。' },
    { val: 'enforce', title: '拦截生效模式', desc: '命中红线封禁、伪造客户端、上游不匹配或模型/并发限流时立即生效拦截。' },
    { val: 'bypass', title: '全局紧急旁路', desc: '一键放行全部流量，仅保留心跳监控，用于极端故障应急演练或排查。' },
  ];

  const knownNodes = Array.from(
    new Set([
      ...(state.overview?.nodes || []).map((n) => n.node_id),
      ...Object.keys(pol.node_modes || {}),
    ]),
  ).sort();
  const nodeModes = pol.node_modes || {};
  const overrideCount = Object.keys(nodeModes).length;

  const modelLimits = pol.model_rate_limits || [];
  const rules = pol.upstream_rules || {};
  const ruleEntries = Object.entries(rules).sort((a, b) => a[0].localeCompare(b[0]));
  const qg = ensureQuotaGuard(pol.oauth_quota_guard);
  pol.oauth_quota_guard = qg;
  const chSync = ensureChannelSync(pol.newapi_channel_sync);
  pol.newapi_channel_sync = chSync;
  const chBindings = chSync.bindings || [];
  const newapiReady = Boolean(state.overview?.newapi_configured);

  container.innerHTML = `
    <div class="policy-action-bar ${state.dirty ? 'dirty' : ''}">
      <div>
        <strong style="font-size:13.5px;color:var(--text);">${state.dirty ? '有未保存的策略改动（尚未生效）' : `当前配置已同步生效（策略 v${state.policyRev}）`}</strong>
        <div style="font-size:12px;color:var(--text-2);margin-top:2px;">${state.dirty ? '修改完所有参数后，点击右侧「保存并全集群生效」即可在 3 秒内广播至全部 CPA 节点。' : '下方所有修改会先暂存为草稿，确认无误后统一保存广播，不会半途误改线上流量。'}</div>
      </div>
      <div style="display:flex;gap:8px;align-items:center;">
        ${state.dirty ? '<button type="button" class="btn btn-sm" id="topDiscardBtn">放弃改动</button>' : ''}
        <button type="button" class="btn btn-sm ${state.dirty ? 'btn-primary' : ''}" id="topSaveBtn" ${state.dirty ? '' : 'disabled'}>${state.dirty ? '保存并全集群生效' : '当前已生效'}</button>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">全集群总阀门与分节点灰度覆盖</h3>
          <p class="card-desc">选择全集群默认模式，也支持按单节点单独覆盖做灰度验证（保存后 3 秒内同步全部节点）。</p>
        </div>
        <button type="button" class="btn btn-sm" id="openWhitelistBtn">白名单与透传配置 (${(pol.whitelist_callers || []).length})</button>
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
            <div style="font-size:13px;font-weight:600;color:var(--text);">分节点 / 分渠道独立模式覆盖（灰度拦截）${overrideCount > 0 ? ` <span class="badge badge-info">已单独设置 ${overrideCount} 台</span>` : ''}</div>
            <div style="font-size:12px;color:var(--text-3);margin-top:2px;">未单独设置的节点自动跟随上方全局模式；全集群切「拦截生效」后建议点击右侧全部恢复跟随全局。</div>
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
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">账号维度 · OAuth 官方水位监控与保护（5h / 7d）</h3>
          <p class="card-desc">直接从上游响应头被动读取 Claude / Codex 官方真实百分比（0 额外请求，自动适配 Pro / 5x / 20x）。预警线只报警不动流量，保护线负责保号底线。</p>
        </div>
        <label class="switch">
          <input id="qgEnabled" type="checkbox" ${qg.enabled ? 'checked' : ''} />
          <span class="switch-track"></span>
          <span>${qg.enabled ? '已开启监控' : '已关闭'}</span>
        </label>
      </div>
      <div class="card-body" style="${qg.enabled ? '' : 'opacity:0.55;'}">
        <div class="quota-tier-grid">
          <div class="quota-tier-box tier-warn">
            <div>
              <div class="quota-tier-title">预警线（仅飞书告警 + 看板标黄）</div>
              <p class="quota-tier-desc">触发时发飞书通知并附带近 1h 活跃 Top 用户，<strong>绝不压并发、绝不静默限流</strong>。</p>
            </div>
            <div class="form-row-3">
              <div class="field">
                <label>5h 水位预警 (%)</label>
                <input id="qgWarn5h" type="number" min="0" max="100" value="${qg.warn_5h_percent}" />
                <div class="hint">推荐 70，填 0 关闭</div>
              </div>
              <div class="field">
                <label>7d 水位预警 (%)</label>
                <input id="qgWarn7d" type="number" min="0" max="100" value="${qg.warn_7d_percent}" />
                <div class="hint">推荐 80，填 0 关闭</div>
              </div>
              <div class="field">
                <label>1h 骤增预警 (+%/h)</label>
                <input id="qgWarnBurn" type="number" min="0" max="100" value="${qg.warn_1h_burn_percent}" />
                <div class="hint">抓快速抽干，推荐 35</div>
              </div>
            </div>
          </div>

          <div class="quota-tier-box tier-protect">
            <div>
              <div class="quota-tier-title">保护线（保号底线，防撞官方 100% 红线）</div>
              <p class="quota-tier-desc">多号节点有健康备用号时自动切换备用号；无备用号（单号节点）严格按下方开关执行，过重置时间自动恢复。</p>
            </div>
            <div class="form-row-2">
              <div class="field">
                <label>5h 保护线 (%)</label>
                <input id="qgProt5h" type="number" min="0" max="100" value="${qg.protect_5h_percent}" />
                <div class="hint">推荐 85，填 0 仅告警</div>
              </div>
              <div class="field">
                <label>7d 保护线 (%)</label>
                <input id="qgProt7d" type="number" min="0" max="100" value="${qg.protect_7d_percent}" />
                <div class="hint">推荐 90，填 0 仅告警</div>
              </div>
            </div>
            <div class="field">
              <label>无备用号（单号节点）触及保护线时</label>
              <select id="qgBlockSingle">
                <option value="false"${!qg.block_single_on_protect ? ' selected' : ''}>仅发飞书告警，不拦截请求（默认 · 稳妥观察）</option>
                <option value="true"${qg.block_single_on_protect ? ' selected' : ''}>本地返回 429 暂停该号至重置（保号优先）</option>
              </select>
            </div>
          </div>
        </div>

        <div style="margin-top:16px;padding:14px;border-radius:10px;border:1px solid var(--border);background:var(--surface-subtle);">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:10px;">
            <div>
              <div style="font-size:13px;font-weight:600;color:var(--text);">
                联动 New API 渠道自动启停
                ${chSync.enabled ? ' <span class="badge badge-ok">已开启</span>' : ' <span class="badge badge-neutral">未开启</span>'}
              </div>
              <div style="font-size:12px;color:var(--text-3);margin-top:2px;">
                触及保护线（或撞官方限额 429）时自动停用对应的 New API 渠道，让新会话立即切到其他渠道；到官方重置时间 +1 分钟自动恢复（绝不误开手动禁用或已封号的渠道）。
              </div>
            </div>
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
              <button type="button" class="btn btn-sm" id="syncNewAPIChannelsBtn" ${newapiReady ? '' : 'disabled'}>同步 New API 渠道</button>
              <label class="switch">
                <input id="chSyncEnabled" type="checkbox" ${chSync.enabled ? 'checked' : ''} ${newapiReady ? '' : 'disabled'} />
                <span class="switch-track"></span>
                <span>${chSync.enabled ? '已开启' : '未开启'}</span>
              </label>
            </div>
          </div>
          ${
            !newapiReady
              ? '<div style="font-size:12px;color:var(--warn);">尚未检测到 <code>CG_NEWAPI_ADMIN_TOKEN</code>，请先在控制面 <code>.env</code> 配置后启用。</div>'
              : chBindings.length === 0
                ? '<div style="font-size:12px;color:var(--text-3);">点击右上角「同步 New API 渠道」自动拉取渠道列表，勾选需要自动启停的渠道并保存即可。</div>'
                : `<div class="table-wrap" style="background:#fff;border-radius:8px;"><table>
                    <thead>
                      <tr>
                        <th style="width:52px;">启用</th>
                        <th>New API 渠道</th>
                        <th style="width:170px;">关联 CPA 节点</th>
                        <th style="width:130px;">渠道类型</th>
                        <th style="width:68px;"></th>
                      </tr>
                    </thead>
                    <tbody>
                      ${chBindings
                        .map(
                          (b, idx) => `<tr>
                            <td><input type="checkbox" data-chb-en="${idx}" ${b.enabled ? 'checked' : ''} /></td>
                            <td>
                              <strong>${esc(b.channel_name || `Channel #${b.channel_id}`)}</strong>
                              <span class="mono" style="font-size:11.5px;color:var(--text-3);margin-left:6px;">#${b.channel_id}</span>
                            </td>
                            <td>
                              <select data-chb-node="${idx}" style="height:28px;padding:0 6px;font-size:12px;">
                                <option value="">请选择节点...</option>
                                ${Array.from(new Set([...knownNodes, b.node_id].filter(Boolean)))
                                  .sort()
                                  .map((nid) => `<option value="${esc(nid)}"${b.node_id === nid ? ' selected' : ''}>${esc(nid)}</option>`)
                                  .join('')}
                              </select>
                            </td>
                            <td>
                              <select data-chb-prov="${idx}" style="height:28px;padding:0 6px;font-size:12px;">
                                <option value="claude"${b.provider === 'claude' ? ' selected' : ''}>claude</option>
                                <option value="codex"${b.provider === 'codex' ? ' selected' : ''}>codex</option>
                                <option value="gemini"${b.provider === 'gemini' ? ' selected' : ''}>gemini</option>
                              </select>
                            </td>
                            <td><button type="button" class="btn btn-sm btn-ghost" data-chb-del="${idx}">移除</button></td>
                          </tr>`,
                        )
                        .join('')}
                    </tbody>
                  </table></div>`
          }
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">人维度 & 账号维度 · 按模型并发与速率闸门</h3>
          <p class="card-desc">人维度（<code>单用户限流</code>）管住个人节奏、超了只拦本人不连坐；账号维度（<code>单 OAuth 号</code>）管住整张号瞬时与每小时总速率。</p>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button type="button" class="btn btn-sm" id="presetFableAuthBtn">+ 预设：Fable 单号防 429</button>
          <button type="button" class="btn btn-sm" id="presetFableCallerBtn">+ 预设：Fable 单人防独占</button>
          <button type="button" class="btn btn-sm" id="presetOpusAuthBtn">+ 预设：Opus 防洪兜底</button>
          <button type="button" class="btn btn-sm btn-primary" id="addModelLimitBtn">+ 新增规则</button>
        </div>
      </div>
      <div class="table-wrap"><table>
        <thead>
          <tr><th>规则名称</th><th>匹配模型</th><th>生效维度</th><th>并发 / 每分钟 / 每小时</th><th>超限处理</th><th>状态</th><th>操作</th></tr>
        </thead>
        <tbody>
          ${
            modelLimits.length === 0
              ? '<tr><td colspan="7" style="text-align:center;color:var(--text-3);padding:20px;">暂未配置按模型限流规则（可点击右上角一键添加推荐预设）</td></tr>'
              : modelLimits
                  .map(
                    (r, idx) => `<tr>
                      <td><strong>${esc(r.name || r.id || `规则 #${idx + 1}`)}</strong></td>
                      <td class="mono">${esc(r.model_pattern)}</td>
                      <td><span class="badge ${r.scope === 'per_oauth_auth' ? 'badge-info' : r.scope === 'per_caller' ? 'badge-warn' : 'badge-neutral'}">${scopeLabel(r.scope)}</span></td>
                      <td class="mono">${r.max_concurrency || '不限'} / ${r.max_rpm || '不限'} / ${r.max_rph || '不限'}</td>
                      <td>${r.scope === 'per_oauth_auth' && r.fallback_on_exceed ? '<span class="badge badge-info">优先切备用号</span>' : '<span class="badge badge-warn">返回 429 削峰</span>'}</td>
                      <td><span class="badge ${r.enabled ? 'badge-ok' : 'badge-neutral'}">${r.enabled ? '已启用' : '已停用'}</span></td>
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
          <h3 class="card-title">单账号总并发上限（全局保底）</h3>
          <p class="card-desc">不区分模型的外层硬并发上限；多人共用单渠道建议设 6～8，避免正常并行工具调用撞 429。</p>
        </div>
      </div>
      <div class="form-row-2">
        <div class="field">
          <label>单 OAuth 账号最大同时进行中请求数</label>
          <input id="upOAuthMax" type="number" min="0" max="50" value="${pol.oauth_auth_max_concurrency}" />
          <div class="hint">越大越宽松；多人共享渠道推荐 6～8，填 0 表示仅由上方模型闸门控制</div>
        </div>
        <div class="field">
          <label>并发超限时的处理方式</label>
          <select id="upOAuthFallback">
            <option value="true"${pol.oauth_concurrency_fallback ? ' selected' : ''}>优先自动切到同池其他 OAuth 账号（多号池推荐）</option>
            <option value="false"${!pol.oauth_concurrency_fallback ? ' selected' : ''}>直接返回 429 请客户端稍后重试（单号容器推荐）</option>
          </select>
        </div>
      </div>
      <details class="adv-details" style="margin-top:14px;">
        <summary>高级连接参数（保持默认即可）</summary>
        <div class="form-row-2">
          <div class="field">
            <label>卡死连接自动释放时间（秒）</label>
            <input id="upOAuthTTL" type="number" min="30" max="1800" value="${pol.oauth_lease_ttl_seconds}" />
            <div class="hint">防止异常断流导致并发计数永久不释放，默认 900 秒（15 分钟）</div>
          </div>
        </div>
      </details>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">客户端指纹准入与上游渠道一致性规则</h3>
          <p class="card-desc">在选中具体上游订阅号后校验真实客户端指纹，阻止非官方脚本或伪造请求耗损 OAuth 账号。</p>
        </div>
        <button type="button" class="btn btn-sm btn-primary" id="addUpstreamRuleBtn">+ 新增渠道规则</button>
      </div>
      <div class="table-wrap"><table>
        <thead>
          <tr><th>上游渠道</th><th>保护范围</th><th>允许的客户端</th><th>违例处理</th><th>操作</th></tr>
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
                      <td><span class="badge ${r.action === 'reject' ? 'badge-danger' : r.action === 'fallback' ? 'badge-warn' : 'badge-info'}">${r.action === 'reject' ? '直接拒绝 (403)' : r.action === 'fallback' ? '自动切备用号' : r.action === 'audit' ? '仅记录' : '放行'}</span></td>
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
      <details class="adv-details" style="margin-top:14px;">
        <summary>高级准入与响应设置（检测严格度 / 报错文案 / 状态码）</summary>
        <div class="form-row-3">
          <div class="field">
            <label>客户端伪造检测严格度</label>
            <select id="polDetLevel">
              <option value="strict"${pol.detection_level === 'strict' ? ' selected' : ''}>严格（校验请求头 + 请求体冲突，推荐）</option>
              <option value="standard"${pol.detection_level === 'standard' ? ' selected' : ''}>标准（校验官方请求头 + UserID 格式）</option>
              <option value="loose"${pol.detection_level === 'loose' ? ' selected' : ''}>宽松（仅校验 UA 前缀）</option>
            </select>
          </div>
          <div class="field">
            <label>拦截返回给客户端的详情</label>
            <select id="polErrDetail">
              <option value="detailed"${pol.error_detail_mode === 'detailed' ? ' selected' : ''}>详细原因（便于内部排查）</option>
              <option value="generic"${pol.error_detail_mode === 'generic' ? ' selected' : ''}>通用脱敏文案（对外推荐）</option>
            </select>
          </div>
          <div class="field">
            <label>拦截 HTTP 状态码</label>
            <input id="polRejectCode" type="number" min="400" max="499" value="${pol.reject_status_code}" />
          </div>
        </div>
      </details>
    </div>
  `;

  (container.querySelector('#topSaveBtn') as HTMLButtonElement).onclick = () => void onSave();
  const topDiscard = container.querySelector('#topDiscardBtn') as HTMLButtonElement | null;
  if (topDiscard) topDiscard.onclick = onDiscard;

  // Mode & node_modes bindings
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

  // Official 5h/7d OAuth quota guard bindings
  const clampPct = (v: string): number => Math.max(0, Math.min(100, Number(v) || 0));
  (container.querySelector('#qgEnabled') as HTMLInputElement).onchange = (e) => {
    qg.enabled = (e.target as HTMLInputElement).checked;
    markDirty();
    onRerender();
  };
  (container.querySelector('#qgWarn5h') as HTMLInputElement).onchange = (e) => {
    qg.warn_5h_percent = clampPct((e.target as HTMLInputElement).value);
    markDirty();
    onRerender();
  };
  (container.querySelector('#qgWarn7d') as HTMLInputElement).onchange = (e) => {
    qg.warn_7d_percent = clampPct((e.target as HTMLInputElement).value);
    markDirty();
    onRerender();
  };
  (container.querySelector('#qgWarnBurn') as HTMLInputElement).onchange = (e) => {
    qg.warn_1h_burn_percent = clampPct((e.target as HTMLInputElement).value);
    markDirty();
    onRerender();
  };
  (container.querySelector('#qgProt5h') as HTMLInputElement).onchange = (e) => {
    qg.protect_5h_percent = clampPct((e.target as HTMLInputElement).value);
    markDirty();
    onRerender();
  };
  (container.querySelector('#qgProt7d') as HTMLInputElement).onchange = (e) => {
    qg.protect_7d_percent = clampPct((e.target as HTMLInputElement).value);
    markDirty();
    onRerender();
  };
  (container.querySelector('#qgBlockSingle') as HTMLSelectElement).onchange = (e) => {
    qg.block_single_on_protect = (e.target as HTMLSelectElement).value === 'true';
    markDirty();
    onRerender();
  };

  // New API channel auto-pause/auto-resume bindings
  const chSyncChk = container.querySelector('#chSyncEnabled') as HTMLInputElement | null;
  if (chSyncChk) {
    chSyncChk.onchange = () => {
      chSync.enabled = chSyncChk.checked;
      markDirty();
      onRerender();
    };
  }
  const syncChBtn = container.querySelector('#syncNewAPIChannelsBtn') as HTMLButtonElement | null;
  if (syncChBtn) {
    syncChBtn.onclick = async () => {
      syncChBtn.disabled = true;
      syncChBtn.textContent = '拉取中...';
      try {
        const res = await apiRequest<{ channels: NewAPIChannelInfo[] }>('/api/v1/admin/newapi/channels');
        const live = res.channels || [];
        const existingMap = new Map<number, NewAPIChannelBinding>();
        for (const b of chSync.bindings || []) {
          existingMap.set(b.channel_id, b);
        }
        const merged: NewAPIChannelBinding[] = live.map((c) => {
          const prev = existingMap.get(c.id);
          if (prev) {
            return { ...prev, channel_name: c.name };
          }
          return {
            channel_id: c.id,
            channel_name: c.name,
            node_id: c.suggest_node || '',
            provider: c.provider || 'claude',
            enabled: c.status === 1 && Boolean(c.suggest_node),
          };
        });
        chSync.bindings = merged;
        markDirty();
        onRerender();
        toast(`已拉取 ${live.length} 条 New API 渠道，核对映射后点击「保存并全集群生效」`, 'ok');
      } catch (err) {
        toast(err instanceof Error ? err.message : '拉取 New API 渠道失败', 'err');
        syncChBtn.disabled = false;
        syncChBtn.textContent = '同步 New API 渠道';
      }
    };
  }
  container.querySelectorAll<HTMLInputElement>('[data-chb-en]').forEach((el) => {
    el.onchange = () => {
      const idx = Number(el.dataset.chbEn);
      if (chSync.bindings && chSync.bindings[idx]) {
        chSync.bindings[idx].enabled = el.checked;
        markDirty();
        onRerender();
      }
    };
  });
  container.querySelectorAll<HTMLSelectElement>('[data-chb-node]').forEach((el) => {
    el.onchange = () => {
      const idx = Number(el.dataset.chbNode);
      if (chSync.bindings && chSync.bindings[idx]) {
        chSync.bindings[idx].node_id = el.value;
        markDirty();
        onRerender();
      }
    };
  });
  container.querySelectorAll<HTMLSelectElement>('[data-chb-prov]').forEach((el) => {
    el.onchange = () => {
      const idx = Number(el.dataset.chbProv);
      if (chSync.bindings && chSync.bindings[idx]) {
        chSync.bindings[idx].provider = el.value;
        markDirty();
        onRerender();
      }
    };
  });
  container.querySelectorAll<HTMLButtonElement>('[data-chb-del]').forEach((el) => {
    el.onclick = () => {
      const idx = Number(el.dataset.chbDel);
      if (chSync.bindings && idx >= 0 && idx < chSync.bindings.length) {
        chSync.bindings.splice(idx, 1);
        markDirty();
        onRerender();
      }
    };
  });

  // OAuth concurrency & detection bindings
  (container.querySelector('#upOAuthMax') as HTMLInputElement).onchange = (e) => {
    pol.oauth_auth_max_concurrency = Math.max(0, Number((e.target as HTMLInputElement).value) || 0);
    markDirty();
    onRerender();
  };
  (container.querySelector('#upOAuthTTL') as HTMLInputElement).onchange = (e) => {
    pol.oauth_lease_ttl_seconds = Math.max(30, Number((e.target as HTMLInputElement).value) || 300);
    markDirty();
    onRerender();
  };
  (container.querySelector('#upOAuthFallback') as HTMLSelectElement).onchange = (e) => {
    pol.oauth_concurrency_fallback = (e.target as HTMLSelectElement).value === 'true';
    markDirty();
    onRerender();
  };
  (container.querySelector('#polDetLevel') as HTMLSelectElement).onchange = (e) => {
    pol.detection_level = (e.target as HTMLSelectElement).value as typeof pol.detection_level;
    markDirty();
    onRerender();
  };
  (container.querySelector('#polErrDetail') as HTMLSelectElement).onchange = (e) => {
    pol.error_detail_mode = (e.target as HTMLSelectElement).value as typeof pol.error_detail_mode;
    markDirty();
    onRerender();
  };
  (container.querySelector('#polRejectCode') as HTMLInputElement).onchange = (e) => {
    pol.reject_status_code = Number((e.target as HTMLInputElement).value) || 403;
    markDirty();
    onRerender();
  };

  // Model rate limits presets & CRUD
  const addPreset = (rule: ModelRateLimitRule): void => {
    pol.model_rate_limits = pol.model_rate_limits || [];
    pol.model_rate_limits.push(rule);
    markDirty();
    onRerender();
    toast(`已暂存「${rule.name}」到草稿，点击「保存并全集群生效」后广播`, 'ok');
  };
  (container.querySelector('#presetFableAuthBtn') as HTMLButtonElement).onclick = () =>
    addPreset({
      id: 'fable-oauth-' + Date.now().toString(36),
      name: '稀缺模型单号防 429 保护',
      model_pattern: 'claude-fable-5*',
      scope: 'per_oauth_auth',
      enabled: true,
      max_concurrency: 4,
      max_rpm: 15,
      max_rph: 200,
      fallback_on_exceed: true,
    });
  (container.querySelector('#presetFableCallerBtn') as HTMLButtonElement).onclick = () =>
    addPreset({
      id: 'fable-caller-' + Date.now().toString(36),
      name: '稀缺模型单人防独占',
      model_pattern: 'claude-fable-5*',
      scope: 'per_caller',
      enabled: true,
      max_concurrency: 3,
      max_rpm: 10,
      max_rph: 80,
      fallback_on_exceed: false,
    });
  (container.querySelector('#presetOpusAuthBtn') as HTMLButtonElement).onclick = () =>
    addPreset({
      id: 'opus-oauth-' + Date.now().toString(36),
      name: '主力 Opus 防洪兜底',
      model_pattern: 'claude-opus-*',
      scope: 'per_oauth_auth',
      enabled: true,
      max_concurrency: 6,
      max_rpm: 35,
      max_rph: 600,
      fallback_on_exceed: true,
    });
  (container.querySelector('#addModelLimitBtn') as HTMLButtonElement).onclick = () =>
    openModelLimitDrawer(
      -1,
      {
        name: '',
        model_pattern: 'claude-fable-5*',
        scope: 'per_oauth_auth',
        enabled: true,
        max_concurrency: 4,
        max_rpm: 15,
        max_rph: 200,
        fallback_on_exceed: true,
      },
      onRerender,
    );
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

  // Upstream rules CRUD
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

  (container.querySelector('#openWhitelistBtn') as HTMLButtonElement).onclick = () => openWhitelistDrawer(onRerender);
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
      <label>匹配模型（支持 * / ? 通配符，多个用英文逗号分隔）</label>
      <input id="mrlPattern" type="text" value="${esc(rule.model_pattern)}" placeholder="claude-fable-5*" />
      <div class="hint">同维度下按列表顺序匹配第一条启用规则；填 <code>*</code> 可作为兜底规则</div>
    </div>
    <div class="field">
      <label>限流维度</label>
      <select id="mrlScope">
        <option value="per_oauth_auth"${rule.scope === 'per_oauth_auth' ? ' selected' : ''}>单 OAuth 账号（保护单张订阅号防撞 429，推荐）</option>
        <option value="per_caller"${rule.scope === 'per_caller' ? ' selected' : ''}>单用户防独占（白名单用户自动免检）</option>
        <option value="per_node"${rule.scope === 'per_node' ? ' selected' : ''}>单 CPA 节点总量</option>
      </select>
    </div>
    <div class="form-row-3">
      <div class="field"><label>并发上限（0=不限）</label><input id="mrlConc" type="number" min="0" value="${rule.max_concurrency}" /></div>
      <div class="field"><label>每分钟上限（0=不限）</label><input id="mrlRpm" type="number" min="0" value="${rule.max_rpm}" /></div>
      <div class="field"><label>每小时上限（0=不限）</label><input id="mrlRph" type="number" min="0" value="${rule.max_rph}" /></div>
    </div>
    <div class="field">
      <label style="${rule.scope !== 'per_oauth_auth' ? 'opacity:0.55;' : ''}" id="mrlFbLabel">
        <input id="mrlFb" type="checkbox" ${rule.scope === 'per_oauth_auth' && rule.fallback_on_exceed ? 'checked' : ''} ${rule.scope !== 'per_oauth_auth' ? 'disabled' : ''} />
        超限时优先切同池备用号（无备用号则返回 429）
      </label>
      <div class="hint" id="mrlFbHint">${rule.scope === 'per_oauth_auth' ? '多号池推荐勾选：单张订阅号触顶时自动切同池其他空闲号。' : '单用户 / 单节点维度超限一律直接返回 429 削峰，不支持切备用号。'}</div>
    </div>
    <div class="field">
      <label><input id="mrlEn" type="checkbox" ${rule.enabled ? 'checked' : ''} /> 启用此规则</label>
    </div>
  `;
  openDrawer(
    isNew ? '新增按模型并发/速率闸门' : `编辑模型闸门：${rule.name || rule.model_pattern}`,
    body,
    '<button type="button" class="btn" id="mrlCancel">取消</button><button type="button" class="btn btn-primary" id="mrlOk">暂存到草稿</button>',
  );
  const scopeSel = document.getElementById('mrlScope') as HTMLSelectElement;
  const fbChk = document.getElementById('mrlFb') as HTMLInputElement;
  const fbLbl = document.getElementById('mrlFbLabel') as HTMLElement;
  const fbHint = document.getElementById('mrlFbHint') as HTMLElement;
  const syncFbState = (): void => {
    const isOAuth = scopeSel.value === 'per_oauth_auth';
    fbChk.disabled = !isOAuth;
    if (!isOAuth) fbChk.checked = false;
    fbLbl.style.opacity = isOAuth ? '1' : '0.55';
    fbHint.textContent = isOAuth
      ? '多号池推荐勾选：单张订阅号触顶时自动切同池其他空闲号。'
      : '单用户 / 单节点维度超限一律直接返回 429 削峰，不支持切备用号。';
  };
  scopeSel.onchange = syncFbState;
  syncFbState();

  (document.getElementById('mrlCancel') as HTMLButtonElement).onclick = closeDrawer;
  (document.getElementById('mrlOk') as HTMLButtonElement).onclick = () => {
    const pattern = (document.getElementById('mrlPattern') as HTMLInputElement).value.trim();
    if (!pattern) {
      toast('请填写匹配模型通配符', 'warn');
      return;
    }
    const scope = scopeSel.value as LimitScope;
    const nextRule: ModelRateLimitRule = {
      id: rule.id || 'mrl-' + Date.now().toString(36),
      name: (document.getElementById('mrlName') as HTMLInputElement).value.trim() || pattern,
      model_pattern: pattern,
      scope,
      enabled: (document.getElementById('mrlEn') as HTMLInputElement).checked,
      max_concurrency: Math.max(0, Number((document.getElementById('mrlConc') as HTMLInputElement).value) || 0),
      max_rpm: Math.max(0, Number((document.getElementById('mrlRpm') as HTMLInputElement).value) || 0),
      max_rph: Math.max(0, Number((document.getElementById('mrlRph') as HTMLInputElement).value) || 0),
      fallback_on_exceed: scope === 'per_oauth_auth' && fbChk.checked,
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
    toast('已暂存到草稿，请点击「保存并全集群生效」完成广播', 'ok');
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
        <option value="fallback"${rule.action === 'fallback' ? ' selected' : ''}>自动切换同池其他凭证</option>
        <option value="audit"${rule.action === 'audit' ? ' selected' : ''}>仅记录日志</option>
        <option value="allow"${rule.action === 'allow' ? ' selected' : ''}>放行</option>
      </select>
    </div>
  `;
  openDrawer(
    isNew ? '新增上游渠道保护规则' : `编辑上游规则：${prov}`,
    body,
    '<button type="button" class="btn" id="drCancel">取消</button><button type="button" class="btn btn-primary" id="drOk">暂存到草稿</button>',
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
    toast('已暂存到草稿，请点击「保存并全集群生效」完成广播', 'ok');
  };
}

function openWhitelistDrawer(onRerender: () => void): void {
  const pol = state.policyDraft;
  if (!pol) return;
  const body = `
    <div class="field">
      <label>免检白名单调用方（每行一个，支持 <code>user:42</code> 或 <code>key:xxxx</code>）</label>
      <textarea id="wlCallers" rows="5" placeholder="user:1">${esc((pol.whitelist_callers || []).join('\n'))}</textarea>
      <div class="hint">白名单用户跳过客户端检测、内容安全自动封禁、异常巡检和单人限流</div>
    </div>
    <details class="adv-details" style="margin-top:12px;">
      <summary>高级透传请求头设置（网关已配好一般无需修改）</summary>
      <div class="field" style="margin-bottom:10px;">
        <label>调用方身份透传 Header 优先级（每行一个）</label>
        <textarea id="wlCallerHdrs" rows="3">${esc((pol.caller_id_headers || ['X-Guard-Caller-Id']).join('\n'))}</textarea>
      </div>
      <div class="field">
        <label>客户端真实 IP Header 优先级（每行一个）</label>
        <textarea id="wlIPHdrs" rows="3">${esc((pol.trusted_ip_headers || ['X-Guard-Real-IP', 'CF-Connecting-IP', 'X-Real-IP', 'X-Forwarded-For']).join('\n'))}</textarea>
      </div>
    </details>
  `;
  openDrawer(
    '白名单与接入透传配置',
    body,
    '<button type="button" class="btn" id="wlCancel">取消</button><button type="button" class="btn btn-primary" id="wlSave">暂存到草稿</button>',
  );
  (document.getElementById('wlCancel') as HTMLButtonElement).onclick = closeDrawer;
  (document.getElementById('wlSave') as HTMLButtonElement).onclick = () => {
    const parseLines = (id: string): string[] =>
      (document.getElementById(id) as HTMLTextAreaElement).value
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean);
    pol.whitelist_callers = parseLines('wlCallers');
    pol.caller_id_headers = parseLines('wlCallerHdrs');
    pol.trusted_ip_headers = parseLines('wlIPHdrs');
    markDirty();
    closeDrawer();
    onRerender();
    toast('已暂存白名单配置到草稿，请点击「保存并全集群生效」', 'ok');
  };
}
