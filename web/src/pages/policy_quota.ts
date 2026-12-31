import { apiRequest } from '../api/client';
import { closeDrawer, openDrawer } from '../components/drawer';
import { toast } from '../components/toast';
import { markDirty, state } from '../store/state';
import type {
  AccountTier,
  DailyBudgetMode,
  NewAPIChannelBinding,
  NewAPIChannelInfo,
  NewAPIChannelSyncConfig,
  OAuthQuotaGuardConfig,
  OAuthQuotaNodeOverride,
  PoolType,
} from '../types/guard';
import { esc } from '../utils/dom';

const RAMP_PREVIEW: Record<
  Exclude<AccountTier, ''>,
  { label: string; warmup: number; half: number; shared: number; dedicated: number; wakeup: number }
> = {
  pro: { label: 'Claude Pro ($20)', warmup: 38, half: 65, shared: 70, dedicated: 100, wakeup: 55 },
  max_5x: { label: 'Claude Max 5x ($100)', warmup: 100, half: 190, shared: 200, dedicated: 315, wakeup: 160 },
  max_20x: { label: 'Claude Max 20x ($200)', warmup: 215, half: 475, shared: 400, dedicated: 800, wakeup: 400 },
};

function ensureChannelSync(raw?: NewAPIChannelSyncConfig): NewAPIChannelSyncConfig {
  return {
    enabled: raw?.enabled ?? false,
    pause_on_auth_dead: raw?.pause_on_auth_dead ?? true,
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
    node_overrides: raw?.node_overrides ? { ...raw.node_overrides } : {},
  };
}

function buildNodeChannelNames(bindings: NewAPIChannelBinding[]): Map<string, string[]> {
  const m = new Map<string, string[]>();
  for (const b of bindings) {
    const nid = (b.node_id || '').trim();
    const cname = (b.channel_name || '').trim();
    if (!nid || !cname) continue;
    const arr = m.get(nid) || [];
    if (!arr.includes(cname)) arr.push(cname);
    m.set(nid, arr);
  }
  return m;
}

function formatNodeLabel(nodeId: string, channelNames: Map<string, string[]>): string {
  const names = channelNames.get(nodeId);
  if (!names || names.length === 0) return nodeId;
  return `${nodeId} · ${names.join(' / ')}`;
}

function shortAuthName(authId?: string): string {
  const s = (authId || '').trim();
  if (!s) return '';
  return s.replace(/^claude-[0-9a-f]{8}-/i, 'claude-…-').replace(/^codex-[0-9a-f]{8}-/i, 'codex-…-');
}

function fmtOptPctPair(warn?: number, prot?: number): string {
  if (warn === undefined && prot === undefined) {
    return '<span style="color:var(--text-3);">跟随全局</span>';
  }
  const wStr = warn === undefined ? '全局' : warn === 0 ? '关闭' : `${warn}%`;
  const pStr = prot === undefined ? '全局' : prot === 0 ? '关闭' : `${prot}%`;
  return `<span class="mono">${wStr} / ${pStr}</span>`;
}

function fmtDailyBudgetCell(ov: OAuthQuotaNodeOverride): string {
  if (ov.daily_budget_mode === 'fixed' && ov.daily_budget_usd && ov.daily_budget_usd > 0) {
    return `<span class="badge badge-info">固定 $${ov.daily_budget_usd}/天</span>`;
  }
  if (ov.daily_budget_mode === 'ramp' && ov.account_tier && RAMP_PREVIEW[ov.account_tier]) {
    const p = RAMP_PREVIEW[ov.account_tier];
    const steady = ov.pool_type === 'dedicated' ? p.dedicated : p.shared;
    const poolTxt = ov.pool_type === 'dedicated' ? '熟号' : '多人';
    return `<span class="badge badge-ok">爬坡 · ${esc(ov.account_tier === 'pro' ? 'Pro' : ov.account_tier === 'max_5x' ? 'Max 5x' : 'Max 20x')}</span>
      <div style="font-size:11.5px;color:var(--text-3);margin-top:2px;">${poolTxt}稳态 $${steady}/天${ov.mature_auth_id ? ' · 已标老号' : ''}</div>`;
  }
  return '<span style="color:var(--text-3);">不限</span>';
}

function renderRampPreviewText(tier: AccountTier, pool: PoolType): string {
  if (!tier || !RAMP_PREVIEW[tier]) return '请选择账号档位';
  const p = RAMP_PREVIEW[tier];
  const steady = pool === 'dedicated' ? p.dedicated : p.shared;
  const poolLabel = pool === 'dedicated' ? '三合一熟号' : '多人共享池';
  return `冷启动 Day 1–2：<strong>$${p.warmup}/天</strong> · 爬坡半载 Day 3–4：<strong>$${p.half}/天</strong> · 稳态 Day 5+（${poolLabel}）：<strong>$${steady}/天</strong> · 静默老号唤醒 Day 1：<strong>$${p.wakeup}/天</strong>`;
}

export function renderPolicyQuota(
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

  const qg = ensureQuotaGuard(pol.oauth_quota_guard);
  pol.oauth_quota_guard = qg;
  const qgNodeOverrides = qg.node_overrides || {};
  const qgOverrideEntries = Object.entries(qgNodeOverrides).sort((a, b) => a[0].localeCompare(b[0]));
  const chSync = ensureChannelSync(pol.newapi_channel_sync);
  pol.newapi_channel_sync = chSync;
  const chBindings = chSync.bindings || [];
  const channelNamesByNode = buildNodeChannelNames(chBindings);
  const newapiReady = Boolean(state.overview?.newapi_configured);
  const pauseOnDead = chSync.pause_on_auth_dead !== false;

  const knownNodes = Array.from(
    new Set(
      [
        ...(state.overview?.nodes || []).map((n) => n.node_id),
        ...Object.keys(pol.node_modes || {}),
        ...Object.keys(qgNodeOverrides),
        ...chBindings.map((b) => b.node_id),
        ...(state.authHealth || []).map((h) => h.node_id),
      ].filter(Boolean),
    ),
  ).sort();

  container.innerHTML = `
    <div class="policy-action-bar ${state.dirty ? 'dirty' : ''}">
      <div>
        <strong style="font-size:13.5px;color:var(--text);">${state.dirty ? '有未保存的策略改动（尚未生效）' : `当前配置已同步生效（策略 v${state.policyRev}）`}</strong>
        <div style="font-size:12px;color:var(--text-2);margin-top:2px;">${state.dirty ? '修改完所有参数后，点击右侧「保存并全集群生效」即可在 3 秒内广播至全部 CPA 节点。' : '集中管理 OAuth 水位线、单日算力上限 / 新号爬坡、单账号并发保底与 New API 渠道自动启停。'}</div>
      </div>
      <div style="display:flex;gap:8px;align-items:center;">
        ${state.dirty ? '<button type="button" class="btn btn-sm" id="topDiscardBtn">放弃改动</button>' : ''}
        <button type="button" class="btn btn-sm ${state.dirty ? 'btn-primary' : ''}" id="topSaveBtn" ${state.dirty ? '' : 'disabled'}>${state.dirty ? '保存并全集群生效' : '当前已生效'}</button>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">全局默认保护：官方水位（5h / 7d）与单账号并发保底</h3>
          <p class="card-desc">被动读取上游响应头中的官方百分比（0 额外请求）。预警线仅发飞书提醒，保护线与并发保底负责防撞官方红线；单个渠道的差异化参数在下方「分渠道专属策略」直接替换。</p>
        </div>
        <label class="switch">
          <input id="qgEnabled" type="checkbox" ${qg.enabled ? 'checked' : ''} />
          <span class="switch-track"></span>
          <span>${qg.enabled ? '已开启水位监控' : '已关闭'}</span>
        </label>
      </div>
      <div class="card-body">
        <div class="quota-tier-grid" style="${qg.enabled ? '' : 'opacity:0.55;'}">
          <div class="quota-tier-box tier-warn">
            <div>
              <div class="quota-tier-title">预警线（仅飞书告警 + 看板标黄）</div>
              <p class="quota-tier-desc">触发时发飞书通知并附带近 1h 活跃 Top 用户，<strong>绝不压并发、绝不静默限流</strong>。</p>
            </div>
            <div class="form-row-3">
              <div class="field">
                <label>5h 水位预警 (%)</label>
                <input id="qgWarn5h" type="number" min="0" max="100" value="${qg.warn_5h_percent}" />
                <div class="hint">推荐 70～90，0 关闭</div>
              </div>
              <div class="field">
                <label>7d 水位预警 (%)</label>
                <input id="qgWarn7d" type="number" min="0" max="100" value="${qg.warn_7d_percent}" />
                <div class="hint">推荐 80～90，0 关闭</div>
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
              <div class="quota-tier-title">保护线（防撞官方 100% 限额）</div>
              <p class="quota-tier-desc">多号节点有健康备用号时自动切换；单号节点按下方开关执行（配合下方 New API 联动实现平滑切流与自动恢复）。</p>
            </div>
            <div class="form-row-2">
              <div class="field">
                <label>5h 保护线 (%)</label>
                <input id="qgProt5h" type="number" min="0" max="100" value="${qg.protect_5h_percent}" />
                <div class="hint">推荐 85～95，0 仅告警</div>
              </div>
              <div class="field">
                <label>7d 保护线 (%)</label>
                <input id="qgProt7d" type="number" min="0" max="100" value="${qg.protect_7d_percent}" />
                <div class="hint">推荐 90～95，0 仅告警</div>
              </div>
            </div>
            <div class="field">
              <label>单号节点触及水位或单日算力保护线时</label>
              <select id="qgBlockSingle">
                <option value="false"${!qg.block_single_on_protect ? ' selected' : ''}>仅发飞书告警，不本地返回 429</option>
                <option value="true"${qg.block_single_on_protect ? ' selected' : ''}>本地返回 429 兜底暂停至重置 / 次日 00:01（推荐）</option>
              </select>
            </div>
          </div>
        </div>

        <div style="margin-top:16px;padding-top:14px;border-top:1px solid var(--border);">
          <div class="form-row-2">
            <div class="field">
              <label>单 OAuth 账号全局总并发上限（外层保底）</label>
              <input id="upOAuthMax" type="number" min="0" max="50" value="${pol.oauth_auth_max_concurrency}" />
              <div class="hint">Pro 小号推荐 2～3，Max 大号推荐 4～6，填 0 表示不设全局外层上限；可在下方按渠道单独覆盖</div>
            </div>
            <div class="field">
              <label>并发超限时的处理方式</label>
              <select id="upOAuthFallback">
                <option value="true"${pol.oauth_concurrency_fallback ? ' selected' : ''}>优先切同池其他 OAuth 账号（无备用号则返回 429）</option>
                <option value="false"${!pol.oauth_concurrency_fallback ? ' selected' : ''}>直接返回 429 请客户端稍后重试（单号容器推荐）</option>
              </select>
            </div>
          </div>
          <details class="adv-details" style="margin-top:10px;">
            <summary>高级连接参数（卡死连接自动释放 TTL，保持默认即可）</summary>
            <div class="form-row-2">
              <div class="field">
                <label>卡死连接自动释放时间（秒）</label>
                <input id="upOAuthTTL" type="number" min="30" max="1800" value="${pol.oauth_lease_ttl_seconds}" />
                <div class="hint">防止异常断流导致并发计数永久不释放，默认 900 秒（15 分钟）</div>
              </div>
            </div>
          </details>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">分渠道专属策略（单日等效算力上限 / 新号 4 天爬坡 / 并发 / 水位）</h3>
          <p class="card-desc">未添加的渠道全部跟随全局；添加后按专属值<strong>直接替换</strong>全局。支持按北京时间自然日（00:00 清零）配置单日官方等效算力封顶与新号自动爬坡。</p>
        </div>
        <button type="button" class="btn btn-sm btn-primary" id="addNodeQuotaOverrideBtn">+ 添加渠道策略</button>
      </div>
      ${
        qgOverrideEntries.length === 0
          ? '<div class="empty-state" style="padding:22px;">暂未配置分渠道专属策略，当前所有渠道均跟随上方全局默认。点击右上角「+ 添加渠道策略」为 Pro / Max 新号或特定渠道单独设置。</div>'
          : `<div class="table-wrap"><table>
              <thead>
                <tr>
                  <th>渠道 / 节点</th>
                  <th>单日算力上限 / 爬坡</th>
                  <th>单账号总并发</th>
                  <th>5h 预警 / 保护</th>
                  <th>7d 预警 / 保护</th>
                  <th>单号保护动作</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                ${qgOverrideEntries
                  .map(([nid, ov]) => {
                    const chNames = channelNamesByNode.get(nid);
                    const chHint = chNames && chNames.length > 0 ? `<div style="font-size:11.5px;color:var(--text-3);">${esc(chNames.join(' / '))}</div>` : '';
                    const disabledBadge = ov.enabled === false ? ' <span class="badge badge-neutral">水位监控已关</span>' : '';
                    const blockLabel =
                      ov.block_single_on_protect === undefined
                        ? '<span style="color:var(--text-3);">跟随全局</span>'
                        : ov.block_single_on_protect
                          ? '<span class="badge badge-warn">429 暂停</span>'
                          : '<span class="badge badge-neutral">仅告警</span>';
                    const concLabel =
                      ov.max_concurrency === undefined
                        ? '<span style="color:var(--text-3);">跟随全局</span>'
                        : ov.max_concurrency === 0
                          ? '<span class="badge badge-ok">不限</span>'
                          : `<span class="mono" style="font-weight:600;">${ov.max_concurrency}</span>`;
                    return `<tr>
                      <td>
                        <strong class="mono">${esc(nid)}</strong>${disabledBadge}
                        ${chHint}
                      </td>
                      <td>${fmtDailyBudgetCell(ov)}</td>
                      <td>${concLabel}</td>
                      <td>${fmtOptPctPair(ov.warn_5h_percent, ov.protect_5h_percent)}</td>
                      <td>${fmtOptPctPair(ov.warn_7d_percent, ov.protect_7d_percent)}</td>
                      <td>${blockLabel}</td>
                      <td>
                        <button type="button" class="btn btn-sm" data-edit-qgov="${esc(nid)}">编辑</button>
                        <button type="button" class="btn btn-sm btn-ghost" data-del-qgov="${esc(nid)}">移除</button>
                      </td>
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
          <h3 class="card-title">联动 New API 渠道自动启停（额度休眠 & 封号熔断）</h3>
          <p class="card-desc">触及 5h/7d 水位保护线、官方 429 或单日等效算力上限时，自动停用对应 New API 渠道并在重置窗口 / 次日 00:01 自动恢复；命中 401 撤权或可用凭证归零时秒级永久熔断。</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
          <button type="button" class="btn btn-sm" id="syncNewAPIChannelsBtn" ${newapiReady ? '' : 'disabled'}>同步 New API 渠道</button>
          <label class="switch">
            <input id="chSyncEnabled" type="checkbox" ${chSync.enabled ? 'checked' : ''} ${newapiReady ? '' : 'disabled'} />
            <span class="switch-track"></span>
            <span>${chSync.enabled ? '已开启联动' : '未开启'}</span>
          </label>
        </div>
      </div>
      <div class="card-body">
        ${
          !newapiReady
            ? '<div style="font-size:12.5px;color:var(--warn);">尚未检测到 <code>CG_NEWAPI_ADMIN_TOKEN</code>，请先在控制面 <code>.env</code> 配置后启用。</div>'
            : `
              <div style="padding:10px 12px;border-radius:8px;border:1px solid var(--border);background:var(--surface-subtle);margin-bottom:14px;display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;">
                <div>
                  <label style="font-size:13px;font-weight:600;color:var(--text);cursor:pointer;">
                    <input id="chSyncPauseDead" type="checkbox" ${pauseOnDead ? 'checked' : ''} ${chSync.enabled ? '' : 'disabled'} />
                    401 撤权 / account_on_hold / CPA 可用凭证归零时秒级永久停渠（推荐开启）
                  </label>
                  <div style="font-size:12px;color:var(--text-3);margin-top:2px;">触发后立即停用渠道并取消待恢复任务，避免 <code>strict</code> 会话死磕坏渠道；<strong>绝不自动恢复</strong>，需人工换号后手动启用。</div>
                </div>
                <span class="badge ${chSync.enabled && pauseOnDead ? 'badge-ok' : 'badge-neutral'}">${chSync.enabled && pauseOnDead ? '熔断已就绪' : '未生效'}</span>
              </div>
              ${
                chBindings.length === 0
                  ? '<div style="font-size:12.5px;color:var(--text-3);">点击右上角「同步 New API 渠道」自动拉取渠道列表，勾选需要自动启停的渠道并保存即可。</div>'
                  : `<div class="table-wrap"><table>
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
            `
        }
      </div>
    </div>
  `;

  (container.querySelector('#topSaveBtn') as HTMLButtonElement).onclick = () => void onSave();
  const topDiscard = container.querySelector('#topDiscardBtn') as HTMLButtonElement | null;
  if (topDiscard) topDiscard.onclick = onDiscard;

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

  (container.querySelector('#addNodeQuotaOverrideBtn') as HTMLButtonElement).onclick = () =>
    openNodeQuotaOverrideDrawer('', {}, knownNodes, channelNamesByNode, onRerender);
  container.querySelectorAll<HTMLButtonElement>('[data-edit-qgov]').forEach((btn) => {
    btn.onclick = () => {
      const nid = btn.dataset.editQgov || '';
      const ov = qgNodeOverrides[nid];
      if (nid && ov) openNodeQuotaOverrideDrawer(nid, ov, knownNodes, channelNamesByNode, onRerender);
    };
  });
  container.querySelectorAll<HTMLButtonElement>('[data-del-qgov]').forEach((btn) => {
    btn.onclick = () => {
      const nid = btn.dataset.delQgov || '';
      if (nid && qg.node_overrides) {
        delete qg.node_overrides[nid];
        markDirty();
        onRerender();
      }
    };
  });

  const chSyncChk = container.querySelector('#chSyncEnabled') as HTMLInputElement | null;
  if (chSyncChk) {
    chSyncChk.onchange = () => {
      chSync.enabled = chSyncChk.checked;
      markDirty();
      onRerender();
    };
  }
  const chDeadChk = container.querySelector('#chSyncPauseDead') as HTMLInputElement | null;
  if (chDeadChk) {
    chDeadChk.onchange = () => {
      chSync.pause_on_auth_dead = chDeadChk.checked;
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
}

function findActiveAuthForNode(nodeId: string): string {
  const list = (state.authHealth || []).filter((h) => h.node_id === nodeId && h.health_status !== 'poisoned');
  if (list.length === 0) return '';
  list.sort((a, b) => (b.reqs_24h || 0) - (a.reqs_24h || 0));
  return list[0].auth_id || '';
}

function openNodeQuotaOverrideDrawer(
  existingNodeId: string,
  ov: OAuthQuotaNodeOverride,
  knownNodes: string[],
  channelNamesByNode: Map<string, string[]>,
  onRerender: () => void,
): void {
  const pol = state.policyDraft;
  if (!pol) return;
  const qg = ensureQuotaGuard(pol.oauth_quota_guard);
  pol.oauth_quota_guard = qg;
  const isNew = !existingNodeId;
  const existingOverrides = qg.node_overrides || {};
  const availableNodes = isNew ? knownNodes.filter((n) => !existingOverrides[n]) : [existingNodeId];

  const nodeFieldHTML = isNew
    ? availableNodes.length > 0
      ? `<select id="qgovNode">
          <option value="">请选择渠道 / CPA 节点...</option>
          ${availableNodes.map((nid) => `<option value="${esc(nid)}">${esc(formatNodeLabel(nid, channelNamesByNode))}</option>`).join('')}
        </select>`
      : `<input id="qgovNode" type="text" placeholder="输入 CPA 节点名，如 cpa-b" />`
    : `<input id="qgovNode" type="text" value="${esc(formatNodeLabel(existingNodeId, channelNamesByNode))}" readonly />`;

  const enabledVal = ov.enabled === undefined ? '' : ov.enabled ? 'true' : 'false';
  const blockVal = ov.block_single_on_protect === undefined ? '' : ov.block_single_on_protect ? 'true' : 'false';
  const numVal = (v?: number): string => (v === undefined ? '' : String(v));
  const curBudgetMode: DailyBudgetMode = ov.daily_budget_mode || '';
  const curTier: AccountTier = ov.account_tier || 'pro';
  const curPool: PoolType = ov.pool_type === 'dedicated' ? 'dedicated' : 'shared';
  const detectedAuth = existingNodeId ? findActiveAuthForNode(existingNodeId) : '';
  const initialMatureAuth = ov.mature_auth_id || detectedAuth;
  const initialMatureChecked = Boolean(ov.mature_auth_id && (!detectedAuth || ov.mature_auth_id === detectedAuth));

  const body = `
    <div style="padding:10px 12px;border-radius:8px;background:var(--surface-subtle);border:1px solid var(--border);font-size:12px;color:var(--text-2);margin-bottom:14px;">
      留空表示<strong>跟随全局默认</strong>；填写具体数值将<strong>直接替换全局</strong>（设得更松或填 0 关闭都不会被全局抢先拦截）。
    </div>
    <div class="field">
      <label>目标渠道 / CPA 节点</label>
      ${nodeFieldHTML}
    </div>

    <div style="padding:12px 14px;border-radius:10px;border:1px solid var(--border);background:var(--surface-subtle);margin-bottom:14px;">
      <div style="font-size:13px;font-weight:600;color:var(--text);margin-bottom:8px;">单日官方等效算力保护（北京时间 00:00 清零，85% 预警 / 100% 休眠至次日 00:01）</div>
      <div class="field" style="margin-bottom:10px;">
        <label>控制模式</label>
        <select id="qgovBudgetMode">
          <option value=""${curBudgetMode === '' ? ' selected' : ''}>不限（仅统计展示当日等效算力，不触发休眠）</option>
          <option value="ramp"${curBudgetMode === 'ramp' ? ' selected' : ''}>按账号档位自动爬坡（新号 4 天爬坡 + 静默老号 1 天唤醒）</option>
          <option value="fixed"${curBudgetMode === 'fixed' ? ' selected' : ''}>固定单日上限（手动填写每日美元上限）</option>
        </select>
      </div>

      <div id="qgovFixedBox" style="${curBudgetMode === 'fixed' ? '' : 'display:none;'}">
        <div class="field" style="margin-bottom:0;">
          <label>每日官方等效算力上限（USD / 天）</label>
          <input id="qgovDailyUSD" type="number" min="1" step="1" value="${ov.daily_budget_usd ?? 70}" placeholder="例如 70 / 200 / 400" />
          <div class="hint">按官方 API 牌价折算（如 Pro 推荐 60～80，Max 5x 推荐 180～220，Max 20x 推荐 350～450）</div>
        </div>
      </div>

      <div id="qgovRampBox" style="${curBudgetMode === 'ramp' ? '' : 'display:none;'}">
        <div class="form-row-2">
          <div class="field">
            <label>账号档位</label>
            <select id="qgovTier">
              <option value="pro"${curTier === 'pro' ? ' selected' : ''}>Claude Pro ($20/月)</option>
              <option value="max_5x"${curTier === 'max_5x' ? ' selected' : ''}>Claude Max 5x ($100/月)</option>
              <option value="max_20x"${curTier === 'max_20x' ? ' selected' : ''}>Claude Max 20x ($200/月)</option>
            </select>
          </div>
          <div class="field">
            <label>号池类型（稳态上线）</label>
            <select id="qgovPool">
              <option value="shared"${curPool === 'shared' ? ' selected' : ''}>多人共享 / 跨区池（保守稳态）</option>
              <option value="dedicated"${curPool === 'dedicated' ? ' selected' : ''}>三合一少人熟号（宽松稳态）</option>
            </select>
          </div>
        </div>
        <div id="qgovRampPreview" style="padding:8px 10px;border-radius:8px;background:#fff;border:1px solid var(--border);font-size:12px;color:var(--text-2);line-height:1.6;margin-bottom:10px;">
          ${renderRampPreviewText(curTier, curPool)}
        </div>
        <div class="field" id="qgovMatureWrap" style="margin-bottom:0;${initialMatureAuth ? '' : 'display:none;'}">
          <label style="cursor:pointer;">
            <input id="qgovMatureChk" type="checkbox" ${initialMatureChecked ? 'checked' : ''} />
            当前凭证（<code id="qgovMatureAuthTxt">${esc(shortAuthName(initialMatureAuth))}</code>）已过 4 天爬坡期，直接进入稳态
          </label>
          <div class="hint">仅针对当前这一张老号生效；以后换新凭证文件后会自动从 Day 1 重新跑 4 天爬坡。</div>
        </div>
      </div>
    </div>

    <div class="form-row-2">
      <div class="field">
        <label>单账号总并发上限</label>
        <input id="qgovMaxConc" type="number" min="0" max="200" value="${numVal(ov.max_concurrency)}" placeholder="跟随全局（当前：${pol.oauth_auth_max_concurrency || '不限'}）" />
        <div class="hint">Pro 建议填 2～3；填 0 = 不设外层并发上限</div>
      </div>
      <div class="field">
        <label>无备用号触及保护线时</label>
        <select id="qgovBlockSingle">
          <option value=""${blockVal === '' ? ' selected' : ''}>跟随全局（当前：${qg.block_single_on_protect ? '429 暂停至重置' : '仅告警不拦截'}）</option>
          <option value="false"${blockVal === 'false' ? ' selected' : ''}>仅发飞书告警，不拦截请求</option>
          <option value="true"${blockVal === 'true' ? ' selected' : ''}>本地返回 429 暂停该号至重置</option>
        </select>
      </div>
    </div>

    <details class="adv-details" style="margin-top:8px;"${ov.enabled !== undefined || ov.warn_5h_percent !== undefined || ov.protect_5h_percent !== undefined || ov.warn_7d_percent !== undefined || ov.protect_7d_percent !== undefined || ov.warn_1h_burn_percent !== undefined ? ' open' : ''}>
      <summary>5h / 7d 官方水位覆盖（可选，留空全部跟随全局）</summary>
      <div class="field" style="margin-bottom:10px;">
        <label>水位监控开关</label>
        <select id="qgovEnabled">
          <option value=""${enabledVal === '' ? ' selected' : ''}>跟随全局（当前：${qg.enabled ? '开启' : '关闭'}）</option>
          <option value="true"${enabledVal === 'true' ? ' selected' : ''}>开启监控</option>
          <option value="false"${enabledVal === 'false' ? ' selected' : ''}>关闭监控</option>
        </select>
      </div>
      <div class="form-row-3">
        <div class="field">
          <label>5h 预警 (%)</label>
          <input id="qgovWarn5h" type="number" min="0" max="100" value="${numVal(ov.warn_5h_percent)}" placeholder="全局 ${qg.warn_5h_percent}" />
        </div>
        <div class="field">
          <label>5h 保护 (%)</label>
          <input id="qgovProt5h" type="number" min="0" max="100" value="${numVal(ov.protect_5h_percent)}" placeholder="全局 ${qg.protect_5h_percent}" />
        </div>
        <div class="field">
          <label>1h 骤增 (+%)</label>
          <input id="qgovBurn" type="number" min="0" max="100" value="${numVal(ov.warn_1h_burn_percent)}" placeholder="全局 ${qg.warn_1h_burn_percent}" />
        </div>
      </div>
      <div class="form-row-2">
        <div class="field">
          <label>7d 预警 (%)</label>
          <input id="qgovWarn7d" type="number" min="0" max="100" value="${numVal(ov.warn_7d_percent)}" placeholder="全局 ${qg.warn_7d_percent}" />
        </div>
        <div class="field">
          <label>7d 保护 (%)</label>
          <input id="qgovProt7d" type="number" min="0" max="100" value="${numVal(ov.protect_7d_percent)}" placeholder="全局 ${qg.protect_7d_percent}" />
        </div>
      </div>
    </details>
  `;

  openDrawer(
    isNew ? '添加分渠道专属策略' : `编辑渠道策略：${formatNodeLabel(existingNodeId, channelNamesByNode)}`,
    body,
    '<button type="button" class="btn" id="qgovCancel">取消</button><button type="button" class="btn btn-primary" id="qgovOk">暂存到草稿</button>',
  );

  let currentActiveAuth = initialMatureAuth;
  const modeSel = document.getElementById('qgovBudgetMode') as HTMLSelectElement;
  const fixedBox = document.getElementById('qgovFixedBox') as HTMLElement;
  const rampBox = document.getElementById('qgovRampBox') as HTMLElement;
  const tierSel = document.getElementById('qgovTier') as HTMLSelectElement;
  const poolSel = document.getElementById('qgovPool') as HTMLSelectElement;
  const previewEl = document.getElementById('qgovRampPreview') as HTMLElement;
  const matureWrap = document.getElementById('qgovMatureWrap') as HTMLElement;
  const matureAuthTxt = document.getElementById('qgovMatureAuthTxt') as HTMLElement;
  const matureChk = document.getElementById('qgovMatureChk') as HTMLInputElement;

  const syncBudgetUI = (): void => {
    const m = modeSel.value as DailyBudgetMode;
    fixedBox.style.display = m === 'fixed' ? '' : 'none';
    rampBox.style.display = m === 'ramp' ? '' : 'none';
    previewEl.innerHTML = renderRampPreviewText(tierSel.value as AccountTier, poolSel.value as PoolType);
  };
  modeSel.onchange = syncBudgetUI;
  tierSel.onchange = syncBudgetUI;
  poolSel.onchange = syncBudgetUI;

  if (isNew) {
    const nodeEl = document.getElementById('qgovNode') as HTMLSelectElement | HTMLInputElement;
    nodeEl.onchange = () => {
      const picked = (nodeEl.value || '').trim();
      currentActiveAuth = picked ? findActiveAuthForNode(picked) : '';
      if (currentActiveAuth) {
        matureAuthTxt.textContent = shortAuthName(currentActiveAuth);
        matureWrap.style.display = '';
      } else {
        matureChk.checked = false;
        matureWrap.style.display = 'none';
      }
    };
  }

  (document.getElementById('qgovCancel') as HTMLButtonElement).onclick = closeDrawer;
  (document.getElementById('qgovOk') as HTMLButtonElement).onclick = () => {
    const nid = isNew ? ((document.getElementById('qgovNode') as HTMLInputElement | HTMLSelectElement).value || '').trim() : existingNodeId;
    if (!nid) {
      toast('请选择或填写目标渠道 / CPA 节点', 'warn');
      return;
    }
    const parseOptInt = (id: string, maxVal: number): number | undefined => {
      const raw = ((document.getElementById(id) as HTMLInputElement).value || '').trim();
      if (raw === '') return undefined;
      const n = Math.floor(Number(raw));
      if (!Number.isFinite(n)) return undefined;
      return Math.max(0, Math.min(maxVal, n));
    };
    const parseOptBool = (id: string): boolean | undefined => {
      const raw = (document.getElementById(id) as HTMLSelectElement).value;
      if (raw === 'true') return true;
      if (raw === 'false') return false;
      return undefined;
    };

    const nextOv: OAuthQuotaNodeOverride = {};
    const en = parseOptBool('qgovEnabled');
    if (en !== undefined) nextOv.enabled = en;
    const w5 = parseOptInt('qgovWarn5h', 100);
    if (w5 !== undefined) nextOv.warn_5h_percent = w5;
    const p5 = parseOptInt('qgovProt5h', 100);
    if (p5 !== undefined) nextOv.protect_5h_percent = p5;
    const b1 = parseOptInt('qgovBurn', 100);
    if (b1 !== undefined) nextOv.warn_1h_burn_percent = b1;
    const w7 = parseOptInt('qgovWarn7d', 100);
    if (w7 !== undefined) nextOv.warn_7d_percent = w7;
    const p7 = parseOptInt('qgovProt7d', 100);
    if (p7 !== undefined) nextOv.protect_7d_percent = p7;
    const blk = parseOptBool('qgovBlockSingle');
    if (blk !== undefined) nextOv.block_single_on_protect = blk;
    const mc = parseOptInt('qgovMaxConc', 200);
    if (mc !== undefined) nextOv.max_concurrency = mc;

    const bMode = modeSel.value as DailyBudgetMode;
    if (bMode === 'fixed') {
      const usd = Number((document.getElementById('qgovDailyUSD') as HTMLInputElement).value);
      if (!Number.isFinite(usd) || usd <= 0) {
        toast('固定单日上限请填写大于 0 的美元数值', 'warn');
        return;
      }
      nextOv.daily_budget_mode = 'fixed';
      nextOv.daily_budget_usd = Math.round(usd * 100) / 100;
    } else if (bMode === 'ramp') {
      nextOv.daily_budget_mode = 'ramp';
      nextOv.account_tier = tierSel.value as AccountTier;
      nextOv.pool_type = poolSel.value as PoolType;
      if (matureChk.checked && currentActiveAuth) {
        nextOv.mature_auth_id = currentActiveAuth;
      }
    }

    if (Object.keys(nextOv).length === 0) {
      toast('请至少填写一项专属策略，否则无需单独配置', 'warn');
      return;
    }

    qg.node_overrides = qg.node_overrides || {};
    qg.node_overrides[nid] = nextOv;
    markDirty();
    closeDrawer();
    onRerender();
    toast('已暂存渠道策略到草稿，点击「保存并全集群生效」后广播', 'ok');
  };
}
