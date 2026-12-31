import { markDirty, state } from '../store/state';
import { esc } from '../utils/dom';

export function renderPolicyRisk(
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

  const m = pol.upstream_monitor;
  const newapiReady = Boolean(state.overview?.newapi_configured);
  const cfKeywords =
    m.content_filter_auto_ban_keywords && m.content_filter_auto_ban_keywords.length > 0
      ? m.content_filter_auto_ban_keywords
      : ['claude refusal (cyber)', 'claude refusal (reasoning_extraction)'];
  const cfThreshold = m.content_filter_auto_ban_threshold && m.content_filter_auto_ban_threshold > 0 ? m.content_filter_auto_ban_threshold : 1;
  const cfBanMin = m.content_filter_auto_ban_minutes ?? 0;

  const miOverlap = pol.multi_ip.overlap_seconds > 0 ? pol.multi_ip.overlap_seconds : 60;
  const miAbuse = pol.multi_ip.abuse_concurrent_subnets >= 2 ? pol.multi_ip.abuse_concurrent_subnets : 3;
  const adMin = pol.anti_distill.min_samples > 0 ? pol.anti_distill.min_samples : 100;
  const adCache = pol.anti_distill.low_cache_hit_ratio > 0 ? pol.anti_distill.low_cache_hit_ratio : 0.2;
  const qg = pol.oauth_quota_guard || {
    enabled: true,
    warn_5h_percent: 70,
    warn_7d_percent: 80,
    warn_1h_burn_percent: 35,
    protect_5h_percent: 85,
    protect_7d_percent: 90,
    block_single_on_protect: false,
  };
  pol.oauth_quota_guard = qg;
  const ovAlertEn = qg.overlap_alert_enabled !== false;
  const ovWarnMins = qg.overlap_warn_mins_1h && qg.overlap_warn_mins_1h > 0 ? qg.overlap_warn_mins_1h : 20;
  const ovWarnReqs = qg.overlap_warn_reqs_1h && qg.overlap_warn_reqs_1h > 0 ? qg.overlap_warn_reqs_1h : 180;

  container.innerHTML = `
    <div class="policy-action-bar ${state.dirty ? 'dirty' : ''}">
      <div>
        <strong style="font-size:13.5px;color:var(--text);">${state.dirty ? '有未保存的策略改动（尚未生效）' : `当前配置已同步生效（策略 v${state.policyRev}）`}</strong>
        <div style="font-size:12px;color:var(--text-2);margin-top:2px;">${state.dirty ? '调整完成后，点击右侧「保存并全集群生效」即可在 3 秒内广播至全部节点。' : '已下线复杂打分系统，只保留确定性保号红线与 2 项极简异常巡检（仅提醒不自动误封）。'}</div>
      </div>
      <div style="display:flex;gap:8px;align-items:center;">
        ${state.dirty ? '<button type="button" class="btn btn-sm" id="topDiscardBtn">放弃改动</button>' : ''}
        <button type="button" class="btn btn-sm ${state.dirty ? 'btn-primary' : ''}" id="topSaveBtn" ${state.dirty ? '' : 'disabled'}>${state.dirty ? '保存并全集群生效' : '当前已生效'}</button>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">高危内容安全拒答自动封禁（保号红线）</h3>
          <p class="card-desc">命中官方高危安全拒答（如网络攻击 cyber、逆向提取 reasoning_extraction）时，立即全集群 CPA 封禁该用户并推飞书紧急告警，避免单人违规连累整张 OAuth 订阅号；不会将健康订阅号误标为“已失效”。</p>
        </div>
        <label style="font-size:13px;"><input id="cfAutoBanEn" type="checkbox" ${m.content_filter_auto_ban_enabled ? 'checked' : ''} /> 启用自动封禁</label>
      </div>
      <div class="form-row-2" style="margin-bottom:12px;">
        <div class="field">
          <label>触发封禁阈值（24h 内命中次数）</label>
          <input id="cfThreshold" type="number" min="1" max="20" value="${cfThreshold}" />
          <div class="hint">1 = 一触即封（严格保号）；2 = 24h 内撞 2 次再封</div>
        </div>
        <div class="field">
          <label>CPA 自动封禁时长（分钟，0 = 长期封禁）</label>
          <input id="cfBanMin" type="number" min="0" value="${cfBanMin}" />
          <div class="hint">填 0 表示长期封禁，直到管理员在「用户监控与处置」手动解封</div>
        </div>
      </div>
      <div class="field" style="margin-bottom:12px;">
        <label>
          <input id="cfNewAPI" type="checkbox" ${m.content_filter_auto_disable_newapi ? 'checked' : ''} />
          命中封禁时同步调用 NewAPI 禁用源头账号（白名单账号自动跳过）
        </label>
        <div class="hint">${
          newapiReady
            ? '控制面 NewAPI 管理员令牌已就绪：开启后除 3 秒内截停全部 CPA 外，将同步在 NewAPI 后台禁用该用户。'
            : '当前控制面尚未配置新版 NewAPI 管理员令牌（CG_NEWAPI_ADMIN_TOKEN）：即使勾选也将安全降级为「全集群 CPA 封禁 + 飞书告警」。'
        }</div>
      </div>
      <div class="field">
        <label>高危内容安全拒答匹配关键词（每行一个，不区分大小写，新增即生效无需改代码）</label>
        <textarea id="cfKw" rows="3">${esc(cfKeywords.join('\n'))}</textarea>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">极简异常巡检提醒（仅发飞书告警，绝不自动误封）</h3>
          <p class="card-desc">只保留 3 项经线上日志校准的高置信度巡检。命中后仅发飞书提醒并在看板标黄，由管理员核实后再做拆池或封禁。</p>
        </div>
      </div>
      <div class="grid-2" style="margin-bottom:14px;gap:16px;">
        <div style="border:1px solid var(--border);border-radius:10px;padding:14px 16px;background:var(--surface-subtle);">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
            <strong style="font-size:13.5px;">多地同时拼车提醒</strong>
            <label style="font-size:13px;"><input id="miEn" type="checkbox" ${pol.multi_ip.enabled ? 'checked' : ''} /> 启用提醒</label>
          </div>
          <p style="font-size:12px;color:var(--text-3);margin:0 0 12px;">只抓“短时间跨多个不同网段同时并发”，不误伤出差或切换 Wi-Fi / 代理的正常串行使用。</p>
          <div class="form-row-2" style="padding:0;">
            <div class="field">
              <label>同时在线判定窗口（秒）</label>
              <input id="miOverlap" type="number" min="5" value="${miOverlap}" />
              <div class="hint">推荐 60 秒</div>
            </div>
            <div class="field">
              <label>触发提醒的同时网段数</label>
              <input id="miAbuse" type="number" min="2" value="${miAbuse}" />
              <div class="hint">推荐 ≥3 个不同 /24 网段</div>
            </div>
          </div>
        </div>

        <div style="border:1px solid var(--border);border-radius:10px;padding:14px 16px;background:var(--surface-subtle);">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
            <strong style="font-size:13.5px;">疑似批量蒸馏提醒（高耗低缓存）</strong>
            <label style="font-size:13px;"><input id="adEn" type="checkbox" ${pol.anti_distill.enabled ? 'checked' : ''} /> 启用提醒</label>
          </div>
          <p style="font-size:12px;color:var(--text-3);margin:0 0 12px;">正常编程客户端上下文缓存命中率通常 &gt;70%；大样本下缓存极低大概率是无上下文批量刷题/蒸馏脚本。</p>
          <div class="form-row-2" style="padding:0;">
            <div class="field">
              <label>最少统计请求数</label>
              <input id="adMin" type="number" min="10" value="${adMin}" />
              <div class="hint">避开短会话冷启动，推荐 100</div>
            </div>
            <div class="field">
              <label>缓存命中率提醒线（小数）</label>
              <input id="adCache" type="number" step="0.05" min="0.05" max="0.95" value="${adCache}" />
              <div class="hint">0.20 = 20%（低于此值发提醒）</div>
            </div>
          </div>
        </div>
      </div>
      <div style="border:1px solid var(--border);border-radius:10px;padding:14px 16px;background:var(--surface-subtle);">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
          <strong style="font-size:13.5px;">单号多人高频撞车提醒（防拼号触发 account_on_hold）</strong>
          <label style="font-size:13px;"><input id="ovAlertEn" type="checkbox" ${ovAlertEn ? 'checked' : ''} /> 启用提醒</label>
        </div>
        <p style="font-size:12px;color:var(--text-3);margin:0 0 12px;">同分钟内多人低频正常共用不报警；仅当同一张 OAuth 号在 1 小时内持续出现高强度多人同分钟交错调用时，发飞书点名涉及用户提醒去 New API 拆池（每号每小时最多提醒 1 次）。</p>
        <div class="form-row-2" style="padding:0;">
          <div class="field">
            <label>1h 内多人重叠分钟数阈值</label>
            <input id="ovWarnMins" type="number" min="5" max="60" value="${ovWarnMins}" />
            <div class="hint">线上校准推荐 20 分钟（0 误报）</div>
          </div>
          <div class="field">
            <label>重叠分钟内合计请求数阈值</label>
            <input id="ovWarnReqs" type="number" min="20" max="2000" value="${ovWarnReqs}" />
            <div class="hint">线上校准推荐 180 次（过滤普通低频共用）</div>
          </div>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">上游账号异常监控与告警</h3>
          <p class="card-desc">实时捕获上游 401/403 封号、官方内容安全审查、代理断连、429 限流与 5xx 故障并归因到触发用户。</p>
        </div>
        <label style="font-size:13px;"><input id="umEn" type="checkbox" ${m.enabled ? 'checked' : ''} /> 启用监控</label>
      </div>
      <div class="field" style="margin-bottom:4px;">
        <label><input id="umAlert" type="checkbox" ${m.alert_on_poison ? 'checked' : ''} /> 命中账号封停、内容安全、代理故障或 429/5xx 时推送飞书告警</label>
      </div>
      <details class="adv-details" style="margin-top:12px;">
        <summary>高级设置：官方封号识别关键词与可选上游异常自动隔离</summary>
        <div class="field" style="margin-bottom:12px;">
          <label><input id="umIso" type="checkbox" ${m.auto_isolate_enabled ? 'checked' : ''} /> 命中账号封停或频繁 400 时在 CPA 侧自动隔离触发用户（建议关闭，仅由上方保号红线或人工封禁）</label>
        </div>
        <div class="form-row-3" style="margin-bottom:12px;">
          <div class="field"><label>400 错误自动隔离阈值（次）</label><input id="umTh" type="number" min="1" value="${m.isolate_threshold_400}" /></div>
          <div class="field"><label>统计时间窗口（分钟）</label><input id="umWin" type="number" min="1" value="${m.isolate_window_minutes}" /></div>
          <div class="field"><label>自动临时隔离时长（分钟）</label><input id="umDur" type="number" min="5" value="${m.isolate_duration_minutes}" /></div>
        </div>
        <div class="field">
          <label>官方封号 / 账号失效识别关键词（每行一个，命中即标红溯源并推紧急告警）</label>
          <textarea id="umKw" rows="4">${esc((m.poison_keywords || []).join('\n'))}</textarea>
        </div>
      </details>
    </div>
  `;

  (container.querySelector('#topSaveBtn') as HTMLButtonElement).onclick = () => void onSave();
  const topDiscard = container.querySelector('#topDiscardBtn') as HTMLButtonElement | null;
  if (topDiscard) topDiscard.onclick = onDiscard;

  const bindNum = (id: string, cb: (n: number) => void): void => {
    (container.querySelector('#' + id) as HTMLInputElement).onchange = (e) => {
      cb(Number((e.target as HTMLInputElement).value));
      markDirty();
      onRerender();
    };
  };
  const bindChk = (id: string, cb: (b: boolean) => void): void => {
    (container.querySelector('#' + id) as HTMLInputElement).onchange = (e) => {
      cb((e.target as HTMLInputElement).checked);
      markDirty();
      onRerender();
    };
  };

  bindChk('cfAutoBanEn', (b) => {
    m.content_filter_auto_ban_enabled = b;
    if (b && (!m.content_filter_auto_ban_keywords || m.content_filter_auto_ban_keywords.length === 0)) {
      m.content_filter_auto_ban_keywords = ['claude refusal (cyber)', 'claude refusal (reasoning_extraction)'];
    }
    if (!m.content_filter_auto_ban_threshold || m.content_filter_auto_ban_threshold < 1) {
      m.content_filter_auto_ban_threshold = 1;
    }
  });
  bindNum('cfThreshold', (v) => (m.content_filter_auto_ban_threshold = Math.max(1, v || 1)));
  bindNum('cfBanMin', (v) => (m.content_filter_auto_ban_minutes = Math.max(0, Number.isFinite(v) ? v : 0)));
  bindChk('cfNewAPI', (b) => (m.content_filter_auto_disable_newapi = b));
  (container.querySelector('#cfKw') as HTMLTextAreaElement).onchange = (e) => {
    m.content_filter_auto_ban_keywords = (e.target as HTMLTextAreaElement).value
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean);
    markDirty();
    onRerender();
  };

  bindChk('miEn', (b) => (pol.multi_ip.enabled = b));
  bindNum('miOverlap', (v) => (pol.multi_ip.overlap_seconds = Math.max(5, v || 60)));
  bindNum('miAbuse', (v) => (pol.multi_ip.abuse_concurrent_subnets = Math.max(2, v || 3)));
  bindChk('ovAlertEn', (b) => (qg.overlap_alert_enabled = b));
  bindNum('ovWarnMins', (v) => (qg.overlap_warn_mins_1h = Math.max(5, Math.min(60, v || 20))));
  bindNum('ovWarnReqs', (v) => (qg.overlap_warn_reqs_1h = Math.max(20, v || 180)));

  bindChk('adEn', (b) => (pol.anti_distill.enabled = b));
  bindNum('adMin', (v) => (pol.anti_distill.min_samples = Math.max(10, v || 100)));
  bindNum('adCache', (v) => (pol.anti_distill.low_cache_hit_ratio = Math.min(0.95, Math.max(0.05, v || 0.2))));

  bindChk('umEn', (b) => (m.enabled = b));
  bindChk('umAlert', (b) => (m.alert_on_poison = b));
  bindChk('umIso', (b) => (m.auto_isolate_enabled = b));
  bindNum('umTh', (v) => (m.isolate_threshold_400 = Math.max(1, v || 3)));
  bindNum('umWin', (v) => (m.isolate_window_minutes = Math.max(1, v || 5)));
  bindNum('umDur', (v) => (m.isolate_duration_minutes = Math.max(5, v || 10)));
  (container.querySelector('#umKw') as HTMLTextAreaElement).onchange = (e) => {
    m.poison_keywords = (e.target as HTMLTextAreaElement).value
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean);
    markDirty();
    onRerender();
  };
}
