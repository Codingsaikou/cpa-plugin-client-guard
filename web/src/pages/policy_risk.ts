import { toast } from '../components/toast';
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

  container.innerHTML = `
    <div class="policy-action-bar ${state.dirty ? 'dirty' : ''}">
      <div>
        <strong style="font-size:13.5px;color:var(--text);">${state.dirty ? '有未保存的策略改动（尚未生效）' : `当前配置已同步生效（策略 v${state.policyRev}）`}</strong>
        <div style="font-size:12px;color:var(--text-2);margin-top:2px;">${state.dirty ? '调整完成后，点击右侧「保存并全集群生效」即可在 3 秒内广播至全部节点。' : '不知道怎么填数字？可以直接点下方「一键套用推荐档位」，所有细项都会自动填好。'}</div>
      </div>
      <div style="display:flex;gap:8px;align-items:center;">
        ${state.dirty ? '<button type="button" class="btn btn-sm" id="topDiscardBtn">放弃改动</button>' : ''}
        <button type="button" class="btn btn-sm ${state.dirty ? 'btn-primary' : ''}" id="topSaveBtn" ${state.dirty ? '' : 'disabled'}>${state.dirty ? '保存并全集群生效' : '当前已生效'}</button>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">一键套用风控灵敏度档位（新手推荐）</h3>
          <p class="card-desc">点选即可自动填充下方全部评分阈值、反拼车、反代和反蒸馏参数到草稿，无需逐个估算小数。</p>
        </div>
      </div>
      <div class="preset-grid">
        <button type="button" class="preset-btn" id="presetProfileProd">
          <div class="preset-btn-title"><span>生产稳健档</span><span class="badge badge-ok">拦截模式推荐</span></div>
          <div class="preset-btn-desc">经现网校准，防拼车/反代/反蒸馏同时不误杀正常程序员（降级 70 / 隔离 85，24h 活跃上限 18h）。</div>
        </button>
        <button type="button" class="preset-btn" id="presetProfileStrict">
          <div class="preset-btn-title"><span>严格防薅档</span><span class="badge badge-warn">严打共享/脚本</span></div>
          <div class="preset-btn-desc">适合对外售卖或高频刷量期，更早触发降级与隔离（降级 60 / 隔离 80，15 样本起评）。</div>
        </button>
        <button type="button" class="preset-btn" id="presetProfileObserve">
          <div class="preset-btn-title"><span>观察灵敏档</span><span class="badge badge-info">仅限观察模式</span></div>
          <div class="preset-btn-desc">灵敏抓苗头（8 样本起评，缓存 40% / 单轮 50%），切记只配合「仅观察」模式使用，拦截模式勿用！</div>
        </button>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">自动风险评分处置阈值（仅作用于 CPA 侧）</h3>
          <p class="card-desc">各维度异常加分累加到对应分数线后自动触发；NewAPI 源头永久封号始终保留人工确认，绝不自动封号。</p>
        </div>
      </div>
      <div class="advice-box info" style="margin:14px 20px 0;">
        <div class="advice-title">说明：关于「禁用 OAuth 账号」分数线</div>
        <div>如果你的 CPA 节点只配了 OAuth 订阅号、没有备用 API Key，触发「禁用 OAuth 账号」效果等同于暂时拦截该用户，因此生产拦截模式建议设为 <strong>70 分以上</strong>。</div>
      </div>
      <div class="form-row-3" style="padding-top:14px;">
        <div class="field">
          <label>标为「关注」分数线</label>
          <input id="thWarn" type="number" min="1" max="100" value="${pol.thresholds.warn_score}" />
          <div class="hint">仅列表标蓝提醒，不影响请求（推荐 35）</div>
        </div>
        <div class="field">
          <label>自动禁用 OAuth 账号分数线</label>
          <input id="thDeg" type="number" min="1" max="100" value="${pol.thresholds.degrade_score}" />
          <div class="hint">越大越宽松；生产推荐 70</div>
        </div>
        <div class="field">
          <label>自动临时隔离分数线</label>
          <input id="thBlk" type="number" min="1" max="100" value="${pol.thresholds.block_score}" />
          <div class="hint">越大越宽松；生产推荐 85（仅多维强证据叠加触发）</div>
        </div>
      </div>
      <details class="adv-details" style="margin-top:14px;">
        <summary>高级处置时长设置（隔离时长 / 评分衰减）</summary>
        <div class="form-row-2">
          <div class="field"><label>自动临时隔离时长（分钟）</label><input id="thBanMin" type="number" min="5" value="${pol.thresholds.auto_ban_minutes}" /><div class="hint">到期自动解封，默认 30 分钟</div></div>
          <div class="field"><label>降级限制与评分衰减时长（分钟）</label><input id="thDecayMin" type="number" min="15" value="${pol.thresholds.score_decay_minutes || 60}" /><div class="hint">默认 60 分钟</div></div>
        </div>
      </details>
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-head">
          <div>
            <h3 class="card-title">多地同时共用检测（反拼车）</h3>
            <p class="card-desc">只惩罚“短时间跨网段同时并发”，不误伤出差或切换 Wi-Fi / 代理的串行使用</p>
          </div>
          <label style="font-size:13px;"><input id="miEn" type="checkbox" ${pol.multi_ip.enabled ? 'checked' : ''} /> 启用</label>
        </div>
        <div class="form-row-2">
          <div class="field"><label>同时在线判定窗口（秒）</label><input id="miOverlap" type="number" min="5" value="${pol.multi_ip.overlap_seconds}" /><div class="hint">越小越宽松；推荐 60 秒</div></div>
          <div class="field"><label>统计滑动窗口（分钟）</label><input id="miWin" type="number" min="1" value="${pol.multi_ip.window_minutes}" /><div class="hint">推荐 10 分钟</div></div>
          <div class="field"><label>关注级同时在线网段（+20分）</label><input id="miWarn" type="number" min="2" value="${pol.multi_ip.warn_concurrent_subnets}" /></div>
          <div class="field"><label>滥用级同时在线网段（+40分）</label><input id="miAbuse" type="number" min="2" value="${pol.multi_ip.abuse_concurrent_subnets}" /></div>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <h3 class="card-title">二次反代 / 号商中转识别</h3>
            <p class="card-desc">通过设备数激增、客户端频繁变化、代理透传头与云机房 IP 捕捉外部中转站</p>
          </div>
          <label style="font-size:13px;"><input id="apEn" type="checkbox" ${pol.anti_proxy.enabled ? 'checked' : ''} /> 启用</label>
        </div>
        <div class="form-row-2">
          <div class="field"><label>24h 最大不同设备数（+35分）</label><input id="apDev" type="number" min="1" value="${pol.anti_proxy.max_device_ids_24h}" /><div class="hint">越大越宽松；推荐 3</div></div>
          <div class="field"><label>10m 最大客户端变体数（+25分）</label><input id="apUA" type="number" min="1" value="${pol.anti_proxy.max_ua_variants_10m}" /><div class="hint">含桌面端 3P 推荐设为 5</div></div>
        </div>
        <div class="field" style="margin-top:10px;">
          <label><input id="apHdr" type="checkbox" ${pol.anti_proxy.detect_proxy_headers ? 'checked' : ''} /> 检测代理透传头（Via / Forwarded / 多跳公网 XFF，+30分）</label>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">被动反蒸馏与自动化脚本识别</h3>
          <p class="card-desc">零额外 LLM 成本，根据真实使用习惯综合打分；每个小数代表百分比（如 <code>0.15</code> = 15%）。</p>
        </div>
        <label style="font-size:13px;"><input id="adEn" type="checkbox" ${pol.anti_distill.enabled ? 'checked' : ''} /> 启用</label>
      </div>
      <div class="form-row-3">
        <div class="field"><label>最少统计请求数</label><input id="adMin" type="number" min="3" value="${pol.anti_distill.min_samples}" /><div class="hint">达到此数量才参与打分；生产推荐 25</div></div>
        <div class="field"><label>缓存命中率过低线（+25分）</label><input id="adCache" type="number" step="0.05" min="0" max="1" value="${pol.anti_distill.low_cache_hit_ratio}" /><div class="hint">低于此值加分（越小越宽松；0.15 = 15%）</div></div>
        <div class="field"><label>单轮问答占比过高线（+18分）</label><input id="adSingle" type="number" step="0.05" min="0" max="1" value="${pol.anti_distill.high_single_turn_ratio}" /><div class="hint">高于此值加分（越大越宽松；0.80 = 80%）</div></div>
        <div class="field"><label>代码工具使用率过低线（+15分）</label><input id="adTool" type="number" step="0.05" min="0" max="1" value="${pol.anti_distill.low_tool_usage_ratio}" /><div class="hint">低于此值加分（越小越宽松；0.10 = 10%）</div></div>
        <div class="field"><label>24h 活跃小时上限（+20分）</label><input id="adHrs" type="number" min="6" max="24" value="${pol.anti_distill.max_active_hours_24h}" /><div class="hint">达到此值加分（越大越宽松；推荐 18 小时）</div></div>
        <div class="field"><label>输出/输入 Token 比过高线（+15分）</label><input id="adOutIn" type="number" step="0.05" min="0.05" max="10" value="${pol.anti_distill.high_output_input_ratio}" /><div class="hint">高于此值加分（越大越宽松；推荐 1.20）</div></div>
      </div>
      <details class="adv-details" style="margin-top:14px;">
        <summary>高级算法参数（请求节奏规律度 CV，保持默认即可）</summary>
        <div class="form-row-2">
          <div class="field">
            <label>请求间隔过于规律线（疑似定时脚本，+20分）</label>
            <input id="adCV" type="number" step="0.05" min="0" max="1" value="${pol.anti_distill.low_interval_cv}" />
            <div class="hint">数值越小代表节奏越像机器脚本；默认 0.25 一般无需调整</div>
          </div>
        </div>
      </details>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">上游账号异常监控与自动隔离策略</h3>
          <p class="card-desc">实时捕获上游 401/403 封号、官方内容安全审查（+25分/次）、代理故障、429 与 5xx 并归因到触发用户。</p>
        </div>
        <label style="font-size:13px;"><input id="umEn" type="checkbox" ${m.enabled ? 'checked' : ''} /> 启用监控</label>
      </div>
      <div class="form-row-2" style="margin-bottom:12px;">
        <div class="field"><label><input id="umAlert" type="checkbox" ${m.alert_on_poison ? 'checked' : ''} /> 命中账号封停、内容安全、代理故障或 429/5xx 时推送飞书告警</label></div>
        <div class="field"><label><input id="umIso" type="checkbox" ${m.auto_isolate_enabled ? 'checked' : ''} /> 命中账号封停或频繁 400 时在 CPA 侧自动隔离触发用户（建议关闭，人工确认更稳妥）</label></div>
      </div>
      <details class="adv-details">
        <summary>高级隔离阈值与官方封号/失效识别关键词（保持默认即可）</summary>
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

  // One-click preset profiles
  const applyProfile = (name: string, fn: () => void): void => {
    fn();
    markDirty();
    onRerender();
    toast(`已套用「${name}」到草稿，核对无误后点击「保存并全集群生效」`, 'ok');
  };
  (container.querySelector('#presetProfileProd') as HTMLButtonElement).onclick = () =>
    applyProfile('生产稳健档', () => {
      pol.thresholds = { warn_score: 35, degrade_score: 70, block_score: 85, auto_ban_minutes: 30, score_decay_minutes: 60 };
      pol.multi_ip = { enabled: true, overlap_seconds: 60, window_minutes: 10, warn_concurrent_subnets: 2, abuse_concurrent_subnets: 3 };
      pol.anti_proxy.enabled = true;
      pol.anti_proxy.max_device_ids_24h = 3;
      pol.anti_proxy.max_ua_variants_10m = 5;
      pol.anti_proxy.detect_proxy_headers = true;
      pol.anti_distill = {
        enabled: true,
        min_samples: 25,
        window_size: 50,
        low_cache_hit_ratio: 0.15,
        high_single_turn_ratio: 0.8,
        low_tool_usage_ratio: 0.1,
        low_interval_cv: 0.25,
        max_active_hours_24h: 18,
        high_output_input_ratio: 1.2,
      };
    });
  (container.querySelector('#presetProfileStrict') as HTMLButtonElement).onclick = () =>
    applyProfile('严格防薅档', () => {
      pol.thresholds = { warn_score: 30, degrade_score: 60, block_score: 80, auto_ban_minutes: 45, score_decay_minutes: 60 };
      pol.multi_ip = { enabled: true, overlap_seconds: 90, window_minutes: 15, warn_concurrent_subnets: 2, abuse_concurrent_subnets: 3 };
      pol.anti_proxy.enabled = true;
      pol.anti_proxy.max_device_ids_24h = 3;
      pol.anti_proxy.max_ua_variants_10m = 4;
      pol.anti_proxy.detect_proxy_headers = true;
      pol.anti_distill = {
        enabled: true,
        min_samples: 15,
        window_size: 50,
        low_cache_hit_ratio: 0.2,
        high_single_turn_ratio: 0.7,
        low_tool_usage_ratio: 0.15,
        low_interval_cv: 0.25,
        max_active_hours_24h: 16,
        high_output_input_ratio: 1.0,
      };
    });
  (container.querySelector('#presetProfileObserve') as HTMLButtonElement).onclick = () =>
    applyProfile('观察灵敏档', () => {
      pol.thresholds = { warn_score: 20, degrade_score: 45, block_score: 70, auto_ban_minutes: 30, score_decay_minutes: 60 };
      pol.multi_ip = { enabled: true, overlap_seconds: 180, window_minutes: 30, warn_concurrent_subnets: 2, abuse_concurrent_subnets: 3 };
      pol.anti_proxy.enabled = true;
      pol.anti_proxy.max_device_ids_24h = 3;
      pol.anti_proxy.max_ua_variants_10m = 3;
      pol.anti_proxy.detect_proxy_headers = true;
      pol.anti_distill = {
        enabled: true,
        min_samples: 8,
        window_size: 50,
        low_cache_hit_ratio: 0.4,
        high_single_turn_ratio: 0.5,
        low_tool_usage_ratio: 0.35,
        low_interval_cv: 0.25,
        max_active_hours_24h: 14,
        high_output_input_ratio: 0.6,
      };
    });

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

  bindNum('thWarn', (v) => (pol.thresholds.warn_score = Math.max(1, v || 35)));
  bindNum('thDeg', (v) => (pol.thresholds.degrade_score = Math.max(1, v || 70)));
  bindNum('thBlk', (v) => (pol.thresholds.block_score = Math.max(1, v || 85)));
  bindNum('thBanMin', (v) => (pol.thresholds.auto_ban_minutes = Math.max(5, v || 30)));
  bindNum('thDecayMin', (v) => (pol.thresholds.score_decay_minutes = Math.max(15, v || 60)));

  bindChk('miEn', (b) => (pol.multi_ip.enabled = b));
  bindNum('miOverlap', (v) => (pol.multi_ip.overlap_seconds = Math.max(5, v || 60)));
  bindNum('miWin', (v) => (pol.multi_ip.window_minutes = Math.max(1, v || 10)));
  bindNum('miWarn', (v) => (pol.multi_ip.warn_concurrent_subnets = Math.max(2, v || 2)));
  bindNum('miAbuse', (v) => (pol.multi_ip.abuse_concurrent_subnets = Math.max(2, v || 3)));

  bindChk('apEn', (b) => (pol.anti_proxy.enabled = b));
  bindNum('apDev', (v) => (pol.anti_proxy.max_device_ids_24h = Math.max(1, v || 3)));
  bindNum('apUA', (v) => (pol.anti_proxy.max_ua_variants_10m = Math.max(1, v || 5)));
  bindChk('apHdr', (b) => (pol.anti_proxy.detect_proxy_headers = b));

  bindChk('adEn', (b) => (pol.anti_distill.enabled = b));
  bindNum('adMin', (v) => (pol.anti_distill.min_samples = Math.max(3, v || 25)));
  bindNum('adCache', (v) => (pol.anti_distill.low_cache_hit_ratio = v));
  bindNum('adSingle', (v) => (pol.anti_distill.high_single_turn_ratio = v));
  bindNum('adTool', (v) => (pol.anti_distill.low_tool_usage_ratio = v));
  bindNum('adCV', (v) => (pol.anti_distill.low_interval_cv = v));
  bindNum('adHrs', (v) => (pol.anti_distill.max_active_hours_24h = Math.max(6, v || 18)));
  bindNum('adOutIn', (v) => (pol.anti_distill.high_output_input_ratio = v || 1.2));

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
