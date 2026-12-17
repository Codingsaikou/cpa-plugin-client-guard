import { markDirty, state } from '../store/state';
import { esc } from '../utils/dom';

export function renderPolicyRisk(container: HTMLElement): void {
  const pol = state.policyDraft;
  if (!pol) {
    container.innerHTML = '<div class="empty-state">策略加载中...</div>';
    return;
  }

  const m = pol.upstream_monitor;

  container.innerHTML = `
    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">自动风险评分处置阈值（仅作用于 CPA 侧）</h3>
          <p class="card-desc">达标后自动下发 CPA 侧降级/临时隔离快照；NewAPI 源头永久封号始终由管理员人工点击确认。若 CPA 节点仅含 OAuth 凭证无备用 API Key，触发「降级避让 OAuth」会直接拒绝 OAuth 请求，建议将降级线设为 70+。</p>
        </div>
      </div>
      <div class="form-row-3">
        <div class="field"><label>关注分数线</label><input id="thWarn" type="number" min="1" max="100" value="${pol.thresholds.warn_score}" /><div class="hint">仅标记关注，不拦截</div></div>
        <div class="field"><label>CPA 自动降级避让 OAuth 分数线</label><input id="thDeg" type="number" min="1" max="100" value="${pol.thresholds.degrade_score}" /><div class="hint">生产拦截推荐 70</div></div>
        <div class="field"><label>CPA 自动临时隔离分数线</label><input id="thBlk" type="number" min="1" max="100" value="${pol.thresholds.block_score}" /><div class="hint">生产拦截推荐 85</div></div>
        <div class="field"><label>自动临时隔离时长（分钟）</label><input id="thBanMin" type="number" min="5" value="${pol.thresholds.auto_ban_minutes}" /></div>
        <div class="field"><label>降级/评分衰减时长（分钟）</label><input id="thDecayMin" type="number" min="15" value="${pol.thresholds.score_decay_minutes || 60}" /></div>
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
          <div class="field"><label>并发重叠判定窗口（秒）</label><input id="miOverlap" type="number" min="5" value="${pol.multi_ip.overlap_seconds}" /><div class="hint">生产推荐 60 秒</div></div>
          <div class="field"><label>统计滑动窗口（分钟）</label><input id="miWin" type="number" min="1" value="${pol.multi_ip.window_minutes}" /><div class="hint">生产推荐 10 分钟</div></div>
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
          <div class="field"><label>10m 最大 UA 变体数（+25分）</label><input id="apUA" type="number" min="1" value="${pol.anti_proxy.max_ua_variants_10m}" /><div class="hint">含 Desktop 3P 建议设为 5</div></div>
        </div>
        <div class="field" style="margin-top:8px;">
          <label><input id="apHdr" type="checkbox" ${pol.anti_proxy.detect_proxy_headers ? 'checked' : ''} /> 检测代理透传头（Via / Forwarded / 多跳公网 XFF，+30分）</label>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">被动反蒸馏与自动化脚本识别</h3>
          <p class="card-desc">零额外 LLM 成本，基于跨节点聚合的缓存命中率、单轮占比、工具调用占比、节奏 CV 与活跃时长综合打分</p>
        </div>
        <label style="font-size:13px;"><input id="adEn" type="checkbox" ${pol.anti_distill.enabled ? 'checked' : ''} /> 启用</label>
      </div>
      <div class="form-row-3">
        <div class="field"><label>最少样本数</label><input id="adMin" type="number" min="3" value="${pol.anti_distill.min_samples}" /><div class="hint">生产推荐 25，避免开局短对话误判</div></div>
        <div class="field"><label>低缓存命中红线（+25分）</label><input id="adCache" type="number" step="0.05" min="0" max="1" value="${pol.anti_distill.low_cache_hit_ratio}" /><div class="hint">生产推荐 0.15</div></div>
        <div class="field"><label>高单轮占比红线（+18分）</label><input id="adSingle" type="number" step="0.05" min="0" max="1" value="${pol.anti_distill.high_single_turn_ratio}" /><div class="hint">生产推荐 0.80</div></div>
        <div class="field"><label>低工具调用红线（+15分）</label><input id="adTool" type="number" step="0.05" min="0" max="1" value="${pol.anti_distill.low_tool_usage_ratio}" /><div class="hint">生产推荐 0.10</div></div>
        <div class="field"><label>机械节奏 CV 红线（+20分）</label><input id="adCV" type="number" step="0.05" min="0" max="1" value="${pol.anti_distill.low_interval_cv}" /></div>
        <div class="field"><label>24h 活跃小时红线（+20分）</label><input id="adHrs" type="number" min="6" max="24" value="${pol.anti_distill.max_active_hours_24h}" /><div class="hint">生产推荐 18，避免误伤加班开发者</div></div>
        <div class="field"><label>高输出/输入比红线（+15分）</label><input id="adOutIn" type="number" step="0.05" min="0.05" max="10" value="${pol.anti_distill.high_output_input_ratio}" /><div class="hint">生产推荐 1.20</div></div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">上游 OAuth 投毒监控与自动隔离策略</h3>
          <p class="card-desc">实时捕获上游 401/403 封号、内容安全审查、代理故障、429 与 5xx 异常并归因到触发用户；内容安全拒绝自动计 +25 分/次。</p>
        </div>
        <label style="font-size:13px;"><input id="umEn" type="checkbox" ${m.enabled ? 'checked' : ''} /> 启用监控</label>
      </div>
      <div class="form-row-2" style="margin-bottom:12px;">
        <div class="field"><label><input id="umAlert" type="checkbox" ${m.alert_on_poison ? 'checked' : ''} /> 命中封号、内容安全、代理故障或 429/5xx 时推送飞书告警</label></div>
        <div class="field"><label><input id="umIso" type="checkbox" ${m.auto_isolate_enabled ? 'checked' : ''} /> 命中投毒或频繁 400 时在 CPA 侧自动临时隔离始作俑者（谨慎开启）</label></div>
      </div>
      <div class="form-row-3" style="margin-bottom:12px;">
        <div class="field"><label>400 错误隔离阈值（次）</label><input id="umTh" type="number" min="1" value="${m.isolate_threshold_400}" /></div>
        <div class="field"><label>统计时间窗口（分钟）</label><input id="umWin" type="number" min="1" value="${m.isolate_window_minutes}" /></div>
        <div class="field"><label>CPA 自动临时隔离时长（分钟）</label><input id="umDur" type="number" min="5" value="${m.isolate_duration_minutes}" /></div>
      </div>
      <div class="field">
        <label>投毒判定关键词（每行一个，命中即标红溯源并触发飞书紧急告警）</label>
        <textarea id="umKw" rows="4">${esc((m.poison_keywords || []).join('\n'))}</textarea>
      </div>
    </div>
  `;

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
  };
}
