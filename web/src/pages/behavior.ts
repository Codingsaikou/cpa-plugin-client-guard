import { closeDrawer, openDrawer } from '../components/drawer';
import { mountTagEditor } from '../components/tagEditor';
import { toast } from '../components/toast';
import { setDirty, store } from '../store/state';
import { $button, $el, $input, esc } from '../utils/dom';

export type BehaviorModuleID = 'concurrency' | 'multi_ip' | 'anti_proxy' | 'anti_distill' | 'thresholds';

export function behaviorTemplate(): string {
  return `
<section id="page-behavior" class="page hidden">
  <div class="card">
    <div class="card-head">
      <div class="toolbar">
        <h2 class="card-title">行为风控总控</h2>
        <label class="switch"><input id="behMasterToggle" type="checkbox" /><span class="switch-track"></span><span id="behMasterLabel">已开启</span></label>
      </div>
      <div class="seg-bar" id="behModeSeg">
        <button type="button" class="seg-btn" data-bmode="audit">仅观察</button>
        <button type="button" class="seg-btn" data-bmode="enforce">拦截生效</button>
        <button type="button" class="seg-btn" data-bmode="off">关闭</button>
      </div>
    </div>
  </div>

  <div id="behModulesGrid" class="grid-3"></div>

  <div class="card">
    <div class="card-head"><h2 class="card-title">风控维度说明</h2></div>
    <div class="card-body">
      <div class="guide-grid">
        <div class="guide-item">
          <div class="guide-item-title">并发限流</div>
          <p class="guide-item-desc">防止单人多线程脚本刷爆额度，同时限制单个 OAuth 订阅号的最大同时在途并发，超限直接返回 429 并附带等待秒数。</p>
        </div>
        <div class="guide-item">
          <div class="guide-item-title">多 IP 共享</div>
          <p class="guide-item-desc">专门抓多人拼车合用。只对「短时间内并发重叠」的多网段扣分；单人早晚在家和公司先后切换网络属于正常漫游，不会误杀。</p>
        </div>
        <div class="guide-item">
          <div class="guide-item-title">反代识别</div>
          <p class="guide-item-desc">专门抓二道贩子套壳转售。综合识别 24 小时设备数异常暴增、短时间客户端 UA 乱变、代理透传头（Via/Forwarded）以及云机房 IP 段。</p>
        </div>
        <div class="guide-item">
          <div class="guide-item-title">反蒸馏检测</div>
          <p class="guide-item-desc">纯被动打分，绝不篡改正常回答。结合 Token 账单识别低缓存命中、全单轮无上下文、无代码工具调用、机械固定节奏与短问长答刷语料行为。</p>
        </div>
        <div class="guide-item">
          <div class="guide-item-title">处置阈值</div>
          <p class="guide-item-desc">各维度累加为 0~100 风险分：达到「关注」仅记录告警；达到「降级」自动压低并发并避开 OAuth 号；达到「封禁」直接 403 并按时长自动封禁。</p>
        </div>
      </div>
    </div>
  </div>
</section>`;
}

export function renderBehaviorModules(): void {
  const cfg = store.currentConfig;
  if (!cfg) return;
  const bg = cfg.behavior_guard;
  $input('behMasterToggle').checked = !!bg.enabled;
  $el('behMasterLabel').textContent = bg.enabled ? '已开启' : '已关闭';
  document.querySelectorAll<HTMLButtonElement>('#behModeSeg .seg-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.bmode === (bg.mode || 'audit'));
  });

  const cards: Array<{
    id: BehaviorModuleID;
    title: string;
    toggle: boolean;
    enabled: boolean;
    icon: string;
    stats: Array<[string, string | number]>;
  }> = [
    {
      id: 'concurrency',
      title: '并发限流',
      toggle: true,
      enabled: bg.concurrency.enabled,
      icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M13 2 3 14h9l-1 8 10-12h-9l1-8z"/></svg>',
      stats: [
        ['单人并发', bg.concurrency.caller_max_concurrency || '不限'],
        ['每分钟上限', (bg.concurrency.caller_max_rpm || '不限') + (bg.concurrency.caller_max_rpm ? ' 次' : '')],
        ['10秒突发', (bg.concurrency.caller_max_burst_10s || '不限') + (bg.concurrency.caller_max_burst_10s ? ' 次' : '')],
        ['单 OAuth 并发', bg.concurrency.oauth_auth_max_concurrency || '不限'],
      ],
    },
    {
      id: 'multi_ip',
      title: '多 IP 共享',
      toggle: true,
      enabled: bg.multi_ip.enabled,
      icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>',
      stats: [
        ['统计窗口', bg.multi_ip.window_minutes + ' 分钟'],
        ['并发重叠判定', bg.multi_ip.overlap_seconds + ' 秒'],
        ['关注网段数', bg.multi_ip.warn_concurrent_subnets + ' 个'],
        ['滥用网段数', bg.multi_ip.abuse_concurrent_subnets + ' 个'],
      ],
    },
    {
      id: 'anti_proxy',
      title: '反代识别',
      toggle: true,
      enabled: bg.anti_proxy.enabled,
      icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>',
      stats: [
        ['24h 设备上限', bg.anti_proxy.max_device_ids_24h + ' 台'],
        ['10m UA 变体', bg.anti_proxy.max_ua_variants_10m + ' 种'],
        ['代理头检测', bg.anti_proxy.detect_proxy_headers ? '已开启' : '关闭'],
        ['机房 IP 段', (bg.anti_proxy.datacenter_cidrs || []).length + ' 条'],
      ],
    },
    {
      id: 'anti_distill',
      title: '反蒸馏检测',
      toggle: true,
      enabled: bg.anti_distill.enabled,
      icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10 2v7.31"/><path d="M14 9.3V1.99"/><path d="M8.5 2h7"/><path d="M14 9.3a6.5 6.5 0 1 1-4 0"/></svg>',
      stats: [
        ['起评样本数', bg.anti_distill.min_samples + ' 次'],
        ['低缓存红线', Math.round((bg.anti_distill.low_cache_hit_ratio || 0) * 100) + '%'],
        ['高单轮红线', Math.round((bg.anti_distill.high_single_turn_ratio || 0) * 100) + '%'],
        ['低工具红线', Math.round((bg.anti_distill.low_tool_usage_ratio || 0) * 100) + '%'],
      ],
    },
    {
      id: 'thresholds',
      title: '处置阈值',
      toggle: false,
      enabled: true,
      icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/></svg>',
      stats: [
        ['关注 / 降级分', bg.thresholds.warn_score + ' / ' + bg.thresholds.degrade_score],
        ['封禁阻断分', bg.thresholds.block_score + ' 分'],
        ['自动封禁时长', bg.thresholds.auto_ban_minutes ? bg.thresholds.auto_ban_minutes + ' 分钟' : '不自动封'],
        ['风险自然衰减', bg.thresholds.score_decay_minutes + ' 分钟'],
      ],
    },
  ];

  $el('behModulesGrid').innerHTML = cards
    .map((m) => {
      const isOff = !bg.enabled || !m.enabled;
      return (
        '<div class="mod-card ' +
        (isOff ? 'mod-off' : '') +
        '">' +
        '<div class="mod-head">' +
        '<div class="mod-title"><span class="mod-icon">' +
        m.icon +
        '</span><span>' +
        esc(m.title) +
        '</span></div>' +
        (m.toggle
          ? '<label class="switch"><input type="checkbox" ' +
            (m.enabled ? 'checked' : '') +
            ' data-mod-toggle="' +
            m.id +
            '" /><span class="switch-track"></span></label>'
          : '<span class="badge b-primary">全局分级</span>') +
        '</div>' +
        '<div class="mod-stats">' +
        m.stats
          .map(
            ([k, v]) =>
              '<div class="mod-stat"><div class="mod-stat-k">' + esc(k) + '</div><div class="mod-stat-v">' + esc(v) + '</div></div>',
          )
          .join('') +
        '</div>' +
        '<div class="mod-foot">' +
        '<span class="badge ' +
        (isOff ? 'b-muted' : 'b-ok') +
        '">' +
        (isOff ? '未启用' : '运行中') +
        '</span>' +
        '<button type="button" class="btn btn-sm" data-mod-edit="' +
        m.id +
        '">配置参数</button>' +
        '</div>' +
        '</div>'
      );
    })
    .join('');
}

export function openBehaviorDrawer(modID: string): void {
  const cfg = store.currentConfig;
  if (!cfg) return;
  const bg = cfg.behavior_guard;
  let title = '';
  let body = '';
  let onSave: (() => void) | null = null;

  if (modID === 'concurrency') {
    const c = bg.concurrency;
    title = '配置并发限流';
    body =
      '<div class="drawer-intro">限制单个调用方同时在途的请求数与每分钟/10秒频率，防止多线程刷爆配额或把单个 OAuth 订阅号打穿。超限直接返回 HTTP 429。</div>' +
      '<div class="form-grid">' +
      '<div class="field"><label>单人并发上限 <span class="tip" data-tip="0 表示不限制">?</span></label><input id="fMaxConc" type="number" min="0" value="' +
      c.caller_max_concurrency +
      '" /></div>' +
      '<div class="field"><label>降级后并发上限</label><input id="fDegConc" type="number" min="1" value="' +
      c.degraded_max_concurrency +
      '" /></div>' +
      '<div class="field"><label>每分钟请求上限</label><input id="fMaxRPM" type="number" min="0" value="' +
      c.caller_max_rpm +
      '" /></div>' +
      '<div class="field"><label>10 秒突发上限</label><input id="fMaxBurst" type="number" min="0" value="' +
      c.caller_max_burst_10s +
      '" /></div>' +
      '<div class="field"><label>单 OAuth 账号并发上限</label><input id="fOAuthConc" type="number" min="0" value="' +
      c.oauth_auth_max_concurrency +
      '" /></div>' +
      '<div class="field"><label>限流重试等待（秒）</label><input id="fRetryAfter" type="number" min="1" value="' +
      c.retry_after_seconds +
      '" /></div>' +
      '<div class="field full"><label>占坑超时回收（秒） <span class="tip" data-tip="异常断连时自动释放并发名额的兜底时间">?</span></label><input id="fLeaseTTL" type="number" min="30" value="' +
      c.lease_ttl_seconds +
      '" /></div>' +
      '</div>';
    onSave = () => {
      c.caller_max_concurrency = parseInt($input('fMaxConc').value, 10) || 0;
      c.degraded_max_concurrency = parseInt($input('fDegConc').value, 10) || 1;
      c.caller_max_rpm = parseInt($input('fMaxRPM').value, 10) || 0;
      c.caller_max_burst_10s = parseInt($input('fMaxBurst').value, 10) || 0;
      c.oauth_auth_max_concurrency = parseInt($input('fOAuthConc').value, 10) || 0;
      c.retry_after_seconds = parseInt($input('fRetryAfter').value, 10) || 5;
      c.lease_ttl_seconds = parseInt($input('fLeaseTTL').value, 10) || 900;
    };
  } else if (modID === 'multi_ip') {
    const m = bg.multi_ip;
    title = '配置多 IP 共享检测';
    body =
      '<div class="drawer-intro">专门识别多人拼车合用同一密钥。只对「在重叠秒数内同时活跃」的多个网段累加风险分；单人先后切换家庭/公司网络不会误伤。</div>' +
      '<div class="form-grid">' +
      '<div class="field"><label>统计时间窗口（分钟）</label><input id="fIPWin" type="number" min="1" value="' +
      m.window_minutes +
      '" /></div>' +
      '<div class="field"><label>并发重叠判定（秒） <span class="tip" data-tip="多个网段在该秒数内同时活跃才算共享，正常切换网络不误杀">?</span></label><input id="fIPOverlap" type="number" min="5" value="' +
      m.overlap_seconds +
      '" /></div>' +
      '<div class="field"><label>关注网段阈值</label><input id="fIPWarn" type="number" min="2" value="' +
      m.warn_concurrent_subnets +
      '" /></div>' +
      '<div class="field"><label>滥用网段阈值</label><input id="fIPAbuse" type="number" min="2" value="' +
      m.abuse_concurrent_subnets +
      '" /></div>' +
      '</div>';
    onSave = () => {
      m.window_minutes = parseInt($input('fIPWin').value, 10) || 10;
      m.overlap_seconds = parseInt($input('fIPOverlap').value, 10) || 60;
      m.warn_concurrent_subnets = parseInt($input('fIPWarn').value, 10) || 2;
      m.abuse_concurrent_subnets = parseInt($input('fIPAbuse').value, 10) || 3;
    };
  } else if (modID === 'anti_proxy') {
    const a = bg.anti_proxy;
    let cidrs = (a.datacenter_cidrs || []).slice();
    title = '配置反代识别';
    body =
      '<div class="drawer-intro">识别二道贩子将密钥套壳转卖给多终端：通过 24 小时设备数异常暴增、短时 UA 乱变、代理透传头与云机房 IP 段联合判定。</div>' +
      '<div class="form-stack">' +
      '<div class="form-grid">' +
      '<div class="field"><label>24 小时设备上限</label><input id="fMaxDev" type="number" min="1" value="' +
      a.max_device_ids_24h +
      '" /></div>' +
      '<div class="field"><label>10 分钟 UA 变体上限</label><input id="fMaxUA" type="number" min="1" value="' +
      a.max_ua_variants_10m +
      '" /></div>' +
      '</div>' +
      '<div class="field"><label class="switch"><input id="fProxyHdr" type="checkbox"' +
      (a.detect_proxy_headers ? ' checked' : '') +
      ' /><span class="switch-track"></span><span>检测代理透传头（Via / Forwarded 等）</span></label></div>' +
      '<div class="field"><label>机房 IP 网段 (CIDR) <span class="tip" data-tip="命中云机房 IP 段时累加反代风险分，回车添加">?</span></label><div id="fCidrs" class="tag-editor"></div></div>' +
      '</div>';
    openDrawer(
      title,
      body,
      '<button type="button" class="btn" id="drwCancel">取消</button><button type="button" class="btn btn-primary" id="drwSave">确定</button>',
    );
    mountTagEditor($el('fCidrs'), cidrs, '如 47.88.0.0/16 回车添加', (next) => {
      cidrs = next;
    });
    $button('drwCancel').onclick = closeDrawer;
    $button('drwSave').onclick = () => {
      a.max_device_ids_24h = parseInt($input('fMaxDev').value, 10) || 3;
      a.max_ua_variants_10m = parseInt($input('fMaxUA').value, 10) || 3;
      a.detect_proxy_headers = $input('fProxyHdr').checked;
      a.datacenter_cidrs = cidrs;
      setDirty(true);
      renderBehaviorModules();
      closeDrawer();
      toast('参数已暂存', 'ok');
    };
    return;
  } else if (modID === 'anti_distill') {
    const d = bg.anti_distill;
    title = '配置反蒸馏检测';
    body =
      '<div class="drawer-intro">纯被动打分，绝不篡改模型回复。达到起评样本后，综合缓存命中、单轮比例、工具调用、机械节奏与输出输入比判断批量刷语料行为。</div>' +
      '<div class="form-grid">' +
      '<div class="field"><label>起评最小样本数</label><input id="fMinSamples" type="number" min="5" value="' +
      d.min_samples +
      '" /></div>' +
      '<div class="field"><label>滚动样本窗口</label><input id="fWinSize" type="number" min="10" value="' +
      d.window_size +
      '" /></div>' +
      '<div class="field"><label>低缓存命中红线 (0~1)</label><input id="fLowCache" type="number" step="0.05" min="0.01" max="1" value="' +
      d.low_cache_hit_ratio +
      '" /></div>' +
      '<div class="field"><label>高单轮占比红线 (0~1)</label><input id="fHighSingle" type="number" step="0.05" min="0.1" max="1" value="' +
      d.high_single_turn_ratio +
      '" /></div>' +
      '<div class="field"><label>低工具调用红线 (0~1)</label><input id="fLowTool" type="number" step="0.05" min="0.01" max="1" value="' +
      d.low_tool_usage_ratio +
      '" /></div>' +
      '<div class="field"><label>时间间隔规律度 <span class="tip" data-tip="变异系数越低越像定时脚本，低于此值触发机械节奏扣分">?</span></label><input id="fLowCV" type="number" step="0.05" min="0.01" max="1" value="' +
      d.low_interval_cv +
      '" /></div>' +
      '<div class="field"><label>24h 活跃小时红线</label><input id="fMaxHours" type="number" min="6" max="24" value="' +
      d.max_active_hours_24h +
      '" /></div>' +
      '<div class="field"><label>输出/输入 Token 比红线</label><input id="fOutIn" type="number" step="0.1" min="0.1" value="' +
      d.high_output_input_ratio +
      '" /></div>' +
      '</div>';
    onSave = () => {
      d.min_samples = parseInt($input('fMinSamples').value, 10) || 20;
      d.window_size = parseInt($input('fWinSize').value, 10) || 50;
      d.low_cache_hit_ratio = parseFloat($input('fLowCache').value) || 0.1;
      d.high_single_turn_ratio = parseFloat($input('fHighSingle').value) || 0.75;
      d.low_tool_usage_ratio = parseFloat($input('fLowTool').value) || 0.15;
      d.low_interval_cv = parseFloat($input('fLowCV').value) || 0.25;
      d.max_active_hours_24h = parseInt($input('fMaxHours').value, 10) || 18;
      d.high_output_input_ratio = parseFloat($input('fOutIn').value) || 0.6;
    };
  } else if (modID === 'thresholds') {
    const t = bg.thresholds;
    title = '配置风险分级与封禁阈值';
    body =
      '<div class="drawer-intro">各维度风险分汇总为 0~100 分：达到关注线记日志并可发告警，达到降级线自动压低并发并避开 OAuth 号，达到封禁线直接拒绝并自动封禁。</div>' +
      '<div class="form-grid">' +
      '<div class="field"><label>关注分数线</label><input id="fWarn" type="number" min="10" max="90" value="' +
      t.warn_score +
      '" /></div>' +
      '<div class="field"><label>降级分数线 <span class="tip" data-tip="达到该分数后压低并发并避开高价值 OAuth 账号">?</span></label><input id="fDegrade" type="number" min="20" max="95" value="' +
      t.degrade_score +
      '" /></div>' +
      '<div class="field"><label>封禁阻断分数线</label><input id="fBlock" type="number" min="30" max="100" value="' +
      t.block_score +
      '" /></div>' +
      '<div class="field"><label>自动封禁时长（分钟） <span class="tip" data-tip="0 表示不自动封禁">?</span></label><input id="fAutoBan" type="number" min="0" max="1440" value="' +
      t.auto_ban_minutes +
      '" /></div>' +
      '<div class="field full"><label>风险自然衰减周期（分钟）</label><input id="fDecay" type="number" min="5" max="1440" value="' +
      t.score_decay_minutes +
      '" /></div>' +
      '</div>';
    onSave = () => {
      t.warn_score = parseInt($input('fWarn').value, 10) || 40;
      t.degrade_score = parseInt($input('fDegrade').value, 10) || 65;
      t.block_score = parseInt($input('fBlock').value, 10) || 85;
      t.auto_ban_minutes = parseInt($input('fAutoBan').value, 10) || 0;
      t.score_decay_minutes = parseInt($input('fDecay').value, 10) || 60;
    };
  } else {
    return;
  }

  openDrawer(
    title,
    body,
    '<button type="button" class="btn" id="drwCancel">取消</button><button type="button" class="btn btn-primary" id="drwSave">确定</button>',
  );
  $button('drwCancel').onclick = closeDrawer;
  $button('drwSave').onclick = () => {
    if (onSave) onSave();
    setDirty(true);
    renderBehaviorModules();
    closeDrawer();
    toast('参数已暂存，点击底部「保存生效」', 'ok');
  };
}

export function bindBehavior(): void {
  $input('behMasterToggle').onchange = (e) => {
    if (!store.currentConfig) return;
    store.currentConfig.behavior_guard.enabled = (e.target as HTMLInputElement).checked;
    setDirty(true);
    renderBehaviorModules();
  };
  $el('behModeSeg').addEventListener('click', (e) => {
    const btn = (e.target as HTMLElement).closest<HTMLButtonElement>('.seg-btn');
    if (!btn || !store.currentConfig || !btn.dataset.bmode) return;
    store.currentConfig.behavior_guard.mode = btn.dataset.bmode;
    setDirty(true);
    renderBehaviorModules();
  });
}
