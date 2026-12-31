import type { OAuthAuthHealthView, PolicyConfig, UpstreamIncident } from '../types/guard';
import { esc, fmtResetRemain } from './dom';

const RISK_TAG_LABELS: Record<string, string> = {
  multi_ip_sharing: '多地同时拼车',
  low_cache_bulk: '疑似批量蒸馏（高耗低缓存）',
  multi_ip_warn: '双网段同时在线',
  multi_ip_abuse: '多地同时共用账号',
  device_id_explosion: '24h 切换设备过多',
  ua_drift: '短时间客户端频繁变化',
  proxy_header_leak: '疑似二级中转代理',
  datacenter_ip: '云机房 IP 访问',
  high_single_turn: '大量单轮无上下文请求',
  low_tool_usage: '几乎不调用代码工具',
  sustained_24h: '疑似全天候机器跑量',
  mechanical_cadence: '请求间隔过于机械规律',
  spoofed_client: '疑似伪造官方客户端',
  low_cache_hit: '上下文缓存命中率极低',
  output_input_inversion: '输出远大于输入（疑似蒸馏）',
  content_safety_violation: '触发官方内容安全审查',
};

export function riskTagLabel(tag: string): string {
  const key = (tag || '').trim();
  return RISK_TAG_LABELS[key] || key || '未知特征';
}

export function healthStatusBadge(status: OAuthAuthHealthView['health_status'] | string): string {
  switch (status) {
    case 'poisoned':
      return '<span class="badge badge-danger">账号已失效/被封</span>';
    case 'overloaded':
      return '<span class="badge badge-danger">压力过高预警</span>';
    case 'crowded':
      return '<span class="badge badge-warn">共用偏拥挤</span>';
    default:
      return '<span class="badge badge-ok">运行正常</span>';
  }
}

export function incidentCategoryBadge(cat: string): string {
  switch (cat) {
    case 'poison':
      return '<span class="badge badge-danger">账号被封/失效</span>';
    case 'content_filter':
      return '<span class="badge badge-danger">内容安全审查</span>';
    case 'rate_limit':
      return '<span class="badge badge-warn">官方 429 限流</span>';
    case 'client_400':
      return '<span class="badge badge-warn">请求异常 400</span>';
    case 'server_5xx':
      return '<span class="badge badge-danger">上游/代理故障</span>';
    default:
      return `<span class="badge badge-neutral">${esc(cat || '其他异常')}</span>`;
  }
}

export function auditActionBadge(action: string): string {
  switch (action) {
    case 'reject':
      return '<span class="badge badge-danger">已拦截</span>';
    case 'rate_limit':
      return '<span class="badge badge-danger">已限流 (429)</span>';
    case 'upstream_poison':
      return '<span class="badge badge-danger">账号被封/失效</span>';
    case 'upstream_content_filter':
      return '<span class="badge badge-danger">内容安全审查</span>';
    case 'upstream_content_filter_banned':
      return '<span class="badge badge-danger">内容安全·已自动封禁</span>';
    case 'upstream_error':
      return '<span class="badge badge-warn">上游/代理故障</span>';
    case 'fallback':
      return '<span class="badge badge-warn">自动切备用号</span>';
    case 'audit':
      return '<span class="badge badge-info">仅记录（观察）</span>';
    case 'degrade':
      return '<span class="badge badge-warn">已禁 OAuth 号</span>';
    case 'channel_auto_paused':
      return '<span class="badge badge-danger">渠道已自动休眠</span>';
    case 'channel_dead_paused':
      return '<span class="badge badge-danger">渠道已熔断停用</span>';
    case 'channel_auto_resumed':
      return '<span class="badge badge-ok">渠道已自动恢复</span>';
    case 'channel_manual_resumed':
      return '<span class="badge badge-info">渠道已手动恢复</span>';
    default:
      return `<span class="badge badge-neutral">${esc(action || '记录')}</span>`;
  }
}

export function modeLabel(mode: string): string {
  switch (mode) {
    case 'enforce':
      return '拦截生效';
    case 'bypass':
      return '全局旁路';
    default:
      return '仅观察';
  }
}

export function decisionSourceLabel(source?: string): string {
  switch (source) {
    case 'auto_content_safety':
      return '高危内容安全拒答自动封禁';
    case 'auto_risk':
      return '历史风险策略自动处置';
    case 'auto_poison':
      return '上游异常自动隔离';
    case 'manual':
      return '管理员手动处置';
    default:
      return source || '自动风控';
  }
}

export function renderQuotaBars(h: OAuthAuthHealthView, pol?: PolicyConfig | null): string {
  const has5h = typeof h.quota_5h_pct === 'number';
  const has7d = typeof h.quota_7d_pct === 'number';
  const hasDailyLimit = typeof h.daily_limit_usd === 'number' && h.daily_limit_usd > 0;
  const hasTodaySpend = typeof h.today_cost_usd === 'number' && h.today_cost_usd > 0;
  if (!has5h && !has7d && !hasDailyLimit && !hasTodaySpend) {
    return '<span style="color:var(--text-3);font-size:12px;">暂无数据</span>';
  }
  const qCfg = pol?.oauth_quota_guard;
  const nodeOv = qCfg?.node_overrides?.[h.node_id];
  const warn5h = nodeOv?.warn_5h_percent ?? qCfg?.warn_5h_percent ?? 70;
  const prot5h = nodeOv?.protect_5h_percent ?? qCfg?.protect_5h_percent ?? 85;
  const warn7d = nodeOv?.warn_7d_percent ?? qCfg?.warn_7d_percent ?? 80;
  const prot7d = nodeOv?.protect_7d_percent ?? qCfg?.protect_7d_percent ?? 90;
  const warnBurn = nodeOv?.warn_1h_burn_percent ?? qCfg?.warn_1h_burn_percent ?? 35;

  const toneFor = (pct: number, warn: number, prot: number): string => {
    if (prot > 0 && pct >= prot) return 'q-protect';
    if (warn > 0 && pct >= warn) return 'q-warn';
    return 'q-ok';
  };

  const rows: string[] = [];
  if (has5h) {
    const pct = Math.max(0, Math.min(100, h.quota_5h_pct!));
    const tone = toneFor(pct, warn5h, prot5h);
    rows.push(`<div class="quota-bar-row">
      <span class="quota-bar-label">5h</span>
      <div class="quota-bar-track"><div class="quota-bar-fill ${tone}" style="width:${pct.toFixed(0)}%;"></div></div>
      <span class="quota-bar-pct" style="color:${tone === 'q-protect' ? 'var(--danger)' : tone === 'q-warn' ? 'var(--warn)' : 'var(--text)'};">${pct.toFixed(0)}%</span>
    </div>`);
  }
  if (has7d) {
    const pct = Math.max(0, Math.min(100, h.quota_7d_pct!));
    const tone = toneFor(pct, warn7d, prot7d);
    rows.push(`<div class="quota-bar-row">
      <span class="quota-bar-label">7d</span>
      <div class="quota-bar-track"><div class="quota-bar-fill ${tone}" style="width:${pct.toFixed(0)}%;"></div></div>
      <span class="quota-bar-pct" style="color:${tone === 'q-protect' ? 'var(--danger)' : tone === 'q-warn' ? 'var(--warn)' : 'var(--text)'};">${pct.toFixed(0)}%</span>
    </div>`);
  }
  if (hasDailyLimit) {
    const spent = h.today_cost_usd || 0;
    const lim = h.daily_limit_usd!;
    const rawPct = lim > 0 ? (spent / lim) * 100 : 0;
    const barPct = Math.max(0, Math.min(100, rawPct));
    const tone = h.daily_budget_level === 'protect' ? 'q-protect' : h.daily_budget_level === 'warn' ? 'q-warn' : 'q-ok';
    rows.push(`<div class="quota-bar-row" title="今日官方等效算力：$${spent.toFixed(2)} / $${lim.toFixed(0)}${h.daily_budget_stage_label ? `（${esc(h.daily_budget_stage_label)}）` : ''}">
      <span class="quota-bar-label">日算</span>
      <div class="quota-bar-track"><div class="quota-bar-fill ${tone}" style="width:${barPct.toFixed(0)}%;"></div></div>
      <span class="quota-bar-pct" style="color:${tone === 'q-protect' ? 'var(--danger)' : tone === 'q-warn' ? 'var(--warn)' : 'var(--text)'};">$${spent.toFixed(0)}/$${lim.toFixed(0)}</span>
    </div>`);
  }

  const metaParts: string[] = [];
  if (hasDailyLimit && h.daily_budget_stage_label) {
    metaParts.push(`<span>${esc(h.daily_budget_stage_label)}</span>`);
  } else if (hasTodaySpend) {
    metaParts.push(`<span class="mono">今日 $${(h.today_cost_usd || 0).toFixed(2)}</span>`);
  }
  const rem5h = fmtResetRemain(h.quota_5h_reset_at);
  if (rem5h) metaParts.push(`<span class="mono">${esc(rem5h)}</span>`);
  if (typeof h.quota_1h_burn_pct === 'number' && h.quota_1h_burn_pct > 0) {
    const hot = warnBurn > 0 && h.quota_1h_burn_pct >= warnBurn;
    metaParts.push(
      `<span class="mono" style="${hot ? 'color:var(--warn);font-weight:700;' : ''}">+${h.quota_1h_burn_pct.toFixed(0)}%/h</span>`,
    );
  }
  if (metaParts.length > 0) {
    rows.push(`<div class="quota-meta-line">${metaParts.join(' · ')}</div>`);
  }
  if (h.paused_channel_id) {
    const resumeHint = fmtResetRemain(h.paused_resume_at);
    rows.push(
      `<div style="margin-top:4px;"><span class="badge badge-danger">已休眠 #${h.paused_channel_id}${resumeHint ? ` · ${esc(resumeHint)}恢复` : ''}</span></div>`,
    );
  }
  return `<div class="quota-bars">${rows.join('')}</div>`;
}

export function renderHealthSignalPills(h: OAuthAuthHealthView): string {
  const pills: string[] = [];
  if (h.poison_count_24h > 0) {
    pills.push(`<span class="badge badge-danger">账号失效 ×${h.poison_count_24h}</span>`);
  }
  if (h.content_filter_24h > 0) {
    pills.push(`<span class="badge badge-danger">内容安全 ×${h.content_filter_24h}</span>`);
  }
  if (h.quota_level === 'protect') {
    const label =
      typeof h.quota_5h_pct === 'number'
        ? `5h 保护线 ${h.quota_5h_pct.toFixed(0)}%`
        : typeof h.quota_7d_pct === 'number'
          ? `7d 保护线 ${h.quota_7d_pct.toFixed(0)}%`
          : '触及水位保护线';
    pills.push(`<span class="badge badge-danger">${esc(label)}</span>`);
  } else if (h.quota_level === 'warn') {
    const label =
      typeof h.quota_5h_pct === 'number'
        ? `5h 预警 ${h.quota_5h_pct.toFixed(0)}%`
        : typeof h.quota_7d_pct === 'number'
          ? `7d 预警 ${h.quota_7d_pct.toFixed(0)}%`
          : '官方水位预警';
    pills.push(`<span class="badge badge-warn">${esc(label)}</span>`);
  }
  if (h.daily_budget_level === 'protect') {
    pills.push(`<span class="badge badge-danger">日算力达上限 $${(h.today_cost_usd || 0).toFixed(0)}/$${(h.daily_limit_usd || 0).toFixed(0)}</span>`);
  } else if (h.daily_budget_level === 'warn') {
    pills.push(`<span class="badge badge-warn">日算力预警 $${(h.today_cost_usd || 0).toFixed(0)}/$${(h.daily_limit_usd || 0).toFixed(0)}</span>`);
  }
  if (h.rate_limit_429_24h > 0) {
    pills.push(`<span class="badge badge-warn">官方429 ×${h.rate_limit_429_24h}</span>`);
  }
  if (h.cap_hits_24h > 0) {
    pills.push(`<span class="badge badge-warn">并发/限流 ×${h.cap_hits_24h}</span>`);
  }
  if (h.error_5xx_24h > 0) {
    pills.push(`<span class="badge badge-danger">上游/代理故障 ×${h.error_5xx_24h}</span>`);
  }
  if (pills.length === 0) {
    return '<span style="color:var(--text-3);font-size:12px;">无异常</span>';
  }
  return `<div class="tag-row">${pills.join('')}</div>`;
}

export interface DiagnosisAdvice {
  tone: 'danger' | 'warn' | 'info';
  title: string;
  body: string;
}

export function isProxyTransportError(msg: string): boolean {
  const s = (msg || '').toLowerCase();
  return (
    s.includes('socks') ||
    s.includes('dial upstream') ||
    s.includes('dial tcp') ||
    s.includes('username/password authentication failed') ||
    s.includes('proxyconnect') ||
    s.includes('connection refused') ||
    s.includes('i/o timeout') ||
    s.includes('unexpected eof')
  );
}

export function diagnoseIncident(inc: UpstreamIncident): DiagnosisAdvice {
  const msg = inc.error_summary || '';
  const lower = msg.toLowerCase();

  if (isProxyTransportError(msg)) {
    return {
      tone: 'warn',
      title: '排查建议：出口代理或网络链路异常（非账号被封）',
      body: '请求尚未到达官方接口，是在连接 CPA 出口代理时失败。偶发 1～2 次多为代理瞬时抖动可忽略；若持续出现，请检查该 CPA 节点的代理线路状态、到期时间、密码认证或并发连接数上限。',
    };
  }
  if (inc.category === 'poison' || inc.status_code === 401 || inc.status_code === 403 || lower.includes('on_hold') || lower.includes('revoked')) {
    return {
      tone: 'danger',
      title: '处理建议：上游 OAuth 账号可能已失效或被官方封停',
      body: '官方返回认证失效或权限拒绝，该凭证可能已无法继续服务。请尽快登录对应 CPA 节点检查账号状态，必要时下线该渠道并更换新的 OAuth 凭证文件。',
    };
  }
  if (
    inc.category === 'content_filter' ||
    lower.includes('claude refusal') ||
    lower.includes('safeguards') ||
    lower.includes('usage policy') ||
    lower.includes('content filtering')
  ) {
    return {
      tone: 'danger',
      title: '处理建议：用户触发官方内容安全 / 使用条款审查（保号高危信号）',
      body: '单次偶发通常只拒绝本轮对话，但短时间反复触发（如网络安全/渗透或反蒸馏提取提示词）极易导致整张共享 OAuth 号被官方封停。建议立刻联系该用户停止违规提示词，或在「用户监控与处置」页对其进行封禁或隔离。',
    };
  }
  if (inc.category === 'rate_limit' || inc.status_code === 429) {
    return {
      tone: 'warn',
      title: '处理建议：上游账号请求过快触发官方 429 限流',
      body: '说明当前共用该凭证的人数过多或单人突发请求过密。建议在 NewAPI 减少分配到该渠道的活跃用户，或在「风控策略 → 流量护栏与准入」收紧对应模型的单人/单号速率上限。',
    };
  }
  return {
    tone: 'info',
    title: '排查建议：上游返回请求异常或响应解析错误',
    body: '多为单次模型参数不兼容、上游偶发流式截断或临时服务波动。可点击上方「一键复制」保留报错原文，结合客户端版本与请求模型排查。',
  };
}

export function diagnoseAuthHealth(h: OAuthAuthHealthView): DiagnosisAdvice {
  if (h.health_status === 'poisoned' || h.poison_count_24h > 0) {
    return {
      tone: 'danger',
      title: '处理建议：该凭证近期出现封停/吊销信号，请尽快核查换号',
      body: '该 OAuth 凭证在近 24 小时内触发过认证吊销或封禁类错误，建议优先检查对应 CPA 节点凭证是否仍可用，避免影响同渠道其他用户。',
    };
  }
  if (h.content_filter_24h > 0) {
    return {
      tone: 'danger',
      title: '保号提醒：该凭证近期有用户触发官方内容安全审查',
      body: '请查看下方关联异常与共用名单，及时提醒触发安全审查的用户，避免累计触发导致官方停用整张订阅账号。',
    };
  }
  if (h.last_error && isProxyTransportError(h.last_error)) {
    return {
      tone: 'warn',
      title: '排查建议：最近异常为出口代理线路波动，非账号本身故障',
      body: '如果持续出现代理握手或认证报错，请检查该 CPA 节点配置的 SOCKS5 / HTTP 出口代理线路是否到期或限并发。',
    };
  }
  if (h.quota_level === 'protect') {
    return {
      tone: 'danger',
      title: '保号提醒：该凭证已触及官方水位保护线',
      body: `${h.quota_alert_reason || '官方 5h/7d 订阅额度接近上限'}。多号节点会自动切换备用号，单号节点严格按「流量护栏」中的保护开关执行；可查看下方近 1h 活跃用户分布决定是否分流。`,
    };
  }
  if (h.quota_level === 'warn') {
    return {
      tone: 'warn',
      title: '水位预警：该凭证额度消耗较快（仅预警，未限流）',
      body: `${h.quota_alert_reason || '官方 5h/7d 水位或近 1h 燃速已达预警线'}。系统不会在预警线偷偷压并发，可查看下方近 1h 活跃用户，必要时在 NewAPI 分流或收紧对应用户的单人 RPH 上限。`,
    };
  }
  if (h.health_status === 'overloaded' || h.rate_limit_429_24h > 0 || h.cap_hits_24h >= 5) {
    return {
      tone: 'warn',
      title: '优化建议：该凭证负载偏高，建议分流拆人或微调限流',
      body: '近 24 小时该凭证频繁触及限流或并发上限，建议在 NewAPI 将部分高频用户迁移到较空闲的渠道，降低单号风控压力。',
    };
  }
  if (h.health_status === 'crowded' || h.active_callers_24h >= 3) {
    return {
      tone: 'info',
      title: '观察建议：该凭证共用人数偏多（建议控制在 2～3 人内）',
      body: '目前尚未出现严重报错，但多人共用同一订阅号会增加并发碰撞与连带封号风险，建议持续关注。',
    };
  }
  return {
    tone: 'info',
    title: '状态良好：该 OAuth 凭证当前运行平稳',
    body: '近 24 小时内无封停、无内容安全审查、无严重限流异常，保持当前配置即可。',
  };
}
