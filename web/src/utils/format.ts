import type { PageId } from '../types/guard';

export const BUILTIN_CLIENTS = ['claude-code', 'codex', 'gemini-cli', 'generic'] as const;

export const CLIENT_LABELS: Record<string, string> = {
  'claude-code': 'Claude Code',
  codex: 'Codex',
  'gemini-cli': 'Gemini CLI',
  generic: '通用/未知',
  '*': '全部',
};

export const LEVEL_LABELS: Record<string, string> = {
  loose: '宽松',
  standard: '标准',
  strict: '严格',
};

export const ACTION_LABELS: Record<string, string> = {
  allow: '放行',
  audit: '仅记录',
  reject: '拒绝',
  fallback: '切备用',
  rate_limit: '限流',
  degrade: '降级',
  upstream_poison: '上游投毒',
  upstream_error: '上游异常',
};

export const UP_CAT_LABELS: Record<string, string> = {
  poison: '投毒 / 吊销',
  client_400: '客户端 4xx',
  rate_limit: '上游 429',
  server_5xx: '上游 5xx',
  other: '其他异常',
};

export const SCOPE_LABELS: Record<string, string> = {
  all: '全部凭证',
  oauth_only: '仅 OAuth',
  off: '关闭',
};

export const RISK_LEVEL_LABELS: Record<string, string> = {
  normal: '正常',
  warn: '关注',
  degrade: '降级',
  block: '封禁级',
  banned: '已封禁',
};

export const RISK_TAG_LABELS: Record<string, string> = {
  multi_ip_warn: '多网段并发',
  multi_ip_abuse: '多 IP 共享滥用',
  device_id_explosion: '设备数异常',
  device_id_burst_1h: '1小时多设备爆发',
  ua_drift: '客户端频繁切换',
  proxy_header_leak: '疑似代理头',
  datacenter_ip: '机房 IP 来源',
  low_cache_hit: '极低缓存命中',
  high_single_turn: '高频单轮请求',
  low_tool_usage: '无工具纯文本',
  mechanical_cadence: '机械固定节奏',
  sustained_24h: '全天候持续刷量',
  output_input_inversion: '输出远大于输入',
  spoofed_client: '伪造客户端',
  rate_or_concurrency_limit: '触发并发限流',
};

export const PAGE_META: Record<PageId, [string, string]> = {
  dashboard: ['监控概览', '安全大盘'],
  risk: ['监控概览', '风险用户'],
  global: ['防护策略', '全局策略'],
  keys: ['防护策略', '密钥绑定'],
  upstreams: ['防护策略', '上游保护'],
  behavior: ['防护策略', '行为风控'],
  logs: ['审计工具', '拦截日志'],
  simulator: ['审计工具', '规则模拟'],
  storage: ['系统设置', '数据存储'],
  alerts: ['系统设置', '通知告警'],
  access: ['系统设置', '接入识别'],
  settings: ['系统设置', '基础设置'],
};

export const DRIVER_LABELS: Record<string, string> = {
  sqlite: '本地 SQLite',
  postgres: 'PostgreSQL 集群',
  mysql: 'MySQL 集群',
  memory: '纯内存',
};

export const POLICY_PAGES: ReadonlySet<PageId> = new Set<PageId>([
  'global',
  'keys',
  'upstreams',
  'behavior',
]);

export function maskKey(k: string | undefined): string {
  if (!k) return '未填写';
  if (k.length <= 8) return k.slice(0, 2) + '****';
  return k.slice(0, 5) + '****' + k.slice(-4);
}

export function fmtClient(c: string | undefined): string {
  if (!c) return '-';
  return CLIENT_LABELS[c] || c;
}

export function fmtTag(t: string): string {
  return RISK_TAG_LABELS[t] || t;
}

export function fmtTime(ts: string | number | undefined): string {
  if (!ts) return '-';
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? String(ts) : d.toLocaleString('zh-CN', { hour12: false });
}

export function actionBadgeClass(a: string | undefined): string {
  if (a === 'allow') return 'b-ok';
  if (a === 'reject' || a === 'block' || a === 'banned' || a === 'upstream_poison' || a === 'poison') {
    return 'b-danger';
  }
  if (
    a === 'rate_limit' ||
    a === 'degrade' ||
    a === 'warn' ||
    a === 'fallback' ||
    a === 'upstream_error' ||
    a === 'client_400' ||
    a === 'server_5xx'
  ) {
    return 'b-warn';
  }
  if (a === 'audit') return 'b-primary';
  return 'b-muted';
}
