const TOKEN_STORAGE_KEY = 'cg_v3_admin_token';

/**
 * Resolves the relative base path so API requests work seamlessly whether the console is served
 * directly at http://127.0.0.1:9180/ or behind Nginx at https://admin-api.alden007.com:8443/guard/.
 */
export function resolveBasePrefix(): string {
  const path = window.location.pathname || '/';
  if (path.endsWith('/')) {
    return path.slice(0, -1);
  }
  const idx = path.lastIndexOf('/');
  return idx > 0 ? path.slice(0, idx) : '';
}

export function getSavedToken(): string {
  try {
    return sessionStorage.getItem(TOKEN_STORAGE_KEY) || '';
  } catch {
    return '';
  }
}

export function saveToken(token: string): void {
  try {
    const clean = token.trim();
    if (clean) {
      sessionStorage.setItem(TOKEN_STORAGE_KEY, clean);
    } else {
      sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // ignore storage restriction in embedded iframes
  }
}

export class UnauthorizedError extends Error {
  constructor(message = '需要管理员鉴权') {
    super(message);
    this.name = 'UnauthorizedError';
  }
}

export async function apiRequest<T = unknown>(
  relPath: string,
  opts: { method?: string; body?: unknown; tokenOverride?: string } = {},
): Promise<T> {
  const base = resolveBasePrefix();
  const url = base + (relPath.startsWith('/') ? relPath : '/' + relPath);
  const headers: Record<string, string> = {};
  const tok = opts.tokenOverride !== undefined ? opts.tokenOverride : getSavedToken();
  if (tok) {
    headers['Authorization'] = 'Bearer ' + tok;
  }
  if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  const resp = await fetch(url, {
    method: opts.method || 'GET',
    headers,
    credentials: 'same-origin',
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });

  if (resp.status === 401) {
    throw new UnauthorizedError('管理员鉴权未通过，请先登录或输入管理令牌');
  }

  const text = await resp.text();
  let parsed: Record<string, unknown> = {};
  if (text) {
    try {
      parsed = JSON.parse(text) as Record<string, unknown>;
    } catch {
      if (!resp.ok) throw new Error(text.slice(0, 200));
    }
  }
  if (!resp.ok) {
    const msg = typeof parsed.error === 'string' ? parsed.error : `请求失败 (HTTP ${resp.status})`;
    throw new Error(msg);
  }
  return parsed as T;
}

export function buildExportURL(params: Record<string, string>): string {
  const base = resolveBasePrefix();
  const q = new URLSearchParams(params);
  return `${base}/api/v1/admin/events/export?${q.toString()}`;
}
