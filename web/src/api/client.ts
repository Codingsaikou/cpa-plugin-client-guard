const TOKEN_STORAGE_KEY = 'cg_v3_admin_token';

interface NewAPIRefreshSession {
  token: string;
  expiresAtMs: number;
  sid: string;
  username: string;
}

let ssoSession: NewAPIRefreshSession | null = null;
let ssoRefreshPromise: Promise<NewAPIRefreshSession | null> | null = null;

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

export function getActiveAuthUsername(): string {
  return ssoSession?.username || '';
}

export class UnauthorizedError extends Error {
  constructor(message = '需要管理员鉴权') {
    super(message);
    this.name = 'UnauthorizedError';
  }
}

/**
 * Exchanges the same-origin NewAPI admin HttpOnly refresh cookie (/api/user/auth/refresh)
 * for a short-lived admin JWT access_token (matching admin-api.alden007.com /ops/ behavior).
 */
export async function refreshNewAPIAdminSession(force = false): Promise<NewAPIRefreshSession | null> {
  if (!force && ssoSession && ssoSession.token && ssoSession.expiresAtMs - Date.now() > 30_000) {
    return ssoSession;
  }
  if (ssoRefreshPromise) {
    return ssoRefreshPromise;
  }

  ssoRefreshPromise = (async () => {
    try {
      const doCall = async (sid: string): Promise<Response> => {
        const hdrs: Record<string, string> = { Accept: 'application/json' };
        if (sid) hdrs['X-Auth-Session'] = sid;
        return fetch('/api/user/auth/refresh', {
          method: 'POST',
          credentials: 'same-origin',
          cache: 'no-store',
          headers: hdrs,
        });
      };

      let resp = await doCall(ssoSession?.sid || '');
      let rawText = await resp.text();
      if (!resp.ok && ssoSession?.sid && rawText.includes('AUTH_SESSION_MISMATCH')) {
        resp = await doCall('');
        rawText = await resp.text();
      }
      if (!resp.ok || !rawText) {
        ssoSession = null;
        return null;
      }

      const parsed = JSON.parse(rawText) as Record<string, unknown>;
      const data = (parsed.data && typeof parsed.data === 'object' ? parsed.data : parsed) as Record<string, unknown>;
      const accessToken = typeof data.access_token === 'string' ? data.access_token.trim() : '';
      const user = (data.user && typeof data.user === 'object' ? data.user : null) as Record<string, unknown> | null;
      const sess = (data.session && typeof data.session === 'object' ? data.session : null) as Record<string, unknown> | null;
      if (!accessToken) {
        ssoSession = null;
        return null;
      }
      if (user && typeof user.role === 'number' && user.role < 10) {
        ssoSession = null;
        return null;
      }

      let expMs = Date.now() + 5 * 60_000;
      const rawExp = data.access_expires_at;
      if (typeof rawExp === 'number' && Number.isFinite(rawExp)) {
        expMs = rawExp > 1e12 ? rawExp : rawExp * 1000;
      }
      ssoSession = {
        token: accessToken,
        expiresAtMs: expMs,
        sid: typeof sess?.sid === 'string' ? sess.sid : '',
        username: typeof user?.username === 'string' ? user.username : '',
      };
      return ssoSession;
    } catch {
      ssoSession = null;
      return null;
    } finally {
      ssoRefreshPromise = null;
    }
  })();

  return ssoRefreshPromise;
}

export async function apiRequest<T = unknown>(
  relPath: string,
  opts: { method?: string; body?: unknown; tokenOverride?: string; _retried?: boolean } = {},
): Promise<T> {
  const base = resolveBasePrefix();
  const url = base + (relPath.startsWith('/') ? relPath : '/' + relPath);

  let bearer = opts.tokenOverride !== undefined ? opts.tokenOverride : getSavedToken();
  if (!bearer) {
    const sso = await refreshNewAPIAdminSession(false);
    if (sso?.token) {
      bearer = sso.token;
    }
  }

  const headers: Record<string, string> = { Accept: 'application/json' };
  if (bearer) {
    headers['Authorization'] = 'Bearer ' + bearer;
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

  if (resp.status === 401 && !opts._retried && !opts.tokenOverride && !getSavedToken()) {
    const refreshed = await refreshNewAPIAdminSession(true);
    if (refreshed?.token) {
      return apiRequest<T>(relPath, { ...opts, _retried: true });
    }
  }

  if (resp.status === 401) {
    throw new UnauthorizedError('尚未检测到有效的 NewAPI 管理员登录态，请先登录管理后台');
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

export async function downloadExport(params: Record<string, string>, filename: string): Promise<void> {
  const url = buildExportURL(params);
  let bearer = getSavedToken();
  if (!bearer) {
    const sso = await refreshNewAPIAdminSession(false);
    if (sso?.token) bearer = sso.token;
  }
  const headers: Record<string, string> = {};
  if (bearer) headers['Authorization'] = 'Bearer ' + bearer;
  const resp = await fetch(url, { method: 'GET', headers, credentials: 'same-origin' });
  if (!resp.ok) {
    throw new Error(`导出失败 (HTTP ${resp.status})`);
  }
  const blob = await resp.blob();
  const objURL = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = objURL;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(objURL);
}
