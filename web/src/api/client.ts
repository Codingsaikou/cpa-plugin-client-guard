export const STORAGE_KEY = 'cg_mgmt_key';

const pathMatch = window.location.pathname.match(/\/v0\/resource\/plugins\/([^/]+)\//);
export const pluginID = pathMatch ? decodeURIComponent(pathMatch[1]) : 'client-guard';
export const mgmtBase = '/v0/management/plugins/' + encodeURIComponent(pluginID);
export const v8PluginConfigURL = '/v8/management/config/plugins/configs/' + encodeURIComponent(pluginID);
export const v8AccessKeysURL = '/v8/management/config/access/api-keys';
export const v8ProviderAPIKeysURL = '/v8/management/config/api-keys';

let mgmtKey = sessionStorage.getItem(STORAGE_KEY) || '';

export function getMgmtKey(): string {
  return mgmtKey;
}

export function setMgmtKey(key: string, persist = false): void {
  mgmtKey = key;
  if (persist) {
    if (key) sessionStorage.setItem(STORAGE_KEY, key);
    else sessionStorage.removeItem(STORAGE_KEY);
  }
}

export function clearMgmtKey(): void {
  mgmtKey = '';
  sessionStorage.removeItem(STORAGE_KEY);
}

export interface APIError extends Error {
  status?: number;
}

export function authHeaders(extra?: Record<string, string>): Record<string, string> {
  return Object.assign(
    {
      Authorization: 'Bearer ' + mgmtKey,
      'X-Management-Key': mgmtKey,
    },
    extra || {},
  );
}

export async function apiFetch<T = unknown>(url: string, options?: RequestInit): Promise<T> {
  const opts: RequestInit = Object.assign({ method: 'GET' }, options || {});
  const extraHeaders = (opts.headers as Record<string, string> | undefined) || {};
  opts.headers = authHeaders(extraHeaders);

  const res = await fetch(url, opts);
  const text = await res.text();
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  if (!res.ok) {
    const errObj = data && typeof data === 'object' ? (data as { error?: unknown }) : null;
    const msg = errObj && errObj.error
      ? typeof errObj.error === 'string'
        ? errObj.error
        : JSON.stringify(errObj.error)
      : 'HTTP ' + res.status;
    const err: APIError = new Error(msg);
    err.status = res.status;
    throw err;
  }
  return data as T;
}

export async function apiFetchText(url: string): Promise<string> {
  const res = await fetch(url, { headers: authHeaders() });
  const text = await res.text();
  if (!res.ok) throw new Error('HTTP ' + res.status);
  return text;
}

export async function apiFetchBlob(url: string): Promise<Blob> {
  const res = await fetch(url, { headers: authHeaders() });
  if (!res.ok) throw new Error('HTTP ' + res.status);
  return res.blob();
}
