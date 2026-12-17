export function $(id: string): HTMLElement | null {
  return document.getElementById(id);
}

export function $el(id: string): HTMLElement {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Missing required element #${id}`);
  return node;
}

export function $input(id: string): HTMLInputElement {
  return $el(id) as HTMLInputElement;
}

export function $select(id: string): HTMLSelectElement {
  return $el(id) as HTMLSelectElement;
}

export function $textarea(id: string): HTMLTextAreaElement {
  return $el(id) as HTMLTextAreaElement;
}

export function $button(id: string): HTMLButtonElement {
  return $el(id) as HTMLButtonElement;
}

export function esc(s: unknown): string {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function deepClone<T>(obj: T): T {
  return JSON.parse(JSON.stringify(obj)) as T;
}

export function fmtDateTime(iso?: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('zh-CN', { hour12: false });
}

export function formatCallerDisplay(display?: string, callerId?: string): { primary: string; secondary: string } {
  const disp = (display || '').trim();
  const cid = (callerId || '').trim();
  if (disp && cid && disp !== cid) {
    return { primary: disp, secondary: cid };
  }
  return { primary: disp || cid || '—', secondary: '' };
}

export async function copyToClipboard(text: string): Promise<boolean> {
  if (!text) return false;
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback below
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.left = '-9999px';
    ta.style.top = '0';
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}
