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
