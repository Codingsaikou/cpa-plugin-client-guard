import { $button, $el, esc } from '../utils/dom';
import { toast } from './toast';

export interface ConfirmOptions {
  title: string;
  message?: string;
  html?: string;
  okText?: string;
  cancelText?: string;
  danger?: boolean;
  onConfirm?: () => void | Promise<void>;
}

export function openConfirm(opts: ConfirmOptions): void {
  $el('modalTitle').innerHTML =
    (opts.danger
      ? '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#dc2626" stroke-width="2.2"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>'
      : '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#2563eb" stroke-width="2.2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>') +
    '<span>' +
    esc(opts.title) +
    '</span>';
  $el('modalContent').innerHTML = opts.html || esc(opts.message || '');
  const okCls = opts.danger ? 'btn btn-danger' : 'btn btn-primary';
  $el('modalFoot').innerHTML =
    '<button type="button" class="btn" id="modalCancelBtn">' +
    esc(opts.cancelText || '取消') +
    '</button>' +
    '<button type="button" class="' +
    okCls +
    '" id="modalOkBtn">' +
    esc(opts.okText || '确认') +
    '</button>';
  $el('modalWrap').classList.remove('hidden');
  $button('modalCancelBtn').onclick = closeModal;
  $button('modalOkBtn').onclick = async () => {
    const btn = $button('modalOkBtn');
    btn.disabled = true;
    try {
      if (opts.onConfirm) await opts.onConfirm();
      closeModal();
    } catch (err) {
      toast(err instanceof Error ? err.message : '操作失败', 'err');
      btn.disabled = false;
    }
  };
}

export function closeModal(): void {
  $el('modalWrap').classList.add('hidden');
}

export function isModalOpen(): boolean {
  return !$el('modalWrap').classList.contains('hidden');
}

export function initModalBindings(): void {
  const wrap = $el('modalWrap');
  wrap.addEventListener('click', (e) => {
    if (e.target === wrap) closeModal();
  });
}
