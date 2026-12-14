import { $, $el } from '../utils/dom';

export function openDrawer(title: string, bodyHTML: string, footerHTML?: string): void {
  $el('drawerTitle').textContent = title;
  $el('drawerBody').innerHTML = bodyHTML;
  const foot = $el('drawerFoot');
  foot.innerHTML = footerHTML !== undefined ? footerHTML : '<button type="button" class="btn" id="drawerCancelDefault">关闭</button>';
  foot.classList.toggle('hidden', footerHTML === '');
  const defCancel = $('drawerCancelDefault');
  if (defCancel) defCancel.onclick = closeDrawer;
  $el('drawerBackdrop').classList.add('open');
  $el('drawer').classList.add('open');
  $el('drawer').setAttribute('aria-hidden', 'false');
}

export function closeDrawer(): void {
  $el('drawerBackdrop').classList.remove('open');
  $el('drawer').classList.remove('open');
  $el('drawer').setAttribute('aria-hidden', 'true');
}

export function isDrawerOpen(): boolean {
  return $el('drawer').classList.contains('open');
}

export function initDrawerBindings(): void {
  $el('drawerBackdrop').onclick = closeDrawer;
  $el('drawerCloseBtn').onclick = closeDrawer;
}
