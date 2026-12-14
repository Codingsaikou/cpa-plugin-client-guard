import { esc } from '../utils/dom';
import { fmtClient } from '../utils/format';

export function renderClientChipsHTML(
  allClientTypes: string[],
  selected: string[] | undefined,
  attrName: string,
): string {
  const set = new Set(selected || []);
  const isAll = set.has('*') || set.size === 0;
  const allChip =
    '<label class="chip-opt ' +
    (isAll ? 'on' : '') +
    '"><input type="checkbox" ' +
    (isAll ? 'checked' : '') +
    ' ' +
    attrName +
    '="*" />不限客户端</label>';

  return (
    allChip +
    allClientTypes
      .map((ct) => {
        const on = !isAll && set.has(ct);
        return (
          '<label class="chip-opt ' +
          (on ? 'on' : '') +
          '"><input type="checkbox" ' +
          (on ? 'checked' : '') +
          ' ' +
          attrName +
          '="' +
          esc(ct) +
          '" />' +
          esc(fmtClient(ct)) +
          '</label>'
        );
      })
      .join('')
  );
}

export function syncChipGroupVisual(target: HTMLInputElement): void {
  const chipGrp = target.closest('.chip-group');
  if (!chipGrp || target.type !== 'checkbox') return;

  const readVal = (cb: HTMLInputElement): string | undefined =>
    cb.dataset.gDkClient || cb.dataset.gUpClient || cb.dataset.dkCl || cb.dataset.dgCl || cb.dataset.duCl;

  const val = readVal(target);
  if (val === '*' && target.checked) {
    chipGrp.querySelectorAll<HTMLInputElement>('input[type="checkbox"]').forEach((cb) => {
      if (cb !== target) {
        cb.checked = false;
        cb.closest('.chip-opt')?.classList.remove('on');
      }
    });
  } else if (val !== '*' && target.checked) {
    chipGrp.querySelectorAll<HTMLInputElement>('input[type="checkbox"]').forEach((cb) => {
      if (readVal(cb) === '*') {
        cb.checked = false;
        cb.closest('.chip-opt')?.classList.remove('on');
      }
    });
  }
  target.closest('.chip-opt')?.classList.toggle('on', target.checked);
}
