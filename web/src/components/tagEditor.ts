import { esc } from '../utils/dom';

export function mountTagEditor(
  container: HTMLElement,
  list: string[] | undefined,
  placeholder: string,
  onChange: (next: string[]) => void,
): void {
  const items = (list || []).slice();

  function draw(): void {
    container.innerHTML =
      items
        .map(
          (v, i) =>
            '<span class="tag-pill">' +
            esc(v) +
            '<button type="button" data-rm="' +
            i +
            '">&times;</button></span>',
        )
        .join('') +
      '<input type="text" placeholder="' +
      esc(placeholder) +
      '" />';

    container.querySelectorAll<HTMLButtonElement>('button[data-rm]').forEach((b) => {
      b.onclick = () => {
        const idx = parseInt(b.dataset.rm || '-1', 10);
        if (idx >= 0) {
          items.splice(idx, 1);
          onChange(items.slice());
          draw();
        }
      };
    });

    const inp = container.querySelector<HTMLInputElement>('input');
    if (!inp) return;

    const commit = (): void => {
      const val = inp.value.trim();
      if (val && !items.includes(val)) {
        items.push(val);
        onChange(items.slice());
      }
      draw();
    };

    inp.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ',') {
        e.preventDefault();
        commit();
      } else if (e.key === 'Backspace' && !inp.value && items.length) {
        items.pop();
        onChange(items.slice());
        draw();
      }
    });
    inp.addEventListener('blur', () => {
      if (inp.value.trim()) commit();
    });
  }

  draw();
}
