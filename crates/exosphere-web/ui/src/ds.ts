// SPDX-License-Identifier: AGPL-3.0-only
// Design system components: the only place a variant's class names are written.
// See docs/DESIGN.md.
'use strict';
type ButtonVariant = 'secondary' | 'primary' | 'danger';
type Tone = 'neutral' | 'ok' | 'warn' | 'bad';
const ds = {
  button(label: string, variant: ButtonVariant = 'secondary', small = false): HTMLButtonElement {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = ['btn', variant === 'primary' ? 'go' : variant === 'danger' ? 'danger' : '', small ? 'sm' : ''].filter(Boolean).join(' ');
    b.textContent = label;
    return b;
  },
  /** The label must say the state in words; colour only repeats it. */
  pill(label: string, tone: Tone = 'neutral'): HTMLSpanElement {
    const s = document.createElement('span');
    s.className = tone === 'neutral' ? 'pill' : 'pill ' + tone;
    s.textContent = label;
    return s;
  },
  field(label: string, input: HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement): HTMLDivElement {
    const wrap = document.createElement('div'), name = document.createElement('label');
    wrap.className = 'fld';
    input.id ||= 'f' + crypto.randomUUID();
    input.classList.add('inp');
    name.htmlFor = input.id;
    name.textContent = label;
    wrap.append(name, input);
    return wrap;
  },
};
