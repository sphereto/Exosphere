// SPDX-License-Identifier: AGPL-3.0-only
// Design system components: the only place a variant's class names are written.
// See docs/DESIGN.md.
'use strict';
const ds = {
    button(label, variant = 'secondary', small = false) {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = ['btn', variant === 'primary' ? 'go' : variant === 'danger' ? 'danger' : '', small ? 'sm' : ''].filter(Boolean).join(' ');
        b.textContent = label;
        return b;
    },
    /** The label must say the state in words; colour only repeats it. */
    pill(label, tone = 'neutral') {
        const s = document.createElement('span');
        s.className = tone === 'neutral' ? 'pill' : 'pill ' + tone;
        s.textContent = label;
        return s;
    },
    field(label, input) {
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
