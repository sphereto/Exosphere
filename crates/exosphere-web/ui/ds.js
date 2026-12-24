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
    /** A modal question. Resolves null when cancelled, closed or left. */
    dialog(title, ok, danger, input) {
        const box = document.createElement('dialog'), head = document.createElement('h2'), row = document.createElement('div');
        const yes = ds.button(ok, danger ? 'danger' : 'primary'), no = ds.button('Cancel');
        box.className = 'card dialog';
        head.textContent = title;
        head.id = 'd' + crypto.randomUUID();
        box.setAttribute('aria-labelledby', head.id);
        row.className = 'row';
        row.append(no, yes);
        box.append(head);
        if (input) {
            input.className = 'inp';
            input.setAttribute('aria-labelledby', head.id);
            input.onkeydown = (e) => { if (e.key === 'Enter' && !e.isComposing) {
                e.preventDefault();
                yes.click();
            } };
            box.append(input);
        }
        box.append(row);
        document.body.append(box);
        return new Promise((done) => {
            const leave = () => box.close();
            yes.onclick = () => box.close('ok');
            no.onclick = leave;
            addEventListener('hashchange', leave);
            box.onclose = () => {
                removeEventListener('hashchange', leave);
                box.remove();
                done(box.returnValue === 'ok' ? input?.value ?? '' : null);
            };
            box.showModal();
            (input ?? no).focus(); // the safe choice has focus
        });
    },
    async confirm(title, ok = 'Confirm') {
        return (await ds.dialog(title, ok, true)) !== null;
    },
    ask(title, value = '') {
        const input = document.createElement('input');
        input.value = value;
        return ds.dialog(title, 'OK', false, input);
    },
};
