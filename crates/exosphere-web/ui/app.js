// SPDX-License-Identifier: AGPL-3.0-only
// Drives the designed pages. Server text only ever goes in through textContent.
'use strict';
let csrf = '', me, socket, timer, active = Date.now();
// Polling counts as use to the server, so it stops when nobody is there and the idle timeout can act.
['pointerdown', 'pointermove', 'keydown'].forEach(n => addEventListener(n, () => active = Date.now()));
const away = () => document.hidden || Date.now() - active > 5 * 60000;
const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
const el = (tag, cls, text) => Object.assign(document.createElement(tag), { className: cls || '', textContent: text || '' });
async function api(path, body) {
    const raw = body instanceof Blob; // file contents go up as bytes
    const r = await fetch(path, body && { method: raw ? 'PUT' : 'POST', body: raw ? body : JSON.stringify(body),
        headers: { 'content-type': raw ? 'application/octet-stream' : 'application/json', 'x-csrf-token': csrf } });
    const d = await r.json().catch(() => ({}));
    if (!r.ok)
        throw Object.assign(new Error(d.error || 'Request failed'), { status: r.status });
    if (d.csrf)
        csrf = d.csrf;
    return d;
}
function show(id) {
    clearInterval(timer);
    socket?.close();
    $('#root').replaceChildren($('#' + id).content.cloneNode(true));
}
function fail(e) {
    if (e.status === 401 && $('.app'))
        return login();
    let p = $('#err');
    if (!p) {
        p = el('p');
        p.id = 'err';
        p.setAttribute('role', 'alert');
        p.style.cssText = 'margin:0;color:#f85149';
        ($('.auth .card') || $('.ch') || $('.hero') || $('.wrap')).append(p);
    }
    p.textContent = e.message;
}
function submit(button, fn) {
    const run = async () => { if (button.disabled)
        return; button.disabled = true; try {
        await fn();
    }
    catch (e) {
        fail(e);
    } button.disabled = false; };
    button.onclick = run;
    $$('input').forEach(i => i.addEventListener('keydown', e => e.key === 'Enter' && run()));
}
function login() {
    show('login');
    $('.auth a').href = '/reset';
    submit($('.btn.go'), async () => {
        const d = await api('/api/login', { username: $('#u').value, password: $('#p').value });
        if (d.status === 'needs_code')
            code();
        else if (d.status === 'must_enroll')
            await enroll();
        else
            await route();
    });
}
function boxes() {
    const all = $$('.code');
    all.forEach((b, i) => {
        b.oninput = () => { if (b.value && all[i + 1])
            all[i + 1].focus(); };
        b.onkeydown = e => { if (e.key === 'Backspace' && !b.value && all[i - 1])
            all[i - 1].focus(); };
        b.onpaste = e => { e.preventDefault(); [...e.clipboardData.getData('text').replace(/\D/g, '')].slice(0, 6 - i).forEach((c, j) => all[i + j].value = c); };
    });
    all[0].focus();
    return () => all.map(b => b.value).join('');
}
function code() {
    show('code');
    let read = boxes();
    const [recovery, back] = $$('.auth a');
    back.onclick = e => { e.preventDefault(); login(); };
    recovery.onclick = e => {
        e.preventDefault();
        const i = el('input', 'inp mono');
        i.setAttribute('aria-label', 'Recovery code');
        $('.code').parentElement.replaceWith(i);
        recovery.hidden = true;
        i.focus();
        read = () => i.value.trim();
        i.onkeydown = k => k.key === 'Enter' && $('.btn.go').click();
    };
    submit($('.btn.go'), async () => { await api('/api/login/code', { code: read() }); await route(); });
}
async function enroll() {
    const d = await api('/api/2fa/start', {});
    show('code');
    $('h1').textContent = 'Set up two-factor authentication';
    $('h1 + p').textContent = 'Add this key to your authenticator app, then enter the 6-digit code.';
    const key = el('div', 'step mono', d.secret);
    key.style.wordBreak = 'break-all';
    $('.code').parentElement.before(key);
    $$('.auth a')[0].hidden = true;
    $$('.auth a')[1].onclick = e => { e.preventDefault(); login(); };
    const read = boxes();
    submit($('.btn.go'), async () => {
        const r = await api('/api/2fa/confirm', { code: read() });
        $('h1').textContent = 'Save your recovery codes';
        $('h1 + p').textContent = 'Each works once. They are not shown again.';
        key.style.whiteSpace = 'pre';
        key.textContent = r.recovery_codes.join('\n');
        $('.code').parentElement.remove();
        $$('.auth a').forEach(a => a.hidden = true);
        const next = el('button', 'btn go', 'I saved them');
        $('.btn.go').replaceWith(next);
        next.onclick = () => r.signed_in ? route().catch(fail) : login();
    });
}
const kinds = { java: 'Minecraft Java', bedrock: 'Minecraft Bedrock', custom: 'Discord bot' };
function account() {
    const avatar = $('[aria-label=Account]');
    avatar.textContent = me.username[0].toUpperCase();
    avatar.title = 'Sign out';
    avatar.style.cursor = 'pointer';
    avatar.onclick = () => api('/api/logout', {}).then(login, fail);
}
async function servers() {
    const list = (await api('/api/servers')).servers;
    show('servers');
    globalTabs('Servers');
    const create = $('.ch .btn');
    create.hidden = !me.is_admin;
    create.onclick = () => location.hash = '!admin/new';
    const cards = list.map(s => {
        const card = el('article', 'sub'), head = el('div', 'row'), pill = el('span', 'pill', '…'), acts = el('div');
        const link = el('a', '', s.name);
        link.href = '#' + s.id;
        link.style.color = 'inherit';
        head.append(link, pill);
        acts.style.cssText = 'display:flex;gap:8px';
        card.append(head, el('span', '', kinds[s.kind] || s.kind), acts);
        const button = (label, action, cls) => {
            const b = el('button', cls, label);
            b.type = 'button';
            b.onclick = () => api(`/api/servers/${s.id}/power`, { action }).then(refresh, fail);
            if (s.permissions.includes('power.' + action))
                acts.append(b);
            return b;
        };
        const start = button('Start', 'start', 'btn sm go'), stop = button('Stop', 'stop', 'btn sm');
        async function refresh() {
            const on = (await api(`/api/servers/${s.id}/status`)).state === 'running';
            card.dataset.on = on;
            pill.textContent = on ? 'Running' : 'Offline';
            pill.classList.toggle('ok', on);
            start.hidden = on;
            stop.hidden = !on;
            filter();
        }
        return { card, refresh, name: s.name.toLowerCase() };
    });
    const chips = $$('.chip');
    function filter() {
        const want = chips.findIndex(c => c.getAttribute('aria-pressed') === 'true'), q = $('#sf').value.toLowerCase();
        cards.forEach(c => c.card.hidden = !c.name.includes(q) || (want === 1 && c.card.dataset.on !== 'true') || (want === 2 && c.card.dataset.on === 'true'));
    }
    chips.forEach(c => c.onclick = () => { chips.forEach(o => o.setAttribute('aria-pressed', o === c)); filter(); });
    $('#sf').oninput = filter;
    $('.sg').replaceChildren(...cards.map(c => c.card));
    const poll = () => cards.forEach(c => c.refresh().catch(fail));
    poll();
    timer = setInterval(() => away() || poll(), 3000);
}
