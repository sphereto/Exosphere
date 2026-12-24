// SPDX-License-Identifier: AGPL-3.0-only
// Settings, activity and players pages.
'use strict';
async function settingsPage(s) {
    frame(s, 'settings');
    const can = (p) => s.permissions.includes('settings.' + p), name = $('#sn'), about = $('#sd'), [save, reinstall] = [$('.btn.go'), $('.col .btn')];
    name.value = s.name;
    about.value = s.description || '';
    name.readOnly = about.readOnly = !can('rename');
    save.hidden = !can('rename');
    submit(save, async () => { $('#err')?.remove(); await api(`/api/servers/${s.id}/rename`, { name: name.value, description: about.value }); await route(); });
    $$('.col .row').forEach((row) => { if ($('span', row).textContent === 'Server ID')
        $('.mono', row).textContent = s.id;
    else
        row.hidden = true; });
    reinstall.previousElementSibling.textContent = 'Reinstalling stops the server and repairs its folder. Your files are not changed.';
    reinstall.closest('.card').hidden = !can('reinstall');
    reinstall.onclick = async () => await ds.confirm(`Reinstall ${s.name}? The server is stopped first.`)
        && api(`/api/servers/${s.id}/reinstall`, {}).then(() => reinstall.textContent = 'Reinstall started', fail);
}
async function activityPage(s) {
    const base = `/api/servers/${s.id}/activity`, first = await api(base);
    frame(s, 'activity');
    const list = $('.scroll'), chips = $$('.chip'), [who, range] = $$('select');
    who.replaceChildren(new Option('All users', ''), ...[...new Set(first.entries.map((e) => e.user).filter(Boolean))].map((u) => new Option(u, u)));
    range.replaceChildren(new Option('Last 7 days', '7'), new Option('Last 24 hours', '1'), new Option('Last 30 days', '30'));
    const more = el('button', 'btn sm', 'Load more');
    let day = '', latest = 0;
    async function load(before) {
        const ticket = ++latest, kind = chips.find((c) => c.getAttribute('aria-pressed') === 'true').textContent.trim().toLowerCase();
        const q = new URLSearchParams({ since: String(Math.floor(Date.now() / 1000) - Number(range.value) * 86400) });
        if (kind !== 'all')
            q.set('type', kind);
        if (who.value)
            q.set('user', who.value);
        if (before)
            q.set('before', before);
        const d = await api(`${base}?${q}`);
        if (ticket !== latest)
            return; // a newer filter was chosen meanwhile
        if (!before) {
            list.replaceChildren();
            day = '';
        }
        for (const e of d.entries) {
            const at = new Date(e.at * 1000), date = at.toDateString();
            if (date !== day) {
                const head = el('div', 'gh');
                head.append(el('span', 'lbl', day = date));
                list.append(head);
            }
            const row = el('div', 'ev'), text = el('div');
            text.append(el('strong', '', e.user || 'System'), ' ' + e.action.replaceAll('_', ' ').replaceAll('.', ' ') + ' ', el('span', 'mono', e.detail || ''));
            row.append(el('div', 'av', (e.user || 'S')[0].toUpperCase()), text, el('span', 'pill', e.type), el('span', 'mono', at.toLocaleTimeString()), el('span', 'mono', e.ip || ''));
            list.append(row);
        }
        if (!list.childElementCount)
            list.append(el('div', 'ev', 'Nothing in this range.'));
        more.remove();
        if (d.next_before) {
            more.onclick = () => load(d.next_before).catch(fail);
            list.append(more);
        }
    }
    chips.forEach((c) => c.onclick = () => { chips.forEach((o) => o.setAttribute('aria-pressed', o === c)); load().catch(fail); });
    who.onchange = range.onchange = () => load().catch(fail);
    await load();
}
const listNames = { whitelist: 'Whitelist', ops: 'Operators', allowlist: 'Allowlist', permissions: 'Permissions' };
async function playersPage(s, chosen) {
    const base = `/api/servers/${s.id}/players`, d = await api(base);
    frame(s, 'players');
    // The server sends the lists alphabetically; show them in the design's order.
    const rank = (k) => { const i = ['whitelist', 'allowlist', 'ops', 'permissions'].indexOf(k); return i >= 0 ? i : k.includes('ip') ? 9 : 5; };
    const keys = Object.keys(d.lists).sort((a, b) => rank(a) - rank(b)), list = keys.includes(chosen) ? chosen : keys[0], may = s.permissions.includes('players.manage');
    const bar = $('.chip').parentElement, name = $('#pn'), add = $('.ch .btn.go');
    bar.replaceChildren(...keys.map((k) => {
        const chip = el('button', 'chip', listNames[k] || (k.includes('ip') ? 'Banned IPs' : 'Banned'));
        chip.type = 'button';
        chip.setAttribute('aria-pressed', k === list);
        chip.onclick = () => playersPage(s, k).catch(fail);
        return chip;
    }));
    name.hidden = add.hidden = !may;
    if (list === 'permissions')
        name.placeholder = 'Xbox user ID (XUID)';
    submit(add, async () => {
        $('#err')?.remove();
        const body = { list, name: name.value.trim() };
        if (list === 'permissions') {
            body.id = body.name;
            body.permission = await ds.ask('visitor, member or operator', 'member');
            if (!body.permission)
                return;
        }
        try {
            await api(base + '/add', body);
        }
        catch (e) {
            if (!e.message.includes('UUID'))
                throw e; // the panel cannot look names up yet
            body.id = await ds.ask(`This server checks accounts online. Paste the UUID for ${body.name}`);
            if (!body.id)
                return;
            await api(base + '/add', body);
        }
        await playersPage(s, list);
    });
    for (const p of d.lists[list]) {
        const x = p.detail, who = p.name || p.id;
        cells(who, x.created || '—', x.source || x.permission || (x.level ? 'level ' + x.level : '—'), may ? button('Remove', async () => await ds.confirm(`Remove ${who}?`) && api(base + '/remove', { list, name: who }).then(() => playersPage(s, list)).catch(fail)) : '');
    }
}
