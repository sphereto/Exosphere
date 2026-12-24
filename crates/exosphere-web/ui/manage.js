// SPDX-License-Identifier: AGPL-3.0-only
// Startup, backups and network pages.
'use strict';
async function startupPage(s) {
    const url = `/api/servers/${s.id}/startup`, d = await api(url);
    frame(s, 'startup', s.kind === 'custom' ? 'botstartup' : 'startup');
    const cmd = $('#sc'), rt = $('select'), save = $('.btn.go');
    cmd.value = d.command || '';
    cmd.placeholder = d.default_command || '';
    rt.replaceChildren(new Option('None', ''), ...d.runtimes.map((r) => new Option(r.name, r.name)));
    rt.value = d.runtime || '';
    $('.pad .row')?.remove(); // runtime paths are for administrators
    const may = d.editable && s.permissions.includes('startup.write');
    cmd.readOnly = !may;
    rt.disabled = !may;
    save.hidden = !may;
    cmd.oninput = rt.onchange = () => save.textContent = 'Save changes';
    submit(save, async () => { $('#err')?.remove(); await api(url, { runtime: rt.value || null, command: cmd.value }); save.textContent = 'Saved'; });
}
const button = (text, fn) => { const b = el('button', 'btn sm', text); b.type = 'button'; b.onclick = fn; return b; };
const cells = (...list) => { const tr = el('tr'); tr.append(...list.map((c) => { const td = el('td', 'm'); td.append(...[].concat(c)); return td; })); $('tbody').append(tr); };
async function backupsPage(s) {
    const base = `/api/servers/${s.id}/backups`, d = await api(base);
    frame(s, 'backups');
    const can = (p) => s.permissions.includes('backups.' + p);
    const act = (path, body = {}) => api(base + path, body).then(() => route()).catch(fail);
    const create = $('.ch .btn.go');
    create.hidden = !can('create');
    create.onclick = async () => {
        const name = await ds.ask('Backup name (optional)');
        if (name === null)
            return;
        create.disabled = true;
        create.textContent = 'Working…';
        act('', name ? { name } : {}).then(() => { create.disabled = false; create.textContent = 'Create backup'; });
    };
    const used = [[d.backups.length, d.limit.count, String], [d.used_bytes, d.limit.bytes, sizeText]];
    used.forEach(([n, max, text], i) => {
        $$('.pad .mono')[i].textContent = `${text(n)} / ${text(max)}`;
        $$('.bar i')[i].style.width = Math.min(100, max ? 100 * n / max : 0) + '%';
    });
    for (const b of d.backups) {
        const acts = [], path = `/${b.id}`;
        if (can('read')) {
            const a = el('a', 'btn sm', 'Download');
            a.href = `${base}${path}/download`;
            acts.push(a);
        }
        if (can('restore'))
            acts.push(button('Restore', async () => await ds.confirm(`Restore ${b.name}? Current files are replaced.`) && act(path + '/restore')));
        if (can('delete')) {
            acts.push(button(b.locked ? 'Unlock' : 'Lock', () => act(path + '/lock', { locked: !b.locked })));
            if (!b.locked)
                acts.push(button('Delete', async () => await ds.confirm(`Delete ${b.name}?`) && act(path + '/delete')));
        }
        const sum = el('span', 'mono', b.sha256.slice(0, 4) + '…' + b.sha256.slice(-4));
        sum.title = b.sha256;
        cells(b.name, sizeText(b.size), new Date(b.created * 1000).toLocaleString(), sum, acts);
    }
}
async function networkPage(s) {
    const d = await api(`/api/servers/${s.id}/allocations`), admin = `/api/admin/servers/${s.id}/allocations`;
    frame(s, 'network');
    const act = (path, body) => api(admin + path, body).then(() => route()).catch(fail);
    const [address, port, count] = $$('.wrap > section .mono');
    address.parentElement.hidden = true; // the panel does not know the public address yet
    port.textContent = d.allocations.find((a) => a.primary)?.port ?? '—';
    count.textContent = `${d.allocations.length} of ${d.limit}`;
    const add = $('.ch .btn.go');
    add.hidden = !me.is_admin;
    add.onclick = async () => {
        const n = await ds.ask('Port number');
        if (!n)
            return;
        const notes = await ds.ask('Notes (optional)');
        if (notes !== null)
            act('', { port: Number(n), notes: notes || null });
    };
    for (const a of d.allocations) {
        const key = { port: a.port, proto: a.proto }, pill = a.primary && el('span', 'pill ok', 'Primary');
        const acts = !me.is_admin ? [] : [...(a.primary ? [] : [button('Make primary', () => act('/primary', key))]),
            button('Remove', async () => await ds.confirm(`Remove port ${a.port}?`) && act('/remove', key))];
        cells('—', `${a.port} ${a.proto}`, a.alias || '—', [pill || '', a.notes ? ' ' + a.notes : ''], acts);
    }
}
