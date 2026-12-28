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
const gib = (bytes) => (bytes / 2 ** 30).toFixed(1) + ' GiB';
/** A titled card; `body` is stacked under the heading. */
function statCard(title, ...body) {
    const card = el('section', 'card'), pad = el('div', 'pad stack');
    pad.append(el('h2', 'title', title), ...body);
    card.append(pad);
    return card;
}
/** A line over the chosen time. Gaps in the samples are joined. */
function chart(points, from, to, top, label) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg'), line = document.createElementNS(ns, 'polyline');
    svg.setAttribute('class', 'chart');
    svg.setAttribute('viewBox', '0 0 1000 100');
    svg.setAttribute('preserveAspectRatio', 'none');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', label);
    line.setAttribute('points', points.map(([t, v]) => `${1000 * (t - from) / (to - from)},${100 - 98 * Math.min(1, v / top)}`).join(' '));
    svg.append(line);
    return svg;
}
async function metricsPage(s) {
    frame(s, 'metrics', 'activity');
    const wrap = $('.wrap'), bar = el('div', 'acts'), out = el('div', 'stack');
    while (wrap.children.length > 1)
        wrap.lastElementChild.remove();
    let hours = 1;
    const draw = async () => {
        const d = await api(`/api/servers/${s.id}/metrics`);
        if (!out.isConnected)
            return;
        const to = Math.floor(Date.now() / 1000), from = to - hours * 3600;
        const seen = d.samples.filter((p) => p.t >= from);
        const cores = d.limits.cpu_cores || 1, memory = d.limits.memory_mib * 2 ** 20;
        const graph = (title, values, top, show) => {
            if (!values.length)
                return statCard(title, el('p', 'muted', 'Nothing recorded in this time.'));
            const sum = `Now ${d.current ? show(values[values.length - 1]) : 'offline'} · Average ${show(values.reduce((a, b) => a + b, 0) / values.length)} · Peak ${show(Math.max(...values))}`;
            return statCard(title, el('p', 'muted', sum), chart(seen.map((p, i) => [p.t, values[i]]), from, to, top || Math.max(...values, 1), `${title}: ${sum}`));
        };
        out.replaceChildren(graph('CPU', seen.map((p) => p.cpu / cores), 100, v => v.toFixed(0) + '%'), graph('Memory', seen.map((p) => p.memory), memory, gib));
    };
    for (const h of [1, 6, 24, 168]) {
        const b = ds.button(h === 1 ? '1 hour' : h === 168 ? '7 days' : h + ' hours', h === 1 ? 'primary' : 'secondary', true);
        b.setAttribute('aria-pressed', String(h === 1));
        b.onclick = () => {
            hours = h;
            for (const other of bar.querySelectorAll('button')) {
                other.classList.toggle('go', other === b);
                other.setAttribute('aria-pressed', String(other === b));
            }
            draw().catch(fail);
        };
        bar.append(b);
    }
    const csv = el('a', 'btn sm', 'Export CSV');
    csv.href = `/api/servers/${s.id}/metrics/export`;
    csv.download = '';
    bar.append(csv);
    wrap.append(bar, out);
    await draw();
    if (out.isConnected) {
        let ticks = 0; // a week of history changes slowly and is larger to fetch
        timer = setInterval(() => { if (++ticks % (hours > 6 ? 6 : 1) === 0)
            draw().catch(fail); }, 10000);
    }
}
async function hostPage() {
    const d = await api('/api/admin/host');
    show('account');
    globalTabs('Admin');
    account();
    const wrap = $('.wrap');
    while (wrap.children.length > 1)
        wrap.lastElementChild.remove();
    const b = d.budget, a = d.allocated;
    const of = (used, total, unit) => el('p', 'title', total ? `${used} of ${total} ${unit}` : `${used} ${unit}`);
    const table = el('table', 'tbl'), scroll = el('div', 'scroll-x');
    const row = (tag, cells) => {
        const tr = el('tr');
        tr.append(...cells.map(c => el(tag, '', c)));
        table.append(tr);
    };
    row('th', ['Server', 'Status', 'Owner', 'Ports', 'Memory', 'CPU cores', 'Disk limit']);
    for (const s of d.servers)
        row('td', [s.name, s.running ? 'Running' : 'Offline', s.owner || 'None', s.ports.join(', ') || 'None', gib(s.memory_mib * 2 ** 20), String(s.cpu_cores), s.disk_gib + ' GiB']);
    scroll.append(table);
    const back = ds.button('New server', 'secondary', true);
    back.onclick = () => location.hash = '!admin';
    wrap.append(back, statCard('Memory allocated', of(a.memory_mib / 1024, b && (b.memory_mib - b.reserved_memory_mib) / 1024, 'GiB'), el('p', 'muted', b ? `${b.reserved_memory_mib / 1024} GiB is kept for Windows.` : 'No host budget is set.')), statCard('CPU cores allocated', of(a.cpu_cores, b?.cpu_cores, 'cores')), statCard('Disk limits', of(a.disk_gib, b?.disk_gib, 'GiB')), statCard('Servers on this PC', scroll));
}
/** Shown on the console until the Minecraft EULA is accepted. */
async function eulaCard(s) {
    if (s.kind === 'custom')
        return;
    const d = await api(`/api/servers/${s.id}/eula`).catch(() => null);
    const wrap = $('.wrap');
    if (!d?.needed || location.hash !== '#' + s.id)
        return;
    const link = el('a', '', 'Read the Minecraft EULA');
    link.href = d.url;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    const card = statCard('Minecraft EULA', link);
    if (d.can_accept) {
        const accept = ds.button('I accept the EULA', 'primary', true);
        accept.onclick = async () => {
            accept.disabled = true;
            try {
                await api(`/api/servers/${s.id}/eula`, {});
                card.remove();
            }
            catch (e) {
                fail(e);
                accept.disabled = false;
            }
        };
        card.lastElementChild.append(accept);
    }
    else {
        card.lastElementChild.append(el('p', 'muted', 'The server cannot run until its owner accepts it.'));
    }
    wrap.firstElementChild.after(card);
}
/** The administrator's way in from a Java server's console. */
function installLink(s) {
    if (!me.is_admin || s.kind === 'custom' || location.hash !== '#' + s.id)
        return;
    const b = ds.button('Server software', 'secondary', true);
    b.onclick = () => location.hash = s.id + '/install';
    $('.hero .btn').parentElement.append(b);
}
async function installPage(s) {
    frame(s, 'console', 'activity');
    const wrap = $('.wrap');
    while (wrap.children.length > 1)
        wrap.lastElementChild.remove();
    const software = el('select'), version = el('select'), agree = el('input');
    const status = el('p', 'muted'), install = ds.button('Install', 'primary');
    status.setAttribute('role', 'status');
    install.disabled = true;
    const card = statCard('Server software', ds.field('Software', software), ds.field('Version', version));
    wrap.append(card);
    const body = card.firstElementChild;
    const say = (e) => status.textContent = e.message;
    body.append(status);
    let eula;
    try {
        const [list, state] = await Promise.all([api('/api/admin/software'), api(`/api/servers/${s.id}/eula`)]);
        eula = state;
        for (const item of list.software.filter((i) => (i.id === 'bedrock') === (s.kind === 'bedrock'))) {
            const option = new Option(item.available ? item.name : item.name + ' (needs a contact address)', item.id);
            option.disabled = !item.available;
            software.add(option);
        }
    }
    catch (e) {
        say(e);
        // The admin routes exist only on the admin door.
        if (e.message === 'not found')
            status.textContent = 'Software is installed from the admin door: open the panel on its own PC.';
        return;
    }
    const link = el('a', '', 'Read the Minecraft EULA');
    link.href = eula.url;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    body.insertBefore(link, status);
    if (eula.can_accept) {
        agree.type = 'checkbox';
        const label = el('label', 'line');
        label.append(el('span', '', 'I accept the Minecraft EULA'), agree);
        body.insertBefore(label, status);
    }
    else {
        body.insertBefore(el('p', 'muted', 'The server’s owner accepts the EULA on its console page.'), status);
    }
    body.insertBefore(install, status);
    const ready = () => install.disabled = !version.value || (eula.can_accept && !agree.checked);
    agree.onchange = ready;
    let asked = 0; // only the answer for the latest choice is shown
    software.onchange = async () => {
        const mine = ++asked;
        version.replaceChildren();
        ready();
        status.textContent = 'Getting versions…';
        try {
            const d = await api(`/api/admin/software/${software.value}/versions`);
            if (mine !== asked)
                return;
            for (const v of d.versions)
                version.add(new Option(v.id, v.id));
            status.textContent = d.versions.length ? '' : 'No versions are offered.';
        }
        catch (e) {
            if (mine === asked)
                say(e);
        }
        ready();
    };
    install.onclick = async () => {
        if (!await ds.confirm(`Install ${software.value} ${version.value}? It replaces the current server jar.`, 'Install'))
            return;
        install.disabled = software.disabled = version.disabled = true;
        status.textContent = 'Downloading. This can take a few minutes.';
        try {
            await api(`/api/admin/servers/${s.id}/software`, { software: software.value, version: version.value, accept_eula: agree.checked });
            status.textContent = `Installed ${version.value}.`;
        }
        catch (e) {
            say(e);
        }
        software.disabled = version.disabled = false;
        ready();
    };
    await software.onchange(new Event('change'));
}
const isDatabase = (name) => /\.(db|sqlite|sqlite3)$/i.test(name);
/** The SQLite files where plugins keep them. The panel never opens one: a file
 *  a plugin controls is only listed, downloaded or deleted. */
async function databasesPage(s) {
    frame(s, 'databases', 'activity');
    const wrap = $('.wrap');
    while (wrap.children.length > 1)
        wrap.lastElementChild.remove();
    const can = (p) => s.permissions.includes(p);
    const table = el('table', 'tbl'), scroll = el('div', 'scroll-x'), status = el('p', 'muted');
    status.setAttribute('role', 'status');
    status.textContent = 'Looking for database files…';
    scroll.append(table);
    const card = statCard('SQLite databases', el('p', 'muted', 'Stop the server before downloading or deleting one, or recent changes may be missing.'), scroll, status);
    wrap.append(card);
    // The server folder, plugins, config and mods, and one level inside those.
    const found = [], folders = [''], queue = [''];
    let looked = 0;
    while (queue.length && looked < 80) {
        const dir = queue.shift();
        looked++;
        const { entries } = await api(fileApi(s, dir));
        for (const e of entries) {
            const path = dir ? `${dir}/${e.name}` : e.name;
            if (!e.is_dir) {
                if (isDatabase(e.name))
                    found.push({ ...e, path });
                continue;
            }
            const top = path.split('/')[0];
            if (['plugins', 'config', 'mods', 'data'].includes(top) && path.split('/').length <= 2) {
                folders.push(path);
                queue.push(path);
            }
        }
    }
    if (!card.isConnected)
        return;
    const head = el('tr');
    head.append(...['File', 'Size', 'Modified', 'Actions'].map(t => el('th', '', t)));
    table.append(head);
    for (const f of found) {
        const tr = el('tr'), acts = el('div', 'acts'), last = el('td');
        const download = el('a', 'btn sm', 'Download');
        download.href = fileApi(s, f.path, '/download');
        download.setAttribute('aria-label', 'Download ' + f.path);
        acts.append(download);
        if (can('files.delete')) {
            const remove = ds.button('Delete', 'danger', true);
            remove.setAttribute('aria-label', 'Delete ' + f.path);
            remove.onclick = async () => {
                if (!await ds.confirm(`Delete ${f.path}? The data in it is lost unless you have a backup.`, 'Delete'))
                    return;
                try {
                    await api(`/api/servers/${s.id}/files/delete`, { path: f.path });
                    await route();
                }
                catch (e) {
                    fail(e);
                }
            };
            acts.append(remove);
        }
        last.append(acts);
        tr.append(el('td', 'mono', f.path), el('td', '', sizeText(f.size)), el('td', '', f.modified ? new Date(f.modified * 1000).toLocaleString() : '—'), last);
        table.append(tr);
    }
    status.textContent = found.length ? '' : 'No database files yet. Plugins that use SQLite make their own when they first run.';
    if (queue.length)
        status.textContent += ' There are too many folders to look through all of them; use Files for the rest.';
    if (!can('files.write'))
        return;
    const where = el('select'), name = el('input'), create = ds.button('Create database', 'primary');
    for (const dir of folders)
        where.add(new Option(dir || 'Server folder', dir));
    name.maxLength = 40;
    create.onclick = async () => {
        if (!/^[A-Za-z0-9_-]+$/.test(name.value)) {
            status.textContent = 'Use letters, numbers, - and _ for the name.';
            return;
        }
        const path = (where.value ? where.value + '/' : '') + name.value + '.db';
        create.disabled = true;
        try {
            const { entries } = await api(fileApi(s, where.value));
            if (entries.some((e) => e.name.toLowerCase() === (name.value + '.db').toLowerCase()))
                throw new Error('That file already exists.');
            // An empty file is a valid, empty SQLite database.
            await api(fileApi(s, path, '/content'), new Blob([]));
            await route();
        }
        catch (e) {
            status.textContent = e.message;
            create.disabled = false;
        }
    };
    wrap.append(statCard('New database', ds.field('Name', name), ds.field('Folder', where), create));
}
function limitsLink(s) {
    if (!me.is_admin || location.hash !== '#' + s.id)
        return;
    const b = ds.button('Limits and owner', 'secondary', true);
    b.onclick = () => location.hash = s.id + '/limits';
    $('.hero .btn').parentElement.append(b);
}
/** What the server may use, and whose it is. Administrator only. */
async function limitsPage(s) {
    frame(s, 'console', 'activity');
    const wrap = $('.wrap');
    while (wrap.children.length > 1)
        wrap.lastElementChild.remove();
    const number = (value) => {
        const i = el('input');
        i.type = 'number';
        i.min = '1';
        i.step = '1';
        i.value = String(value);
        return i;
    };
    const memory = number(s.memory_mib), cores = number(s.cpu_cores), disk = number(s.disk_gib), owner = el('select');
    const status = el('p', 'muted'), save = ds.button('Save limits', 'primary'), give = ds.button('Change owner');
    status.setAttribute('role', 'status');
    give.disabled = true;
    wrap.append(statCard('Limits', ds.field('Memory (MiB)', memory), ds.field('CPU cores', cores), ds.field('Disk (GiB)', disk), el('p', 'muted', 'New limits apply the next time the server starts.'), save), statCard('Owner', ds.field('Owner', owner), give), status);
    const say = (e) => status.textContent = e.message;
    const run = async (button, path, body, done) => {
        button.disabled = true;
        try {
            await api(`/api/admin/servers/${s.id}/${path}`, body);
            status.textContent = done;
        }
        catch (e) {
            say(e);
        }
        button.disabled = false;
    };
    save.onclick = () => run(save, 'limits', { memory_mib: Number(memory.value), cpu_cores: Number(cores.value), disk_gib: Number(disk.value) }, 'Limits saved.');
    try {
        const { users } = await api('/api/admin/users');
        const current = users.find((u) => u.id === s.owner_id);
        if (!current)
            owner.add(new Option('No owner', ''));
        for (const u of users)
            if (!u.disabled)
                owner.add(new Option(u.username, u.username));
        if (current)
            owner.value = current.username;
        owner.onchange = () => give.disabled = !owner.value || owner.value === current?.username;
    }
    catch (e) {
        // The admin routes exist only on the admin door.
        say(e);
        if (e.message === 'not found')
            status.textContent = 'Open the panel on its own PC to change limits and owners.';
        return;
    }
    give.onclick = async () => {
        if (!await ds.confirm(`Make ${owner.value} the owner of ${s.name}? The owner has full control of it.`, 'Change owner'))
            return;
        await run(give, 'owner', { username: owner.value }, `${owner.value} now owns this server.`);
        give.disabled = true;
    };
}
/** Uptime, resources and address beside the console. Returns its refresh. */
function serverInfo(s, console) {
    const can = (p) => s.permissions.includes(p);
    const grid = el('div', 'grid console-row'), side = el('div', 'stack');
    console.replaceWith(grid);
    grid.append(console, side);
    const value = (card, label) => {
        const row = el('div', 'line'), v = el('span', 'mono', '—');
        row.append(el('span', 'muted', label), v);
        card.firstElementChild.append(row);
        return v;
    };
    const up = statCard('Uptime'), use = statCard('Resources'), net = statCard('Network');
    const uptime = value(up, 'Running for');
    const cpu = can('metrics.read') ? value(use, 'CPU') : null;
    const memory = can('metrics.read') ? value(use, 'Memory') : null;
    const storage = value(use, 'Storage');
    const address = value(net, 'Port');
    side.append(up, use, net);
    const duration = (t) => {
        const d = Math.floor(t / 86400), h = Math.floor(t / 3600) % 24, m = Math.floor(t / 60) % 60;
        return d ? `${d}d ${h}h ${m}m` : h ? `${h}h ${m}m` : `${m}m ${t % 60}s`;
    };
    const whole = (mib) => (mib / 1024).toFixed(1) + ' GiB';
    const limits = s;
    api(`/api/servers/${s.id}/allocations`).then(d => {
        const main = d.allocations.find((a) => a.primary) || d.allocations[0];
        address.textContent = main ? `${main.alias || main.port} (${main.proto})` : 'None';
    }).catch(() => { });
    const refresh = async () => {
        // A missing figure stays a dash; the console must not fail over it.
        const u = await api(`/api/servers/${s.id}/usage`).catch(() => null);
        if (u) {
            uptime.textContent = u.uptime_seconds == null ? '—' : duration(u.uptime_seconds);
            storage.textContent = u.disk_bytes == null ? '—' : `${sizeText(u.disk_bytes)} / ${limits.disk_gib} GiB`;
        }
        if (!cpu)
            return;
        const m = await api(`/api/servers/${s.id}/metrics`).catch(() => null);
        const now = m?.current ? m.samples[m.samples.length - 1] : null;
        cpu.textContent = now ? (now.cpu / (m.limits.cpu_cores || 1)).toFixed(0) + '%' : '—';
        memory.textContent = `${now ? gib(now.memory) : '—'} / ${whole(limits.memory_mib)}`;
    };
    refresh();
    return refresh;
}
