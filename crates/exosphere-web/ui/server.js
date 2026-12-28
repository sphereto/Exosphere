// SPDX-License-Identifier: AGPL-3.0-only
// The pages for one server: console, files, editor.
'use strict';
function frame(s, page, template = page) {
    show(template);
    $$('.search, [aria-label=Notifications]').forEach((e) => e.hidden = true);
    $$('.tabs a').forEach((a) => {
        const t = a.textContent.trim().toLowerCase();
        if (t === 'console')
            a.href = '#' + s.id;
        else if (['files', 'startup', 'backups', 'network', 'schedules', 'users', 'players', 'activity', 'settings', 'metrics', 'databases'].includes(t))
            a.href = `#${s.id}/${t}`;
        else
            a.hidden = true;
        if ((t === 'network' || t === 'players') && s.kind === 'custom')
            a.hidden = true; // as in the bot pages
        if (t === 'databases' && !s.permissions.includes('files.read'))
            a.hidden = true;
        if (t === 'metrics' && !s.permissions.includes('metrics.read'))
            a.hidden = true;
        a.classList.toggle('on', t === (page === 'editor' ? 'files' : page));
    });
    const crumb = $('[aria-label=Breadcrumb]');
    $('a', crumb).textContent = 'Servers';
    $('a', crumb).href = '#';
    $('strong', crumb).textContent = s.name;
    account();
}
function consolePage(s) {
    frame(s, 'console');
    const can = (p) => s.permissions.includes(p), log = $('.log'), box = log.parentElement, cmd = $('#cmd'), pill = ds.pill('Connecting');
    $('h1').textContent = s.name;
    $('.hero .mono').textContent = kinds[s.kind] || s.kind;
    let resetStop = () => { };
    $$('.hero .btn').forEach((b) => {
        const action = b.textContent.trim().toLowerCase();
        if (action === 'kill') {
            b.remove();
            return;
        }
        const send = (act) => { $('#err')?.remove(); return api(`/api/servers/${s.id}/power`, { action: act }); };
        b.hidden = !can('power.' + action);
        b.onclick = () => send(action).catch(fail);
        if (action !== 'stop')
            return;
        let kill = !can('power.stop');
        resetStop = () => {
            kill = !can('power.stop');
            b.textContent = kill ? 'Kill' : 'Stop';
            b.classList.toggle('danger', kill);
        };
        b.hidden = !can('power.stop') && !can('power.kill');
        resetStop();
        b.onclick = async () => {
            if (kill) {
                if (await ds.confirm(`Kill ${s.name}? Anything not yet saved is lost.`, 'Kill'))
                    send('kill').catch(fail);
                return;
            }
            try {
                await send('stop');
                if (can('power.kill')) {
                    kill = true;
                    b.textContent = 'Kill';
                    b.classList.add('danger');
                }
            }
            catch (e) {
                fail(e);
            }
        };
    });
    $('.row > span:last-child', log.closest('section')).replaceChildren(pill);
    const refresh = serverInfo(s, log.closest('section'));
    if (!can('console.view')) {
        log.closest('section').hidden = true;
        return;
    }
    box.classList.add('console');
    cmd.parentElement.hidden = !can('console.send');
    const add = (text) => {
        const end = box.scrollHeight - box.scrollTop - box.clientHeight < 30;
        log.append(text + '\n');
        while (log.childNodes.length > 2000)
            log.firstChild.remove();
        if (end)
            box.scrollTop = box.scrollHeight;
    };
    const connect = () => {
        log.textContent = '';
        socket = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/api/servers/${s.id}/console`);
        socket.onmessage = (e) => {
            const m = JSON.parse(e.data);
            if (m.type === 'line')
                add(m.text);
            else if (m.type === 'state') {
                pill.textContent = m.running ? 'Running' : 'Offline';
                pill.classList.toggle('ok', m.running);
                if (!m.running)
                    resetStop();
                refresh();
            }
            else if (m.message)
                add(m.message);
        };
    };
    const send = (_) => {
        if (!cmd.value || socket.readyState !== 1)
            return;
        socket.send(JSON.stringify({ type: 'command', text: cmd.value }));
        cmd.value = '';
    };
    cmd.nextElementSibling.onclick = send;
    cmd.onkeydown = (e) => e.key === 'Enter' && send();
    connect();
    // An open console counts as use, so it closes when nobody is there.
    let ticks = 0;
    timer = setInterval(() => {
        if (away()) {
            socket.close();
            return;
        }
        if (socket.readyState === 3)
            connect();
        if (++ticks % 3 === 0)
            refresh();
    }, 3000);
}
const fileApi = (s, path, kind = '') => `/api/servers/${s.id}/files${kind}?path=${encodeURIComponent(path)}`;
async function filesPage(s, dir) {
    const { entries } = await api(fileApi(s, dir));
    frame(s, 'files');
    const can = (p) => s.permissions.includes(p), join = (n) => dir ? `${dir}/${n}` : n, base = `/api/servers/${s.id}/files`;
    const go = (d) => location.hash = d ? `${s.id}/files/${encodeURIComponent(d)}` : `${s.id}/files`;
    const run = (p) => p.then(() => route()).catch(fail);
    const taken = (n) => entries.some((e) => e.name === n);
    $('.ch .mono').textContent = dir ? `${s.id} / ${dir}` : s.id;
    const [newFile, newDir, upload] = $$('.ch .btn');
    [newFile, newDir, upload].forEach((b) => b.hidden = !can('files.write'));
    newFile.onclick = async () => { const n = await ds.ask('File name'); if (n)
        taken(n) ? fail(new Error('That name is already used')) : run(api(fileApi(s, join(n), '/content'), new Blob([]))); };
    newDir.onclick = async () => { const n = await ds.ask('Folder name'); if (n)
        run(api(base + '/mkdir', { path: join(n) })); };
    upload.onclick = () => {
        const pick = Object.assign(el('input'), { type: 'file' });
        pick.onchange = async () => { const f = pick.files[0]; if (!taken(f.name) || await ds.confirm(`Replace ${f.name}?`))
            run(api(fileApi(s, join(f.name), '/content'), f)); };
        pick.click();
    };
    const row = (name, isDir, size, when, open) => {
        const tr = el('tr'), first = el('td'), label = el('button', 'filename'), acts = el('td');
        label.append(el('i', isDir ? 'ic d' : 'ic'), name);
        label.type = 'button';
        label.onclick = open;
        first.append(label);
        tr.append(first, el('td', 'm', size), el('td', 'm', when), acts);
        $('tbody').append(tr);
        return acts;
    };
    if (dir)
        row('..', true, '', '', () => go(dir.split('/').slice(0, -1).join('/')));
    for (const e of entries) {
        const path = join(e.name);
        const acts = row(e.name, e.is_dir, e.is_dir ? '—' : sizeText(e.size), e.modified ? new Date(e.modified * 1000).toLocaleString() : '—', () => e.is_dir ? go(path) : can('files.read') && edit(s, path).catch(fail));
        const button = (text, perm, fn) => { const b = el('button', 'btn sm', text); b.type = 'button'; b.onclick = fn; if (can(perm))
            acts.append(b); };
        if (!e.is_dir && can('files.read')) {
            const a = el('a', 'btn sm', 'Download');
            a.href = fileApi(s, path, '/download');
            acts.append(a);
        }
        if (!e.is_dir && e.name.toLowerCase().endsWith('.zip'))
            button('Unzip', 'files.write', async () => {
                if (await ds.confirm(`Unzip ${e.name} into this folder? Existing files are never overwritten.`, 'Unzip'))
                    run(api(base + '/extract', { path, dest: dir }));
            });
        button('Rename', 'files.write', async () => { const n = await ds.ask('New name', e.name); if (n && n !== e.name)
            run(api(base + '/rename', { from: path, to: join(n) })); });
        button('Delete', 'files.delete', async () => await ds.confirm(`Delete ${e.name}${e.is_dir ? ' and everything in it' : ''}?`) && run(api(base + '/delete', { path })));
    }
}
const sizeText = (n) => n >= 1073741824 ? (n / 1073741824).toFixed(1) + ' GiB' : n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KiB' : (n / 1048576).toFixed(1) + ' MiB';
async function edit(s, path) {
    const { content } = await api(fileApi(s, path, '/content'));
    frame(s, 'editor');
    // A textarea turns CRLF into LF, so put it back on save.
    const crlf = content.includes('\r\n'), text = $('#ed'), gutter = $('pre');
    const count = () => { const n = text.value.split('\n').length; text.rows = n + 1; gutter.textContent = Array.from({ length: n }, (_, i) => i + 1).join('\n'); $$('.row > span')[1].textContent = n + ' lines'; };
    $('.ch .mono').textContent = path;
    text.value = content;
    text.oninput = count;
    count();
    $$('.row > span')[0].textContent = 'UTF-8 · ' + (crlf ? 'CRLF' : 'LF');
    const saved = text.value, [cancel, save] = $$('.ch .btn');
    cancel.onclick = async () => (text.value === save.dataset.saved || await ds.confirm('Discard your changes?')) && route().catch(fail);
    save.dataset.saved = saved;
    save.hidden = text.readOnly = !s.permissions.includes('files.write');
    submit(save, async () => {
        const now = text.value;
        await api(fileApi(s, path, '/content'), new Blob([crlf ? now.replaceAll('\n', '\r\n') : now]));
        save.dataset.saved = now;
        $('#err')?.remove();
        $$('.row > span')[0].textContent = 'Saved';
    });
    $$('input').forEach((i) => i.onkeydown = null);
}
async function route() {
    me = await api('/api/me');
    document.title = me.network_name || 'Exosphere';
    if (location.hash.startsWith('#!')) {
        const page = location.hash.slice(2);
        return page === 'account' ? accountPage() : page === 'admin/accounts' && me.is_admin ? accountsPage() : page === 'admin/host' && me.is_admin ? hostPage() : page === 'admin/settings' && me.is_admin ? panelSettingsPage() : page.startsWith('admin') && me.is_admin ? newServerPage() : servers();
    }
    const [id, page, dir = ''] = location.hash.slice(1).split('/');
    if (!id)
        return servers();
    const s = (await api('/api/servers')).servers.find((x) => x.id === id);
    if (!s) {
        location.hash = '';
        return;
    }
    const other = { databases: databasesPage, metrics: metricsPage, startup: startupPage, backups: backupsPage, network: networkPage, schedules: schedulesPage, users: usersPage, settings: settingsPage, activity: activityPage, players: playersPage };
    const sub = Object.hasOwn(other, page ?? '') ? other[page] : undefined;
    if (sub)
        return sub(s);
    return page === 'files' ? filesPage(s, decodeURIComponent(dir)) : page === 'limits' && me.is_admin ? limitsPage(s) : page === 'install' && me.is_admin && s.kind !== 'custom' ? installPage(s) : (consolePage(s), eulaCard(s), installLink(s), limitsLink(s));
}
// A new emailed link in the same tab only changes the part after #, so load it afresh.
addEventListener('hashchange', () => linked ? location.reload() : $('.auth') || route().catch(fail));
const linked = { '/invite': invitePage, '/reset': resetPage }[location.pathname];
if (linked)
    linked().catch(fail);
else
    route().catch(login);
