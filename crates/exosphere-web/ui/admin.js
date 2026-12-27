// SPDX-License-Identifier: AGPL-3.0-only
// The pages not tied to one server: account and new server.
'use strict';
function globalTabs(page) {
    $$('.tabs a').forEach((a) => {
        const t = a.textContent.trim();
        a.href = { Servers: '#', Account: '#!account', Admin: '#!admin' }[t];
        a.hidden = t === 'Admin' && !me.is_admin;
        a.classList.toggle('on', t === page);
    });
    $$('.search, [aria-label=Notifications]').forEach((e) => e.hidden = true);
    account();
}
function accountPage() {
    show('account');
    globalTabs('Account');
    $('#au').value = me.username;
    $('#ae').value = me.email || '';
    $('#au').readOnly = $('#ae').readOnly = true; // changing these has no backend yet
    $('#al').closest('.fld').hidden = true;
    const [profile, change] = $$('.pad .btn.go'), twofactor = $('.col .card'), pill = $('.pill', twofactor);
    profile.parentElement.hidden = true;
    pill.textContent = me.totp_enabled ? 'On' : 'Off';
    pill.classList.toggle('ok', me.totp_enabled);
    $('.pad div', twofactor).hidden = true; // recovery codes and disabling are not built yet
    submit(change, async () => {
        $('#err')?.remove();
        if ($('#np').value !== $('#cn').value)
            throw new Error('The passwords do not match');
        // A wrong current password is refused as 401, which must not look like an expired session.
        await api('/api/password', { old: $('#cp').value, new: $('#np').value }).catch((e) => { throw new Error(e.status === 401 ? 'The current password is not right' : e.message); });
        change.textContent = 'Password updated';
        ['#cp', '#np', '#cn'].forEach((i) => $(i).value = '');
    });
}
async function newServerPage() {
    const { users } = await api('/api/admin/users');
    show('newserver');
    globalTabs('Admin');
    const settings = ds.button('Panel settings', 'secondary', true);
    settings.onclick = () => location.hash = '!admin/settings';
    $('.wrap > :first-child').append(settings);
    const host = ds.button('Host resources', 'secondary', true);
    host.onclick = () => location.hash = '!admin/host';
    $('.wrap > :first-child').append(host);
    const accounts = ds.button('Accounts', 'secondary', true);
    accounts.onclick = () => location.hash = '!admin/accounts';
    $('.wrap > :first-child').append(accounts);
    const radios = $$('input[type=radio]'), owner = $('#no'), types = ['java', 'bedrock', 'custom', 'custom'];
    owner.replaceChildren(...users.filter((u) => !u.is_admin && !u.disabled).map((u) => new Option(u.username, u.username)));
    for (const [id, start, text] of [['#rm', 4, (v) => v + ' GiB'], ['#rc', 2, (v) => v + (v > 1 ? ' cores' : ' core')], ['#rd', 20, (v) => v + ' GiB']]) {
        const range = $(id), out = $('.mono', range.closest('.fld'));
        range.oninput = () => out.textContent = text(range.value);
        range.value = start;
        range.oninput();
    }
    submit($('.btn.go'), async () => {
        $('#err')?.remove();
        const name = $('#ns').value.trim(), id = name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
        await api('/api/admin/servers', { id, name, kind: types[radios.findIndex((r) => r.checked)], owner: owner.value || null,
            memory_mib: $('#rm').value * 1024, cpu_cores: Number($('#rc').value), disk_gib: Number($('#rd').value) });
        location.hash = id;
    });
}
async function panelSettingsPage() {
    const d = await api('/api/admin/panel');
    show('account');
    globalTabs('Admin');
    account();
    const wrap = $('.wrap');
    while (wrap.children.length > 1)
        wrap.lastElementChild.remove();
    const card = (title, ...body) => {
        const c = el('section', 'card'), pad = el('div', 'pad stack');
        pad.append(el('h2', 'title', title), ...body);
        c.append(pad);
        return c;
    };
    const line = (label, value) => {
        const row = el('div', 'line');
        row.append(el('span', '', label), value);
        return row;
    };
    const name = el('input');
    name.value = d.network_name;
    name.maxLength = 40;
    const need = el('input');
    need.type = 'checkbox';
    need.checked = d.require_2fa;
    const needLabel = el('label', 'line');
    needLabel.append(el('span', '', 'Require two-factor authentication for all users'), need);
    const certificate = !d.https ? ds.pill('No HTTPS', 'warn')
        : d.expired ? ds.pill('Expired', 'bad')
            : d.expires ? ds.pill('Valid until ' + new Date(d.expires * 1000).toLocaleDateString(), 'ok')
                : ds.pill('Waiting for a certificate', 'warn');
    const save = ds.button('Save changes', 'primary'), status = el('p', 'muted');
    status.setAttribute('role', 'status');
    save.onclick = async () => {
        save.disabled = true;
        try {
            await api('/api/admin/panel', { network_name: name.value, require_2fa: need.checked });
            document.title = name.value.trim() || 'Exosphere';
            status.textContent = 'Saved';
        }
        catch (e) {
            status.textContent = e.message;
        }
        save.disabled = false;
    };
    const back = ds.button('New server', 'secondary', true);
    back.onclick = () => location.hash = '!admin';
    wrap.append(back, card('Network and domain', ds.field('Network name', name), line('Domain', el('span', 'mono', d.domain || 'Not managed by the panel')), line('Certificate', certificate), el('p', 'muted', 'The domain and certificate are chosen when the panel is installed.')), card('Admin access', el('p', 'muted', 'Admin pages answer on this PC only. People on the internet never see them.')), card('Security', needLabel, el('p', 'muted', 'Users without it set up are asked at their next sign-in.')), save, status, await emailCard());
}
/** The mail server used for invitations and password resets. */
async function emailCard() {
    const d = await api('/api/admin/settings/mail');
    const smtp = d.smtp || {};
    const input = (value, type = 'text') => {
        const i = el('input');
        i.type = type;
        i.value = String(value ?? '');
        return i;
    };
    const url = input(d.public_url, 'url'), host = input(smtp.host), port = input(smtp.port ?? 587, 'number');
    const security = el('select');
    security.add(new Option('STARTTLS (usually port 587)', 'starttls'));
    security.add(new Option('TLS (usually port 465)', 'tls'));
    security.add(new Option('None (a mail server on this PC only)', 'none'));
    security.value = smtp.security || 'starttls';
    const user = input(smtp.username), password = input('', 'password');
    const from = input(smtp.from_address, 'email'), fromName = input(smtp.from_name);
    password.autocomplete = 'new-password';
    password.placeholder = smtp.password_set ? 'Saved. Leave empty to keep it.' : '';
    const state = ds.pill('', 'neutral'), status = el('p', 'muted');
    status.setAttribute('role', 'status');
    const show = (ready) => {
        state.textContent = ready ? 'On' : 'Off';
        state.classList.toggle('ok', ready);
    };
    show(d.ready);
    const save = ds.button('Save email settings', 'primary', true);
    const test = ds.button('Send a test', 'secondary', true);
    const off = ds.button('Turn email off', 'danger', true);
    const run = async (button, work) => {
        button.disabled = true;
        status.textContent = '';
        try {
            status.textContent = await work();
        }
        catch (e) {
            status.textContent = e.message;
        }
        button.disabled = false;
    };
    const reload = async () => show((await api('/api/admin/settings/mail')).ready);
    save.onclick = () => run(save, async () => {
        await api('/api/admin/settings/mail', {
            public_url: url.value,
            smtp: { host: host.value, port: Number(port.value), security: security.value,
                username: user.value || null, password: password.value || undefined,
                from_address: from.value, from_name: fromName.value },
        });
        password.value = '';
        await reload();
        return 'Saved. Send a test to check that mail arrives.';
    });
    test.onclick = async () => {
        const to = await ds.ask('Send a test email to');
        if (to)
            await run(test, async () => {
                await api('/api/admin/settings/mail/test', { to });
                return 'Sent to ' + to + '.';
            });
    };
    off.onclick = async () => {
        if (!await ds.confirm('Turn email off and forget the mail server?', 'Turn off'))
            return;
        await run(off, async () => {
            await api('/api/admin/settings/mail', { smtp: null, public_url: url.value });
            for (const i of [host, user, password, from, fromName])
                i.value = '';
            password.placeholder = '';
            await reload();
            return 'Email is off.';
        });
    };
    const head = el('div', 'line'), actions = el('div', 'acts');
    head.append(el('span', 'muted', 'Used for invitations and password resets.'), state);
    actions.append(save, test, off);
    return statCard('Email', head, ds.field('Address people use to reach the panel', url), ds.field('Mail server', host), ds.field('Port', port), ds.field('Security', security), ds.field('Username', user), ds.field('Password', password), ds.field('From address', from), ds.field('From name', fromName), actions, status);
}
/** Everyone who can sign in, and what the administrator can do about it. */
async function accountsPage() {
    show('account');
    globalTabs('Admin');
    account();
    const wrap = $('.wrap');
    while (wrap.children.length > 1)
        wrap.lastElementChild.remove();
    const table = el('table', 'tbl'), scroll = el('div', 'scroll-x'), status = el('p', 'muted');
    status.setAttribute('role', 'status');
    scroll.append(table);
    const back = ds.button('New server', 'secondary', true);
    back.onclick = () => location.hash = '!admin';
    wrap.append(back, statCard('Accounts', scroll, status));
    const draw = async () => {
        const d = await api('/api/admin/users');
        const head = el('tr');
        head.append(...['Name', 'Email', 'Status', 'Two-factor', 'Actions'].map(t => el('th', '', t)));
        table.replaceChildren(head, ...d.users.map(row));
    };
    const change = async (path, body, done) => {
        status.textContent = '';
        try {
            await api('/api/admin/users/' + path, body);
            await draw();
            status.textContent = done;
        }
        catch (e) {
            status.textContent = e.message;
        }
    };
    const row = (u) => {
        const tr = el('tr'), acts = el('div', 'acts');
        const cell = (child) => { const td = el('td'); td.append(child); tr.append(td); };
        const action = (label, run, danger = false) => {
            const b = ds.button(label, danger ? 'danger' : 'secondary', true);
            b.setAttribute('aria-label', `${label}: ${u.username}`);
            b.onclick = run;
            acts.append(b);
        };
        cell(u.username + (u.is_admin ? ' (administrator)' : ''));
        cell(u.email || 'None');
        cell(u.disabled ? ds.pill('Disabled', 'bad') : ds.pill('Active', 'ok'));
        cell(u.totp_enabled ? 'On' : 'Off');
        // Nobody can lock themselves out here; own password and 2FA are under Account.
        if (u.username !== me.username) {
            if (u.disabled)
                action('Enable', () => change(`${u.id}/enable`, {}, `${u.username} can sign in again.`));
            else
                action('Disable', async () => {
                    if (await ds.confirm(`Stop ${u.username} from signing in?`, 'Disable'))
                        await change(`${u.id}/disable`, {}, `${u.username} is disabled.`);
                }, true);
            action('Set password', async () => {
                const input = el('input');
                input.type = 'password';
                input.autocomplete = 'new-password';
                const password = await ds.dialog(`New password for ${u.username}`, 'Set password', false, input);
                if (password)
                    await change(`${u.id}/reset-password`, { password }, `Password set. ${u.username} is signed out.`);
            });
            if (u.totp_enabled)
                action('Reset two-factor', async () => {
                    if (await ds.confirm(`Remove two-factor sign-in for ${u.username}? Do this only if you are sure it is really them asking.`, 'Reset'))
                        await change(`${u.id}/reset-2fa`, {}, `${u.username} can set two-factor up again.`);
                }, true);
        }
        tr.append(el('td'));
        tr.lastElementChild.append(acts);
        return tr;
    };
    await draw();
}
