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
    wrap.append(back, card('Network and domain', ds.field('Network name', name), line('Domain', el('span', 'mono', d.domain || 'Not managed by the panel')), line('Certificate', certificate), el('p', 'muted', 'The domain and certificate are chosen when the panel is installed.')), card('Admin access', el('p', 'muted', 'Admin pages answer on this PC only. People on the internet never see them.')), card('Security', needLabel, el('p', 'muted', 'Users without it set up are asked at their next sign-in.')), save, status);
}
