// SPDX-License-Identifier: AGPL-3.0-only
// The pages not tied to one server: account and new server.
'use strict';
function globalTabs(page) {
    $$('.tabs a').forEach(a => {
        const t = a.textContent.trim();
        a.href = { Servers: '#', Account: '#!account', Admin: '#!admin' }[t];
        a.hidden = t === 'Admin' && !me.is_admin;
        a.classList.toggle('on', t === page);
    });
    $$('.search, [aria-label=Notifications]').forEach(e => e.hidden = true);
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
        await api('/api/password', { old: $('#cp').value, new: $('#np').value }).catch(e => { throw new Error(e.status === 401 ? 'The current password is not right' : e.message); });
        change.textContent = 'Password updated';
        ['#cp', '#np', '#cn'].forEach(i => $(i).value = '');
    });
}
async function newServerPage() {
    const { users } = await api('/api/admin/users');
    show('newserver');
    globalTabs('Admin');
    const radios = $$('input[type=radio]'), owner = $('#no'), types = ['java', 'bedrock', 'custom', 'custom'];
    owner.replaceChildren(...users.filter(u => !u.is_admin && !u.disabled).map(u => new Option(u.username, u.username)));
    for (const [id, start, text] of [['#rm', 4, v => v + ' GiB'], ['#rc', 2, v => v + (v > 1 ? ' cores' : ' core')], ['#rd', 20, v => v + ' GiB']]) {
        const range = $(id), out = $('.mono', range.closest('.fld'));
        range.oninput = () => out.textContent = text(range.value);
        range.value = start;
        range.oninput();
    }
    submit($('.btn.go'), async () => {
        $('#err')?.remove();
        const name = $('#ns').value.trim(), id = name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
        await api('/api/admin/servers', { id, name, kind: types[radios.findIndex(r => r.checked)], owner: owner.value || null,
            memory_mib: $('#rm').value * 1024, cpu_cores: Number($('#rc').value), disk_gib: Number($('#rd').value) });
        location.hash = id;
    });
}
