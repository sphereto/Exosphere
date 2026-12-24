// SPDX-License-Identifier: AGPL-3.0-only
// The pages an emailed link opens: /invite#token and /reset#token.
'use strict';
function state(page, label) {
    show(page);
    const auth = el('div', 'auth');
    const card = $(`[aria-label="${label}"]`);
    Object.assign(card.style, { width: '100%', maxWidth: '420px' }); // as the sign-in card
    auth.append(card);
    $('#root').replaceChildren(auth);
}
const home = () => location.assign('/');
const same = (a, b) => { if ($(a).value !== $(b).value)
    throw new Error('The passwords do not match'); return $(a).value; };
const action = (fn) => submit($('.btn.go'), async () => { $('#err')?.remove(); await fn(); });
// A busy or broken server says nothing about the link, so only a refusal marks it dead.
function dead(page, label, e, next) {
    if (e.status === 429 || !(e.status < 500))
        return fail(e);
    state(page, label);
    $('.btn.go').onclick = next;
}
async function invitePage() {
    const token = location.hash.slice(1);
    state('invite', 'Checking invitation');
    let p;
    try {
        p = await api('/api/invite/preview', { token });
    }
    catch (e) {
        return dead('invite', 'Invitation link not valid', e, home);
    }
    state('invite', 'Invitation for a new account');
    $('h1').textContent = `Join ${p.server_name}`;
    $('h1 + p').textContent = `${p.inviter} invited you to Exosphere. Choose a username and password to accept.`;
    const values = { 'Invited by': p.inviter, Server: p.server_name, Email: p.email };
    $$('.sub .row').forEach((row) => {
        const value = values[$('.lbl', row).textContent];
        if (value)
            $(':scope > span:last-child', row).textContent = value;
        else
            row.hidden = true;
    });
    action(async () => {
        await api('/api/invite/accept', { token, username: $('#iu').value, password: same('#ip', '#ic') });
        state('invite', 'Invitation accepted');
        $('.btn.go').onclick = home;
    });
}
function forgot() {
    state('reset', 'Forgot password');
    $('.auth a').href = '/';
    action(async () => {
        await api('/api/password/forgot', { email: $('#re').value });
        state('reset', 'Reset link requested');
        $('.btn.go').onclick = home;
    });
}
async function resetPage() {
    const token = location.hash.slice(1);
    if (!token)
        return forgot();
    state('reset', 'Checking reset link');
    try {
        await api('/api/password/reset/check', { token });
    }
    catch (e) {
        return dead('reset', 'Reset link not valid', e, forgot);
    }
    state('reset', 'New password');
    action(async () => {
        await api('/api/password/reset', { token, password: same('#rp', '#rc') });
        state('reset', 'Password updated');
        $('.btn.go').onclick = home;
    });
}
