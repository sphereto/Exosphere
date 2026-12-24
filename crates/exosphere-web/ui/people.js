// SPDX-License-Identifier: AGPL-3.0-only
// Schedules and users pages.
'use strict';
const panel = (title, ...nodes) => { $('.col .ch span').textContent = title; $('.col .pad').replaceChildren(...nodes); };
const field = (label, input) => { const d = el('div', 'fld'); input.setAttribute('aria-label', label); d.append(el('label', '', label), input); return d; };
const input = (value = '') => Object.assign(el('input', 'inp mono'), { value });
const check = (text, on) => { const l = el('label', 'chk'), box = Object.assign(el('input'), { type: 'checkbox', checked: on }); l.append(box, ' ' + text); return [l, box]; };
const when = (t) => t ? new Date(t * 1000).toLocaleString() : '—';
function taskForm() {
    const type = el('select', 'inp'), value = input();
    type.append(...['command', 'wait', 'start', 'stop', 'restart', 'kill', 'backup'].map((t) => new Option(t, t)));
    value.placeholder = 'Command, or seconds to wait';
    type.onchange = () => value.parentElement.hidden = !['command', 'wait'].includes(type.value);
    return { nodes: [field('Task', type), field('Value', value)], read: () => type.value === 'command' ? { type: 'command', text: value.value }
            : type.value === 'wait' ? { type: 'wait', seconds: Number(value.value) } : type.value === 'backup' ? { type: 'backup' } : { type: 'power', action: type.value } };
}
const describe = (t) => t.type === 'command' ? `Send command: ${t.text}` : t.type === 'wait' ? `Wait ${t.seconds} seconds` : t.type === 'power' ? `Power: ${t.action}` : 'Backup';
async function schedulesPage(s, chosen) {
    const url = `/api/servers/${s.id}/schedules`, d = await api(url);
    frame(s, 'schedules');
    const may = s.permissions.includes('schedules.manage'), create = $('.ch .btn.go');
    const send = (path, body, keep) => api(url + path, body).then(() => schedulesPage(s, keep)).catch(fail);
    const save = (x, change) => send('/' + x.id, { name: x.name, cron: x.cron, enabled: x.enabled, only_when_online: x.only_when_online, tasks: x.tasks, ...change }, x.id);
    const select = (x) => {
        const steps = x.tasks.map((t, i) => {
            const step = el('div', 'step');
            step.append(el('b', '', i + 1), el('span', 'mono', describe(t)));
            if (may && x.tasks.length > 1)
                step.append(button('Remove', () => save(x, { tasks: x.tasks.filter((_, j) => j !== i) })));
            return step;
        });
        if (x.last_error)
            steps.push(el('span', '', 'Last error: ' + x.last_error));
        const form = taskForm();
        panel(x.name + ' · tasks', ...steps, ...(may ? [...form.nodes,
            button('Add task', () => save(x, { tasks: [...x.tasks, form.read()] })),
            button(x.enabled ? 'Pause' : 'Resume', () => save(x, { enabled: !x.enabled })),
            button('Delete schedule', async () => await ds.confirm(`Delete ${x.name}?`) && send(`/${x.id}/delete`, {}))] : []));
    };
    create.hidden = !may;
    create.onclick = () => {
        const name = input(), cron = input('0 4 * * *'), form = taskForm(), [label, online] = check('Only when the server is online', false);
        const offset = d.utc_offset_minutes, zone = `Cron (UTC${offset < 0 ? '-' : '+'}${Math.abs(offset) / 60} hours)`;
        const c = field(zone, cron);
        cron.setAttribute('aria-label', 'Cron');
        panel('New schedule', field('Name', name), c, ...form.nodes, label, button('Save schedule', () => send('', { name: name.value, cron: cron.value, only_when_online: online.checked, tasks: [form.read()] })));
    };
    panel('Tasks', el('span', '', 'Select a schedule.'));
    for (const x of d.schedules) {
        const name = button(x.name, () => select(x));
        cells(name, el('span', 'mono', x.cron), when(x.last_run), when(x.next_run), el('span', x.enabled ? 'pill ok' : 'pill', x.enabled ? 'Active' : 'Paused'));
        if (x.id === chosen)
            select(x);
    }
}
async function usersPage(s) {
    const base = `/api/servers/${s.id}`;
    const [{ members }, { invites }, { permissions }] = await Promise.all([api(base + '/members'), api(base + '/invites'), api('/api/permissions')]);
    frame(s, 'users');
    const run = (p) => p.then(() => usersPage(s)).catch(fail);
    const form = (member) => {
        const who = input(member?.username), boxes = permissions.map((p) => {
            const [label, box] = check(p.key, member ? member.permissions.includes(p.key) : p.key === 'console.view');
            if (p.high_impact)
                label.append(el('span', 'pill', 'High impact'));
            return { p, label, box };
        });
        who.readOnly = !!member;
        if (!member)
            who.placeholder = 'name@example.com';
        const go = el('button', 'btn go', member ? 'Save permissions' : 'Send invite');
        submit(go, async () => {
            $('#err')?.remove();
            const picked = boxes.filter((b) => b.box.checked), risky = picked.some((b) => b.p.high_impact);
            if (risky && !await ds.confirm('High impact permissions can let this person run programs on this PC. Grant them?'))
                return;
            const body = { permissions: picked.map((b) => b.p.key), confirm_high_impact: risky };
            await api(base + (member ? '/members' : '/invites'), { ...body, ...(member ? { username: who.value } : { email: who.value }) });
            await usersPage(s);
        });
        panel(member ? 'Edit ' + member.username : 'Invite user', field(member ? 'User' : 'Email', who), ...boxes.map((b) => b.label), go);
    };
    for (const m of members) {
        const count = el('span', '', `${m.permissions.length} permissions`);
        count.title = m.permissions.join(', ');
        cells(m.username, count, when(m.created_at), '—', [button('Edit', () => form(m)),
            button('Remove', async () => await ds.confirm(`Remove ${m.username}?`) && run(api(`${base}/members/${m.user_id}/remove`, {})))]);
    }
    for (const i of invites)
        cells(i.email, el('span', 'pill', 'Invited'), when(i.created_at), '—', button('Revoke', () => run(api(`${base}/invites/${i.id}/revoke`, {}))));
    form();
}
