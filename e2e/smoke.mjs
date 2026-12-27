// SPDX-License-Identifier: AGPL-3.0-only
// Starts the real panel, signs in with two-step codes, opens every page in a
// real browser and fails on any script error, blocked style or broken layout.
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { crc32 } from 'node:zlib';
import { PASSWORD, launch, signUp } from './panel.mjs';

const dir = mkdtempSync(join(tmpdir(), 'exo-e2e-'));
const exe = process.platform === 'win32' ? '.exe' : '';
const bin = process.env.PANEL_BIN || `../target/debug/exosphere-panel${exe}`;
const admin = 'http://127.0.0.1:18765';
mkdirSync(join(dir, 'servers'));
mkdirSync('screenshots', { recursive: true });
const panel = spawn(bin, ['--db', join(dir, 'panel.db'), '--data-dir', join(dir, 'servers'),
  '--admin', '127.0.0.1:18765', '--public', '127.0.0.1:18766',
  '--memory-mib', '4096', '--reserved-mib', '512', '--cpu-cores', '2', '--disk-gib', '10'],
  { stdio: ['ignore', 'inherit', 'inherit'] });
let browser;

// The smallest zip: one file, stored without compression.
function zipOf(name, text) {
  const n = Buffer.from(name), d = Buffer.from(text);
  const common = [20, 0, 0, 0, 0].map(v => { const b = Buffer.alloc(2); b.writeUInt16LE(v); return b; });
  const u32 = v => { const b = Buffer.alloc(4); b.writeUInt32LE(v >>> 0); return b; };
  const u16 = v => { const b = Buffer.alloc(2); b.writeUInt16LE(v); return b; };
  const meta = Buffer.concat([...common, u32(crc32(d)), u32(d.length), u32(d.length), u16(n.length), u16(0)]);
  const local = Buffer.concat([u32(0x04034b50), meta, n, d]);
  const central = Buffer.concat([u32(0x02014b50), u16(20), meta, u16(0), u16(0), u16(0), u32(0), u32(0), n]);
  const end = Buffer.concat([u32(0x06054b50), u16(0), u16(0), u16(1), u16(1), u32(central.length), u32(local.length), u16(0)]);
  return Buffer.concat([local, central, end]);
}

try {
  browser = await launch();
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  // A fresh panel offers to create the administrator, in the browser.
  const first = await context.newPage();
  for (let i = 0; ; i++) {
    try { await first.goto(admin + '/'); break; }
    catch (e) { if (i > 150) throw e; await first.waitForTimeout(200); }
  }
  await first.getByText('Welcome to Exosphere').waitFor();
  await first.getByLabel('Username').fill('boss');
  await first.getByLabel('Password', { exact: true }).fill(PASSWORD);
  await first.getByLabel('Repeat the password').fill(PASSWORD);
  await first.screenshot({ path: 'screenshots/first-run.png' });
  await first.getByRole('button', { name: 'Create account' }).click();
  await first.getByText('Welcome to Exosphere').waitFor({ state: 'detached' });
  await first.screenshot({ path: 'screenshots/first-run-2fa.png' });
  await first.close();
  const { post, csrf } = await signUp(context, admin, { created: true });
  await post('/api/admin/servers', { id: 'survival', name: 'Survival', kind: 'java',
    memory_mib: 1024, cpu_cores: 1, disk_gib: 2, owner: null }, csrf);
  writeFileSync(join(dir, 'servers', 'survival', 'notes.txt'), 'hello');

  const page = await context.newPage();
  const problems = [];
  page.on('pageerror', e => problems.push(`${page.url()}: ${e.message}`));
  page.on('console', m => { if (m.type() === 'error') problems.push(`${page.url()}: ${m.text()}`); });

  // `ready` is something only that page has: text, or a selector with css=.
  const open = async (name, hash, ready) => {
    // Start from blank, so the last page cannot stand in for this one.
    await page.goto('about:blank');
    await page.goto(`${admin}/${hash}`, { waitUntil: 'networkidle' });
    const found = typeof ready === 'string' && ready.startsWith('css=')
      ? page.locator(ready) : page.getByText(ready);
    await found.filter({ visible: true }).first().waitFor({ timeout: 10000 });
    // A long page must not squash the tabs at the top.
    const tabs = await page.locator('.tabs').first().boundingBox();
    if (!tabs || tabs.height < 30) problems.push(`${name}: the tabs are squashed`);
    await page.screenshot({ path: `screenshots/${name}.png`, fullPage: true });
    console.log('ok', name);
  };

  const body = 'css=.wrap > :not(:first-child) >> ';
  for (const [name, hash, ready] of [
    ['servers', '', 'Survival'],
    ['admin', '#!admin', 'Host resources'],
    ['host', '#!admin/host', 'Servers on this PC'],
    ['panel-settings', '#!admin/settings', 'Network and domain'],
    ['account', '#!account', /current password/i],
    ['console', '#survival', 'Running for'],
    ['backups', '#survival/backups', `${body}text=/backup/i`],
    ['network', '#survival/network', 'Allocations'],
    ['schedules', '#survival/schedules', 'New schedule'],
    ['users', '#survival/users', `${body}text=/user|owner|member/i`],
    ['settings', '#survival/settings', `${body}text=/reinstall|name/i`],
    ['activity', '#survival/activity', `${body}text=/event|when|action|user/i`],
    ['players', '#survival/players', `${body}text=/whitelist|operator|player/i`],
    ['metrics', '#survival/metrics', 'Memory'],
    ['startup', '#survival/startup', 'Startup command'],
    ['files', '#survival/files', 'notes.txt'],
  ]) await open(name, hash, ready);

  // Email settings are saved by the real panel and come back after a reload.
  await open('email', '#!admin/settings', 'Send a test');
  await page.getByLabel('Address people use to reach the panel').fill('https://panel.example.com');
  await page.getByLabel('Mail server').fill('localhost');
  await page.getByLabel('Security').selectOption('none');
  await page.getByLabel('From address').fill('panel@example.com');
  await page.getByRole('button', { name: 'Save email settings' }).click();
  await page.getByText('Saved. Send a test').waitFor();
  await open('email-saved', '#!admin/settings', 'Send a test');
  if (await page.getByLabel('Mail server').inputValue() !== 'localhost') problems.push('email: not kept');
  // Scroll to the bottom as a person would, with the wheel.
  await page.mouse.move(640, 600);
  await page.mouse.wheel(0, 4000);
  await page.waitForTimeout(500);
  const last = await page.getByRole('button', { name: 'Turn email off' }).boundingBox();
  if (!last || last.y > 800) problems.push('email: cannot be scrolled to');
  await page.screenshot({ path: 'screenshots/email-card.png' });

  // Disable and enable another account, against the real panel.
  await post('/api/admin/users', { username: 'alex', password: 'another long passphrase 7' }, csrf);
  await open('accounts', '#!admin/accounts', 'alex');
  await page.getByRole('button', { name: 'Disable: alex' }).click();
  await page.locator('dialog').getByRole('button', { name: 'Disable' }).click();
  await page.getByText('alex is disabled.').waitFor();
  await page.getByRole('button', { name: 'Enable: alex' }).click();
  await page.getByText('alex can sign in again.').waitFor();
  await page.getByRole('button', { name: 'Set password: alex' }).click();
  await page.locator('dialog input').fill('a brand new passphrase 8');
  await page.keyboard.press('Enter');
  await page.getByText('Password set.').waitFor();

  // Unzip through the real panel.
  writeFileSync(join(dir, 'servers', 'survival', 'plugins.zip'), zipOf('from-zip.txt', 'hi'));
  await open('files-zip', '#survival/files', 'plugins.zip');
  await page.getByRole('button', { name: 'Unzip' }).click();
  await page.locator('dialog').getByRole('button', { name: 'Unzip' }).click();
  await page.getByText('from-zip.txt').waitFor();

  // A new SQLite database: created, listed, and not created twice.
  await open('databases', '#survival/databases', 'No database files yet.');
  await page.getByLabel('Name').fill('economy');
  await page.getByRole('button', { name: 'Create database' }).click();
  await page.getByText('economy.db').waitFor();
  await page.getByLabel('Name').fill('economy');
  await page.getByRole('button', { name: 'Create database' }).click();
  await page.getByText('That file already exists.').waitFor();
  await page.screenshot({ path: 'screenshots/databases-one.png' });

  // Installing software, with stand-in replies so no download is needed.
  const reply = body => route => route.fulfill({ json: body });
  await page.route('**/api/admin/software', reply({ software: [{ id: 'vanilla', name: 'Vanilla', available: true }], eula: '' }));
  await page.route('**/api/admin/software/*/versions', reply({ versions: [{ id: '1.21.4', kind: 'release' }] }));
  await page.route('**/api/admin/servers/*/software', reply({ status: 'ok' }));
  await open('install', '#survival/install', 'I accept the Minecraft EULA');
  const install = page.getByRole('button', { name: 'Install', exact: true });
  if (await install.isEnabled()) problems.push('install: enabled before the EULA is accepted');
  await page.getByRole('checkbox').check();
  await install.click();
  await page.locator('dialog').getByRole('button', { name: 'Install' }).click();
  await page.getByText('Installed 1.21.4.').waitFor();
  await page.goto(`${admin}/#survival/files`);
  await page.getByText('notes.txt').waitFor();

  // New limits and a new owner are kept by the real panel.
  await open('limits', '#survival/limits', 'Save limits');
  await page.getByLabel('Memory (MiB)').fill('1536');
  await page.getByRole('button', { name: 'Save limits' }).click();
  await page.getByText('Limits saved.').waitFor();
  await page.getByLabel('Owner').selectOption('alex');
  await page.getByRole('button', { name: 'Change owner' }).click();
  await page.locator('dialog').getByRole('button', { name: 'Change owner' }).click();
  await page.getByText('alex now owns this server.').waitFor();
  await open('limits-saved', '#survival/limits', 'Save limits');
  if (await page.getByLabel('Memory (MiB)').inputValue() !== '1536') problems.push('limits: memory not kept');
  if (await page.getByLabel('Owner').inputValue() !== 'alex') problems.push('limits: owner not kept');

  await open('files-again', '#survival/files', 'notes.txt');

  // A destructive action asks first, and Escape means no.
  await page.getByRole('button', { name: /delete/i }).first().click();
  await page.locator('dialog[open]').waitFor();
  await page.screenshot({ path: 'screenshots/dialog.png' });
  await page.keyboard.press('Escape');
  await page.locator('dialog').waitFor({ state: 'detached' });
  await page.getByText('notes.txt').waitFor();

  // Nothing may be wider than a phone screen.
  await page.setViewportSize({ width: 390, height: 844 });
  for (const [name, hash, ready] of [['servers', '', 'Survival'], ['console', '#survival', 'Running for'], ['files', '#survival/files', 'notes.txt']]) {
    await page.goto('about:blank');
    await page.goto(`${admin}/${hash}`, { waitUntil: 'networkidle' });
    await page.getByText(ready).filter({ visible: true }).first().waitFor();
    await page.screenshot({ path: `screenshots/phone-${name}.png`, fullPage: true });
    const extra = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    if (extra > 1) problems.push(`phone ${name}: ${extra}px wider than the screen`);
  }
  if (problems.length) throw new Error(problems.join('\n'));
  console.log('browser test passed');
} finally {
  await browser?.close();
  panel.kill();
}
