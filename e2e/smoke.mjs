// SPDX-License-Identifier: AGPL-3.0-only
// Starts the real panel, signs in with two-step codes, opens every page in a
// real browser and fails on any script error, blocked style or broken layout.
import { spawn } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { chromium } from 'playwright-core';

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

function totp(secret) {
  let bits = '';
  for (const c of secret.replace(/=/g, '')) bits += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0');
  const key = Buffer.from(bits.match(/.{8}/g).map(b => parseInt(b, 2)));
  const step = Buffer.alloc(8);
  step.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const mac = createHmac('sha1', key).update(step).digest();
  const at = mac[mac.length - 1] & 15;
  return String((mac.readUInt32BE(at) & 0x7fffffff) % 1e6).padStart(6, '0');
}

try {
  browser = await chromium.launch(process.env.CHROME_PATH
    ? { executablePath: process.env.CHROME_PATH, args: ['--no-sandbox', '--no-zygote'] }
    : { channel: 'chrome' });
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  const post = async (path, data, csrf) => {
    const reply = await context.request.post(admin + path,
      { data, headers: { origin: admin, ...(csrf && { 'x-csrf-token': csrf }) } });
    if (!reply.ok()) throw new Error(`${path}: ${reply.status()} ${await reply.text()}`);
    return reply.json();
  };
  for (let i = 0; ; i++) {
    try { await context.request.get(admin + '/'); break; }
    catch (e) { if (i > 50) throw e; await new Promise(r => setTimeout(r, 200)); }
  }
  const account = { username: 'boss', password: 'correct horse battery staple 9' };
  await post('/api/setup', account);
  await post('/api/login', account);
  const { secret } = await post('/api/2fa/start', {});
  const { csrf } = await post('/api/2fa/confirm', { code: totp(secret) });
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
    ['console', '#survival', 'Kill'],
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

  // A destructive action asks first, and Escape means no.
  await page.getByRole('button', { name: /delete/i }).first().click();
  await page.locator('dialog[open]').waitFor();
  await page.screenshot({ path: 'screenshots/dialog.png' });
  await page.keyboard.press('Escape');
  await page.locator('dialog').waitFor({ state: 'detached' });
  await page.getByText('notes.txt').waitFor();

  // Nothing may be wider than a phone screen.
  await page.setViewportSize({ width: 390, height: 844 });
  for (const [name, hash, ready] of [['servers', '', 'Survival'], ['console', '#survival', 'Kill'], ['files', '#survival/files', 'notes.txt']]) {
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
