// SPDX-License-Identifier: AGPL-3.0-only
// Drives an already running panel: installs a real Minecraft server, starts it,
// types a command in the web console and stops it. Running this accepts the
// Minecraft EULA for that throwaway server (the project owner agreed for CI).
import { mkdirSync } from 'node:fs';
import { launch, signUp } from './panel.mjs';

const admin = process.env.PANEL_URL || 'http://127.0.0.1:18747';
mkdirSync('screenshots', { recursive: true });
const bedrock = process.env.KIND === 'bedrock';
const browser = await launch();
let page;
try {
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  const { post, csrf } = await signUp(context, admin);
  await post('/api/admin/servers', { id: 'ci', name: 'CI', kind: bedrock ? 'bedrock' : 'java',
    memory_mib: 2048, cpu_cores: 2, disk_gib: 5, owner: null }, csrf);
  if (!process.env.SKIP_INSTALL) {
    // Mojang offers only the current Bedrock version, so ask which it is.
    const software = bedrock ? 'bedrock' : 'vanilla';
    const version = bedrock
      ? (await (await context.request.get(`${admin}/api/admin/software/bedrock/versions`)).json()).versions[0].id
      : '1.21.4';
    await post('/api/admin/servers/ci/software', { software, version, accept_eula: true }, csrf);
  }

  page = await context.newPage();
  await page.goto(`${admin}/#ci`);
  await page.getByRole('button', { name: 'Start', exact: true }).click();
  const log = page.locator('.log');
  const see = (text, seconds) => log.getByText(text).first().waitFor({ timeout: seconds * 1000 });
  await see(process.env.READY_TEXT || (bedrock ? /Server started/ : /Done \(/), 420);
  await page.getByPlaceholder('Type a command').fill('list');
  await page.keyboard.press('Enter');
  await see(process.env.REPLY_TEXT || /players online/, 30);
  await page.screenshot({ path: 'screenshots/real-server.png', fullPage: true });
  await page.getByRole('button', { name: 'Stop', exact: true }).click();
  await page.getByText('Offline', { exact: true }).first().waitFor({ timeout: 120000 });
  console.log('real server test passed');
} catch (e) {
  console.log(e.message);
  await page?.screenshot({ path: 'screenshots/real-server-failed.png', fullPage: true }).catch(() => {});
  const text = await page?.locator('body').innerText().catch(() => '');
  // An annotation, so the reason shows in the run summary and not only mid-log.
  console.log('::error::' + `${e.message}\n--- the page showed ---\n${(text || '').slice(-3000)}`
    .replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A'));
  throw e;
} finally {
  await browser.close();
}
