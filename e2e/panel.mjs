// SPDX-License-Identifier: AGPL-3.0-only
// What the browser tests share: the browser, and first-run sign-up.
import { createHmac } from 'node:crypto';
import { chromium } from 'playwright-core';

export const PASSWORD = 'correct horse battery staple 9';

/** The installed Chrome, or the one CHROME_PATH names. */
export const launch = () => chromium.launch(process.env.CHROME_PATH
  ? { executablePath: process.env.CHROME_PATH, args: ['--no-sandbox', '--no-zygote'] }
  : { channel: 'chrome' });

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

/** Waits for the panel, creates the administrator and signs in with 2FA. */
export async function signUp(context, admin, { created = false } = {}) {
  const post = async (path, data, csrf) => {
    const reply = await context.request.post(admin + path,
      { data, timeout: 600000, headers: { origin: admin, ...(csrf && { 'x-csrf-token': csrf }) } });
    if (!reply.ok()) throw new Error(`${path}: ${reply.status()} ${await reply.text()}`);
    return reply.json();
  };
  for (let i = 0; ; i++) {
    try { await context.request.get(admin + '/'); break; }
    catch (e) { if (i > 150) throw e; await new Promise(r => setTimeout(r, 200)); }
  }
  const account = { username: 'boss', password: PASSWORD };
  if (!created) await post('/api/setup', account);
  await post('/api/login', account);
  const { secret } = await post('/api/2fa/start', {});
  const { csrf } = await post('/api/2fa/confirm', { code: totp(secret) });
  return { post, csrf };
}
