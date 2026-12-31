// TM-70. Run only in the disposable Linux guest beside Playwright and totp.mjs.
// stdin is the public test root followed by one bootstrap. Never print errors.
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync } from 'node:fs';

import { codeAt, stepAt } from './totp.mjs';

const origin = 'https://operator.localhost';
const home = mkdtempSync('/dev/shm/kit-browser-');
let browser;
let stage = 'bootstrap pipe';
try {
  if (['DEBUG', 'PWDEBUG', 'NODE_OPTIONS', 'SSLKEYLOGFILE'].some(key => process.env[key])) throw new Error();
  const { chromium } = await import('playwright');
  const input = readFileSync(0, 'utf8');
  const ca = input.match(/^-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----/)?.[0];
  const password = input.match(/^Password \(shown once\): +([a-z0-9-]{29})$/m)?.[1];
  const seed = input.match(/^TOTP secret \(shown once\): +([A-Z2-7]+)$/m)?.[1];
  if (!ca || !password || !seed || input.split('shown once').length !== 3) throw new Error();

  stage = 'ephemeral browser trust';
  const directory = home + '/.local/share/pki';
  mkdirSync(directory + '/nssdb', { recursive: true });
  symlinkSync(directory, home + '/.pki');
  const db = 'sql:' + directory + '/nssdb';
  execFileSync('certutil', ['-N', '-d', db, '--empty-password'], { stdio: 'ignore' });
  execFileSync('certutil', ['-A', '-d', db, '-n', 'kit', '-t', 'C,,', '-a'],
    { input: ca + '\n', stdio: ['pipe', 'ignore', 'ignore'] });
  stage = 'Chromium';
  // Keep the profile on tmpfs and do not inherit debug or TLS logging settings.
  process.env.TMPDIR = home;
  browser = await chromium.launch({ env: { HOME: home, TMPDIR: home, PATH: process.env.PATH } });
  const page = await browser.newPage();
  page.setDefaultTimeout(15000);
  stage = 'verified console';
  const response = await page.goto(origin);
  if (response.status() !== 200 || (await response.securityDetails())?.protocol !== 'TLS 1.3' ||
      new URL(page.url()).origin !== origin) throw new Error();
  stage = 'password and TOTP';
  const email = 'synthetic@example.test';
  await page.getByLabel('Email address').fill(email);
  await page.getByLabel('Password').fill(password);
  await page.getByLabel('Authenticator code').fill(codeAt(seed, stepAt(Date.now())));
  await page.getByRole('button', { name: 'Sign in with password' }).click();
  stage = 'Overview';
  await page.getByRole('heading', { name: 'Overview', exact: true }).waitFor();
  stage = 'authenticated read';
  const verified = await page.evaluate(async expected => {
    const result = await fetch('/api/v1/session', { cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(5000) });
    if (!result.ok) return false;
    const { operator } = await result.json();
    return operator.email === expected && operator.is_super_admin === true;
  }, email);
  if (!verified) throw new Error();
  console.log('PASS Chromium ' + browser.version() + ' TLS 1.3, Overview and authenticated operator');
} catch {
  console.error('FAIL browser near ' + stage);
  process.exitCode = 1;
} finally {
  try { await browser?.close(); } finally { rmSync(home, { recursive: true, force: true }); }
}
