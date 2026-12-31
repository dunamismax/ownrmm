// TM-22, TM-25, TM-67. Only for the synthetic stack, on a fresh rate-limit window.
import { readFileSync } from 'node:fs';
import { request } from 'node:https';
import { codeAt, stepAt } from './totp.mjs';

const name = 'operator.localhost';
const email = 'synthetic@example.test';
const path = '/api/v1/session';
let stage = 'one-time output';
function check(value, label) {
  stage = label;
  if (!value) throw new Error();
}
async function test() {
  const input = readFileSync(0, 'utf8');
  const ca = input.match(/^-----BEGIN CERTIFICATE-----[^]+?-----END CERTIFICATE-----/)?.[0];
  const password = input.match(/^Password \(shown once\): +([a-z0-9-]{29})$/m)?.[1];
  const seed = input.match(/^TOTP secret \(shown once\): +([A-Z2-7]+)$/m)?.[1];
  check(ca && password && seed && input.split('shown once').length === 3, stage);

  function call(body, suffix = '', cookie) {
    return new Promise((resolve, reject) => {
      const headers = { host: name, origin: 'https://' + name, 'content-type': 'application/json' };
      if (cookie) headers.cookie = cookie;
      const req = request({
        host: 'caddy', servername: name, minVersion: 'TLSv1.3', ca, headers,
        method: body ? 'POST' : 'GET', path: path + suffix, signal: AbortSignal.timeout(5000)
      }, res => {
        let text = '';
        res.setEncoding('utf8');
        res.on('data', part => { text += part; });
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text }));
      });
      req.on('error', reject);
      req.end(JSON.stringify(body));
    });
  }

  const options = await call({}, '/passkey/options');
  check(options.status === 200, 'passkey options');
  const key = JSON.parse(options.text).public_key;
  check(key.rpId === name && key.userVerification === 'required' && key.allowCredentials.length === 0,
    'passkey RP and user verification');
  const refused = await call({ email, password, totp: '' });
  check(refused.status === 401 && !refused.headers['set-cookie'] &&
    JSON.parse(refused.text).error === 'sign_in_failed', 'password alone rejected');
  const signed = await call({ email, password, totp: codeAt(seed, stepAt(Date.now())) });
  check(signed.status === 200 && JSON.parse(signed.text).operator.is_super_admin, 'password plus TOTP');
  const session = signed.headers['set-cookie'][0];
  check(session.startsWith('__Host-ownrmm_session=') && /; Secure/i.test(session) &&
    /; HttpOnly/i.test(session) && /; SameSite=Lax/i.test(session) && !/; Domain=/i.test(session), 'session cookie');
  const read = await call(undefined, '', session.split(';')[0]);
  check(read.status === 200 && JSON.parse(read.text).operator.email === email, 'authenticated session');
  // Two attempts so far, plus one options request counted only by Caddy's shared zone.
  for (let attempt = 3; attempt <= 60; attempt++) {
    const result = await call({});
    if (attempt <= 10) check(result.status === 400, 'ten sign-in attempts allowed');
    else if (attempt < 60) check(result.status === 429 && Number(result.headers['retry-after']) > 0 &&
      JSON.parse(result.text).error === 'rate_limited', 'inner sign-in rate limit');
    else check(result.status === 429 && result.text.includes('Too Many Requests'), 'outer sign-in rate limit');
  }
}
try {
  await test();
  console.log('PASS passkey options, password-only refusal, two-factor session and server/edge limits at 11/61');
} catch {
  console.error('FAIL sign-in check near ' + stage);
  process.exitCode = 1;
}
