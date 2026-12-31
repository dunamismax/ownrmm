// TM-12, TM-13, TM-48, TM-62. Run in an independent container on the same bridge.
import { readFileSync } from 'node:fs';
import { lookup } from 'node:dns/promises';
import { request } from 'node:https';
import { connect } from 'node:net';
import { SECURITY_HEADERS } from './security-headers.mjs';

const ca = readFileSync(0);
const { address } = await lookup('caddy', { family: 4 });
const operator = 'operator.localhost';
const agent = 'agent.localhost';
let sequence = 0;
function check(condition, label) {
  if (!condition) throw new Error(label);
}
function fetchAt(name, path, method = 'GET', origin) {
  return new Promise((resolve, reject) => {
    const headers = {
      host: name,
      'x-ownrmm-client-address': [`192.0.2.${++sequence}`, 'invalid'],
      'x-ownrmm-proxy': ['invalid', 'also-invalid'],
      'content-type': 'application/json'
    };
    if (origin) headers.origin = origin;
    const req = request({
      host: address, servername: name, minVersion: 'TLSv1.3', ca, method, path, headers,
      signal: AbortSignal.timeout(5000)
    }, res => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', part => { body += part; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.on('error', () => reject(new Error('verified TLS request failed')));
    req.end(method === 'POST' ? '{}' : undefined);
  });
}
function checkHeaders(response) {
  for (const [key, value] of Object.entries(SECURITY_HEADERS)) {
    check(response.headers[key] === value, `header mismatch: ${key}`);
  }
}
async function refused(port) {
  await new Promise((resolve, reject) => {
    const socket = connect({ host: address, port, signal: AbortSignal.timeout(3000) });
    socket.on('connect', () => { socket.destroy(); reject(new Error('unexpected sibling access')); });
    socket.on('error', error => error.code === 'ECONNREFUSED' ? resolve() : reject(new Error('no refusal proof')));
  });
}
const health = await fetchAt(operator, '/healthz');
check(health.status === 200 && JSON.parse(health.body).database === 'ok', 'operator health');
for (const port of [4341, 4342, 2019]) await refused(port);
const page = await fetchAt(operator, '/');
check(page.status === 200 && page.body.includes('<html'), 'static console');
checkHeaders(page);
for (const path of ['/healthz', '/api/v1/session', '/']) {
  const denied = await fetchAt(agent, path);
  check(denied.status === 404, 'agent route isolation');
  checkHeaders(denied);
}
check((await fetchAt(operator, '/v1/agent/enroll', 'POST')).status === 405, 'operator route isolation');
check((await fetchAt(operator, '/api/v1/session', 'POST', 'https://' + agent)).status === 403, 'bad origin');
check((await fetchAt(operator, '/api/v1/session', 'POST', 'https://' + operator)).status === 400, 'origin passthrough');
for (let i = 1; i <= 61; i++) {
  const result = await fetchAt(agent, '/v1/agent/enroll', i === 61 ? 'GET' : 'POST');
  if (i <= 30) check(result.status === 400, 'enrollment input rejection');
  else if (i <= 60) check(result.status === 429 && result.body.includes('rate_limited'), 'server rate limiter');
  else {
    check(result.status === 429 && result.body.includes('Too Many Requests'), 'edge rate limiter');
    checkHeaders(result);
  }
}
console.log('PASS verified TLS, same-address sibling refusals, headers, routes, origins, 30+30+1 enrollment responses');
