#!/usr/bin/env node
/**
 * Checks a running copy of the public site as a reader meets it: every page, its assets,
 * robots.txt, a path with no file and a request that is not a read, each answered with the
 * headers of scripts/lib/security-headers.js and with the right type and caching.
 *
 *   node scripts/smoke.js BASE_URL [--connect ADDRESS] [--revision COMMIT] [--public] [--wait SECONDS]
 *
 *   BASE_URL           the site's root: http://127.0.0.1:4198 for scripts/serve-build.js,
 *                      https://ownrmm.com for the live site
 *   --connect ADDRESS  connect to ADDRESS, whatever the names resolve to, and still give TLS the
 *                      name (the deploy checks the host's own Caddy this way)
 *   --revision COMMIT  /version.txt must hold COMMIT (the deploy writes one into each release)
 *   --public           also check what only the public server does: a conditional request is a
 *                      304 with the same headers, and http:// and the www name redirect to the
 *                      https:// apex with the path and the query kept
 *   --wait SECONDS     try the first request again for this long (while a certificate is issued)
 *
 * It needs Node alone, no package. Exits 0 if every check passes; otherwise 1, listing them all.
 */

import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { isIP } from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';
import { guides } from '../src/lib/guides.js';
import { cacheProblems, headerProblems, readPage, typeProblems } from './lib/smoke.js';

const usage =
	'usage: node scripts/smoke.js BASE_URL [--connect ADDRESS] [--revision COMMIT] [--public] [--wait SECONDS]';

/** @param {string} message @returns {never} */
function fail(message) {
	console.error(message);
	process.exit(2);
}

const args = process.argv.slice(2);
/** @type {{ base?: URL, connect?: string, revision?: string, public: boolean, wait: number }} */
const options = { public: false, wait: 0 };
while (args.length > 0) {
	const arg = /** @type {string} */ (args.shift());
	if (arg === '--public') options.public = true;
	else if (arg === '--connect') options.connect = args.shift() ?? fail(usage);
	else if (arg === '--revision') options.revision = args.shift() ?? fail(usage);
	else if (arg === '--wait') options.wait = Number(args.shift() ?? fail(usage));
	else if (!arg.startsWith('--') && options.base === undefined) options.base = new URL(arg);
	else fail(usage);
}
const base = options.base ?? fail(usage);
if (base.pathname !== '/' || base.search !== '' || base.hash !== '') fail('BASE_URL is an origin');
if (options.connect !== undefined && isIP(options.connect) === 0)
	fail('--connect takes an address');
if (options.revision !== undefined && !/^[0-9a-f]{40}$/.test(options.revision)) {
	fail('--revision takes a full commit id');
}
if (!Number.isFinite(options.wait) || options.wait < 0) fail('--wait takes a number of seconds');
const connect = options.connect;

/**
 * @typedef {{ status: number, headers: import('node:http').IncomingHttpHeaders, body: Buffer }} Answer
 */

/**
 * One request, with no redirect followed, no compression asked for, and a time limit.
 *
 * @param {URL} url
 * @param {{ method?: string, headers?: Record<string, string> }} [init]
 * @returns {Promise<Answer>}
 */
function fetchOnce(url, init = {}) {
	const request = url.protocol === 'https:' ? httpsRequest : httpRequest;
	return new Promise((resolve, reject) => {
		const outgoing = request(
			url,
			{
				method: init.method ?? 'GET',
				headers: init.headers ?? {},
				timeout: 10_000,
				// The name stays in the URL, so TLS still asks for and checks the site's certificate.
				lookup:
					connect === undefined
						? undefined
						: (_hostname, lookupOptions, callback) => {
								const family = isIP(connect);
								if (lookupOptions.all) callback(null, [{ address: connect, family }]);
								else callback(null, connect, family);
							}
			},
			(response) => {
				/** @type {Buffer[]} */
				const chunks = [];
				response.on('data', (chunk) => chunks.push(chunk));
				response.on('end', () =>
					resolve({
						status: response.statusCode ?? 0,
						headers: response.headers,
						body: Buffer.concat(chunks)
					})
				);
				response.on('error', reject);
			}
		);
		outgoing.on('timeout', () => outgoing.destroy(new Error(`${url} took more than 10 s`)));
		outgoing.on('error', reject);
		outgoing.end();
	});
}

/** @type {string[]} */
const problems = [];
/** @param {string} where @param {string[]} found */
const note = (where, found) => {
	for (const problem of found) problems.push(`${where}: ${problem}`);
};

// A server that is starting, or a name whose certificate is still being issued, does not answer
// yet: until the deadline a request that fails to connect is tried again.
const deadline = Date.now() + options.wait * 1000;

/**
 * @param {URL} url
 * @param {{ method?: string, headers?: Record<string, string> }} [init]
 * @returns {Promise<Answer>}
 */
async function fetchAnswer(url, init) {
	for (;;) {
		try {
			return await fetchOnce(url, init);
		} catch (error) {
			if (Date.now() >= deadline) {
				fail(`${url} did not answer: ${error instanceof Error ? error.message : String(error)}`);
			}
			await sleep(2000);
		}
	}
}

/** @param {string} path @param {{ method?: string, headers?: Record<string, string> }} [init] */
const fetchPath = (path, init) => fetchAnswer(new URL(path, base), init);

/**
 * A file the site serves: a 200 with the promised headers, its type and its caching.
 *
 * @param {string} path
 * @returns {Promise<Answer | null>}
 */
async function checkFile(path) {
	const answer = await fetchPath(path);
	if (answer.status !== 200) {
		note(path, [`answered ${answer.status}, not 200`]);
		return null;
	}
	note(path, headerProblems(answer.headers));
	note(path, typeProblems(path, answer.headers['content-type']));
	note(path, cacheProblems(path, answer.headers['cache-control']));
	if (answer.body.byteLength === 0) note(path, ['is empty']);
	return answer;
}

const assets = new Set();
for (const path of ['/', '/docs', ...guides.map(({ slug }) => `/docs/${slug}`)]) {
	const answer = await checkFile(path);
	if (!answer) continue;
	const page = readPage(answer.body.toString('utf8'), path);
	note(path, page.problems);
	for (const asset of page.files) assets.add(asset);

	if (options.public) {
		const etag = answer.headers.etag;
		if (typeof etag !== 'string') {
			note(path, ['has no ETag, so a browser cannot revalidate it']);
		} else {
			const again = await fetchPath(path, { headers: { 'if-none-match': etag } });
			if (again.status !== 304) note(`${path} revalidated`, [`answered ${again.status}, not 304`]);
			note(`${path} revalidated`, headerProblems(again.headers));
		}
	}
}

for (const path of assets) await checkFile(path);

const robots = await checkFile('/robots.txt');
if (robots !== null && robots.body.toString('utf8') !== 'User-agent: *\nAllow: /\n') {
	note('/robots.txt', ['does not allow every crawler everywhere']);
}

const missing = await fetchPath('/smoke-check-no-such-page');
if (missing.status !== 404) note('a path with no file', [`answered ${missing.status}, not 404`]);
note('a path with no file', headerProblems(missing.headers));

const write = await fetchPath('/', { method: 'POST' });
if (write.status !== 405) note('POST /', [`answered ${write.status}, not 405`]);
note('POST /', headerProblems(write.headers));

if (options.revision !== undefined) {
	const version = await fetchPath('/version.txt');
	if (version.status !== 200 || version.body.toString('utf8') !== `${options.revision}\n`) {
		note('/version.txt', [`does not name ${options.revision}`]);
	} else {
		note('/version.txt', headerProblems(version.headers));
	}
}

if (options.public) {
	const apex = base.hostname;
	for (const [from, to] of [
		[`http://${apex}/a/path?q=1`, `https://${apex}/a/path?q=1`],
		[`https://www.${apex}/a/path?q=1`, `https://${apex}/a/path?q=1`]
	]) {
		const answer = await fetchAnswer(new URL(/** @type {string} */ (from)));
		if (![301, 308].includes(answer.status) || answer.headers.location !== to) {
			note(/** @type {string} */ (from), [
				`answered ${answer.status} to ${answer.headers.location ?? 'nowhere'}, not a permanent redirect to ${to}`
			]);
		}
	}
}

if (problems.length > 0) {
	console.error(`The smoke check of ${base.origin} FAILED:`);
	for (const problem of problems) console.error(`  - ${problem}`);
	process.exit(1);
}
console.log(
	`Smoke check of ${base.origin} passed${connect === undefined ? '' : ` (through ${connect})`}${
		options.public ? ', with what only the public server does' : ''
	}${options.revision === undefined ? '' : `, serving ${options.revision}`}.`
);
