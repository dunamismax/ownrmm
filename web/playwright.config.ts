import { resolve } from 'node:path';
import { defineConfig, devices } from '@playwright/test';

// Browser tests run against the production build in build/, never `pnpm dev`, served with the
// console's real security headers by the local console origin. Build first: `pnpm build`.
//
// The origin is served over TLS, with a certificate made for the run that only these browser
// contexts accept (`ignoreHTTPSErrors`); nothing is added to a trust store. The session cookie
// is `Secure` and `__Host-`: Chromium and Firefox keep such a cookie from http://127.0.0.1 and
// http://localhost, and WebKit does not (measured on 2026-12-13 with Playwright 1.65.1), so one
// scheme for all five projects has to be https.
//
// OWNRMM_E2E_STACK=1 puts a real ownrmm-server and a throwaway database behind the origin
// (scripts/serve-stack.js; it needs OWNRMM_TEST_DATABASE_URL, cargo, psql and sqlx-cli). Without
// it the origin serves files alone, and the tests that need a server are skipped and say so.
// OWNRMM_E2E_STACK_REQUIRED=1 makes any such test that did not run and pass, in any project, a
// failure: a skip is otherwise a pass. CI's job for these tests sets both.
//
// OWNRMM_E2E_PROJECTS names the browser projects of a run that has only some of them, separated by
// spaces. CI shares the projects out between runners with it (.github/workflows/ci.yml), and each
// runner's run is then judged by the projects it has (e2e/lib/server-reporter.ts).
const port = Number(process.env.E2E_PORT ?? 4197);
// `localhost` (not 127.0.0.1) so the server has a valid WebAuthn RP ID (`localhost`, OA-3)
// and browsers allow passkey registration and sign-in over the local TLS origin.
const baseURL = `https://localhost:${port}`;
const stack = process.env.OWNRMM_E2E_STACK === '1';

// Where the stack writes the operator it made, for the tests alone: under artifacts/, which Git
// ignores, readable by this account, and removed when the stack stops. Set here so that the
// server and every worker agree on it.
process.env.OWNRMM_STACK_STATE ??= resolve(
	import.meta.dirname,
	`../artifacts/web-e2e/stack-${port}.json`
);

const environment = Object.fromEntries(
	Object.entries(process.env).filter((entry): entry is [string, string] => entry[1] !== undefined)
);
// The origin under test is the one this file describes, whatever a developer's shell exports.
delete environment.OWNRMM_OPERATOR_UPSTREAM;
delete environment.OWNRMM_OPERATOR_PROXY_SECRET;

const allProjects = [
	{ name: 'chromium', use: { ...devices['Desktop Chrome'] } },
	{ name: 'chromium-phone', use: { ...devices['Pixel 7'] } },
	{ name: 'firefox', use: { ...devices['Desktop Firefox'] } },
	{ name: 'webkit', use: { ...devices['Desktop Safari'] } },
	{ name: 'webkit-phone', use: { ...devices['iPhone 14'] } }
];
const wanted = process.env.OWNRMM_E2E_PROJECTS?.split(' ');
const unknown = wanted?.filter((name) => !allProjects.some((project) => project.name === name));
if (unknown?.length) {
	throw new Error(`OWNRMM_E2E_PROJECTS names no such browser project: '${unknown.join("', '")}'`);
}

export default defineConfig({
	testDir: './e2e',
	testMatch: /.*\.e2e\.ts$/,
	fullyParallel: false,
	forbidOnly: Boolean(process.env.CI),
	retries: process.env.CI ? 1 : 0,
	workers: 2,
	timeout: 60_000,
	// The second says which of the tests that need a server ran, and fails a run that was
	// required to run them all (OWNRMM_E2E_STACK_REQUIRED=1) and did not.
	reporter: [[process.env.CI ? 'list' : 'line'], ['./e2e/lib/server-reporter.ts']],
	use: {
		baseURL,
		ignoreHTTPSErrors: true,
		trace: 'on-first-retry'
	},
	webServer: {
		command: stack ? 'node scripts/serve-stack.js' : 'node scripts/serve-build.js',
		url: baseURL,
		ignoreHTTPSErrors: true,
		env: { ...environment, PORT: String(port), OWNRMM_CONSOLE_TLS: '1' },
		// Never an already running server: it could be an older build.
		reuseExistingServer: false,
		// The stack builds the server first, and drops its database as it stops.
		gracefulShutdown: { signal: 'SIGTERM', timeout: stack ? 30_000 : 5_000 },
		timeout: stack ? 900_000 : 60_000
	},
	projects: allProjects.filter((project) => wanted?.includes(project.name) ?? true)
});
