import { defineConfig, devices } from '@playwright/test';

// Browser tests run against the production build in build/, never `pnpm dev`, served with the
// console's real security headers by scripts/serve-build.js. Build first: `pnpm build`.
const port = Number(process.env.E2E_PORT ?? 4197);
const baseURL = `http://127.0.0.1:${port}`;

const environment = Object.fromEntries(
	Object.entries(process.env).filter((entry): entry is [string, string] => entry[1] !== undefined)
);

export default defineConfig({
	testDir: './e2e',
	testMatch: /.*\.e2e\.ts$/,
	fullyParallel: false,
	forbidOnly: Boolean(process.env.CI),
	retries: process.env.CI ? 1 : 0,
	workers: 2,
	timeout: 60_000,
	reporter: process.env.CI ? 'list' : 'line',
	use: {
		baseURL,
		trace: 'on-first-retry'
	},
	webServer: {
		command: 'node scripts/serve-build.js',
		url: baseURL,
		env: { ...environment, PORT: String(port) },
		// Never an already running server: it could be an older build.
		reuseExistingServer: false,
		gracefulShutdown: { signal: 'SIGTERM', timeout: 5_000 },
		timeout: 60_000
	},
	projects: [
		{ name: 'chromium', use: { ...devices['Desktop Chrome'] } },
		{ name: 'chromium-phone', use: { ...devices['Pixel 7'] } },
		{ name: 'firefox', use: { ...devices['Desktop Firefox'] } },
		{ name: 'webkit', use: { ...devices['Desktop Safari'] } },
		{ name: 'webkit-phone', use: { ...devices['iPhone 14'] } }
	]
});
