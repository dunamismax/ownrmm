import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { CONTENT_SECURITY_POLICY, SECURITY_HEADERS } from '../scripts/lib/security-headers.js';

const WCAG_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];

/** Collects what must stay empty: console errors (a refused policy is one) and page errors. */
function watch(page: Page) {
	const errors: string[] = [];
	const requests: string[] = [];
	page.on('console', (message) => {
		if (message.type() === 'error') errors.push(message.text());
	});
	page.on('pageerror', (error) => errors.push(error.message));
	page.on('request', (request) => requests.push(request.url()));
	return { errors, requests };
}

for (const colorScheme of ['light', 'dark'] as const) {
	test.describe(`the placeholder page, ${colorScheme}`, () => {
		test.use({ colorScheme });

		test('starts under the strict policy and passes WCAG 2.2 AA', async ({ page, baseURL }) => {
			const seen = watch(page);

			const response = await page.goto('/', { waitUntil: 'networkidle' });
			expect(response?.status()).toBe(200);
			expect(response?.headers()['content-security-policy']).toBe(CONTENT_SECURITY_POLICY);

			await expect(page.getByRole('heading', { level: 1, name: 'OwnRMM' })).toBeVisible();
			await expect(page).toHaveTitle('OwnRMM');
			await expect(page.getByText('Operator console', { exact: true })).toBeVisible();
			await expect(page.getByText('In development', { exact: true })).toBeVisible();
			const wordmark = page.getByRole('img', { name: 'OwnRMM' });
			await expect(wordmark).toBeVisible();
			expect(
				await wordmark.evaluate((element: HTMLImageElement) => ({
					src: new URL(element.currentSrc).pathname,
					width: element.naturalWidth
				}))
			).toEqual({ src: `/wordmark-${colorScheme}.svg`, width: 264 });
			// The page's own script ran: the policy did not refuse it.
			await expect(page.getByRole('main')).toHaveAttribute('data-ready', 'true');

			const inline = await page.evaluate(() => ({
				scripts: document.querySelectorAll('script:not([src])').length,
				styles: document.querySelectorAll('style').length,
				styleAttributes: document.querySelectorAll('[style]').length
			}));
			expect(inline).toEqual({ scripts: 0, styles: 0, styleAttributes: 0 });

			const scheme = await page.evaluate(
				() => window.matchMedia('(prefers-color-scheme: dark)').matches
			);
			expect(scheme).toBe(colorScheme === 'dark');

			const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
			expect(
				results.violations,
				`WCAG 2.2 AA violations:\n${JSON.stringify(results.violations, null, 2)}`
			).toEqual([]);
			expect(results.passes.some((rule) => rule.id === 'color-contrast')).toBe(true);

			expect(seen.errors).toEqual([]);
			const origin = new URL(baseURL ?? '').origin;
			const foreign = seen.requests.filter((url) => new URL(url).origin !== origin);
			expect(foreign).toEqual([]);
		});
	});
}

test('every response carries the security headers', async ({ request }) => {
	for (const path of [
		'/',
		'/favicon.svg',
		'/wordmark-light.svg',
		'/wordmark-dark.svg',
		'/favicon.ico',
		'/apple-touch-icon.png',
		'/robots.txt',
		'/a-route-only-the-browser-knows'
	]) {
		const response = await request.get(path);
		expect(response.status(), path).toBe(200);
		for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
			expect(response.headers()[name], `${path}: ${name}`).toBe(value);
		}
	}
	const missing = await request.get('/_app/immutable/no-such-file.js');
	expect(missing.status()).toBe(404);
	expect(missing.headers()['content-security-policy']).toBe(CONTENT_SECURITY_POLICY);
});

test('the policy refuses an inline script and an inline style', async ({ page }) => {
	// Proof that the header does the work: the same page, with inline code injected, loses it.
	const refused: string[] = [];
	page.on('console', (message) => {
		if (message.type() === 'error') refused.push(message.text());
	});
	await page.goto('/', { waitUntil: 'networkidle' });
	const outcome = await page.evaluate(async () => {
		const script = document.createElement('script');
		script.textContent = 'window.__inlineRan = true;';
		document.body.append(script);
		const paragraph = document.createElement('p');
		paragraph.setAttribute('style', 'position: fixed');
		document.body.append(paragraph);
		await new Promise((resolve) => setTimeout(resolve, 50));
		return {
			inlineRan: '__inlineRan' in window,
			position: getComputedStyle(paragraph).position
		};
	});
	expect(outcome).toEqual({ inlineRan: false, position: 'static' });
});
