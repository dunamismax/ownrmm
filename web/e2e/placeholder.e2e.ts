import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import { CONTENT_SECURITY_POLICY, SECURITY_HEADERS } from '../scripts/lib/security-headers.js';
import { watch, WCAG_TAGS } from './lib/watch.ts';

for (const colorScheme of ['light', 'dark'] as const) {
	test.describe(`the console landing and setup pages, ${colorScheme}`, () => {
		test.use({ colorScheme });

		test('sign-in page starts under the strict policy and passes WCAG 2.2 AA', async ({
			page,
			baseURL
		}) => {
			const seen = watch(page);

			const response = await page.goto('/', { waitUntil: 'networkidle' });
			expect(response?.status()).toBe(200);
			expect(response?.headers()['content-security-policy']).toBe(CONTENT_SECURITY_POLICY);

			await expect(
				page.getByRole('heading', { level: 1, name: 'Sign in to OwnRMM' })
			).toBeVisible();
			await expect(page).toHaveTitle('OwnRMM');
			await expect(page.getByText('Operator console', { exact: true })).toBeVisible();
			await expect(page.getByRole('button', { name: 'Sign in with passkey' })).toBeVisible();
			await expect(page.getByRole('button', { name: 'Sign in with password' })).toBeVisible();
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

			const overflow = await page.evaluate(
				() => document.documentElement.scrollWidth - document.documentElement.clientWidth
			);
			expect(overflow).toBeLessThanOrEqual(0);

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
			expect(seen.foreign(baseURL)).toEqual([]);
		});

		test('setup page passes WCAG 2.2 AA and never reads a token from the URL (OA-25)', async ({
			page,
			baseURL
		}) => {
			const seen = watch(page);

			const response = await page.goto('/setup?token=URL_SECRET&setup_token=NOPE#HASH_SECRET', {
				waitUntil: 'networkidle'
			});
			expect(response?.status()).toBe(200);
			expect(response?.headers()['content-security-policy']).toBe(CONTENT_SECURITY_POLICY);

			await expect(
				page.getByRole('heading', { level: 1, name: 'Set up your OwnRMM account' })
			).toBeVisible();
			await expect(page.getByRole('main')).toHaveAttribute('data-ready', 'true');

			const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
			expect(
				results.violations,
				`WCAG 2.2 AA violations:\n${JSON.stringify(results.violations, null, 2)}`
			).toEqual([]);
			expect(results.passes.some((rule) => rule.id === 'color-contrast')).toBe(true);

			// OA-25: setup token must never be read from query string or fragment.
			await expect(page.locator('label[for="setup-token"]')).toHaveText('Setup token');
			await expect(page.locator('#setup-token')).toHaveValue('');

			expect(seen.errors).toEqual([]);
			expect(seen.foreign(baseURL)).toEqual([]);
		});
	});
}

test('every response carries the security headers', async ({ request }) => {
	for (const path of [
		'/',
		'/setup',
		'/devices',
		'/software',
		'/scripts',
		'/jobs',
		'/sites',
		'/operators',
		'/account',
		'/audit',
		'/favicon.svg',
		'/wordmark-light.svg',
		'/wordmark-dark.svg',
		'/favicon.ico',
		'/apple-touch-icon.png',
		'/robots.txt',
		'/theme.js',
		'/style',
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
