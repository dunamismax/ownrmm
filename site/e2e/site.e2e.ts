import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { CONTENT_SECURITY_POLICY, SECURITY_HEADERS } from '../scripts/lib/security-headers.js';

const WCAG_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];

for (const colorScheme of ['light', 'dark'] as const) {
	test.describe(`the home page, ${colorScheme}`, () => {
		test.use({ colorScheme });

		test('is a whole page with no JavaScript and passes WCAG 2.2 AA', async ({ page, baseURL }) => {
			const errors: string[] = [];
			const requests: string[] = [];
			page.on('console', (message) => {
				if (message.type() === 'error') errors.push(message.text());
			});
			page.on('pageerror', (error) => errors.push(error.message));
			page.on('request', (request) => requests.push(request.url()));

			const response = await page.goto('/', { waitUntil: 'networkidle' });
			expect(response?.status()).toBe(200);
			expect(response?.headers()['content-security-policy']).toBe(CONTENT_SECURITY_POLICY);

			await expect(page.getByRole('heading', { level: 1, name: 'OwnRMM' })).toBeVisible();
			await expect(page).toHaveTitle(/^OwnRMM/);
			// What the step asks the page to say: what it is, its status, the architecture, the source.
			for (const name of [
				'From inventory to alerts.',
				'Defender settings that stay set.',
				'Status',
				'Before 1.0',
				'After version 1.0',
				'Architecture',
				'What if someone gets in?',
				'What a sysadmin would ask.',
				'Source'
			]) {
				await expect(page.getByRole('heading', { level: 2, name })).toBeVisible();
			}
			await expect(page.getByText('There is no supported public release yet.')).toBeVisible();
			await expect(page.locator('figcaption')).toHaveText([
				'The console’s device list, shown with synthetic data.',
				'The console’s compliance table, shown with synthetic data.'
			]);
			await expect(page.getByText(/No independent third-party security review/)).toBeVisible();
			// The containment promise (D-29) is stated with its explicit limits and links to the dated
			// hostile-server proof on Windows 10, Windows 11, and Windows Server 2019.
			await expect(
				page.getByText(
					'Proven against a live hostile server on Windows 10, Windows 11, and Windows Server 2019'
				)
			).toBeVisible();
			await expect(page.getByText('Built and proven in the lab (D-29)')).toBeVisible();
			await expect(
				page.getByRole('link', { name: 'Read the dated hostile-server proof' })
			).toHaveAttribute(
				'href',
				'https://github.com/dunamismax/ownrmm/blob/main/docs/hostile-server-proof.md'
			);
			// A link to the site names its one origin, and its preview is the site's own social card.
			await expect(page.locator('link[rel="canonical"]')).toHaveAttribute(
				'href',
				'https://ownrmm.com/'
			);
			await expect(page.locator('meta[property="og:image"]')).toHaveAttribute(
				'content',
				'https://ownrmm.com/social-card.png'
			);
			await expect(
				page.getByRole('link', { name: 'github.com/dunamismax/ownrmm' })
			).toHaveAttribute('href', 'https://github.com/dunamismax/ownrmm');
			await expect(
				page.getByRole('link', { name: 'codeberg.org/dunamismax/ownrmm' })
			).toHaveAttribute('href', 'https://codeberg.org/dunamismax/ownrmm');

			// No script, in the page or beside it, and no inline style.
			expect(await page.locator('script').count()).toBe(0);
			expect(await page.locator('style').count()).toBe(0);
			expect(await page.locator('[style]').count()).toBe(0);
			expect(await page.locator('link[rel~="modulepreload"], link[rel~="preload"]').count()).toBe(
				0
			);

			// Every request stayed on the site's own origin, and none was for a script.
			const origin = new URL(baseURL ?? '').origin;
			expect(requests.filter((url) => new URL(url).origin !== origin)).toEqual([]);
			expect(requests.filter((url) => /\.m?js(\?|$)/.test(new URL(url).pathname))).toEqual([]);
			expect(requests.length).toBeGreaterThan(1);

			// The stylesheet arrived: the page is laid out, not bare markup.
			const scheme = await page.evaluate(
				() => window.matchMedia('(prefers-color-scheme: dark)').matches
			);
			expect(scheme).toBe(colorScheme === 'dark');
			const surface = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
			expect(surface).not.toBe('rgba(0, 0, 0, 0)');

			// The wordmark, the hero and the console's picture arrived, decoded, in the reader's own colour scheme.
			const images = await page.locator('img').evaluateAll((all) =>
				all.map((image) => {
					const img = image as HTMLImageElement;
					return { src: new URL(img.currentSrc).pathname, width: img.naturalWidth };
				})
			);
			expect(images.map((image) => image.src)).toEqual([
				`/wordmark-${colorScheme}.svg`,
				`/hero-${colorScheme}.svg`,
				`/console-${colorScheme}.png`,
				`/compliance-${colorScheme}.png`
			]);
			for (const image of images) expect(image.width, image.src).toBeGreaterThan(0);

			const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
			expect(
				results.violations,
				`WCAG 2.2 AA violations:\n${JSON.stringify(results.violations, null, 2)}`
			).toEqual([]);
			expect(results.passes.some((rule) => rule.id === 'color-contrast')).toBe(true);
			expect(errors).toEqual([]);
		});

		test('keyboard users can follow every link and expand the roadmap in order', async ({
			page,
			browserName
		}) => {
			// Safari skips links on Tab unless a system setting is changed; Option+Tab reaches them.
			const key = browserName === 'webkit' ? 'Alt+Tab' : 'Tab';
			await page.goto('/');
			const links = page.getByRole('link');
			expect(await links.count()).toBeGreaterThanOrEqual(5);
			const controls = page.locator('a[href], summary');
			const milestones = page.locator('#after details ul');
			await expect(milestones).toBeHidden();
			await expect(page.locator('summary')).toHaveText('Explore the road to 2.0');
			for (const control of await controls.all()) {
				await page.keyboard.press(key);
				await expect(control).toBeFocused();
				if (await control.evaluate((element) => element.matches('summary'))) {
					await page.keyboard.press('Enter');
					await expect(milestones).toBeVisible();
					await page.keyboard.press('Space');
					await expect(milestones).toBeHidden();
				}
			}
		});

		test('section links have destinations and the page fits a narrow phone', async ({ page }) => {
			await page.setViewportSize({ width: 320, height: 640 });
			await page.goto('/');
			for (const link of await page.locator('a[href^="#"]').all()) {
				const hash = await link.getAttribute('href');
				await expect(page.locator(hash ?? '')).toHaveCount(1);
			}
			await page.getByRole('link', { name: 'See what works' }).click();
			await expect(page.locator('#today-heading')).toBeInViewport();
			await page.locator('summary').click();
			expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
				320
			);
		});
	});
}

test('the licenses of what the site contains are one link away', async ({ page, request }) => {
	await page.goto('/');
	const link = page.getByRole('link', { name: 'Licenses of the software in this site' });
	const reply = await request.get((await link.getAttribute('href'))!);
	expect(reply.status()).toBe(200);
	expect(reply.headers()['content-type']).toBe('text/plain; charset=utf-8');
	expect(await reply.text()).toMatch(
		/tailwindcss \d+\.\d+\.\d+ \(MIT\)[^]+Permission is hereby granted/
	);
});

test('every response carries the security headers, and a path with no file is a 404', async ({
	request
}) => {
	for (const path of [
		'/',
		'/favicon.svg',
		'/favicon.ico',
		'/apple-touch-icon.png',
		'/wordmark-light.svg',
		'/wordmark-dark.svg',
		'/hero-light.svg',
		'/hero-dark.svg',
		'/console-light.png',
		'/console-dark.png',
		'/compliance-light.png',
		'/compliance-dark.png',
		'/social-card.png',
		'/robots.txt'
	]) {
		const response = await request.get(path);
		expect(response.status(), path).toBe(200);
		for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
			expect(response.headers()[name], `${path}: ${name}`).toBe(value);
		}
	}
	// No fallback page: the site is its files and nothing else.
	for (const path of [
		'/a-page-that-does-not-exist',
		'/_app/version.json',
		'/_app/immutable/entry/start.js'
	]) {
		const missing = await request.get(path);
		expect(missing.status(), path).toBe(404);
		expect(missing.headers()['content-security-policy']).toBe(CONTENT_SECURITY_POLICY);
	}
	expect(await (await request.get('/robots.txt')).text()).toBe('User-agent: *\nAllow: /\n');
});

test('the policy refuses any script, even one from the site itself', async ({ page }) => {
	// Proof that the header does the work. Playwright adds the elements from outside the page; the
	// policy is what stops them.
	await page.goto('/', { waitUntil: 'networkidle' });
	const outcome = await page.evaluate(async () => {
		const inline = document.createElement('script');
		inline.textContent = 'window.__inlineRan = true;';
		document.body.append(inline);
		const external = document.createElement('script');
		external.src = '/favicon.svg';
		const loaded = new Promise((resolve) => {
			external.addEventListener('load', () => resolve('loaded'));
			external.addEventListener('error', () => resolve('refused'));
			setTimeout(() => resolve('nothing'), 500);
		});
		document.body.append(external);
		const paragraph = document.createElement('p');
		paragraph.setAttribute('style', 'position: fixed');
		document.body.append(paragraph);
		return {
			inlineRan: '__inlineRan' in window,
			external: await loaded,
			position: getComputedStyle(paragraph).position
		};
	});
	expect(outcome).toEqual({ inlineRan: false, external: 'refused', position: 'static' });
});

test('the smoke check that every deploy runs passes against the build', async ({
	baseURL
}, testInfo) => {
	// It uses no browser, so one project is enough.
	test.skip(testInfo.project.name !== 'chromium', 'runs in the chromium project only');
	// The same script checks the live site through Caddy on every deploy (deploy/site/cutover.sh).
	const { stdout } = await promisify(execFile)(process.execPath, [
		'scripts/smoke.js',
		baseURL ?? ''
	]);
	expect(stdout).toContain('passed');
});
