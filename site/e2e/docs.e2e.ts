import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import { repository } from '../src/lib/guides.js';
import { CONTENT_SECURITY_POLICY } from '../scripts/lib/security-headers.js';

const slugs = ['self-hosting', 'deploying', 'signing', 'architecture', 'security'];

test('P5.5a: the home page leads to release checks and ways to report a problem', async ({
	page,
	request
}) => {
	await page.goto('/');
	await page.getByRole('link', { name: 'Documentation', exact: true }).click();
	await expect(page.getByRole('heading', { level: 1 })).toHaveText('Documentation');
	for (const slug of slugs) {
		await expect(page.locator(`main a[href="/docs/${slug}"]`)).toHaveCount(1);
	}
	const project = page.getByRole('navigation', { name: 'Project' });
	for (const [name, path] of [
		['Public advisories', '/security/advisories'],
		['Report privately', '/security/advisories/new'],
		['Contribute a redacted lab reproduction', '/blob/main/CONTRIBUTING.md#feedback-from-operators']
	] as const)
		await expect(project.getByRole('link', { name })).toHaveAttribute('href', repository + path);
	await project.getByRole('link', { name: 'Releases and platforms' }).click();
	await expect(page.locator('#windows-platforms-and-builds')).toBeInViewport();
	await expect(page.locator('article')).toContainText('ARM64 is unsupported');
	await expect(page.locator('article')).toContainText('Owner-signed');
	await expect(page.locator('article')).toContainText('0.3.0');
	await project.getByRole('link', { name: 'Verify a signed release' }).click();
	await expect(page.locator('#verify-a-signed-release')).toBeInViewport();
	await expect(page.locator('article')).toContainText('SHA256SUMS.sig');
	await expect(page.locator('article')).toContainText('ssh-keygen');
	for (const path of ['/docs/missing', '/docs/signing/__data.json', '/docs/release-signing'])
		expect((await request.get(path)).status()).toBe(404);
});

for (const colorScheme of ['light', 'dark'] as const) {
	test.describe(`documentation, ${colorScheme}`, () => {
		test.use({ colorScheme });
		test('TM-26: every guide is static, self-contained and readable at 320px', async ({
			page,
			baseURL
		}) => {
			const failures: string[] = [];
			const origin = new URL(baseURL ?? '').origin;
			page.on('console', (message) => {
				if (message.type() === 'error') failures.push(message.text());
			});
			page.on('pageerror', (error) => failures.push(error.message));
			page.on('request', (request) => {
				if (
					new URL(request.url()).origin !== origin ||
					!['document', 'image', 'stylesheet'].includes(request.resourceType())
				)
					failures.push(request.url());
			});
			page.on('response', (response) => {
				if (!response.ok() && response.status() !== 304) failures.push(response.url());
			});
			await page.setViewportSize({ width: 320, height: 640 });
			const ids = new Set<string>();
			const links = new Set<string>();
			for (const slug of ['', ...slugs]) {
				const path = slug ? '/docs/' + slug : '/docs';
				const response = await page.goto(path);
				expect(response?.status()).toBe(200);
				expect(response?.headers()['content-security-policy']).toBe(CONTENT_SECURITY_POLICY);
				await expect(
					page.locator('script, style, [style], iframe, form, link[rel~="preload"]')
				).toHaveCount(0);
				await expect(page.locator('link[rel="canonical"]')).toHaveAttribute(
					'href',
					'https://ownrmm.com' + path
				);
				if (slug) {
					const source = await readFile('../docs/' + slug + '.md', 'utf8');
					await expect(page.locator('article h1')).toHaveText(source.split('\n')[0]!.slice(2));
					await expect(page.locator('article h2')).toHaveCount(
						[...source.matchAll(/^## /gm)].length
					);
					// Verify exact command text, including indentation inside numbered-list fences.
					const blocks = [...source.matchAll(/^( *)```\w*\n([\s\S]*?)\n\1```$/gm)].map(
						([, indent, code]) =>
							code!
								.split('\n')
								.map((line) => line.slice(indent!.length))
								.join('\n')
					);
					const rendered = await page.locator('article pre code').allTextContents();
					expect(rendered.length).toBe(blocks.length);
					// Keep guide contents out of failure logs.
					expect(
						rendered.every((block, i) => block === blocks[i]),
						path
					).toBe(true);
					await expect(page.locator('nav a[aria-current="page"]')).toHaveAttribute('href', path);
					if (slug === 'security') {
						await expect(page.locator('article ol').first().locator('a')).toHaveCount(
							await page.locator('article h2').count()
						);
					} else {
						await page.getByText('On this page', { exact: true }).click();
						await expect(page.locator('details ul')).toBeVisible();
					}
				}
				const result = await page.evaluate(() => {
					return {
						width: document.documentElement.scrollWidth,
						ids: Array.from(document.querySelectorAll('[id]'), (el) => el.id),
						links: Array.from(document.links)
							.filter((el) => el.origin === location.origin)
							.map((el) => el.pathname + el.hash)
					};
				});
				expect(result.width, path).toBeLessThanOrEqual(320);
				expect(new Set(result.ids).size).toBe(result.ids.length);
				ids.add(path);
				for (const id of result.ids) ids.add(path + '#' + id);
				for (const link of result.links) links.add(link);
			}
			expect([...links].filter((link) => link !== '/' && !ids.has(link))).toEqual([]);
			await page.getByRole('link', { name: 'Guide menu' }).click();
			await expect(page.getByRole('navigation', { name: 'Guides' })).toBeInViewport();
			await page.getByRole('link', { name: 'Back to top' }).click();
			await expect(page.locator('h1')).toBeInViewport();
			expect(failures).toEqual([]);
		});

		test('the index and the Windows guide pass WCAG checks and keyboard navigation', async ({
			page,
			browserName
		}) => {
			await page.goto('/docs');
			await page.getByRole('main').getByRole('link', { name: 'Windows installation' }).focus();
			for (const path of ['/docs', '/docs/deploying']) {
				await expect(page).toHaveURL(new RegExp(path + '$'));
				const { violations } = await new AxeBuilder({ page })
					.withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
					.analyze();
				expect(violations).toEqual([]);
				if (path === '/docs') await page.keyboard.press('Enter');
			}
			await page.locator('summary').focus();
			await page.keyboard.press('Enter');
			await page.keyboard.press(browserName === 'webkit' ? 'Alt+Tab' : 'Tab');
			await expect(page.locator('details a').first()).toBeFocused();
			await page.keyboard.press('Enter');
			await expect(page.locator('article h2').first()).toBeInViewport();
		});
	});
}
