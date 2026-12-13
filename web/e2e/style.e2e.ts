import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import {
	contrast,
	PAIRS,
	parseComputed,
	parseHex,
	readTokens,
	toHex,
	TOKENS,
	type Theme
} from '../src/lib/design/contrast.ts';
import { THEME_STORAGE_KEY } from '../src/lib/design/theme.ts';
import { watch, WCAG_TAGS } from './lib/watch.ts';

// The source of every colour. What a browser resolves is compared with it, pair by pair.
const tokens = readTokens(
	readFileSync(new URL('../src/lib/design/tokens.css', import.meta.url), 'utf8')
);
const other = (theme: Theme): Theme => (theme === 'light' ? 'dark' : 'light');

async function open(page: Page) {
	const response = await page.goto('/style', { waitUntil: 'networkidle' });
	expect(response?.status()).toBe(200);
	await expect(page.getByRole('heading', { level: 1, name: 'Design kit' })).toBeVisible();
	// The page's own script ran: the policy did not refuse it.
	await expect(page.getByRole('main')).toHaveAttribute('data-ready', 'true');
}

/**
 * Every swatch and every pairing on the page, as this browser computed them: each is the colour
 * tokens.css gives for the theme, and each pairing meets its minimum.
 */
async function expectTheme(page: Page, theme: Theme) {
	const swatches = await page.locator('[data-token]').evaluateAll((elements) =>
		elements.map((element) => ({
			name: element.getAttribute('data-token') ?? '',
			background: getComputedStyle(element).backgroundColor
		}))
	);
	expect(swatches.map((swatch) => swatch.name)).toEqual(TOKENS.map((token) => token.name));
	for (const swatch of swatches) {
		const colour = parseComputed(swatch.background);
		expect(colour, `${swatch.name}: ${swatch.background}`).not.toBeNull();
		if (colour) expect(toHex(colour), swatch.name).toBe(tokens.get(swatch.name)?.[theme]);
	}

	const samples = await page.locator('[data-pair]').evaluateAll((elements) =>
		elements.map((element) => ({
			pair: element.getAttribute('data-pair') ?? '',
			minimum: Number(element.getAttribute('data-minimum')),
			colour: getComputedStyle(element).color,
			background: getComputedStyle(element).backgroundColor
		}))
	);
	expect(samples.map((sample) => sample.pair)).toEqual(
		PAIRS.map((pair) => `${pair.foreground}/${pair.background}`)
	);
	for (const [index, sample] of samples.entries()) {
		const pair = PAIRS[index];
		const front = parseComputed(sample.colour);
		const back = parseComputed(sample.background);
		expect(front && back, `${sample.pair}: ${sample.colour} on ${sample.background}`).toBeTruthy();
		if (!pair || !front || !back) continue;
		expect(toHex(front), sample.pair).toBe(tokens.get(pair.foreground)?.[theme]);
		expect(toHex(back), sample.pair).toBe(tokens.get(pair.background)?.[theme]);
		expect(sample.minimum).toBe(pair.minimum);
		expect(contrast(front, back), `${sample.pair}, ${theme}`).toBeGreaterThanOrEqual(pair.minimum);
	}

	// The page itself: the text and the surface under everything.
	const body = await page.evaluate(() => {
		const style = getComputedStyle(document.body);
		return { colour: style.color, background: style.backgroundColor };
	});
	expect(toHex(parseComputed(body.colour) ?? [0, 0, 0])).toBe(tokens.get('ink')?.[theme]);
	expect(toHex(parseComputed(body.background) ?? [0, 0, 0])).toBe(tokens.get('surface')?.[theme]);
}

async function expectAccessible(page: Page) {
	const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
	expect(
		results.violations,
		`WCAG 2.2 AA violations:\n${JSON.stringify(results.violations, null, 2)}`
	).toEqual([]);
	expect(results.passes.some((rule) => rule.id === 'color-contrast')).toBe(true);
}

for (const colorScheme of ['light', 'dark'] as const) {
	test.describe(`the design kit, with a ${colorScheme} system`, () => {
		test.use({ colorScheme });

		test('follows the system, resolves every token and passes WCAG 2.2 AA', async ({
			page,
			baseURL
		}) => {
			const seen = watch(page);
			await open(page);

			await expect(page.locator('html')).not.toHaveAttribute('data-theme');
			await expect(page.getByRole('radio', { name: 'System' })).toBeChecked();
			await expectTheme(page, colorScheme);
			await expectAccessible(page);

			const inline = await page.evaluate(() => ({
				scripts: document.querySelectorAll('script:not([src])').length,
				styles: document.querySelectorAll('style').length,
				styleAttributes: document.querySelectorAll('[style]').length
			}));
			expect(inline).toEqual({ scripts: 0, styles: 0, styleAttributes: 0 });

			// Nothing is wider than a phone: a table scrolls inside its own region.
			const overflow = await page.evaluate(
				() => document.documentElement.scrollWidth - document.documentElement.clientWidth
			);
			expect(overflow).toBeLessThanOrEqual(0);

			expect(seen.errors).toEqual([]);
			expect(seen.foreign(baseURL)).toEqual([]);
		});

		test('a chosen theme overrides the system, survives a reload and can be given back', async ({
			page,
			baseURL
		}) => {
			const seen = watch(page);
			const chosen = other(colorScheme);
			const label = chosen === 'dark' ? 'Dark' : 'Light';
			await open(page);

			await page.getByRole('group', { name: 'Theme' }).getByText(label, { exact: true }).click();
			await expect(page.locator('html')).toHaveAttribute('data-theme', chosen);
			await expect(page.getByRole('radio', { name: label })).toBeChecked();
			await expectTheme(page, chosen);
			await expectAccessible(page);

			// The stored choice is applied by /theme.js before the page's own script starts.
			await page.reload({ waitUntil: 'networkidle' });
			await expect(page.locator('html')).toHaveAttribute('data-theme', chosen);
			await expect(page.getByRole('radio', { name: label })).toBeChecked();
			await expectTheme(page, chosen);

			// Every page takes the choice, and an image drawn for each theme follows it.
			await page.goto('/', { waitUntil: 'networkidle' });
			await expect(page.locator('html')).toHaveAttribute('data-theme', chosen);
			const wordmark = page.getByRole('img', { name: 'OwnRMM' });
			await expect(wordmark).toHaveCount(1);
			expect(
				await wordmark.evaluate((image: HTMLImageElement) => new URL(image.currentSrc).pathname)
			).toBe(`/wordmark-${chosen}.svg`);

			await open(page);
			await page.getByRole('group', { name: 'Theme' }).getByText('System', { exact: true }).click();
			await expect(page.locator('html')).not.toHaveAttribute('data-theme');
			await expectTheme(page, colorScheme);
			expect(await page.evaluate((key) => localStorage.getItem(key), THEME_STORAGE_KEY)).toBeNull();

			expect(seen.errors).toEqual([]);
			expect(seen.foreign(baseURL)).toEqual([]);
		});
	});
}

test('the theme switch works by keyboard and shows where the focus is', async ({
	page,
	browserName
}) => {
	const seen = watch(page);
	await page.emulateMedia({ colorScheme: 'light' });
	await open(page);

	// Reached as a person reaches it: from the top of the page, with the Tab key. Safari stops
	// only at text fields with Tab alone, and at everything with Option and Tab; WebKit here does
	// the same.
	const tab = browserName === 'webkit' ? 'Alt+Tab' : 'Tab';
	const system = page.getByRole('radio', { name: 'System' });
	for (let presses = 0; presses < 4; presses += 1) {
		await page.keyboard.press(tab);
		if (await system.evaluate((radio) => radio === document.activeElement)) break;
	}
	await expect(system).toBeFocused();
	await page.keyboard.press('ArrowRight');
	await expect(page.getByRole('radio', { name: 'Light' })).toBeFocused();
	await expect(page.getByRole('radio', { name: 'Light' })).toBeChecked();
	await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
	await page.keyboard.press('ArrowRight');
	await expect(page.getByRole('radio', { name: 'Dark' })).toBeChecked();
	await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
	await expectTheme(page, 'dark');

	// The radio itself is not drawn; its label carries the focus ring, in the accent.
	const ring = await page.locator('.theme-switch label', { hasText: 'Dark' }).evaluate((label) => {
		const style = getComputedStyle(label);
		return { style: style.outlineStyle, width: style.outlineWidth, colour: style.outlineColor };
	});
	expect(ring.style).toBe('solid');
	expect(ring.width).toBe('2px');
	// On the chosen label the ring is beside the accent itself, so it is measured against the
	// surface the switch stands on.
	const ringColour = parseComputed(ring.colour);
	const raised = parseHex(tokens.get('surface-raised')?.dark ?? '');
	expect(ringColour && raised).toBeTruthy();
	if (ringColour && raised) {
		expect(toHex(ringColour)).toBe(tokens.get('accent')?.dark);
		expect(contrast(ringColour, raised)).toBeGreaterThanOrEqual(3);
	}

	await page.keyboard.press('ArrowLeft');
	await page.keyboard.press('ArrowLeft');
	await expect(system).toBeChecked();
	await expect(page.locator('html')).not.toHaveAttribute('data-theme');
	expect(seen.errors).toEqual([]);
});

test('a stored value that is not a theme is ignored', async ({ page }) => {
	// The fixture that must be rejected: whatever is in storage, only `light` and `dark` are applied.
	await page.emulateMedia({ colorScheme: 'dark' });
	await page.addInitScript(
		(key) => localStorage.setItem(key, 'light" onload="alert(1)'),
		THEME_STORAGE_KEY
	);
	await open(page);
	await expect(page.locator('html')).not.toHaveAttribute('data-theme');
	await expect(page.getByRole('radio', { name: 'System' })).toBeChecked();
	await expectTheme(page, 'dark');
});
