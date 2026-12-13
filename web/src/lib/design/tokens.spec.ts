import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { BACKGROUND, FOREGROUND } from './classes.ts';
import {
	contrast,
	formatRatio,
	luminance,
	NON_TEXT_MINIMUM,
	PAIRS,
	parseComputed,
	parseHex,
	readTokens,
	TEXT_MINIMUM,
	toHex,
	TOKENS,
	type Theme
} from './contrast.ts';

const read = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8');
const tokens = readTokens(read('./tokens.css'));
const THEMES: Theme[] = ['light', 'dark'];

describe('contrast, as WCAG 2.2 defines it', () => {
	it('is 21 between black and white, 1 between a colour and itself, and the same either way', () => {
		expect(contrast([0, 0, 0], [255, 255, 255])).toBeCloseTo(21, 10);
		expect(contrast([32, 86, 237], [32, 86, 237])).toBe(1);
		expect(contrast([16, 26, 52], [255, 255, 255])).toBe(contrast([255, 255, 255], [16, 26, 52]));
	});

	it('matches the worked figures: #767676 on white just passes and #777777 just fails', () => {
		expect(luminance([255, 255, 255])).toBeCloseTo(1, 10);
		expect(luminance([0, 0, 0])).toBe(0);
		expect(contrast([118, 118, 118], [255, 255, 255])).toBeGreaterThanOrEqual(TEXT_MINIMUM);
		expect(contrast([119, 119, 119], [255, 255, 255])).toBeLessThan(TEXT_MINIMUM);
	});

	it('rounds a ratio down, so a figure never reads as passing when the colours do not', () => {
		expect(formatRatio(4.499)).toBe('4.49');
		expect(formatRatio(4.5)).toBe('4.50');
		expect(formatRatio(20.999)).toBe('20.99');
	});

	it('reads a colour only in the forms it is written and reported in', () => {
		expect(parseHex('#2056ed')).toEqual([32, 86, 237]);
		expect(parseHex('#2056ED')).toEqual([32, 86, 237]);
		expect(toHex([32, 86, 237])).toBe('#2056ed');
		for (const refused of ['#fff', '2056ed', '#2056ed80', 'blue', 'rgb(1, 2, 3)', '']) {
			expect(parseHex(refused), refused).toBeNull();
		}
		expect(parseComputed('rgb(32, 86, 237)')).toEqual([32, 86, 237]);
		expect(parseComputed('rgb(32 86 237)')).toEqual([32, 86, 237]);
		for (const refused of [
			'rgba(32, 86, 237, 0.5)',
			'rgb(32 86 237 / 50%)',
			'rgb(300, 0, 0)',
			'color(srgb 0.1 0.2 0.3)',
			'transparent',
			'#2056ed'
		]) {
			expect(parseComputed(refused), refused).toBeNull();
		}
	});
});

describe('tokens.css', () => {
	it('declares exactly the tokens the kit names, in the same order', () => {
		expect([...tokens.keys()]).toEqual(TOKENS.map((token) => token.name));
	});

	it('gives every token a utility class for a background and for text', () => {
		for (const { name } of TOKENS) {
			expect(BACKGROUND[name]).toBe(`bg-${name}`);
			expect(FOREGROUND[name]).toBe(`text-${name}`);
		}
		expect(Object.keys(BACKGROUND)).toHaveLength(TOKENS.length);
		expect(Object.keys(FOREGROUND)).toHaveLength(TOKENS.length);
	});

	it('is mapped token for token into the utilities of app.css', () => {
		const mapped = [...read('../../app.css').matchAll(/--color-([a-z-]+): var\(--([a-z-]+)\);/g)];
		expect(mapped.map((match) => match[1])).toEqual(TOKENS.map((token) => token.name));
		for (const match of mapped) expect(match[1]).toBe(match[2]);
	});

	it('refuses a token that is not two six-digit colours, and one declared twice', () => {
		expect(() => readTokens(':root { --ink: #101a34; }')).toThrow(/--ink/);
		expect(() => readTokens(':root { --ink: light-dark(#fff, #000); }')).toThrow(/--ink/);
		expect(() => readTokens(':root { --ink: light-dark(red, blue); }')).toThrow(/--ink/);
		expect(() =>
			readTokens(
				':root { --ink: light-dark(#101a34, #f1f5ff); --ink: light-dark(#000000, #ffffff); }'
			)
		).toThrow(/twice/);
	});

	for (const theme of THEMES) {
		it(`meets WCAG 2.2 AA for every pairing a component may make, ${theme}`, () => {
			expect(PAIRS.length).toBeGreaterThan(20);
			for (const pair of PAIRS) {
				const front = parseHex(tokens.get(pair.foreground)?.[theme] ?? '');
				const back = parseHex(tokens.get(pair.background)?.[theme] ?? '');
				expect(front && back, `${pair.foreground} on ${pair.background}`).toBeTruthy();
				if (!front || !back) continue;
				expect(
					contrast(front, back),
					`${pair.foreground} on ${pair.background}, ${theme}`
				).toBeGreaterThanOrEqual(pair.minimum);
			}
		});
	}

	it('would be caught failing: the decorative line is too faint to be the edge of a control', () => {
		// The fixture that must be rejected. `line` is for dividers; were it used as a control's
		// edge, this is the measurement that would refuse it, in both themes.
		for (const theme of THEMES) {
			const line = parseHex(tokens.get('line')?.[theme] ?? '');
			const surface = parseHex(tokens.get('surface')?.[theme] ?? '');
			expect(line && surface).toBeTruthy();
			if (line && surface) expect(contrast(line, surface)).toBeLessThan(NON_TEXT_MINIMUM);
		}
		expect(PAIRS.some((pair) => pair.foreground === 'line')).toBe(false);
	});
});

describe('docs/design.md', () => {
	const document = read('../../../../docs/design.md');

	it('lists every token with the two values of tokens.css, and no other', () => {
		const rows = [
			...document.matchAll(/^\| `--([a-z-]+)` \| `(#[0-9a-f]{6})` \| `(#[0-9a-f]{6})` \|/gm)
		];
		expect(rows.map((row) => row[1])).toEqual(TOKENS.map((token) => token.name));
		for (const [, name, light, dark] of rows) {
			expect({ name, light, dark }).toEqual({ name, ...tokens.get(name ?? '') });
		}
	});

	it('lists every pairing with the ratios these colours give, and no other', () => {
		const rows = [
			...document.matchAll(
				/^\| `([a-z-]+)` on `([a-z-]+)` \| ([0-9.]+) \| ([0-9.]+) \| ([0-9.]+) \|/gm
			)
		];
		expect(rows.map((row) => `${row[1]}/${row[2]}`)).toEqual(
			PAIRS.map((pair) => `${pair.foreground}/${pair.background}`)
		);
		for (const [index, pair] of PAIRS.entries()) {
			const ratio = (theme: Theme) => {
				const front = parseHex(tokens.get(pair.foreground)?.[theme] ?? '');
				const back = parseHex(tokens.get(pair.background)?.[theme] ?? '');
				return front && back ? formatRatio(contrast(front, back)) : '';
			};
			expect(rows[index]?.slice(3, 6), `${pair.foreground} on ${pair.background}`).toEqual([
				ratio('light'),
				ratio('dark'),
				pair.minimum.toFixed(1)
			]);
		}
	});
});
