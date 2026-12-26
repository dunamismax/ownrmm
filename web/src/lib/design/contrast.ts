/**
 * Contrast between two colours as WCAG 2.2 defines it, and the pairs of tokens the console relies
 * on. Pure, so the same list is checked three times: against tokens.css (tokens.spec.ts), against
 * what each browser resolves (e2e/style.e2e.ts), and on the /style page for a reader.
 */

export type TokenName =
	| 'surface'
	| 'surface-raised'
	| 'surface-sunken'
	| 'ink'
	| 'muted'
	| 'line'
	| 'line-strong'
	| 'accent'
	| 'accent-strong'
	| 'on-accent'
	| 'accent-soft'
	| 'ok'
	| 'ok-soft'
	| 'warn'
	| 'warn-soft'
	| 'critical'
	| 'critical-soft'
	| 'on-critical';

export type Theme = 'light' | 'dark';

export type Rgb = readonly [red: number, green: number, blue: number];

/** Every token, in the order of tokens.css, with what it is for. */
export const TOKENS: ReadonlyArray<{ name: TokenName; use: string }> = [
	{ name: 'surface', use: 'The page' },
	{ name: 'surface-raised', use: 'Panels, table headings and quiet buttons' },
	{ name: 'surface-sunken', use: 'Text fields and code' },
	{ name: 'ink', use: 'Text' },
	{ name: 'muted', use: 'Secondary text, hints and offline status' },
	{ name: 'line', use: 'Dividers between rows and around panels: decoration only' },
	{ name: 'line-strong', use: 'The edge of a control, which must be seen to find it' },
	{ name: 'accent', use: 'Links, the focus ring, the primary button and information' },
	{ name: 'accent-strong', use: 'The accent under the pointer' },
	{ name: 'on-accent', use: 'Text on the accent' },
	{ name: 'accent-soft', use: 'A selected row and an information badge' },
	{ name: 'ok', use: 'Healthy status' },
	{ name: 'ok-soft', use: 'The background of a healthy badge' },
	{ name: 'warn', use: 'A warning' },
	{ name: 'warn-soft', use: 'The background of a warning badge' },
	{ name: 'critical', use: 'An error, a critical status and the destructive button' },
	{ name: 'critical-soft', use: 'The background of a critical badge' },
	{ name: 'on-critical', use: 'Text on the destructive button' }
];

/** WCAG 2.2, 1.4.3: text against its background. */
export const TEXT_MINIMUM = 4.5;
/** WCAG 2.2, 1.4.11: what must be seen to find or operate a control. */
export const NON_TEXT_MINIMUM = 3;

export type Pair = {
	foreground: TokenName;
	background: TokenName;
	minimum: typeof TEXT_MINIMUM | typeof NON_TEXT_MINIMUM;
};

const text = (foreground: TokenName, ...backgrounds: TokenName[]): Pair[] =>
	backgrounds.map((background) => ({ foreground, background, minimum: TEXT_MINIMUM }));
const nonText = (foreground: TokenName, ...backgrounds: TokenName[]): Pair[] =>
	backgrounds.map((background) => ({ foreground, background, minimum: NON_TEXT_MINIMUM }));

/**
 * Every pairing a component may make. A component that needs another pairing adds it here first,
 * so that it is measured in both themes before it ships.
 */
export const PAIRS: readonly Pair[] = [
	...text('ink', 'surface', 'surface-raised', 'surface-sunken', 'accent-soft'),
	// What is printed in a terminal with a background, or reversed (docs/spec/terminal.md, RT-60).
	...text('ink', 'ok-soft', 'warn-soft', 'critical-soft'),
	...text('surface', 'ink'),
	...text('muted', 'surface', 'surface-raised', 'surface-sunken'),
	...text('accent', 'surface', 'surface-raised', 'surface-sunken', 'accent-soft'),
	...text('accent-strong', 'surface', 'surface-raised'),
	...text('on-accent', 'accent', 'accent-strong'),
	...text('ok', 'surface', 'surface-raised', 'surface-sunken', 'ok-soft'),
	...text('warn', 'surface', 'surface-raised', 'surface-sunken', 'warn-soft'),
	...text('critical', 'surface', 'surface-raised', 'surface-sunken', 'critical-soft'),
	...text('on-critical', 'critical'),
	...nonText('line-strong', 'surface', 'surface-raised', 'surface-sunken')
];

/** Reads `#rrggbb`. Null for anything else: a token is always written in full. */
export function parseHex(value: string): Rgb | null {
	const match = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(value.trim());
	if (!match) return null;
	return [parseInt(match[1] ?? '', 16), parseInt(match[2] ?? '', 16), parseInt(match[3] ?? '', 16)];
}

/**
 * Reads an opaque colour as a browser reports a computed one: `rgb(r, g, b)` or `rgb(r g b)`.
 * Null for anything else, a colour with transparency included: contrast against a background that
 * shows through is not a number this module can give.
 */
export function parseComputed(value: string): Rgb | null {
	const match = /^rgb\(\s*(\d{1,3})(?:\s*,\s*|\s+)(\d{1,3})(?:\s*,\s*|\s+)(\d{1,3})\s*\)$/.exec(
		value.trim()
	);
	if (!match) return null;
	const channels = [Number(match[1]), Number(match[2]), Number(match[3])] as const;
	return channels.every((channel) => channel <= 255) ? channels : null;
}

export function toHex(colour: Rgb): string {
	return `#${colour.map((channel) => channel.toString(16).padStart(2, '0')).join('')}`;
}

/** Relative luminance (WCAG 2.2, "relative luminance"). */
export function luminance(colour: Rgb): number {
	const [red, green, blue] = colour.map((channel) => {
		const share = channel / 255;
		return share <= 0.04045 ? share / 12.92 : ((share + 0.055) / 1.055) ** 2.4;
	}) as [number, number, number];
	return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
}

/** Contrast ratio (WCAG 2.2, "contrast ratio"): from 1 to 21, whichever colour is in front. */
export function contrast(one: Rgb, other: Rgb): number {
	const [lighter, darker] = [luminance(one), luminance(other)].sort((a, b) => b - a) as [
		number,
		number
	];
	return (lighter + 0.05) / (darker + 0.05);
}

/**
 * A ratio as it is shown and documented: two decimal places, rounded down, so that a figure never
 * reads as passing when the colours do not.
 */
export function formatRatio(ratio: number): string {
	return (Math.floor(ratio * 100) / 100).toFixed(2);
}

/**
 * The tokens of tokens.css, each with its light and its dark value. Throws on a line it cannot
 * read: a token written any other way would escape every check.
 */
export function readTokens(css: string): Map<string, Record<Theme, string>> {
	const tokens = new Map<string, Record<Theme, string>>();
	const withoutComments = css.replace(/\/\*[\s\S]*?\*\//g, '');
	for (const match of withoutComments.matchAll(/--([a-z][a-z0-9-]*)\s*:\s*([^;]+);/g)) {
		const name = match[1] ?? '';
		const value = (match[2] ?? '').trim();
		const pair = /^light-dark\(\s*(#[0-9a-f]{6})\s*,\s*(#[0-9a-f]{6})\s*\)$/.exec(value);
		if (!pair) throw new Error(`--${name} is not light-dark(#rrggbb, #rrggbb): ${value}`);
		if (tokens.has(name)) throw new Error(`--${name} is declared twice`);
		tokens.set(name, { light: pair[1] ?? '', dark: pair[2] ?? '' });
	}
	return tokens;
}
