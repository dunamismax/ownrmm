import { describe, expect, it } from 'vitest';
import { noticesOf, shippedInLedger, tailwindIn } from './lib/notices.js';

const ledgerOf = (...rows: string[]) =>
	`## Shipped to the browser\n\n| Package | Version |\n| --- | --- |\n${rows.join('\n')}\n\n## Next\n| \`other\` | \`9.9.9\` |\n`;
const LEDGER = ledgerOf('| `svelte` | `5.0.0` | MIT |', '| `@x/y` | `1.0.0` | MIT |');
const svelte = {
	name: 'svelte',
	version: '5.0.0',
	identifier: 'MIT',
	text: 'Copyright S\nPermission'
};
const other = { name: '@x/y', version: '1.0.0', identifier: 'MIT', text: 'Copyright X' };

describe('the notices of the packages in the console', () => {
	it('has every text, by name', () => {
		const text = noticesOf([svelte, other], LEDGER);
		expect(text.indexOf('@x/y 1.0.0 (MIT)\n\nCopyright X')).toBeGreaterThan(0);
		expect(text.indexOf('svelte 5.0.0 (MIT)\n\nCopyright S')).toBeGreaterThan(text.indexOf('@x/y'));
	});

	it('fails where a package has no text or no license', () => {
		for (const broken of [{ text: '' }, { text: null }, { text: ' \n' }, { identifier: null }]) {
			expect(() => noticesOf([svelte, { ...other, ...broken }], LEDGER)).toThrow('@x/y@1.0.0');
		}
	});

	it('fails where the ledger and the bundle do not name the same', () => {
		expect(() => noticesOf([svelte], LEDGER)).toThrow('shipped to the browser');
		expect(() => noticesOf([svelte, other, { ...other, name: 'z' }], LEDGER)).toThrow('z@1.0.0');
		expect(() => noticesOf([svelte, { ...other, version: '1.0.1' }], LEDGER)).toThrow('@x/y@1.0.1');
	});

	it('reads the one table of the ledger, and knows a stylesheet of Tailwind’s', () => {
		expect(shippedInLedger(LEDGER)).toEqual(['@x/y@1.0.0', 'svelte@5.0.0']);
		expect(() => shippedInLedger('nothing')).toThrow('no table');
		expect(tailwindIn(['a{}', '/*! tailwindcss v4.3.5 | MIT License */b{}'])).toBe('4.3.5');
		expect(tailwindIn(['a{}'])).toBeNull();
	});
});
