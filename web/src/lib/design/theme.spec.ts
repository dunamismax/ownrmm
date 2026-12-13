import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
	applyChoice,
	readChoice,
	THEME_ATTRIBUTE,
	THEME_CHOICES,
	THEME_STORAGE_KEY,
	type ThemeChoice
} from './theme.ts';

function memory(initial: Record<string, string> = {}) {
	const items = new Map(Object.entries(initial));
	return {
		items,
		getItem: (key: string) => items.get(key) ?? null,
		setItem: (key: string, value: string) => void items.set(key, value),
		removeItem: (key: string) => void items.delete(key)
	};
}

function refusing() {
	const refuse = () => {
		throw new DOMException('The operation is insecure.', 'SecurityError');
	};
	return { getItem: refuse, setItem: refuse, removeItem: refuse };
}

function root() {
	const attributes = new Map<string, string>();
	return {
		attributes,
		setAttribute: (name: string, value: string) => void attributes.set(name, value),
		removeAttribute: (name: string) => void attributes.delete(name)
	};
}

describe('the theme choice', () => {
	it('is system unless one of the two themes is stored', () => {
		expect(readChoice(memory())).toBe('system');
		expect(readChoice(memory({ [THEME_STORAGE_KEY]: 'light' }))).toBe('light');
		expect(readChoice(memory({ [THEME_STORAGE_KEY]: 'dark' }))).toBe('dark');
		for (const stored of ['system', 'Dark', 'dark ', '', 'sepia', '<script>']) {
			expect(readChoice(memory({ [THEME_STORAGE_KEY]: stored })), stored).toBe('system');
		}
		expect(readChoice(refusing())).toBe('system');
	});

	it('is applied to the root and remembered, and system forgets it', () => {
		const page = root();
		const storage = memory();
		for (const choice of ['dark', 'light'] satisfies ThemeChoice[]) {
			applyChoice(choice, page, storage);
			expect(page.attributes.get(THEME_ATTRIBUTE)).toBe(choice);
			expect(readChoice(storage)).toBe(choice);
		}
		applyChoice('system', page, storage);
		expect(page.attributes.has(THEME_ATTRIBUTE)).toBe(false);
		expect(storage.items.size).toBe(0);
	});

	it('is still applied to the page when the browser refuses storage', () => {
		const page = root();
		applyChoice('dark', page, refusing());
		expect(page.attributes.get(THEME_ATTRIBUTE)).toBe('dark');
	});

	it('offers each choice once', () => {
		expect(THEME_CHOICES.map((choice) => choice.value)).toEqual(['system', 'light', 'dark']);
	});

	it('is read by static/theme.js under the same key, attribute and values', () => {
		const script = readFileSync(new URL('../../../static/theme.js', import.meta.url), 'utf8');
		expect(script).toContain(`localStorage.getItem('${THEME_STORAGE_KEY}')`);
		expect(script).toContain(`setAttribute('${THEME_ATTRIBUTE}', choice)`);
		expect(script).toContain("choice === 'light' || choice === 'dark'");
	});
});
