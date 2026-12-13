/**
 * The operator's choice of theme. `system` follows the device's colour scheme; `light` and `dark`
 * hold the console to one, by `data-theme` on <html>, which tokens.css turns into `color-scheme`.
 *
 * static/theme.js applies a stored choice before the first paint, so a page never flashes the
 * other theme. It is a separate classic script because the policy allows no inline one; theme.spec.ts
 * holds the two files to the same key, attribute and values.
 */

export type ThemeChoice = 'system' | 'light' | 'dark';

export const THEME_STORAGE_KEY = 'ownrmm.theme';
export const THEME_ATTRIBUTE = 'data-theme';

export const THEME_CHOICES: ReadonlyArray<{ value: ThemeChoice; label: string }> = [
	{ value: 'system', label: 'System' },
	{ value: 'light', label: 'Light' },
	{ value: 'dark', label: 'Dark' }
];

type Storage = Pick<globalThis.Storage, 'getItem' | 'setItem' | 'removeItem'>;
type Root = Pick<Element, 'setAttribute' | 'removeAttribute'>;

/**
 * The browser's own storage, reached only when a method is called: in a browser that refuses
 * storage, reading `localStorage` itself throws, and that must land in the callers' `try`.
 */
export function browserStorage(): Storage {
	return {
		getItem: (key) => globalThis.localStorage.getItem(key),
		setItem: (key, value) => globalThis.localStorage.setItem(key, value),
		removeItem: (key) => globalThis.localStorage.removeItem(key)
	};
}

/** The stored choice. Anything but the two forced themes, a browser that refuses storage included, is `system`. */
export function readChoice(storage: Pick<Storage, 'getItem'>): ThemeChoice {
	try {
		const stored = storage.getItem(THEME_STORAGE_KEY);
		return stored === 'light' || stored === 'dark' ? stored : 'system';
	} catch {
		return 'system';
	}
}

/** Applies a choice to the page and remembers it. A browser that refuses storage still gets the theme for this page. */
export function applyChoice(choice: ThemeChoice, root: Root, storage: Storage): void {
	if (choice === 'system') root.removeAttribute(THEME_ATTRIBUTE);
	else root.setAttribute(THEME_ATTRIBUTE, choice);
	try {
		if (choice === 'system') storage.removeItem(THEME_STORAGE_KEY);
		else storage.setItem(THEME_STORAGE_KEY, choice);
	} catch {
		// Private browsing, or storage turned off: the choice lasts until the page is left.
	}
}
