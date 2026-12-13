import type { Page } from '@playwright/test';

/**
 * Collects what must stay empty on every page: console errors (a refused Content-Security-Policy
 * is one, and so is a failed request) and page errors; and every request the page made, so a
 * test can show that none left the console's own origin.
 */
export function watch(page: Page) {
	const errors: string[] = [];
	const requests: string[] = [];
	page.on('console', (message) => {
		if (message.type() === 'error') errors.push(message.text());
	});
	page.on('pageerror', (error) => errors.push(error.message));
	page.on('request', (request) => requests.push(request.url()));
	return {
		errors,
		requests,
		/** The requests that went anywhere but the origin under test. */
		foreign(baseURL: string | undefined) {
			const origin = new URL(baseURL ?? '').origin;
			return requests.filter((url) => new URL(url).origin !== origin);
		}
	};
}

export const WCAG_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
