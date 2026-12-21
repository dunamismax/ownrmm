import type { Page, Request } from '@playwright/test';

/** How long the page must have been quiet before a navigation, and the longest wait for that. */
const QUIET_MS = 100;
const SETTLE_MS = 2_000;

/**
 * Makes `goto` and `reload` on this page wait for the requests under way, with the pointer moved
 * off whatever it was left on.
 *
 * A click can bring a link under the pointer: "Cancel job" goes away once clicked, and the Audit
 * link moves up to where it was. SvelteKit preloads a link the pointer rests on, the navigation
 * cuts that preload off, and Firefox reports it as a console error; WebKit reports a `fetch` cut
 * off the same way. A test that asserts no console error would fail on its own haste. The errors
 * stay asserted: none is filtered out.
 */
export function settleBeforeNavigating(page: Page) {
	const underWay = new Set<Request>();
	let lastChange = 0;
	page.on('request', (request) => {
		underWay.add(request);
		lastChange = Date.now();
	});
	const over = (request: Request) => {
		underWay.delete(request);
		lastChange = Date.now();
	};
	page.on('requestfinished', over);
	page.on('requestfailed', over);

	const settle = async () => {
		if (page.url() === 'about:blank') return;
		await page.mouse.move(0, 0);
		const start = Date.now();
		// Quiet for a while, not only idle now: a preload already decided on sends its first
		// request a few milliseconds later.
		lastChange = start;
		while (
			(underWay.size > 0 || Date.now() - lastChange < QUIET_MS) &&
			Date.now() - start < SETTLE_MS
		) {
			await new Promise((done) => setTimeout(done, 20));
		}
		// What is left belongs to the page being left, and never holds up a later navigation.
		underWay.clear();
	};
	const goto = page.goto.bind(page);
	const reload = page.reload.bind(page);
	page.goto = async (...args) => {
		await settle();
		return goto(...args);
	};
	page.reload = async (...args) => {
		await settle();
		return reload(...args);
	};
}

/**
 * Collects what must stay empty on every page: console errors (a refused Content-Security-Policy
 * is one, and so is a failed request) and page errors; and every request the page made, so a
 * test can show that none left the console's own origin.
 */
export function watch(page: Page) {
	const errors: string[] = [];
	const requests: string[] = [];
	settleBeforeNavigating(page);
	page.on('console', (message) => {
		if (message.type() !== 'error') return;
		const at = errors.push(message.text()) - 1;
		// Firefox prints a logged Error object as "Error" or "JSHandle@object", which names
		// nothing. The entry is there at once; what the error says follows as soon as it is read.
		for (const arg of message.args()) {
			arg
				.evaluate((value) => (value instanceof Error ? `${value.message}\n${value.stack}` : null))
				.then((detail) => {
					if (detail !== null) errors[at] += `: ${detail}`;
				})
				// The page may have gone since: the entry stands as it was.
				.catch(() => {});
		}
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
