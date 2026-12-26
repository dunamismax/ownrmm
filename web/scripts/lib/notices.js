// The notices of the packages that the built console contains. Their licenses ask that the text goes with every copy, and each
// browser that opens the console gets one.

/**
 * @typedef {{ name: string, version: string, identifier?: string | null, text?: string | null }} Package
 */

/**
 * Tailwind CSS is not in Vite's list, because no script of it reaches the browser: its base styles do. It writes its version at
 * the head of the stylesheet.
 *
 * @param {string[]} stylesheets
 * @returns {string | null} the version, if one of them is Tailwind's
 */
export function tailwindIn(stylesheets) {
	for (const css of stylesheets) {
		const found = /\/\*! tailwindcss v(\d+\.\d+\.\d+)/.exec(css);
		if (found) return found[1] ?? null;
	}
	return null;
}

/**
 * The packages of the table "Shipped to the browser" in the license ledger, as `name@version`.
 *
 * @param {string} ledger
 * @returns {string[]}
 */
export function shippedInLedger(ledger) {
	const from = ledger.indexOf('## Shipped to the browser');
	const until = ledger.indexOf('\n## ', from + 1);
	if (from < 0 || until < 0) throw new Error('the ledger has no table "Shipped to the browser"');
	const rows = ledger.slice(from, until).matchAll(/^\| `([^`]+)` \| `([^`]+)` \|/gm);
	return [...rows].map(([, name, version]) => `${name}@${version}`).sort();
}

/**
 * One text with every package's own. It throws where one has none, and where the ledger names other packages than the bundle.
 *
 * @param {Package[]} packages
 * @param {string} ledger
 * @returns {string}
 */
export function noticesOf(packages, ledger) {
	const sorted = packages.toSorted((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
	const without = sorted.filter((one) => !one.text?.trim() || !one.identifier);
	if (without.length > 0) {
		throw new Error(
			`no license text for ${without.map((one) => `${one.name}@${one.version}`).join(', ')}: ` +
				'put the one of the project into scripts/lib/license-texts/'
		);
	}
	const built = sorted.map((one) => `${one.name}@${one.version}`).sort();
	const written = shippedInLedger(ledger);
	if (built.join() !== written.join()) {
		throw new Error(
			`licenses/web-packages.md names ${written.join(', ')} as shipped to the browser, and the bundle has ${built.join(', ')}`
		);
	}
	const parts = sorted.map(
		(one) => `${one.name} ${one.version} (${one.identifier})\n\n${one.text?.trim()}\n`
	);
	return [
		'OwnRMM is free software under the MIT License: https://github.com/dunamismax/ownrmm\n\n' +
			'The console contains the software of others listed here, each under its own license.\n',
		...parts
	].join(`\n${'-'.repeat(80)}\n\n`);
}
