/**
 * Judges whether the browser tests that need a real ownrmm-server ran.
 *
 * A test that needs one is skipped, by name, in a run that has none (e2e/lib/stack.ts). A skip is
 * not a failure, so a run that should have had a server and skipped those tests would pass having
 * proved nothing about one. Such a run sets OWNRMM_E2E_STACK_REQUIRED=1, and this decides whether
 * it may pass: every test tagged `@server` ran and passed, in every browser project.
 *
 * Pure: e2e/lib/server-reporter.ts gathers what Playwright saw and prints what this returns.
 */

/** The tag of a test that needs a real server behind the console's origin. */
export const SERVER_TAG = '@server';

/**
 * One test in one project, as a run left it.
 *
 * @typedef {object} Seen
 * @property {string} project The browser project's name.
 * @property {string} title The file, the groups and the test's own title, joined.
 * @property {boolean} tagged Whether the test carries `@server`.
 * @property {'skipped' | 'expected' | 'unexpected' | 'flaky'} outcome Playwright's word for it.
 * @property {boolean} forWantOfAServer Whether it was skipped because the run had no server.
 */

/** @type {Record<string, string>} */
const WORDS = {
	expected: 'ran',
	flaky: 'ran after a retry',
	skipped: 'SKIPPED',
	unexpected: 'FAILED',
	missing: 'NOT RUN'
};

/**
 * @param {object} run
 * @param {string[]} run.projects Every browser project the configuration names.
 * @param {Seen[]} run.tests Every test the run chose, in every project.
 * @param {boolean} run.required Whether every test that needs a server must have run.
 * @returns {{ lines: string[], problems: string[] }} What to print for a run with a server, and
 *   why the run must fail (nothing, if it need not).
 */
export function judgeServerTests({ projects, tests, required }) {
	/** @type {string[]} */
	const problems = [];

	// The tag is what a required run goes by, so it must be on every test that the want of a
	// server skips. This is seen in every run without a server, which is where it can be seen.
	for (const test of tests) {
		if (test.forWantOfAServer && !test.tagged) {
			problems.push(
				`${test.project}: "${test.title}" was skipped for want of a server but is not tagged ${SERVER_TAG}, so no run would be required to run it`
			);
		}
	}

	const tagged = tests.filter((test) => test.tagged);
	const titles = [...new Set(tagged.map((test) => test.title))].sort();
	const width = Math.max(0, ...projects.map((project) => project.length));
	const wordWidth = Math.max(...Object.values(WORDS).map((word) => word.length));

	const lines = [
		`Tests that need a real server: ${titles.length}, in ${projects.length} browser projects.`
	];
	if (required && titles.length === 0) {
		problems.push(`no test is tagged ${SERVER_TAG}: the run proved nothing about a real server`);
	}
	for (const project of projects) {
		for (const title of titles) {
			const seen = tagged.filter((test) => test.project === project && test.title === title);
			// A test that is listed twice in one project is judged by its worst outcome.
			const outcome =
				['unexpected', 'skipped', 'flaky', 'expected'].find((word) =>
					seen.some((test) => test.outcome === word)
				) ?? 'missing';
			const word = WORDS[outcome] ?? outcome;
			lines.push(`  ${word.padEnd(wordWidth)}  ${project.padEnd(width)}  ${title}`);
			if (required && outcome !== 'expected' && outcome !== 'flaky') {
				problems.push(`${project}: "${title}" ${PROBLEMS[outcome] ?? outcome}`);
			}
		}
	}
	return { lines, problems };
}

/** @type {Record<string, string>} */
const PROBLEMS = {
	skipped: 'was skipped',
	unexpected: 'failed',
	missing: 'did not run in this project'
};
