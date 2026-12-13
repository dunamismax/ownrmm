import { describe, expect, it } from 'vitest';
import { judgeServerTests, SERVER_TAG, type Seen } from './server-tests.js';

const PROJECTS = ['chromium', 'webkit-phone'];
const HEALTH = 'origin.e2e.ts › in front of a real server › health';
const SIGN_IN = 'origin.e2e.ts › in front of a real server › sign-in';
const PAGE = 'origin.e2e.ts › a page';

/** One test in one project: tagged and passed, unless `change` says otherwise. */
function seen(project: string, title: string, change: Partial<Seen> = {}): Seen {
	return { project, title, tagged: true, outcome: 'expected', forWantOfAServer: false, ...change };
}

/** A run in which every test that needs a server passed, in both projects. */
function whole(): Seen[] {
	return PROJECTS.flatMap((project) => [
		seen(project, PAGE, { tagged: false }),
		seen(project, HEALTH),
		seen(project, SIGN_IN)
	]);
}

/** The same run with one test replaced, or removed. */
function with_(project: string, title: string, change: Partial<Seen> | null): Seen[] {
	return whole().flatMap((test) =>
		test.project === project && test.title === title
			? change === null
				? []
				: [{ ...test, ...change }]
			: [test]
	);
}

describe('the tests that need a real server', () => {
	it('all ran: the run may pass, and its lines name each test in each project', () => {
		const { lines, problems } = judgeServerTests({
			projects: PROJECTS,
			tests: whole(),
			required: true
		});
		expect(problems).toEqual([]);
		expect(lines).toEqual([
			'Tests that need a real server: 2, in 2 browser projects.',
			`  ran                chromium      ${HEALTH}`,
			`  ran                chromium      ${SIGN_IN}`,
			`  ran                webkit-phone  ${HEALTH}`,
			`  ran                webkit-phone  ${SIGN_IN}`
		]);
	});

	it('a test that passed on its retry ran, and the line says so', () => {
		const { lines, problems } = judgeServerTests({
			projects: PROJECTS,
			tests: with_('chromium', SIGN_IN, { outcome: 'flaky' }),
			required: true
		});
		expect(problems).toEqual([]);
		expect(lines[2]).toBe(`  ran after a retry  chromium      ${SIGN_IN}`);
	});

	// The fixtures that must be refused.
	it('one skipped in one project fails a required run, whatever skipped it', () => {
		for (const forWantOfAServer of [true, false]) {
			const { lines, problems } = judgeServerTests({
				projects: PROJECTS,
				tests: with_('webkit-phone', SIGN_IN, { outcome: 'skipped', forWantOfAServer }),
				required: true
			});
			expect(problems).toEqual([`webkit-phone: "${SIGN_IN}" was skipped`]);
			expect(lines[4]).toBe(`  SKIPPED            webkit-phone  ${SIGN_IN}`);
		}
	});

	it('one that failed, and one that a project never ran, fail a required run', () => {
		expect(
			judgeServerTests({
				projects: PROJECTS,
				tests: with_('chromium', HEALTH, { outcome: 'unexpected' }),
				required: true
			}).problems
		).toEqual([`chromium: "${HEALTH}" failed`]);

		const { lines, problems } = judgeServerTests({
			projects: PROJECTS,
			tests: with_('chromium', HEALTH, null),
			required: true
		});
		expect(problems).toEqual([`chromium: "${HEALTH}" did not run in this project`]);
		expect(lines[1]).toBe(`  NOT RUN            chromium      ${HEALTH}`);
	});

	it('a whole project that ran nothing fails a required run', () => {
		const { problems } = judgeServerTests({
			projects: PROJECTS,
			tests: whole().filter((test) => test.project === 'chromium'),
			required: true
		});
		expect(problems).toEqual([
			`webkit-phone: "${HEALTH}" did not run in this project`,
			`webkit-phone: "${SIGN_IN}" did not run in this project`
		]);
	});

	it('a required run with no tagged test at all proved nothing, and fails', () => {
		const { problems } = judgeServerTests({
			projects: PROJECTS,
			tests: whole().filter((test) => !test.tagged),
			required: true
		});
		expect(problems).toEqual([
			`no test is tagged ${SERVER_TAG}: the run proved nothing about a real server`
		]);
	});

	it('a run without a server skips them all, and that is no failure unless it was required', () => {
		const skipped = whole().map((test) =>
			test.tagged ? { ...test, outcome: 'skipped' as const, forWantOfAServer: true } : test
		);
		expect(
			judgeServerTests({ projects: PROJECTS, tests: skipped, required: false }).problems
		).toEqual([]);
		expect(
			judgeServerTests({ projects: PROJECTS, tests: skipped, required: true }).problems
		).toHaveLength(4);
	});

	it('a test skipped for want of a server without the tag fails every run', () => {
		for (const required of [true, false]) {
			const { problems } = judgeServerTests({
				projects: PROJECTS,
				tests: with_('chromium', PAGE, { outcome: 'skipped', forWantOfAServer: true }),
				required
			});
			expect(problems).toEqual([
				`chromium: "${PAGE}" was skipped for want of a server but is not tagged ${SERVER_TAG}, so no run would be required to run it`
			]);
		}
	});

	it('an untagged test skipped for another reason is nobody’s business here', () => {
		const { problems } = judgeServerTests({
			projects: PROJECTS,
			tests: with_('chromium', PAGE, { outcome: 'skipped' }),
			required: true
		});
		expect(problems).toEqual([]);
	});
});
