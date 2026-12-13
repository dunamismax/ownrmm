import type { FullConfig, FullResult, Reporter, Suite } from '@playwright/test/reporter';
import { judgeServerTests, SERVER_TAG, type Seen } from '../../scripts/lib/server-tests.js';
import { NO_STACK, STACK } from './stack.ts';

/**
 * Says which of the tests that need a real ownrmm-server ran, in which browser project, and
 * fails a run that was required to run them all and did not (scripts/lib/server-tests.js).
 *
 * A skipped test is a pass to Playwright. CI's job for these tests sets
 * OWNRMM_E2E_STACK_REQUIRED=1, so that a test skipped there, for any reason, in any project, is a
 * failure. Every run without a server also fails if the want of one skipped a test that does not
 * carry the tag a required run goes by.
 */
class ServerTests implements Reporter {
	#projects: string[] = [];
	#suite: Suite | undefined;

	onBegin(config: FullConfig, suite: Suite) {
		this.#projects = config.projects.map((project) => project.name);
		this.#suite = suite;
	}

	// Async because only a promise may carry a status back to Playwright.
	async onEnd(result: FullResult) {
		const required = process.env.OWNRMM_E2E_STACK_REQUIRED === '1';
		const tests: Seen[] = (this.#suite?.allTests() ?? []).map((test) => ({
			project: test.titlePath()[1] ?? '',
			title: test.titlePath().slice(2).join(' › '),
			tagged: test.tags.includes(SERVER_TAG),
			outcome: test.outcome(),
			forWantOfAServer: [
				...test.annotations,
				...test.results.flatMap((attempt) => attempt.annotations)
			].some((note) => note.type === 'skip' && note.description === NO_STACK)
		}));
		const { lines, problems } = judgeServerTests({ projects: this.#projects, tests, required });

		if (STACK || required) console.log(`\n${lines.join('\n')}`);
		if (problems.length === 0) return;
		console.error(
			`\nERROR: ${required ? 'OWNRMM_E2E_STACK_REQUIRED=1: every test that needs a real server must run and pass in every browser project.' : 'a test that needs a real server is not marked as one.'}`
		);
		for (const problem of problems) console.error(`  ${problem}`);
		// The run's own failure, an interruption or a timeout stays what it was.
		if (result.status === 'passed') return { status: 'failed' as const };
	}
}

export default ServerTests;
