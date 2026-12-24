import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import type { JSONReport, JSONReportSuite } from '@playwright/test/reporter';
import { expect, it } from 'vitest';
import { judgeServerTests, SERVER_TAG, type Seen } from './server-tests.js';

const WEB = resolve(import.meta.dirname, '../..');

/** Every test under `suite`, in each project that has it, as if it had run and passed. */
function listed(suite: JSONReportSuite, path: string[] = []): Seen[] {
	const here = [...path, suite.title];
	return [
		...(suite.suites ?? []).flatMap((inner) => listed(inner, here)),
		...suite.specs.flatMap((spec) =>
			spec.tests.map((test): Seen => ({
				project: test.projectName,
				title: [...here, spec.title].join(' › '),
				// This report writes a tag without its `@`.
				tagged: spec.tags.includes(SERVER_TAG.slice(1)),
				outcome: 'expected',
				forWantOfAServer: false
			}))
		)
	];
}

// CI's runners each have some of the browser projects, so none of them can see that a project
// lacks a test the others have (a `testIgnore`, a condition on the project). The list of tests can.
it('every browser project has every test that needs a real server', { timeout: 60_000 }, () => {
	const environment = Object.fromEntries(
		Object.entries(process.env).filter(([name]) => !name.startsWith('OWNRMM_E2E_'))
	);
	const report = JSON.parse(
		execFileSync('pnpm', ['exec', 'playwright', 'test', '--list', '--reporter=json'], {
			cwd: WEB,
			encoding: 'utf8',
			env: environment,
			maxBuffer: 64 * 1024 * 1024
		})
	) as JSONReport;
	const { problems } = judgeServerTests({
		projects: report.config.projects.map((project) => project.name),
		tests: report.suites.flatMap((suite) => listed(suite)),
		required: true
	});
	expect(problems).toEqual([]);
});
