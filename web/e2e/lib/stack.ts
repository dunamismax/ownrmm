import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { codeAt, STEP_SECONDS, stepAt } from '../../scripts/lib/totp.js';

/**
 * Whether this run has a real ownrmm-server behind the console's origin
 * (`OWNRMM_E2E_STACK=1`, playwright.config.ts). Without it, the tests that need one are skipped
 * and say so.
 */
export const STACK = process.env.OWNRMM_E2E_STACK === '1';
export const NO_STACK =
	'needs a real ownrmm-server: run with OWNRMM_E2E_STACK=1 and OWNRMM_TEST_DATABASE_URL set';
/**
 * The tag every such test carries, beside its skip: `test.describe(title, { tag: SERVER_TAG }, ...)`.
 * A run that must have a server (OWNRMM_E2E_STACK_REQUIRED=1, as CI's job for these tests sets)
 * fails unless every tagged test ran and passed in every browser project, and a run without a
 * server fails if it skipped an untagged test for want of one (e2e/lib/server-reporter.ts).
 */
export { SERVER_TAG } from '../../scripts/lib/server-tests.js';

type StackState = {
	origin: string;
	operatorPort: number;
	agentPort: number;
	operator: { email: string; name: string; password: string; totpSecret: string };
};

function statePath(): string {
	const path = process.env.OWNRMM_STACK_STATE ?? '';
	if (path === '') throw new Error('OWNRMM_STACK_STATE is not set');
	return path;
}

/** What scripts/serve-stack.js wrote for this run. It holds the operator's secrets: never print it. */
export function stackState(): StackState {
	return JSON.parse(readFileSync(statePath(), 'utf8')) as StackState;
}

const sleep = (milliseconds: number) => new Promise((done) => setTimeout(done, milliseconds));

/**
 * Calls `use` with a TOTP code the server will accept.
 *
 * A code is accepted once, and so is no code for an earlier time step (docs/security.md, section
 * 13). Every browser project signs in as the one operator bootstrap made, so the sign-ins of a run
 * take turns, across worker processes, and each takes the next step: the server accepts its own
 * step and one either side, so three go at once and each one after waits for the clock, as a
 * person waits for their authenticator's next code.
 */
export async function withFreshCode<T>(use: (code: string) => Promise<T>): Promise<T> {
	const lock = `${statePath()}.lock`;
	const last = `${statePath()}.totp`;
	const patience = Date.now() + 150_000;
	for (;;) {
		try {
			mkdirSync(lock);
			break;
		} catch {
			if (Date.now() > patience) throw new Error('another sign-in held its turn too long');
			await sleep(100);
		}
	}
	try {
		const now = Date.now();
		// The step before this one is still accepted, unless this step is about to end.
		const earliest =
			(now / 1000) % STEP_SECONDS < STEP_SECONDS - 10 ? stepAt(now) - 1 : stepAt(now);
		const step = existsSync(last)
			? Math.max(Number(readFileSync(last, 'utf8')) + 1, earliest)
			: earliest;
		// Spent whether or not the server accepts it: the next sign-in never tries it again.
		writeFileSync(last, String(step), { mode: 0o600 });
		while (stepAt(Date.now()) + 1 < step) await sleep(250);
		return await use(codeAt(stackState().operator.totpSecret, step));
	} finally {
		rmSync(lock, { recursive: true, force: true });
	}
}
