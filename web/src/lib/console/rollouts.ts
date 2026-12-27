import type {
	AgentRolloutBegins,
	AgentRolloutCount,
	AgentRolloutPassedOver,
	AgentRolloutPreviewResponse,
	AgentRolloutReachRing,
	AgentRolloutResponse,
	AgentRolloutRing,
	AgentRolloutState,
	AgentRolloutTargetInfo,
	AgentUpdateOutcomeInfo,
	DeviceAgentUpdateResponse,
	RolloutTargetState,
	SessionInfo
} from '#lib/api/types.ts';
import type { ConsoleApiError } from './api.ts';
import { formatDateTime, ringLabel, type BadgeTone } from './format.ts';
import { pcs } from './updates.ts';

/**
 * Rollouts of the agent's own releases (`UP-27`, `UP-32` to `UP-41`, `MT-193`, `MT-194`): what the server decided, in words.
 * Pure. The server decides everything. A reason that a PC gives is plain text, and one that is not known here is shown as it is.
 */

export const WAITING_HOURS_DEFAULT = 24;
export const WAITING_HOURS_MAX = 168;
/** The server takes at most so many at once (`MT-193`). */
export const MAX_ASIDE = 100;
export const MAX_OFFERS = 3;

const HOUR_MS = 3_600_000;

/** `MT-193`: a rollout is for every tenant at once, so it is no tenant's to see or to decide (`Q-179`). */
export function canRollOutAgent(session: SessionInfo | null): boolean {
	return session?.operator.is_super_admin === true;
}

export function isOpen(state: AgentRolloutState): boolean {
	return state === 'running' || state === 'paused';
}

export type Line = { tone: 'ok' | 'info' | 'warn' | 'critical'; text: string };

/** Why this server can roll nothing out (`PR-210`). It answers one word for both causes, so both are named. */
export const CANNOT_SERVE =
	'This server cannot hand out releases of the agent, so nothing can be rolled out. It needs a build that holds the release key, and a release store.';

// ------------------------------------------------------------------------------------------ states

export function rolloutStateLabel(state: AgentRolloutState): string {
	switch (state) {
		case 'running':
			return 'Running';
		case 'paused':
			return 'Paused';
		case 'finished':
			return 'Finished';
		case 'ended':
			return 'Ended';
	}
}

export function rolloutStateTone(state: AgentRolloutState): BadgeTone {
	switch (state) {
		case 'running':
			return 'info';
		case 'paused':
			return 'warn';
		case 'finished':
			return 'ok';
		case 'ended':
			return 'neutral';
	}
}

/** In the order in which they need somebody. */
export const TARGET_STATES: ReadonlyArray<RolloutTargetState> = [
	'rolled_back',
	'went_back',
	'failed',
	'refused',
	'missing',
	'offered',
	'waiting',
	'installed',
	'passed_over'
];

export function targetStateLabel(state: RolloutTargetState): string {
	switch (state) {
		case 'waiting':
			return 'Not offered yet';
		case 'offered':
			return 'Updating';
		case 'installed':
			return 'Installed';
		case 'failed':
			return 'Failed';
		case 'refused':
			return 'Refused';
		case 'missing':
			return 'No answer';
		case 'rolled_back':
			return 'Went back, or never proved it';
		case 'went_back':
			return 'Has a lower version again';
		case 'passed_over':
			return 'Passed over';
	}
}

/** `UP-23`, `UP-34`: it runs the new program only because the old one was damaged, and counts as if it had gone back. */
const NO_PREDECESSOR = 'no_predecessor';

/**
 * A PC of a rollout in a few words. An installed one has not passed before it was seen for long enough (`UP-33`). Numbers have no
 * reason, and `rolled_back` has two kinds, so their word fits both.
 */
export function targetBadge(pc: {
	state: RolloutTargetState;
	has_passed: boolean;
	reason?: string | null;
}): {
	label: string;
	tone: BadgeTone;
} {
	if (pc.has_passed) return { label: 'Passed', tone: 'ok' };
	const label = targetStateLabel(pc.state);
	switch (pc.state) {
		case 'rolled_back':
			if (!pc.reason) return { label, tone: 'critical' };
			return {
				label: pc.reason === NO_PREDECESSOR ? 'Never proved it' : 'Went back by itself',
				tone: 'critical'
			};
		case 'went_back':
			return { label, tone: 'critical' };
		case 'failed':
		case 'refused':
		case 'missing':
			return { label, tone: 'warn' };
		case 'offered':
			return { label, tone: 'info' };
		case 'installed':
			return { label: 'Installed, not passed yet', tone: 'info' };
		case 'waiting':
		case 'passed_over':
			return { label, tone: 'neutral' };
	}
}

export function countLabel(count: AgentRolloutCount): string {
	const { label } = targetBadge(count);
	return count.is_set_aside ? `${label}, set aside` : label;
}

/** The counts of a ring, those first that need somebody. */
export function orderedCounts(counts: ReadonlyArray<AgentRolloutCount>): AgentRolloutCount[] {
	const place = (count: AgentRolloutCount) =>
		TARGET_STATES.indexOf(count.state) * 4 +
		(count.has_passed ? 2 : 0) +
		(count.is_set_aside ? 1 : 0);
	return [...counts].sort((a, b) => place(a) - place(b));
}

// ------------------------------------------------------------------------------------------ reasons

/** Why an update ended before the new program ran, or could not begin (`UP-6`, `UP-7`, `UP-9`, `UP-13`, `UP-15`). */
const FAILED: Readonly<Record<string, string>> = {
	download: 'the download was cut off or took too long',
	size_mismatch: 'the file that arrived has the wrong size',
	hash_mismatch: 'the file that arrived is not the one that was signed',
	self_check: 'the new program did not pass its check on this PC',
	not_allowed:
		'Windows or a security product did not allow the new program to start. An administrator has to allow it there first',
	not_prepared: 'the PC could not prepare the update',
	never_idle: 'a job, a terminal or an installation kept the PC busy for 6 hours',
	disk_full: 'there is not enough free disk space',
	stop_timeout: 'the old program did not stop',
	swap_denied: 'Windows did not let the program be replaced',
	interrupted: 'the PC was cut off before the new program had started',
	superseded: 'another package was installed meanwhile',
	too_often: 'it has already tried three times in 24 hours',
	record_unreadable: 'its record of earlier updates cannot be read'
};

/** Why the old program was put back (`UP-21`), or counts as if it had been (`UP-23`, `UP-34`). */
const ROLLED_BACK: Readonly<Record<string, string>> = {
	not_started: 'Windows could not start the new program',
	exited: 'the new program ended by itself',
	timeout_connect: 'the new program did not reach the server in time',
	timeout_welcome: 'the server did not accept the new program in time',
	timeout_ack: 'the new program got no answer from the server in time',
	restarted: 'the PC restarted before the new program had proved itself',
	program_changed: 'something replaced the new program',
	record_unreadable: 'the record of the update could not be read',
	previously_failed: 'it had gone back from this version before',
	[NO_PREDECESSOR]:
		'it kept the new program only because the old one was damaged, so the new one has not proved itself'
};

/** Why a PC did not take the release itself (`UP-6`, `PR-100`). */
const REFUSED: Readonly<Record<string, string>> = {
	untrusted_key: 'it does not trust the key that signed the release',
	retired_key: 'the key that signed the release was retired on this PC',
	retires_signer: 'the release retires the key that signed it',
	signature: 'the signature does not fit',
	malformed: 'the release’s manifest cannot be read',
	format: 'the release’s manifest has a form that this agent does not know',
	size_bytes: 'the program is larger than an agent takes',
	target_triple: 'the program is for another kind of processor',
	not_newer: 'it runs this version or a higher one',
	min_version: 'a lower release has to be installed first',
	record_full: 'it has no room to remember the retired keys'
};

/** The one reason that goes with an installation (`UP-23`). */
const INSTALLED: Readonly<Record<string, string>> = {
	[NO_PREDECESSOR]: ROLLED_BACK[NO_PREDECESSOR] ?? ''
};

const PASSED_OVER: Readonly<Record<string, string>> = {
	newer: 'it runs a higher version',
	too_old: 'a lower release has to come first',
	no_program: 'the release has no program for its processor',
	by_hand: 'its agent cannot update itself, so its package has to be installed by hand'
};

function wordsOf(state: string): Readonly<Record<string, string>> {
	switch (state) {
		case 'failed':
			return FAILED;
		case 'rolled_back':
			return ROLLED_BACK;
		case 'refused':
			return REFUSED;
		case 'installed':
			return INSTALLED;
		case 'passed_over':
			return PASSED_OVER;
		default:
			return {};
	}
}

/** The reason of a state in words, or `null` if there is none to give. */
export function reasonText(
	state: RolloutTargetState | AgentUpdateOutcomeInfo['state'],
	reason: string | null
): string | null {
	if (reason !== null) {
		const words = wordsOf(state);
		return Object.hasOwn(words, reason) ? (words[reason] ?? null) : `the PC says “${reason}”`;
	}
	switch (state) {
		case 'rolled_back':
			return 'it went back from this version or a higher one before, or runs it only because the old program was damaged';
		case 'missing':
			return 'nothing was heard of it for 8 hours after the offer';
		case 'went_back':
			return 'it had this version, and then came back with a lower one';
		default:
			return null;
	}
}

/** What else a row of the list says: its reason, or when it can pass at the earliest (`UP-33`, item 3). */
export function targetDetail(
	pc: AgentRolloutTargetInfo,
	rollout: { state: AgentRolloutState; waiting_hours: number }
): string | null {
	if (pc.has_passed) return null;
	if (pc.state !== 'installed' || pc.installed_ms === null) return reasonText(pc.state, pc.reason);
	// Nobody looks at it any more once the rollout is over.
	if (!isOpen(rollout.state)) return null;
	if (pc.is_gone)
		return 'it was not seen for long enough before it was gone, so it cannot pass any more';
	const due = pc.installed_ms + rollout.waiting_hours * HOUR_MS;
	return pc.last_seen_ms !== null && pc.last_seen_ms >= due
		? 'it was not seen in the last 7 days, and passes when it is seen again'
		: `it passes when it is seen on this version at ${formatDateTime(due)} or later`;
}

// ------------------------------------------------------------------------------------------ what holds it up

const verb = (count: number, one: string, many: string) => (count === 1 ? one : many);

// The counts combine PCs that are gone or out of offers with those still in play (MT-192).
// Only give a waiting count when none of the set-aside rows is ambiguous (UP-39, UP-40).
function waitingAside(rings: ReadonlyArray<AgentRolloutRing>): number | null {
	let waiting = 0;
	for (const { counts } of rings) {
		for (const { is_set_aside, state, pcs } of counts) {
			if (!is_set_aside || pcs === 0) continue;
			if (state === 'offered' || state === 'failed' || state === 'missing') return null;
			if (state === 'waiting') waiting += pcs;
		}
	}
	return waiting;
}

/** What is going on, the most pressing first. Each line is something that the server said, and none is a guess. */
export function situation(detail: AgentRolloutResponse, canServe: boolean): Line[] {
	const { rollout, rings } = detail;
	if (rollout.state === 'finished') {
		return [{ tone: 'ok', text: 'Finished. Nothing more is offered.' }];
	}
	if (rollout.state === 'ended') {
		return [
			{
				tone: 'info',
				text: 'Ended by a person. Nothing more is offered. A PC that had begun its update can still finish it, and is then shown here.'
			}
		];
	}
	const lines: Line[] = [];
	if (detail.is_stopped) {
		lines.push({
			tone: 'critical',
			text: 'Stopped. No PC in any ring is offered anything. A stop on the version also prevents new rings from opening. Setting a PC aside clears only its own block. If a target rolled back because it could not connect, that version stays stopped. Earlier versions must wait unless a release above all stopped versions has passed its canary checks.'
		});
	}
	if (rollout.state === 'paused') {
		lines.push({
			tone: 'warn',
			text: 'Paused. Nothing is offered and no ring opens. Updates that have begun go on.'
		});
	}
	if (!canServe) lines.push({ tone: 'critical', text: CANNOT_SERVE });
	else if (detail.is_program_missing) {
		lines.push({
			tone: 'warn',
			text: 'A program of this version is not in the release store at the moment. The PCs that need it wait until it is back.'
		});
	}
	const next = rings.findIndex((ring) => ring.opened_ms === null);
	const before = next === -1 ? rings : rings.slice(0, next);
	const blocking = before.reduce((sum, ring) => sum + ring.blocking, 0);
	const nextRing = rings[next];
	// A version stop prevents opening a ring, but a rollout with every ring open can finish (UP-36, UP-40).
	const isMoving = rollout.state === 'running' && canServe;
	if (!nextRing) {
		if (blocking > 0) {
			const words = `Every ring is open. ${pcs(blocking)} ${verb(blocking, 'has', 'have')} not passed yet.`;
			lines.push({ tone: 'info', text: words });
			return lines;
		}
		const waiting = waitingAside(rings);
		if (waiting === null || (waiting > 0 && detail.is_stopped)) {
			lines.push({
				tone: 'info',
				text: 'Every ring is open. If an update is still pending for a PC set aside, it can keep the rollout open. You can start another rollout once this one finishes or you end it.'
			});
		} else if (waiting > 0) {
			lines.push({
				tone: 'info',
				text: `Every ring is open, and nothing holds the rollout up. ${pcs(waiting)} that ${verb(waiting, 'is', 'are')} set aside may still get the version, so it can stay open until then. Nobody can start another one before it has finished or a person ends it.`
			});
		} else if (isMoving) {
			lines.push({
				tone: 'info',
				text:
					'Every ring is open, and nothing is left to wait for. The server finishes the rollout by itself.' +
					(detail.is_stopped ? ' Finishing does not lift a stop on the version.' : '')
			});
		}
		return lines;
	}
	const name = ringLabel(nextRing.ring);
	if (blocking > 0) {
		lines.push({
			tone: 'info',
			text:
				`${pcs(blocking)} ${verb(blocking, 'holds', 'hold')} the ring ${name} up.` +
				(detail.is_stopped ? '' : ' It opens when each of them has passed or is set aside.')
		});
	}
	if (!detail.is_proven) {
		lines.push({
			tone: 'info',
			text:
				blocking > 0
					? 'No PC of the ring Canary counts as passed at the moment, and one has to.'
					: `No PC of the ring Canary counts as passed at the moment, so the ring ${name} does not open. If none can pass any more, end the rollout.`
		});
	} else if (blocking === 0 && isMoving && !detail.is_stopped) {
		lines.push({
			tone: 'info',
			text: `Nothing holds the ring ${name} up. The server opens it by itself, within minutes.`
		});
	}
	return lines;
}

/** Only a PC that holds something up can be set aside to any effect (`UP-35`). */
export function canSetAside(pc: AgentRolloutTargetInfo, rollout: AgentRolloutState): boolean {
	return isOpen(rollout) && pc.is_blocking;
}

export function asidePc(pc: AgentRolloutTargetInfo) {
	return {
		tenant_id: pc.tenant_id,
		device_id: pc.device_id,
		state: pc.state,
		state_reason: pc.reason
	};
}

// ------------------------------------------------------------------------------------------ starting one

/** Reads the waiting time. `null` if it is not a whole number of 0 to 168. */
export function parseWaitingHours(text: string): number | null {
	const typed = text.trim();
	if (!/^\d{1,3}$/.test(typed)) return null;
	const hours = Number(typed);
	return hours <= WAITING_HOURS_MAX ? hours : null;
}

export function waitingText(hours: number): string {
	if (hours === 0) return 'as soon as it is seen again';
	return `${hours} ${verb(hours, 'hour', 'hours')} after it was installed`;
}

export function reachOf(ring: AgentRolloutReachRing): number {
	return ring.waiting + ring.installed + ring.rolled_back;
}

export function passedOverText({ reason, pcs: count }: AgentRolloutPassedOver): string {
	switch (reason) {
		case 'by_hand':
			return `${pcs(count)} ${verb(count, 'runs', 'run')} an agent that cannot update itself. Install the package there by hand.`;
		case 'newer':
			return `${pcs(count)} already ${verb(count, 'runs', 'run')} a higher version.`;
		case 'too_old':
			return `${pcs(count)} ${verb(count, 'needs', 'need')} a lower release first.`;
		case 'no_program':
			return `${pcs(count)} ${verb(count, 'has', 'have')} a processor that this release has no program for.`;
	}
}

/** What speaks against starting it, as the server would say it (`UP-32`, item 5; `Q-200`). */
export function startBlocked(preview: AgentRolloutPreviewResponse): string | null {
	return preview.has_canary
		? null
		: 'It cannot start: no PC of the ring Canary can prove this version. Put a PC into that ring first, on its own page.';
}

/** Those that would stop it at once (`UP-32`, item 4). */
export function startWarning(preview: AgentRolloutPreviewResponse): string | null {
	const count = preview.rings.reduce((sum, ring) => sum + ring.rolled_back, 0);
	if (count === 0) return null;
	return `${pcs(count)} went back from this version or a higher one before, or never proved it. ${verb(count, 'That PC holds', 'Those PCs hold')} up the rollout until ${verb(count, 'it is', 'they are')} set aside. Setting a PC aside does not lift a stop on the version. A release with a higher number is the better way.`;
}

export function rolloutRefusal(error: ConsoleApiError): string {
	if (error.status === 409 && error.code === 'conflict') {
		return 'Something changed since this was shown, so nothing was done. Look at the new numbers and decide again.';
	}
	if (error.status === 404) return 'This rollout or one of its PCs is not there any more.';
	return error.message;
}

// ------------------------------------------------------------------------------------------ one PC

export function outcomeLabel(outcome: AgentUpdateOutcomeInfo): { label: string; tone: BadgeTone } {
	switch (outcome.state) {
		case 'installed':
			return outcome.reason === NO_PREDECESSOR
				? { label: 'Installed, never proved', tone: 'warn' }
				: { label: 'Installed', tone: 'ok' };
		case 'failed':
			return { label: 'Failed', tone: 'warn' };
		case 'rolled_back':
			return { label: 'Went back by itself', tone: 'critical' };
	}
}

/**
 * Why a PC is barred from a version (`UP-27`). Its last outcome is a newer one once it has reported something else, and then the
 * reason is gone.
 */
export function barredReason(answer: DeviceAgentUpdateResponse): string {
	const { barred_version, outcome, rollout } = answer;
	const isAbout = (state: string, version: string) =>
		state === 'rolled_back' && version === barred_version;
	const known =
		outcome && isAbout(outcome.state, outcome.version)
			? outcome.reason
			: rollout && isAbout(rollout.state, rollout.version)
				? rollout.reason
				: null;
	const words = known === null ? null : reasonText('rolled_back', known);
	return words === null
		? 'It went back from that version. The server does not know the reason any more, or was never told.'
		: `It went back from that version: ${words}.`;
}

/** Whether something is known to begin with a rollout, and not only that nobody can say it (`UP-44`). */
export function knowsBeginning(begins: AgentRolloutBegins | null): boolean {
	return begins !== null && begins.install + begins.restart > 0;
}

/** What begins on these PCs with the version, if it can install Windows updates (`UP-44`). `null` where nothing does. */
export function beginsText(begins: AgentRolloutBegins | null): string[] | null {
	if (!begins) return null;
	const { install, restart, not_known } = begins;
	if (install + restart + not_known === 0) return null;
	const lines = [];
	if (install > 0)
		lines.push(
			`At most ${pcs(install)} would begin to install updates in the next maintenance window. Where the policy holds Windows’ own updating, Windows stops installing by itself.`
		);
	if (restart > 0) {
		lines.push(
			`At most ${pcs(restart)} would begin to restart by policy, with the notice that it promises.`
		);
	}
	if (not_known > 0) lines.push(`For ${pcs(not_known)} nobody can say it now.`);
	return lines;
}
