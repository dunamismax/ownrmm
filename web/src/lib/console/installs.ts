import type { JobInfo, JobState, JobSummary, JobUpdate, OutcomeState } from '#lib/api/types.ts';
import type { ConsoleApiError } from './api.ts';
import { isFinalJobState, jobStateBadge, jobStateDescription, type BadgeTone } from './format.ts';
import { hresultText } from './updates.ts';

/**
 * Installing Windows updates on one PC by name (`WU-92`, `WU-140` to `WU-147`, `MT-195` to `MT-198`): the words for what is
 * refused and for what became of each update. Pure. A reason that this console does not know is shown as it came.
 */

/** The most that one request may name. */
export const MAX_INSTALL_UPDATES = 64;

export function isInstall(job: Pick<JobSummary, 'kind'>): boolean {
	return job.kind === 'install_updates';
}

export function installSourceLabel(job: Pick<JobSummary, 'updates'>): string {
	const count = job.updates?.length ?? 0;
	return `Windows updates (${count})`;
}

/** Why an update is not installed on request (`WU-141`, `WU-143`). */
export function installReasonText(reason: string): string {
	switch (reason) {
		case 'observe':
			return 'The policy of this PC only observes updates';
		case 'managed_elsewhere':
			return 'Something else manages the updates of this PC, or it cannot tell';
		case 'wua_unavailable':
			return 'Windows’ update service is not there';
		case 'wua_stuck':
			return 'Windows’ update service does not answer';
		case 'unknown_setting':
			return 'The policy has a value that this agent does not know';
		case 'not_offered':
			return 'Windows does not offer this revision now';
		case 'excluded':
			return 'OwnRMM never installs betas, feature updates and updates of an unknown kind';
		case 'held':
			return 'It is on hold, or part of it could not be read';
		case 'declined':
			return 'It is declined';
		case 'superseded':
			return 'A newer update replaces it';
		case 'restart_first':
			return 'The PC has to restart first, which this does not do';
		case 'needs_attention':
			return 'It needs a person at the PC, or its licence terms are not accepted';
		case 'low_disk':
			return 'The system drive is too full';
		case 'out_of_time':
			return 'The time was over before it could begin';
		case 'cancelled':
			return 'The request was cancelled before it could begin';
		default:
			return `The PC gave the reason “${reason}”`;
	}
}

/** What was in the way last, for `out_of_time` (`WU-143`). */
export function installBlockedText(blocked: string): string {
	switch (blocked) {
		case 'rescan_required':
			return 'a new search for updates had to come first';
		case 'clock_uncertain':
			return 'the PC was not sure of the time';
		case 'busy':
			return 'Windows was installing something else';
		case 'restart_first':
			return 'the PC had to restart first';
		case 'metered':
			return 'the connection costs money';
		case 'journal':
			return 'the agent could not write its record';
		case 'boot_unknown':
			return 'the agent could not tell when Windows started';
		case 'script_running':
			return 'a script was running';
		case 'not_downloaded':
			return 'it was not downloaded yet';
		case 'paused':
			return 'somebody paused updates on the PC';
		default:
			return `the PC says “${blocked}”`;
	}
}

/** `Finished` in green would read as if the updates were installed (`MT-198`). */
export function installStateBadge(state: JobState): { label: string; tone: BadgeTone } {
	return state === 'finished' ? { label: 'Finished', tone: 'neutral' } : jobStateBadge(state);
}

const SETTLED: ReadonlySet<OutcomeState> = new Set<OutcomeState>([
	'downloaded',
	'failed',
	'not_installed',
	'not_started',
	'superseded',
	'verified'
]);

/** Whether the PC can still say something new about one of the updates. */
export function awaitsReports(updates: ReadonlyArray<JobUpdate>): boolean {
	return updates.some(
		({ outcome_id, outcome }) =>
			outcome_id !== null && (outcome === null || !SETTLED.has(outcome.state))
	);
}

type Ending = { label: string; tone: BadgeTone; detail: string | null };

/** What is known of one update of a request. Only a search that found it installed says so (`WU-35`). */
export function installEnding(update: JobUpdate, state: JobState): Ending {
	if (update.outcome) {
		const { operation, hresult } = update.outcome;
		const ending =
			operation === 'download'
				? downloadEnding(update.outcome.state)
				: outcomeEnding(update.outcome.state);
		const code = hresult === null ? null : `Windows gave the error ${hresultText(hresult)}.`;
		return { ...ending, detail: [ending.detail, code].filter(Boolean).join(' ') || null };
	}
	if (update.outcome_id !== null) {
		return {
			label: 'Tried',
			tone: 'info',
			detail: 'The PC has not reported yet how it ended.'
		};
	}
	if (update.reason !== null) {
		const last =
			update.blocked === null ? '' : `. Last in the way: ${installBlockedText(update.blocked)}`;
		return {
			label: 'Not tried',
			tone: 'warn',
			detail: `${installReasonText(update.reason)}${last}.`
		};
	}
	return isFinalJobState(state)
		? { label: 'No answer', tone: 'neutral', detail: 'The PC said nothing about it.' }
		: { label: 'Waiting', tone: 'neutral', detail: null };
}

function downloadEnding(state: OutcomeState): Ending {
	return state === 'downloaded'
		? { label: 'Downloaded only', tone: 'warn', detail: 'It is on the PC and was not installed.' }
		: { label: 'Not downloaded', tone: 'critical', detail: 'The download did not succeed.' };
}

function outcomeEnding(state: OutcomeState): Ending {
	switch (state) {
		case 'verified':
			return { label: 'Installed', tone: 'ok', detail: null };
		case 'installed_unverified':
			return {
				label: 'Not confirmed yet',
				tone: 'info',
				detail: 'Windows says that it is installed. The next search confirms it.'
			};
		case 'restart_pending':
			return { label: 'Needs a restart', tone: 'warn', detail: 'It is not finished before that.' };
		case 'failed':
			return { label: 'Failed', tone: 'critical', detail: null };
		case 'not_started':
			return { label: 'Not started', tone: 'critical', detail: 'Windows did not begin with it.' };
		case 'not_installed':
			return {
				label: 'Not installed',
				tone: 'critical',
				detail: 'A search found that it is missing.'
			};
		case 'superseded':
			return { label: 'Replaced', tone: 'neutral', detail: 'Something newer is installed.' };
		case 'downloaded':
			return { label: 'Downloaded only', tone: 'warn', detail: null };
		case 'unknown':
		case 'unresolved':
			return {
				label: 'Not known',
				tone: 'warn',
				detail: 'Nobody can say yet whether it is installed.'
			};
	}
}

/** The state of the job in words. `finished` says nothing of the updates (`PR-232`). */
export function installJobDescription(state: JobState, job: JobInfo): string {
	const cancelRequested = job.cancelled_ms !== null && job.cancelled_ms !== undefined;
	const cancelResolved = job.cancel_resolved_ms !== null && job.cancel_resolved_ms !== undefined;
	switch (state) {
		case 'acknowledged':
			return cancelRequested && !cancelResolved
				? 'Cancellation has been requested and is awaiting delivery and resolution on the PC.'
				: 'The PC has it, and begins as soon as it holds the policy that is in force now.';
		case 'granted':
			return cancelRequested
				? cancelResolved
					? 'The PC may begin. Cancellation was requested earlier; waiting for the final outcome.'
					: 'The PC may begin. Cancellation has been requested and is awaiting delivery and resolution on the PC. An install that has begun goes on, and later updates stop only once the request reaches the PC.'
				: 'The PC may begin.';
		case 'running':
			return cancelRequested
				? cancelResolved
					? 'The PC is working on it. Cancellation was requested earlier; waiting for the final outcome.'
					: 'Cancellation has been requested and is awaiting delivery and resolution on the PC. An install that has begun goes on, and later updates stop only once the request reaches the PC.'
				: 'The PC is working on it.';
		case 'finished':
			if (cancelRequested) {
				return cancelResolved
					? 'The PC has answered after a cancellation was requested. What became of each update stands below.'
					: 'The PC has answered after a cancellation was requested, and cancellation resolution has not been recorded. What became of each update stands below.';
			}
			return 'The PC has answered. What became of each update stands below.';
		case 'cancelled':
			return cancelRequested && !cancelResolved
				? 'Cancelled before starting. Cleanup cancellation is awaiting delivery and resolution on the PC; what had begun by then stands below.'
				: 'Cancelled. What had begun by then stands below.';
		case 'failed_to_start':
			return 'The PC could not begin.';
		case 'interrupted':
			return 'The PC or its agent stopped meanwhile. What had begun by then is in the reports of the PC.';
		case 'expired':
			return 'The PC did not begin in time, and does not begin now.';
		default:
			return jobStateDescription(state, job);
	}
}

/** Words for a refusal of the request (`MT-197`). Others keep the server's own. */
export function installRefusalText(error: ConsoleApiError): string {
	switch (error.code) {
		case 'install_refused':
			return 'One of these cannot be installed now, so nothing was asked of the PC. The list below says which and why.';
		case 'install_unsupported':
			return 'The agent on this PC does not install updates on request.';
		case 'device_agent_removed':
			return 'The agent was removed from this PC.';
		case 'conflict':
			return 'This PC has been revoked, or the request was changed. Nothing was asked of it.';
		default:
			return error.message;
	}
}
