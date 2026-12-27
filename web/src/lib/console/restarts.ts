import type {
	DeviceInventory,
	JobInfo,
	JobRestart,
	JobState,
	JobSummary,
	LastRestartInfo,
	RequestedRestartInfo
} from '#lib/api/types.ts';
import type { ConsoleApiError } from './api.ts';
import { formatDateTime, jobStateBadge, jobStateDescription, type BadgeTone } from './format.ts';
import { hresultText } from './updates.ts';

/**
 * Restarting one PC because an operator asks for it (`WU-93`, `WU-172` to `WU-179`, `MT-260` to `MT-264`): the words for what
 * is refused and for what became of it. Pure. A reason that this console does not know is shown as it came.
 */

/** How many requests a PC takes up in 24 hours (`WU-176`). */
export const MAX_RESTARTS_A_DAY = 4;

export function isRestart(job: Pick<JobSummary, 'kind'>): boolean {
	return job.kind === 'restart';
}

/** Whether the PC says that it is a server. `null` while nobody knows. */
export function isServer(inventory: Pick<DeviceInventory, 'os'>): boolean | null {
	const name = inventory.os?.data.os.name;
	return name ? /\bserver\b/i.test(name) : null;
}

/** Why a PC does not restart on request (`MT-261`, `PR-302`). A sentence without its full stop. */
export function restartReasonText(reason: string): string {
	switch (reason) {
		case 'observe':
			return 'The policy of this PC only observes updates, so OwnRMM does not restart it either';
		case 'no_policy':
			return 'No policy for Windows updates reaches this PC, and OwnRMM restarts only a PC that has one';
		case 'managed_elsewhere':
			return 'Something else manages the updates of this PC, or it cannot tell';
		case 'unknown_setting':
			return 'The policy says something of the notice that the agent does not know';
		case 'too_many':
			return `The PC has taken up ${MAX_RESTARTS_A_DAY} requests in the last 24 hours, and takes no more`;
		case 'cancelled':
			return 'The request was cancelled';
		case 'out_of_time':
			return 'The time was over before it could restart';
		case 'notice_too_long':
			return 'Its policy promises people more notice than any request can wait for';
		default:
			return `The PC gave the reason “${reason}”`;
	}
}

/** What was in the way last, for `out_of_time`. */
export function restartBlockedText(blocked: string): string {
	switch (blocked) {
		case 'settling':
			return 'Windows could still be finishing updates of before its last start';
		case 'boot_unnamed':
			return 'the agent could not tell when Windows started';
		case 'work_running':
			return 'a script, a terminal, an install or an update of the agent was running';
		case 'windows_busy':
			return 'Windows was installing something, or did not say';
		case 'session_away':
			return 'somebody is signed in and away';
		case 'snoozed':
			return 'somebody at the PC asked for more time';
		case 'notice_failed':
			return 'the notice could not be shown, or was lost';
		case 'restart_refused':
			return 'Windows refused to restart';
		case 'too_little_time':
			return 'people could not have had their whole time any more';
		default:
			return `the PC says “${blocked}”`;
	}
}

/** `Finished` would read as if the PC had restarted. Only `restarted` says that (`MT-264`). */
export function restartBadge(
	state: JobState,
	restart: JobRestart | null
): { label: string; tone: BadgeTone } {
	switch (restart?.result) {
		case 'restarted':
			return { label: 'Restarted', tone: 'ok' };
		case 'not_observed':
			return { label: 'Not seen to restart', tone: 'warn' };
		case 'not_restarted':
			return state === 'cancelled'
				? jobStateBadge(state)
				: { label: 'Not restarted', tone: 'warn' };
		default:
			return state === 'finished' ? { label: 'Finished', tone: 'neutral' } : jobStateBadge(state);
	}
}

/** What is known of the request, in words. */
export function restartJobDescription(state: JobState, job: JobInfo): string {
	const end = job.restart;
	const cancelRequested = job.cancelled_ms !== null && job.cancelled_ms !== undefined;
	const cancelResolved = job.cancel_resolved_ms !== null && job.cancel_resolved_ms !== undefined;
	switch (end?.result) {
		case 'restarted':
			if (cancelRequested) {
				return cancelResolved
					? 'The PC has restarted before a cancellation request took effect.'
					: 'The PC has restarted after a cancellation was requested. Cancellation resolution has not been recorded.';
			}
			return 'The PC has restarted.';
		case 'not_observed':
			if (cancelRequested) {
				return cancelResolved
					? 'The agent asked Windows for the restart, or was about to, before a cancellation request took effect, and did not see it happen within ten minutes. The PC can still restart.'
					: 'The agent asked Windows for the restart, or was about to, after a cancellation was requested, and did not see it happen within ten minutes. Cancellation resolution has not been recorded; the PC can still restart.';
			}
			return 'The agent asked Windows for the restart, or was about to, and did not see it happen within ten minutes. The PC can still restart.';
		case 'not_restarted': {
			const last =
				end.blocked === null ? '' : ` Last in the way: ${restartBlockedText(end.blocked)}.`;
			const code = end.error === null ? '' : ` Windows gave the error ${hresultText(end.error)}.`;
			const cancelNote =
				cancelRequested && end.reason !== 'cancelled'
					? cancelResolved
						? ' Cancellation was requested earlier.'
						: ' Cancellation was requested earlier and resolution has not been recorded.'
					: '';
			return `The PC did not restart. ${restartReasonText(end.reason ?? 'unknown')}.${last}${code}${cancelNote}`;
		}
	}
	switch (state) {
		case 'acknowledged':
			return cancelRequested && !cancelResolved
				? 'Cancellation has been requested and is awaiting delivery and resolution on the PC.'
				: 'The PC has it, and begins as soon as it holds the policy that is in force now.';
		case 'granted':
			return cancelRequested
				? cancelResolved
					? 'The PC may begin. Cancellation was requested earlier; waiting for the final outcome.'
					: 'The PC may begin. Cancellation has been requested and is awaiting delivery and resolution on the PC; it stops the restart only if the request reaches the PC before Windows accepts it.'
				: 'The PC may begin.';
		case 'running':
			return cancelRequested
				? cancelResolved
					? 'The PC is working on the restart request. Cancellation was requested earlier; waiting for the final outcome.'
					: 'Cancellation has been requested and is awaiting delivery and resolution on the PC. The restart stops only if the request reaches the PC before Windows accepts it.'
				: 'The PC is telling the people who are signed in, or waits until it may restart.';
		case 'finished':
			if (cancelRequested) {
				return cancelResolved
					? 'The PC has answered after a cancellation was requested, and this server cannot read what became of it.'
					: 'The PC has answered after a cancellation was requested, and this server cannot read what became of it. Cancellation resolution has not been recorded.';
			}
			return 'The PC has answered, and this server cannot read what became of it.';
		case 'cancelled':
			return cancelRequested && !cancelResolved
				? 'Cancelled before starting. Cleanup cancellation is awaiting delivery and resolution on the PC.'
				: 'Cancelled.';
		case 'failed_to_start':
			return 'The PC could not begin.';
		case 'interrupted':
			return 'The agent stopped before it had asked Windows, and restarts nothing for this request any more. A restart since then was not its doing.';
		case 'expired':
			return 'The PC did not begin in time, and does not restart for it now.';
		default:
			return jobStateDescription(state, job);
	}
}

/** How a request stands that runs, by the last report of the PC (`PR-303`). */
export function restartNowText(now: RequestedRestartInfo): string {
	const people =
		now.signed_in === null
			? null
			: `${now.signed_in === 1 ? '1 person is' : `${now.signed_in} people are`} signed in, ${now.away ?? 0} of them away.`;
	const until = now.until_ms === null ? '' : ` until ${formatDateTime(now.until_ms)}`;
	const more =
		now.snoozes_used === 0 ? null : `More time was asked for ${times(now.snoozes_used)}.`;
	return [stateText(now, until), people, more].filter(Boolean).join(' ');
}

const times = (count: number) => (count === 1 ? 'once' : `${count} times`);

function stateText({ state, problem }: RequestedRestartInfo, until: string): string {
	switch (state) {
		case 'noticing':
			return `The notice is on the screen${until}.`;
		case 'snoozed':
			return `Somebody asked for more time${until}.`;
		case 'restarting':
			return 'The PC is about to restart.';
	}
	switch (problem) {
		case 'session_away':
			return 'It waits for somebody who is away.';
		case 'restart_refused':
			return 'Windows refused to restart. It is tried again.';
		case 'notice_failed':
			return 'The notice was lost. The next one comes later.';
		default:
			return 'It waits until it may show the notice.';
	}
}

/** Which restart of the PC was OwnRMM's, and what came after it (`PR-304`). It says nothing that nobody knows. */
export function lastRestartText(last: LastRestartInfo | null): string {
	if (last === null) return 'None that its agent knows of';
	const when = formatDateTime(last.asked_ms);
	const why =
		last.kind === 'request'
			? 'because an operator asked for it'
			: last.kind === 'policy'
				? 'by its policy'
				: `for the reason “${last.kind}”`;
	if (last.result !== 'restarted') {
		const since = last.started_again ? ' It has started since, and nobody knows why.' : '';
		return `${when}, ${why}: Windows was asked, and the agent did not see the PC restart.${since}`;
	}
	const after = last.started_again
		? ' The PC has started again since then. OwnRMM did not ask Windows for that: an update that was finishing, a script or a person can have caused it.'
		: '';
	return `${when}, ${why}.${after}`;
}

export function awaySessionsText(away: string): string {
	switch (away) {
		case 'wait':
			return 'The PC waits for people who are signed in and away';
		case 'after_notice':
			return 'People who are away get the same time, and lose what is not saved';
		default:
			return away;
	}
}

/** Words for a refusal of the request (`MT-261`). Others keep the server’s own. */
export function restartRefusalText(error: ConsoleApiError): string {
	switch (error.code) {
		case 'restart_refused':
			return 'The PC would refuse this now, so nothing was asked of it. The reason stands above.';
		case 'restart_open':
			return 'Somebody has asked this PC to restart already, and that has no end yet. It is in the list of jobs.';
		case 'restart_unsupported':
			return 'The agent on this PC does not restart it on request.';
		case 'device_agent_removed':
			return 'The agent was removed from this PC.';
		case 'conflict':
			return 'This PC has been revoked, or the request was changed. Nothing was asked of it.';
		default:
			return error.message;
	}
}
