import type { LastInput, TerminalOutcome } from './session.ts';

/**
 * How a terminal ended, for the operator (`docs/spec/terminal.md`, RT-48, RT-63). A reason is looked up in a closed list: no
 * text of the server's is shown.
 */

export type OutcomeWords = {
	tone: 'ok' | 'info' | 'warn' | 'critical';
	title: string;
	detail: string;
};

const MAYBE_STILL = 'The PC ends the shell by itself within 30 seconds.';

const ENDED: Readonly<Record<string, OutcomeWords>> = {
	operator_closed: { tone: 'ok', title: 'You closed the terminal.', detail: '' },
	idle: {
		tone: 'info',
		title: 'The terminal ended because nothing was typed for too long.',
		detail: 'Output does not count: only keys, a paste and Keep open do.'
	},
	life_over: {
		tone: 'info',
		title: 'The terminal reached its longest time.',
		detail: 'No terminal stays open longer, whatever happens in it.'
	},
	lease_expired: {
		tone: 'warn',
		title: 'The PC had not heard from the server in time and ended the terminal.',
		detail: 'The connection to the PC may be slow or broken.'
	},
	failed: {
		tone: 'critical',
		title: 'The terminal broke on the PC.',
		detail:
			'What ran in it was told to end. If this happens again, the agent’s log on the PC says more.'
	},
	agent_stopping: {
		tone: 'info',
		title: 'The agent on the PC is stopping.',
		detail: 'The PC may be shutting down, or its agent is being updated or removed.'
	},
	suspended: {
		tone: 'info',
		title: 'The PC went to sleep or has just woken.',
		detail: 'A terminal never lasts through that.'
	},
	server_stopping: {
		tone: 'info',
		title: 'The server is restarting.',
		detail: 'Try again in a minute.'
	},
	protocol_error: {
		tone: 'critical',
		title: 'The agent on the PC sent something that the server does not accept.',
		detail: 'The terminal was ended to be safe.'
	},
	agent_lost: {
		tone: 'warn',
		title: 'The PC is not connected any more.',
		detail: MAYBE_STILL
	},
	server_error: {
		tone: 'critical',
		title: 'The server could not check any more whether you may type here.',
		detail: 'It ended the terminal to be safe. Try again in a minute.'
	}
};

const REFUSED: Readonly<Record<string, OutcomeWords>> = {
	proof_needed: {
		tone: 'info',
		title: 'Your proof of identity grew too old while the terminal waited.',
		detail: 'Open it again to give a new one.'
	},
	busy: {
		tone: 'warn',
		title: 'There are too many open terminals.',
		detail: 'A PC can have two, an operator four, and the server sixteen. Close one and try again.'
	},
	device_offline: {
		tone: 'warn',
		title: 'The PC is not connected.',
		detail: 'A terminal opens only while its agent is connected.'
	},
	agent_outdated: {
		tone: 'warn',
		title: 'The agent on the PC is too old for a terminal.',
		detail: 'It needs an update first.'
	},
	unsupported: {
		tone: 'warn',
		title: 'This Windows cannot run a terminal.',
		detail: 'It needs Windows 10 version 1809, Windows Server 2019 or later.'
	},
	signed_mode: {
		tone: 'info',
		title: 'The PC is in signed-script mode, and opens no terminal for anybody.',
		detail: 'Sign a script for it, or connect with RustDesk.'
	},
	stopping: {
		tone: 'info',
		title: 'The agent on the PC is stopping.',
		detail: 'Try again when the PC is connected again.'
	},
	machine_busy: {
		tone: 'info',
		title: 'The PC is installing updates or a new agent.',
		detail: 'No terminal opens beside that. Try again when it is done.'
	},
	expired: {
		tone: 'warn',
		title: 'The PC took the request for one that is too old.',
		detail:
			'It opens none until its connection is a new one. Restart the agent’s service or the PC, and then try again.'
	},
	failed_to_start: {
		tone: 'critical',
		title: 'The shell did not start on the PC.',
		detail: 'The agent’s log on the PC says why.'
	},
	invalid: {
		tone: 'critical',
		title: 'The agent on the PC did not understand the request.',
		detail: 'Its version may not fit this server’s.'
	},
	no_answer: {
		tone: 'warn',
		title: 'The PC did not answer in time.',
		detail: 'The connection to the PC may be slow or broken.'
	},
	server_error: {
		tone: 'critical',
		title: 'The server could not open the terminal.',
		detail: 'Try again in a minute.'
	}
};

const LOST: OutcomeWords = {
	tone: 'warn',
	title: 'The connection to the server was lost.',
	detail: MAYBE_STILL
};

const own = (list: Readonly<Record<string, OutcomeWords>>, reason: string) =>
	Object.hasOwn(list, reason) ? list[reason] : undefined;

const NOT_OPENED: OutcomeWords = {
	tone: 'warn',
	title: 'The terminal could not be opened.',
	detail: 'The connection to the server failed before a shell was asked for. Nothing was started.'
};

/** RT-63, item 2. Ending the shell is the last thing that is typed into many, and nobody confirms it. */
function inputWords(outcome: TerminalOutcome, lastInput: LastInput): string {
	if (lastInput === 'not_sent') {
		return 'Not everything that you entered was sent: the end of it never reached the shell.';
	}
	const isExpected =
		outcome.kind === 'ended' && ['exited', 'operator_closed'].includes(outcome.reason);
	if (lastInput === 'confirmed' || isExpected) return '';
	return 'Whether the last that you entered reached the shell is not known.';
}

export function outcomeWords(
	outcome: TerminalOutcome,
	lastInput: LastInput = 'confirmed'
): OutcomeWords {
	const words = endWords(outcome);
	const more = inputWords(outcome, lastInput);
	return more === '' ? words : { ...words, detail: `${words.detail} ${more}`.trim() };
}

function endWords(outcome: TerminalOutcome): OutcomeWords {
	if (outcome.kind === 'refused') {
		return own(REFUSED, outcome.reason) ?? REFUSED.server_error!;
	}
	if (outcome.kind === 'ended') {
		const lost = outcome.outputDropped ? ' Its last output did not all arrive.' : '';
		if (outcome.reason === 'exited') {
			const code = outcome.exitCode === null ? '' : ` with code ${outcome.exitCode}`;
			return { tone: 'ok', title: `The shell ended${code}.`, detail: lost.trim() };
		}
		const words = own(ENDED, outcome.reason);
		if (!words) return LOST;
		return { ...words, detail: `${words.detail}${lost}`.trim() };
	}
	if (!outcome.asked && ![4401, 4403].includes(outcome.code)) return NOT_OPENED;
	switch (outcome.code) {
		case 4401:
			return {
				tone: 'info',
				title: 'Your session ended, and the terminal with it.',
				detail: 'Sign in again to open a new one.'
			};
		case 4403:
			return {
				tone: 'warn',
				title: 'You may not use a terminal on this PC any more.',
				detail:
					'Your role, this tenant’s settings or the PC itself changed. The terminal was ended at once.'
			};
		case 4400:
		case 4413:
		case 4429:
			return {
				tone: 'critical',
				title: 'The page and the server did not understand each other.',
				detail: 'The terminal was ended to be safe. Reload the page before you open another.'
			};
		case 1000:
			return { tone: 'ok', title: 'The terminal is closed.', detail: '' };
		default:
			return LOST;
	}
}

/** RT-27, RT-62: what ends soon, and when. */
export function endingSoonWords(reason: string, at: string): string {
	switch (reason) {
		case 'idle':
			return `Nothing has been typed for a while. The terminal ends at ${at}, unless you type or keep it open.`;
		case 'life_over':
			return `The terminal has almost reached its longest time. It ends at ${at}, whatever happens in it.`;
		default:
			return `Your session ends at ${at}, and the terminal with it.`;
	}
}
