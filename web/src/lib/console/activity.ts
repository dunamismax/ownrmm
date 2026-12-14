/**
 * Operator activity renewal (Q-45, Q-77; docs/security.md, section 12).
 *
 * `GET` requests never renew a session, so a tab that only polls ends at 60 minutes. When the
 * operator presses a key or activates a button and the console has sent nothing but reads for at
 * least one minute, it sends `POST /api/v1/session/activity` (`204`, no body) — never on a timer.
 */

export const ACTIVITY_INTERVAL_MS = 60_000;

export type ActivityOptions = {
	sendActivity: () => Promise<void>;
	now?: () => number;
	intervalMs?: number;
};

export class ActivityTracker {
	readonly #sendActivity: () => Promise<void>;
	readonly #now: () => number;
	readonly #intervalMs: number;
	#active = false;
	#lastWriteMs = 0;
	#inFlight = false;

	constructor({
		sendActivity,
		now = () => Date.now(),
		intervalMs = ACTIVITY_INTERVAL_MS
	}: ActivityOptions) {
		this.#sendActivity = sendActivity;
		this.#now = now;
		this.#intervalMs = intervalMs;
	}

	start(nowMs = this.#now()): void {
		this.#active = true;
		this.#lastWriteMs = nowMs;
		this.#inFlight = false;
	}

	stop(): void {
		this.#active = false;
		this.#inFlight = false;
	}

	/** Called whenever any non-GET/non-HEAD request is sent, which renews the session on the server. */
	recordWrite(nowMs = this.#now()): void {
		this.#lastWriteMs = nowMs;
	}

	/**
	 * Called on a real operator gesture (keydown or pointerdown). Sends `POST /api/v1/session/activity`
	 * only if the session is active, no activity ping is already in flight, and at least one minute
	 * has elapsed since the last unsafe request. Returns `true` when an activity request was started.
	 */
	onUserInteraction(nowMs = this.#now()): boolean {
		if (!this.#active || this.#inFlight) return false;
		if (nowMs - this.#lastWriteMs < this.#intervalMs) return false;
		this.#inFlight = true;
		this.#lastWriteMs = nowMs;
		void this.#sendActivity().finally(() => {
			this.#inFlight = false;
		});
		return true;
	}
}
