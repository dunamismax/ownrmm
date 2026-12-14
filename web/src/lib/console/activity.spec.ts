import { describe, expect, it, vi } from 'vitest';
import { ACTIVITY_INTERVAL_MS, ActivityTracker } from './activity.ts';

describe('ActivityTracker (Q-45, Q-77)', () => {
	it('never sends activity without user interaction, and sends once after 60s of reads-only', async () => {
		let now = 1_000_000;
		const sendActivity = vi.fn(async () => {});
		const tracker = new ActivityTracker({ sendActivity, now: () => now });

		// Inactive before start.
		expect(tracker.onUserInteraction()).toBe(false);
		expect(sendActivity).not.toHaveBeenCalled();

		tracker.start();
		// Less than 60s since sign-in: user interaction does not send an extra activity ping.
		now += ACTIVITY_INTERVAL_MS - 1;
		expect(tracker.onUserInteraction()).toBe(false);
		expect(sendActivity).not.toHaveBeenCalled();

		// Exactly 60s since sign-in: user interaction sends POST /api/v1/session/activity once.
		now += 1;
		expect(tracker.onUserInteraction()).toBe(true);
		expect(sendActivity).toHaveBeenCalledTimes(1);

		// Rapid second interaction does not spam the endpoint.
		now += 500;
		expect(tracker.onUserInteraction()).toBe(false);
		expect(sendActivity).toHaveBeenCalledTimes(1);
		await Promise.resolve();

		// A mutation resets the 60s clock.
		now += 50_000;
		tracker.recordWrite();
		now += 59_999;
		expect(tracker.onUserInteraction()).toBe(false);
		now += 1;
		expect(tracker.onUserInteraction()).toBe(true);
		expect(sendActivity).toHaveBeenCalledTimes(2);

		// After stop, interactions send nothing.
		tracker.stop();
		now += 120_000;
		expect(tracker.onUserInteraction()).toBe(false);
		expect(sendActivity).toHaveBeenCalledTimes(2);
	});

	it('deduplicates concurrent gestures while an activity request is in flight', async () => {
		let now = 100_000;
		let finish!: () => void;
		const sendActivity = vi.fn(
			() =>
				new Promise<void>((resolve) => {
					finish = resolve;
				})
		);
		const tracker = new ActivityTracker({ sendActivity, now: () => now });
		tracker.start();
		now += ACTIVITY_INTERVAL_MS;

		expect(tracker.onUserInteraction()).toBe(true);
		now += ACTIVITY_INTERVAL_MS;
		expect(tracker.onUserInteraction()).toBe(false);
		expect(sendActivity).toHaveBeenCalledTimes(1);

		finish();
		await Promise.resolve();
		now += ACTIVITY_INTERVAL_MS;
		expect(tracker.onUserInteraction()).toBe(true);
		expect(sendActivity).toHaveBeenCalledTimes(2);
	});
});
