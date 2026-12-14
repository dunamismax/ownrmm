import { describe, expect, it } from 'vitest';
import type { EnrollmentTokenInfo } from '#lib/api/types.ts';
import {
	badgeClass,
	bitLockerSummary,
	deviceStatus,
	esuStatusBadge,
	formatKib,
	formatUtcDate,
	observationBadge,
	readinessCheckBadge,
	serviceStateBadge,
	shortId,
	smartBadge,
	timeSourceLabel,
	tokenStatus,
	triStateBadge
} from './format.ts';

function makeToken(overrides: Partial<EnrollmentTokenInfo> = {}): EnrollmentTokenInfo {
	return {
		id: '11111111-1111-4111-8111-111111111111',
		site_id: '22222222-2222-4222-8222-222222222222',
		max_uses: 5,
		uses: 1,
		created_by: '33333333-3333-4333-8333-333333333333',
		created_ms: 1_700_000_000_000,
		expires_ms: 1_700_086_400_000,
		revoked_ms: null,
		...overrides
	};
}

describe('console formatters (P1.8c)', () => {
	it('formats KiB capacities cleanly across KiB, MiB, GiB and TiB', () => {
		expect(formatKib(512)).toBe('512 KiB');
		expect(formatKib(1024 * 64)).toBe('64 MiB');
		expect(formatKib(1024 * 1024 * 16)).toBe('16.0 GiB');
		expect(formatKib(1024 * 1024 * 2048)).toBe('2.00 TiB');
		expect(formatKib(-1)).toBe('—');
	});

	it('formats UTC dates and short IDs deterministically', () => {
		expect(formatUtcDate(Date.UTC(2026, 11, 14))).toBe('2026-12-14');
		expect(formatUtcDate(null)).toBe('—');
		expect(shortId('abcdef12-3456-4789-abcd-ef0123456789')).toBe('abcdef12');
		expect(shortId('short')).toBe('short');
	});

	it('classifies device presence and revocation state', () => {
		expect(deviceStatus({ connected: true, revoked_ms: null })).toEqual({
			label: 'Online',
			tone: 'ok'
		});
		expect(deviceStatus({ connected: false, revoked_ms: null })).toEqual({
			label: 'Offline',
			tone: 'neutral'
		});
		expect(deviceStatus({ connected: true, revoked_ms: 123 })).toEqual({
			label: 'Revoked',
			tone: 'critical'
		});
		expect(deviceStatus({ connected: false, revoked: true })).toEqual({
			label: 'Revoked',
			tone: 'critical'
		});
	});

	it('classifies enrollment tokens in revoked -> expired -> exhausted -> active order', () => {
		const now = 1_700_000_100_000;
		expect(tokenStatus(makeToken(), now)).toEqual({ label: 'Active', tone: 'ok', active: true });
		expect(tokenStatus(makeToken({ uses: 5, max_uses: 5 }), now)).toEqual({
			label: 'Exhausted',
			tone: 'neutral',
			active: false
		});
		// Exact expiry boundary counts as expired.
		expect(tokenStatus(makeToken({ expires_ms: now }), now)).toEqual({
			label: 'Expired',
			tone: 'warn',
			active: false
		});
		// Revoked takes precedence over expired and exhausted.
		expect(
			tokenStatus(makeToken({ revoked_ms: now - 10, expires_ms: now - 1, uses: 5 }), now)
		).toEqual({
			label: 'Revoked',
			tone: 'critical',
			active: false
		});
	});

	it('maps observation, readiness, SMART, BitLocker and service states to clear labels and badge classes', () => {
		expect(badgeClass(observationBadge('not_applicable').tone)).toBe('badge');
		expect(observationBadge('access_denied')).toEqual({ label: 'Access denied', tone: 'warn' });
		expect(triStateBadge('yes')).toEqual({ label: 'Yes', tone: 'ok' });
		expect(readinessCheckBadge('fail')).toEqual({ label: 'Fail', tone: 'critical' });
		expect(esuStatusBadge('activated')).toEqual({ label: 'Activated', tone: 'ok' });
		expect(smartBadge('failing')).toEqual({ label: 'Failing', tone: 'critical' });
		expect(serviceStateBadge('running')).toEqual({ label: 'Running', tone: 'ok' });
		expect(bitLockerSummary('fully_encrypted', 'on', 'unlocked')).toBe(
			'fully encrypted (protection: on, unlocked)'
		);
		expect(timeSourceLabel('server_estimate')).toBe('server-estimated time');
		expect(timeSourceLabel('device_wall_clock')).toBe('device clock');
	});
});
