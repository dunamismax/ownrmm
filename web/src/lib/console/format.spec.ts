import { describe, expect, it } from 'vitest';
import type { EnrollmentTokenInfo, JobState, ScriptParameter } from '#lib/api/types.ts';
import {
	badgeClass,
	bitLockerSummary,
	compatibleOsFamilies,
	decodeOutputChunk,
	deviceStatus,
	esuStatusBadge,
	formatBytes,
	formatKib,
	formatUninstallActor,
	formatUtcDate,
	generateRequestId,
	isAgentRemoved,
	isFinalJobState,
	jobAgentRemovedMessage,
	jobStateBadge,
	jobStateDescription,
	observationBadge,
	parseBoundedIntegerInput,
	readinessCheckBadge,
	serviceStateBadge,
	shortId,
	smartBadge,
	timeSourceLabel,
	tokenStatus,
	triStateBadge,
	uninstallActorKindLabel,
	uninstallConflictMessage,
	uninstallMechanismLabel,
	uninstallRequestStatusLabel,
	uninstallRequestSummary,
	uninstallSourceLabel,
	validateScriptParameterValue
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

	it('classifies all 14 PR-155 job states, decodes base64url chunks, and validates typed script parameters (P1.8d)', () => {
		const nonFinal: JobState[] = ['queued', 'sent', 'acknowledged', 'granted', 'running'];
		const finalStates: JobState[] = [
			'finished',
			'timed_out',
			'cancelled',
			'failed_to_start',
			'interrupted',
			'expired',
			'refused',
			'lost',
			'revoked'
		];
		for (const state of nonFinal) {
			expect(isFinalJobState(state), state).toBe(false);
			expect(jobStateBadge(state).label.length).toBeGreaterThan(0);
			expect(jobStateDescription(state).length).toBeGreaterThan(0);
		}
		for (const state of finalStates) {
			expect(isFinalJobState(state), state).toBe(true);
			expect(jobStateBadge(state).label.length).toBeGreaterThan(0);
			expect(jobStateDescription(state).length).toBeGreaterThan(0);
		}
		expect(jobStateBadge('finished', 0)).toEqual({ label: 'Finished', tone: 'ok' });
		expect(jobStateBadge('finished', 2)).toEqual({ label: 'Finished (exit 2)', tone: 'warn' });
		expect(jobStateDescription('refused', { refusal_reason: 'unsupported' })).toContain(
			'unsupported'
		);
		// MT-167: an end that the check on the PC decided is not the end that the state's name suggests.
		expect(jobStateDescription('interrupted', { check_reason: 'already_used' })).toContain(
			'did not run it'
		);
		expect(jobStateDescription('lost', { restore_lost_ms: 1 })).toContain('restore quarantine');
		expect(jobStateDescription('lost')).toContain('PR-139');
	});

	it('distinguishes cancellation request from delivery/resolution across script states (F255, PR-148, PR-156)', () => {
		const requestedAt = 1_700_000_000_000;
		const resolvedAt = 1_700_000_005_000;

		// Non-final states with pending cancellation (`cancelled_ms` set, `cancel_resolved_ms` null)
		// must report a pending request without claiming it was already sent to the device.
		for (const state of ['queued', 'sent', 'acknowledged', 'granted', 'running'] as const) {
			const text = jobStateDescription(state, {
				cancelled_ms: requestedAt,
				cancel_resolved_ms: null
			});
			expect(text, state).toMatch(/cancellation.*requested/i);
			expect(text, state).toMatch(/awaiting delivery and resolution/i);
			expect(text, state).not.toContain('sent to the device');
			expect(text, state).not.toMatch(/\b(?:PR|MT|AL|TM|OA|DF|IN)-\d+/);
		}

		// Late completion after a cancellation request: unresolved vs resolved.
		const lateUnresolved = jobStateDescription('finished', {
			cancelled_ms: requestedAt,
			cancel_resolved_ms: null
		});
		expect(lateUnresolved).toContain('Completed on the target device');
		expect(lateUnresolved).toMatch(/cancellation was requested/i);
		expect(lateUnresolved).toMatch(/resolution has not been recorded/i);
		expect(lateUnresolved).not.toContain('sent to the device');

		const lateResolved = jobStateDescription('finished', {
			cancelled_ms: requestedAt,
			cancel_resolved_ms: resolvedAt
		});
		expect(lateResolved).toContain('Completed on the target device');
		expect(lateResolved).toMatch(/before a cancellation request took effect/i);

		// Pre-grant cancel: sent/acknowledged (`cancel_resolved_ms: null`) vs queued (`cancel_resolved_ms` set).
		const preGrantUnresolved = jobStateDescription('cancelled', {
			cancelled_ms: requestedAt,
			cancel_resolved_ms: null
		});
		expect(preGrantUnresolved).toMatch(/cancelled before starting/i);
		expect(preGrantUnresolved).toMatch(/awaiting delivery and resolution/i);

		const preGrantResolved = jobStateDescription('cancelled', {
			cancelled_ms: requestedAt,
			cancel_resolved_ms: requestedAt
		});
		expect(preGrantResolved).toBe('Cancelled by an operator before completing.');
		expect(preGrantResolved).not.toMatch(/awaiting delivery/i);

		// Healthy controls without cancellation remain unchanged.
		expect(jobStateDescription('granted')).toBe(
			'Single-use start grant issued; waiting for process startup confirmation.'
		);
		expect(jobStateDescription('running')).toBe('Running on the target device.');
		expect(jobStateDescription('finished')).toBe('Completed on the target device.');
	});

	it('continues validating OS families, byte formatting, output decoding, and script parameters (P1.8d)', () => {
		expect(compatibleOsFamilies('powershell')).toEqual(['windows']);
		expect(compatibleOsFamilies('osascript')).toEqual(['macos']);
		expect(compatibleOsFamilies('bash')).toEqual(['macos', 'linux']);
		expect(formatBytes(512)).toBe('512 B');
		expect(formatBytes(2048)).toBe('2.0 KiB');
		expect(formatBytes(2 * 1024 * 1024)).toBe('2.00 MiB');

		const encoded = Buffer.from('<script>alert(1)</script>\n✓', 'utf8').toString('base64url');
		expect(decodeOutputChunk(encoded)).toEqual({
			text: '<script>alert(1)</script>\n✓',
			byteLength: 29
		});

		const intParam: ScriptParameter = {
			name: 'COUNT',
			type: 'integer',
			description: 'Count',
			required: true,
			secret: false,
			min: 1,
			max: 10
		};
		expect(validateScriptParameterValue(intParam, '')).toContain('required');
		expect(validateScriptParameterValue(intParam, 'abc')).toContain('integer');
		expect(validateScriptParameterValue(intParam, '11')).toContain('at most 10');
		expect(validateScriptParameterValue(intParam, '5')).toBeNull();

		const choiceParam: ScriptParameter = {
			name: 'MODE',
			type: 'choice',
			description: 'Mode',
			required: true,
			secret: false,
			choices: ['quick', 'full']
		};
		expect(validateScriptParameterValue(choiceParam, 'invalid')).toContain('quick, full');
		expect(validateScriptParameterValue(choiceParam, 'quick')).toBeNull();

		expect(generateRequestId()).toMatch(
			/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
		);
	});

	it('parses Svelte 5 numeric input bindings safely across numbers, strings, null, and bounds', () => {
		// Svelte 5 binds JS numbers on edited <input type="number"> and null when cleared.
		expect(parseBoundedIntegerInput(60, { min: 1, max: 86_400 })).toEqual({
			status: 'ok',
			value: 60
		});
		expect(parseBoundedIntegerInput(65_536, { min: 0, max: 262_144 })).toEqual({
			status: 'ok',
			value: 65_536
		});
		expect(parseBoundedIntegerInput(0, { min: 0, max: 262_144 })).toEqual({
			status: 'ok',
			value: 0
		});
		expect(parseBoundedIntegerInput(-0, { min: 0, max: 262_144 })).toEqual({
			status: 'ok',
			value: 0
		});
		expect(parseBoundedIntegerInput(-42)).toEqual({ status: 'ok', value: -42 });

		// Strings (initial values or whitespace-padded input)
		expect(parseBoundedIntegerInput('300', { min: 1, max: 86_400 })).toEqual({
			status: 'ok',
			value: 300
		});
		expect(parseBoundedIntegerInput('  65536  ', { min: 0, max: 262_144 })).toEqual({
			status: 'ok',
			value: 65_536
		});
		expect(parseBoundedIntegerInput('-10', { min: -100, max: 100 })).toEqual({
			status: 'ok',
			value: -10
		});

		// Cleared / empty inputs must report empty (never coerce "" to 0 or throw on null.trim())
		expect(parseBoundedIntegerInput(null, { min: 0, max: 262_144 })).toEqual({ status: 'empty' });
		expect(parseBoundedIntegerInput(undefined, { min: 0, max: 262_144 })).toEqual({
			status: 'empty'
		});
		expect(parseBoundedIntegerInput('', { min: 0, max: 262_144 })).toEqual({ status: 'empty' });
		expect(parseBoundedIntegerInput('   ', { min: 0, max: 262_144 })).toEqual({
			status: 'empty'
		});

		// Out-of-range and non-integer inputs
		expect(parseBoundedIntegerInput(0, { min: 1, max: 86_400 })).toEqual({ status: 'invalid' });
		expect(parseBoundedIntegerInput(86_401, { min: 1, max: 86_400 })).toEqual({
			status: 'invalid'
		});
		expect(parseBoundedIntegerInput(60.5, { min: 1, max: 86_400 })).toEqual({ status: 'invalid' });
		expect(parseBoundedIntegerInput(Number.NaN, { min: 0, max: 10 })).toEqual({
			status: 'invalid'
		});
		expect(parseBoundedIntegerInput(Number.POSITIVE_INFINITY)).toEqual({ status: 'invalid' });
		expect(parseBoundedIntegerInput(Number.MAX_SAFE_INTEGER + 1)).toEqual({ status: 'invalid' });
		expect(parseBoundedIntegerInput('60.5', { min: 1, max: 86_400 })).toEqual({
			status: 'invalid'
		});
		expect(parseBoundedIntegerInput('1e3', { min: 1, max: 86_400 })).toEqual({ status: 'invalid' });
		expect(parseBoundedIntegerInput('abc', { min: 1, max: 86_400 })).toEqual({ status: 'invalid' });
		expect(parseBoundedIntegerInput('99999999999999999999')).toEqual({ status: 'invalid' });
	});

	it('classifies agent_removed separately from offline/online/revoked and formats uninstall actors with Unknown fallback (P2.6f, MT-141, PR-184)', () => {
		expect(isAgentRemoved({ agent_removed_ms: undefined })).toBe(false);
		expect(isAgentRemoved({ agent_removed_ms: null })).toBe(false);
		expect(isAgentRemoved({ agent_removed_ms: 1_800_000_000_000 })).toBe(true);

		expect(
			deviceStatus({ connected: false, revoked_ms: null, agent_removed_ms: 1_800_000_000_000 })
		).toEqual({
			label: 'Agent removed',
			tone: 'warn'
		});
		expect(
			deviceStatus({ connected: true, revoked_ms: null, agent_removed_ms: 1_800_000_000_000 })
		).toEqual({
			label: 'Agent removed',
			tone: 'warn'
		});
		// Revoked takes precedence if a removed device is later revoked (MT-139.1).
		expect(
			deviceStatus({
				connected: false,
				revoked_ms: 1_800_000_005_000,
				agent_removed_ms: 1_800_000_000_000
			})
		).toEqual({
			label: 'Revoked',
			tone: 'critical'
		});
		// Silent device without confirmed agent_removed_ms stays Offline.
		expect(deviceStatus({ connected: false, revoked_ms: null })).toEqual({
			label: 'Offline',
			tone: 'neutral'
		});

		// Actor formatting and Unknown fallback.
		expect(formatUninstallActor(null)).toBe('Unknown');
		expect(formatUninstallActor(undefined)).toBe('Unknown');
		expect(
			formatUninstallActor({
				kind: 'unknown',
				operator_id: null,
				operator_display_name: null,
				name: null,
				sid: null
			})
		).toBe('Unknown');
		expect(
			formatUninstallActor({
				kind: 'operator',
				operator_id: '12345678-1111-4111-8111-111111111111',
				operator_display_name: 'Alice Admin',
				name: null,
				sid: null
			})
		).toBe('Alice Admin');
		expect(
			formatUninstallActor({
				kind: 'operator',
				operator_id: '12345678-1111-4111-8111-111111111111',
				operator_display_name: null,
				name: null,
				sid: null
			})
		).toBe('Operator (12345678)');
		expect(
			formatUninstallActor({
				kind: 'windows_account',
				operator_id: null,
				operator_display_name: null,
				name: 'CONTOSO\\jdoe',
				sid: 'S-1-5-21-1001'
			})
		).toBe('CONTOSO\\jdoe');
		expect(
			formatUninstallActor({
				kind: 'windows_account',
				operator_id: null,
				operator_display_name: null,
				name: '   ',
				sid: null
			})
		).toBe('Unknown');
		expect(
			formatUninstallActor({
				kind: 'system',
				operator_id: null,
				operator_display_name: null,
				name: null,
				sid: 'S-1-5-18'
			})
		).toBe('System');

		// Operator-facing labels and messages carry zero internal rule IDs.
		const sampleRequest = {
			id: 'req-1',
			device_id: 'dev-1',
			requested_by: 'op-1',
			requested_by_display_name: 'Alice Admin',
			status: 'pending' as const,
			requested_at_ms: 1_800_000_000_000,
			dispatched_at_ms: null,
			resolved_at_ms: null
		};
		const operatorTexts = [
			uninstallSourceLabel('local'),
			uninstallSourceLabel('remote_operator'),
			uninstallMechanismLabel('cli'),
			uninstallMechanismLabel('script'),
			uninstallMechanismLabel('msi'),
			uninstallMechanismLabel('service_command'),
			uninstallMechanismLabel('unknown'),
			uninstallActorKindLabel('operator'),
			uninstallActorKindLabel('windows_account'),
			uninstallActorKindLabel('unix_user'),
			uninstallActorKindLabel('system'),
			uninstallActorKindLabel('unknown'),
			uninstallRequestStatusLabel('pending'),
			uninstallRequestStatusLabel('confirmed'),
			uninstallRequestStatusLabel('superseded_local'),
			uninstallRequestStatusLabel('device_revoked'),
			uninstallRequestStatusLabel('tenant_archived'),
			uninstallConflictMessage('device_already_removed') ?? '',
			uninstallConflictMessage('device_revoked') ?? '',
			uninstallConflictMessage('conflict') ?? '',
			jobAgentRemovedMessage('device_agent_removed') ?? '',
			uninstallRequestSummary({
				request: sampleRequest,
				already_pending: false,
				dispatched: true,
				device_connected: true,
				agent_supports_uninstall: true
			}),
			uninstallRequestSummary({
				request: sampleRequest,
				already_pending: false,
				dispatched: false,
				device_connected: false,
				agent_supports_uninstall: null
			}),
			uninstallRequestSummary({
				request: sampleRequest,
				already_pending: true,
				dispatched: false,
				device_connected: true,
				agent_supports_uninstall: false
			})
		];
		expect(uninstallConflictMessage('other_code')).toBeNull();
		expect(jobAgentRemovedMessage('other_code')).toBeNull();
		for (const text of operatorTexts) {
			expect(text.length).toBeGreaterThan(0);
			expect(text).not.toMatch(/\b(?:PR|MT|AL|TM|OA|DF|IN)-\d+/);
		}
	});
});
