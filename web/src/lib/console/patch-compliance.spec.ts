import { describe, expect, it } from 'vitest';
import type { PatchComplianceDeviceRow, PatchStateCounts } from '#lib/api/types.ts';
import {
	COMMERCIAL_ESU_CAVEAT,
	esuCoverageDetail,
	evidenceLifecycleMeta,
	formatExceptionSummary,
	formatLatencyDays,
	formatLatencyShare,
	formatServicingRelease,
	formatTargetDays,
	LATENCY_SEVERITY_ROWS,
	latencyBucketMeta,
	latencyShareTone,
	outcomeOperationLabel,
	outcomeStateMeta,
	outsideReasonLabel,
	parseTargetDaysInput,
	PATCH_DEVICE_STATES,
	PATCH_SERVICING_STATUSES,
	patchControlLabel,
	patchDeviceStateMeta,
	patchServicingMeta,
	patchStateCount,
	pendingRebootCauseLabel,
	pendingRebootReasonLabel,
	RESTART_NOT_OBSERVED_GUIDANCE,
	restartPolicyLabel,
	restartProblemMeta,
	restartStateMeta,
	storedEvidenceText,
	unknownServicingReasonLabel,
	unverifiedDetailNotes,
	updateManagerLabel,
	WSUS_NOTHING_MISSING_NOTE,
	wsusUnverifiedNote
} from './patch-compliance.ts';

function sampleDeviceRow(
	overrides: Partial<PatchComplianceDeviceRow> = {}
): PatchComplianceDeviceRow {
	return {
		tenant_id: 't1',
		tenant_name: 'Harbour Clinic',
		site_id: 's1',
		site_name: 'Main',
		device_id: 'd1',
		hostname: 'CLINIC-PC-01',
		ring: 'standard',
		connected: true,
		last_seen_ms: 1_700_000_000_000,
		enrolled_ms: 1_690_000_000_000,
		revoked_ms: null,
		agent_removed_ms: null,
		state: 'current',
		servicing: {
			status: 'serviced',
			product: 'windows_11',
			edition_group: 'pro',
			version: '24H2',
			build: '26100.2000',
			servicing_end_date: '2026-10-13',
			coverage_ends_exclusive_ms: null,
			esu_year: null,
			esu_current_program_year: null,
			esu_observed_status: null,
			esu_observed_year: null,
			consumer_esu_caveat: false,
			unknown_reason: null
		},
		unreadable_report: false,
		last_complete_scan_observed_ms: 1_700_000_000_000,
		last_complete_scan_time_source: 'server_estimate',
		last_complete_scan_received_ms: 1_700_000_000_000,
		last_snapshot_observed_ms: 1_700_000_000_000,
		last_snapshot_received_ms: 1_700_000_000_000,
		snapshot_current: true,
		snapshot_incomplete: [],
		latest_attempt: null,
		source: 'microsoft_update',
		manager: 'none',
		control: 'enforce',
		control_held_reason: null,
		restart_policy: 'notify',
		next_window: null,
		missed_window: null,
		last_restart: null,
		missing_count: 0,
		missing_past_target_count: 0,
		restart_pending: false,
		restart_state: 'none',
		restart_problem: null,
		latency: {
			met: 0,
			missed: 0,
			not_due: 0,
			outside: 0,
			missed_with_exception: 0,
			share_basis_points: null
		},
		...overrides
	};
}

describe('patch-compliance helpers (WU-101 to WU-112, WU-157, Q-125)', () => {
	it('keeps current as the ONLY green WU-104 state and never renders out_of_servicing as green', () => {
		expect(PATCH_DEVICE_STATES).toHaveLength(8);
		expect(PATCH_DEVICE_STATES.map((s) => s.state)).toEqual([
			'out_of_servicing',
			'never_scanned',
			'stale',
			'unverified',
			'behind',
			'restart_pending',
			'waiting',
			'current'
		]);

		const greenStates = PATCH_DEVICE_STATES.filter((s) => s.tone === 'ok').map((s) => s.state);
		expect(greenStates).toEqual(['current']);
		expect(patchDeviceStateMeta('out_of_servicing').tone).toBe('critical');
		expect(patchServicingMeta('out_of_servicing').tone).toBe('critical');
		expect(patchServicingMeta('esu_covered').tone).toBe('info');
		expect(PATCH_SERVICING_STATUSES).toHaveLength(4);
	});

	it('maps PatchStateCounts cleanly across all eight states', () => {
		const counts: PatchStateCounts = {
			total_devices: 36,
			out_of_servicing: 1,
			never_scanned: 2,
			stale: 3,
			unverified: 4,
			behind: 5,
			restart_pending: 6,
			waiting: 7,
			current: 8
		};
		const sum = PATCH_DEVICE_STATES.reduce((acc, s) => acc + patchStateCount(counts, s.state), 0);
		expect(sum).toBe(counts.total_devices);
	});

	it('shows the exact WSUS unverified note when nothing is offered behind WSUS or external manager (WU-104)', () => {
		const wsusRow = sampleDeviceRow({
			state: 'unverified',
			source: 'wsus',
			manager: 'source_only',
			missing_count: 0
		});
		expect(wsusUnverifiedNote(wsusRow)).toBe(WSUS_NOTHING_MISSING_NOTE);
		expect(unverifiedDetailNotes(wsusRow)).toContain('Nothing missing that its server offers');

		const elsewhereRow = sampleDeviceRow({
			state: 'unverified',
			source: 'microsoft_update',
			manager: 'elsewhere',
			missing_count: 0
		});
		expect(wsusUnverifiedNote(elsewhereRow)).toBe(WSUS_NOTHING_MISSING_NOTE);

		const missingOnWsus = sampleDeviceRow({
			state: 'unverified',
			source: 'wsus',
			missing_count: 2
		});
		expect(wsusUnverifiedNote(missingOnWsus)).toBeNull();

		const unreadableRow = sampleDeviceRow({
			state: 'unverified',
			unreadable_report: true,
			snapshot_incomplete: ['paused']
		});
		const notes = unverifiedDetailNotes(unreadableRow);
		expect(notes.some((n) => n.includes('could not be read'))).toBe(true);
		expect(notes.some((n) => n.includes('Incomplete scan'))).toBe(true);
	});

	it('formats 12-month latency share as "No data" (never "100%") when null (WU-106)', () => {
		expect(formatLatencyShare({ share_basis_points: null })).toBe('No data');
		expect(latencyShareTone({ share_basis_points: null, missed: 0 })).toBe('neutral');

		expect(formatLatencyShare({ share_basis_points: 10_000 })).toBe('100%');
		expect(latencyShareTone({ share_basis_points: 10_000, missed: 0 })).toBe('ok');

		expect(formatLatencyShare({ share_basis_points: 8_750 })).toBe('87.5%');
		expect(latencyShareTone({ share_basis_points: 8_750, missed: 1 })).toBe('warn');

		expect(formatLatencyShare({ share_basis_points: 6_667 })).toBe('66.67%');
		expect(latencyShareTone({ share_basis_points: 6_667, missed: 2 })).toBe('critical');

		expect(formatLatencyShare({ share_basis_points: 0 })).toBe('0%');
		expect(formatLatencyDays(null)).toBe('—');
		expect(formatLatencyDays(1)).toBe('1 day');
		expect(formatLatencyDays(14)).toBe('14 days');
		expect(formatTargetDays(null)).toBe('No target');
		expect(formatTargetDays(30)).toBe('30 days');
		expect(formatExceptionSummary({ missed: 0, missed_with_exception: 0 })).toBe('—');
		expect(formatExceptionSummary({ missed: 3, missed_with_exception: 1 })).toBe('1 of 3 missed');
	});

	it('validates tenant latency target inputs strictly to blank or 1..=365 (MT-290)', () => {
		expect(parseTargetDaysInput('')).toEqual({ ok: true, value: null });
		expect(parseTargetDaysInput('   ')).toEqual({ ok: true, value: null });
		expect(parseTargetDaysInput('1')).toEqual({ ok: true, value: 1 });
		expect(parseTargetDaysInput('14')).toEqual({ ok: true, value: 14 });
		expect(parseTargetDaysInput('365')).toEqual({ ok: true, value: 365 });

		expect(parseTargetDaysInput('0').ok).toBe(false);
		expect(parseTargetDaysInput('366').ok).toBe(false);
		expect(parseTargetDaysInput('-5').ok).toBe(false);
		expect(parseTargetDaysInput('14.5').ok).toBe(false);
		expect(parseTargetDaysInput('abc').ok).toBe(false);
	});

	it('highlights restart_not_observed with plain manual-restart guidance (WU-110, WU-157)', () => {
		const meta = restartProblemMeta('restart_not_observed');
		expect(meta.tone).toBe('critical');
		expect(meta.label).toBe('Restart not observed');
		expect(meta.guidance).toBe(RESTART_NOT_OBSERVED_GUIDANCE);
		expect(meta.guidance.toLowerCase()).toContain('somebody has to restart');

		expect(restartProblemMeta('session_away').tone).toBe('warn');
		expect(restartProblemMeta('notice_failed').tone).toBe('warn');
		expect(restartProblemMeta('restart_refused').tone).toBe('critical');
		expect(restartProblemMeta('still_required').tone).toBe('warn');
		expect(restartStateMeta('noticing').tone).toBe('info');
		expect(pendingRebootCauseLabel('ownrmm')).toContain('OwnRMM');
		expect(pendingRebootReasonLabel('cbs')).toContain('Servicing');
	});

	it('labels unknown release dates, ESU caveats, and servicing metadata without internal rule IDs', () => {
		const allOperatorStrings = [
			COMMERCIAL_ESU_CAVEAT,
			WSUS_NOTHING_MISSING_NOTE,
			RESTART_NOT_OBSERVED_GUIDANCE,
			storedEvidenceText(null, null),
			storedEvidenceText('microsoft_dated', Date.UTC(2026, 11, 8)),
			storedEvidenceText('published', Date.UTC(2026, 11, 8)),
			storedEvidenceText('server_deployed', Date.UTC(2026, 11, 8)),
			outsideReasonLabel('no_release_date'),
			outsideReasonLabel('released_before_enrollment'),
			evidenceLifecycleMeta('missing').label,
			evidenceLifecycleMeta('no_longer_offered').label,
			latencyBucketMeta('outside').label,
			outcomeOperationLabel('install'),
			outcomeStateMeta('verified').label,
			updateManagerLabel('elsewhere'),
			patchControlLabel('held', 'wua_stuck'),
			restartPolicyLabel('window_only'),
			unknownServicingReasonLabel('unmatched_release'),
			formatServicingRelease(sampleDeviceRow().servicing),
			...PATCH_DEVICE_STATES.flatMap((s) => [s.label, s.shortDescription]),
			...PATCH_SERVICING_STATUSES.flatMap((s) => [s.label, s.shortDescription]),
			...LATENCY_SEVERITY_ROWS.flatMap((r) => [r.label, r.note ?? ''])
		];

		expect(storedEvidenceText(null, null)).toContain('Unknown date');
		expect(COMMERCIAL_ESU_CAVEAT).toContain('consumer');
		expect(
			esuCoverageDetail({
				...sampleDeviceRow().servicing,
				status: 'out_of_servicing',
				consumer_esu_caveat: true,
				esu_observed_status: 'unknown'
			})
		).toContain('ESU coverage unknown');
		expect(
			esuCoverageDetail({
				...sampleDeviceRow().servicing,
				status: 'out_of_servicing',
				consumer_esu_caveat: true,
				esu_observed_status: 'absent'
			})
		).toContain('No active commercial ESU');
		expect(
			esuCoverageDetail({
				...sampleDeviceRow().servicing,
				status: 'esu_covered',
				consumer_esu_caveat: false,
				esu_observed_status: 'activated',
				esu_year: 2
			})
		).toBeNull();
		for (const text of allOperatorStrings) {
			expect(text).not.toMatch(/\b(?:AL|D|DF|IN|MT|OA|PR|Q|TM|WU)-\d+\b/);
		}
	});
});
