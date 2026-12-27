import { describe, expect, it } from 'vitest';
import {
	COMPLIANCE_STATUSES,
	complianceStatusMeta,
	DF56_STATES,
	df56StateMeta,
	formatComplianceValue,
	formatElapsedFrom,
	formatSettingLabel,
	formatStaleThresholdMinutes,
	POLICY_OWNERS,
	policyOwnerLabel,
	PUBLISHED_STALE_THRESHOLDS,
	runningModeLabel,
	staleReasonLabel,
	unknownReasonLabel
} from './compliance.ts';

describe('compliance helpers (DF-39, DF-56, DF-65, Q-50)', () => {
	it('covers all 6 compliance statuses with distinct stale and unknown entries', () => {
		expect(COMPLIANCE_STATUSES.map((s) => s.status)).toEqual([
			'compliant',
			'drifting',
			'failing',
			'not_applicable',
			'stale',
			'unknown'
		]);
		expect(complianceStatusMeta('stale').label).toBe('Stale');
		expect(complianceStatusMeta('unknown').label).toBe('Unknown');
		expect(complianceStatusMeta('failing').tone).toBe('critical');
		expect(complianceStatusMeta('compliant').tone).toBe('ok');
	});

	it('covers all 9 DF-56 states and all 6 DF-39 authorities', () => {
		expect(DF56_STATES).toHaveLength(9);
		expect(new Set(DF56_STATES.map((s) => s.state)).size).toBe(9);
		expect(df56StateMeta('managed_elsewhere').label).toBe('Managed elsewhere');
		expect(df56StateMeta('defender_off').tone).toBe('critical');

		expect(POLICY_OWNERS).toHaveLength(6);
		expect(policyOwnerLabel('group_policy')).toBe('Group Policy');
		expect(policyOwnerLabel('mdm')).toBe('MDM / Intune');
		expect(policyOwnerLabel('other_antivirus')).toBe('Other antivirus');
		expect(policyOwnerLabel('controlled_configuration')).toBe('Controlled configuration');
		expect(policyOwnerLabel('tamper_protection')).toBe('Tamper Protection');
		expect(policyOwnerLabel('unknown')).toBe('Unknown authority');
	});

	it('publishes Q-50 freshness thresholds and formats reasons and values safely', () => {
		expect(PUBLISHED_STALE_THRESHOLDS).toHaveLength(4);
		expect(formatStaleThresholdMinutes(1_980_000)).toBe('33 min');
		expect(formatStaleThresholdMinutes(3_960_000)).toBe('66 min');
		expect(formatStaleThresholdMinutes(7_920_000)).toBe('132 min');

		expect(staleReasonLabel('receipt_expired')).toContain('missed 2 scheduled reports');
		expect(staleReasonLabel('policy_superseded')).toContain('superseded');
		expect(staleReasonLabel('observation_expired')).toContain('Observation expired');
		expect(staleReasonLabel('offline_buffered')).toBe(
			'Collected offline (awaiting fresh connected report)'
		);
		expect(staleReasonLabel('ambiguous_observation_time')).toContain('Ambiguous');
		expect(unknownReasonLabel('never_reported')).toBe('Never reported');
		expect(unknownReasonLabel('no_policy_applied')).toBe('No verified policy applied');
		expect(runningModeLabel('active')).toBe('Active');
		expect(runningModeLabel('passive')).toBe('Passive');
		expect(runningModeLabel('off')).toBe('Off');

		expect(formatComplianceValue(null)).toBe('—');
		expect(formatComplianceValue(true)).toBe('Enabled (true)');
		expect(formatComplianceValue(false)).toBe('Disabled (false)');
		expect(formatComplianceValue('block')).toBe('block');
		expect(formatComplianceValue(['a', 'b'])).toBe('a, b');
	});

	it('formats elapsed observation age against evaluated_at_ms and readable setting names', () => {
		const now = 1_700_000_000_000;
		expect(formatElapsedFrom(null, now)).toBe('Never');
		expect(formatElapsedFrom(now - 45_000, now)).toBe('45s ago');
		expect(formatElapsedFrom(now - 70 * 60_000, now)).toBe('1h 10m ago');
		expect(formatElapsedFrom(now + 20_000, now)).toBe('20s ahead');
		expect(formatSettingLabel('realtime_protection')).toBe('Realtime Protection');
		expect(formatSettingLabel('asr_rule_5beb7efe')).toBe('ASR 5beb7efe');
	});
});
