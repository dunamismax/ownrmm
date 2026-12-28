import { describe, expect, it } from 'vitest';
import type {
	DeviceRemoteAccessSummary,
	RustDeskIdProblem,
	RustDeskObservationStatus,
	RustDeskRelayVerdictCode,
	RustDeskServiceState,
	TenantRemoteAccessPolicyResponse
} from '#lib/api/types.ts';
import {
	DEFAULT_RUSTDESK_PORT,
	evidenceSourceLabel,
	formatRustDeskEndpoint,
	formatRustDeskLaunchUri,
	isCanonicalRustDeskClientId,
	isRemoteAccessObservationStale,
	isValidRustDeskPublicKey,
	normalizeRustDeskHost,
	parseRustDeskLaunchUri,
	parseRustDeskPort,
	parseUnapprovedRemoteAccessDetail,
	REMOTE_ACCESS_FUTURE_SKEW_MS,
	remoteAccessPolicyChanged,
	RUSTDESK_CONNECT_SECURITY_NOTE,
	RUSTDESK_RELAY_STALE_AFTER_MS,
	rustDeskConnectErrorMessage,
	rustDeskIdText,
	rustDeskRelayAttention,
	rustDeskServiceAttention,
	rustDeskServiceLabel,
	rustDeskStatusBadge,
	rustDeskVerdictBadge,
	validateRustDeskRelayDraft
} from './remote-access.ts';

const RULE_ID_RE = /\b(?:PR|MT|AL|TM|OA|DF|IN)-\d+/;

describe('remote-access normalization, validation, freshness, and detail parsing (P2.6)', () => {
	it('normalizes canonical RustDesk hosts and rejects malformed inputs (PR-190.2)', () => {
		expect(normalizeRustDeskHost('RustDesk.Example.COM.')).toBe('rustdesk.example.com');
		expect(normalizeRustDeskHost('  relay-01.corp.example  ')).toBe('relay-01.corp.example');
		expect(normalizeRustDeskHost('192.0.2.10')).toBe('192.0.2.10');
		expect(normalizeRustDeskHost('2001:DB8::1')).toBe('2001:db8::1');
		expect(normalizeRustDeskHost('::1')).toBe('::1');

		// Trailing dot on IPv4 or all-numeric TLD is rejected cleanly.
		expect(normalizeRustDeskHost('192.0.2.10.')).toBeNull();
		expect(normalizeRustDeskHost('192.0.2.999')).toBeNull();
		expect(normalizeRustDeskHost('host.123')).toBeNull();

		// Schemes, paths, ports, spaces, leading hyphens, empty strings rejected.
		expect(normalizeRustDeskHost('')).toBeNull();
		expect(normalizeRustDeskHost('https://rustdesk.example.com')).toBeNull();
		expect(normalizeRustDeskHost('rustdesk.example.com:21116')).toBeNull();
		expect(normalizeRustDeskHost('rustdesk.example.com/path')).toBeNull();
		expect(normalizeRustDeskHost('-bad.example.com')).toBeNull();
		expect(normalizeRustDeskHost('bad host.example.com')).toBeNull();
		expect(normalizeRustDeskHost('a'.repeat(254))).toBeNull();
	});

	it('validates strict ports, public keys, and complete RustDesk relay drafts (PR-190.3, PR-190.4, MT-143)', () => {
		expect(parseRustDeskPort('21116')).toBe(DEFAULT_RUSTDESK_PORT);
		expect(parseRustDeskPort('1')).toBe(1);
		expect(parseRustDeskPort('65535')).toBe(65535);
		expect(parseRustDeskPort('0')).toBeNull();
		expect(parseRustDeskPort('021116')).toBeNull();
		expect(parseRustDeskPort('65536')).toBeNull();
		expect(parseRustDeskPort('abc')).toBeNull();

		expect(isValidRustDeskPublicKey('SyntheticPubKey1234567890+/=_-')).toBe(true);
		expect(isValidRustDeskPublicKey('')).toBe(false);
		expect(isValidRustDeskPublicKey('has space')).toBe(false);
		expect(isValidRustDeskPublicKey('k'.repeat(129))).toBe(false);

		// Disabled relay returns valid null regardless of stale text inputs.
		expect(
			validateRustDeskRelayDraft({
				enabled: false,
				host: 'invalid://url',
				port: '0',
				publicKey: ''
			})
		).toEqual({ valid: true, relay: null, errors: {} });

		// Enabled relay normalizes valid fields.
		expect(
			validateRustDeskRelayDraft({
				enabled: true,
				host: '  Relay.Example.COM. ',
				port: '21116',
				publicKey: '  SyntheticKey+/=  '
			})
		).toEqual({
			valid: true,
			relay: {
				host: 'relay.example.com',
				port: 21116,
				public_key: 'SyntheticKey+/='
			},
			errors: {}
		});

		// Enabled relay rejects missing public key / invalid host / invalid port with field errors.
		const invalid = validateRustDeskRelayDraft({
			enabled: true,
			host: 'https://bad.example.com',
			port: '70000',
			publicKey: ''
		});
		expect(invalid.valid).toBe(false);
		expect(invalid.errors.host).toBeTruthy();
		expect(invalid.errors.port).toBeTruthy();
		expect(invalid.errors.publicKey).toBeTruthy();
		expect(invalid.errors.host).not.toMatch(RULE_ID_RE);
		expect(invalid.errors.port).not.toMatch(RULE_ID_RE);
		expect(invalid.errors.publicKey).not.toMatch(RULE_ID_RE);
	});

	it('evaluates remote-access observation freshness at exact AL-44 boundary', () => {
		const now = 1_800_000_000_000;
		expect(isRemoteAccessObservationStale(now, now)).toBe(false);
		expect(isRemoteAccessObservationStale(now - RUSTDESK_RELAY_STALE_AFTER_MS + 1, now)).toBe(
			false
		);
		expect(isRemoteAccessObservationStale(now - RUSTDESK_RELAY_STALE_AFTER_MS, now)).toBe(true);
		expect(isRemoteAccessObservationStale(now + REMOTE_ACCESS_FUTURE_SKEW_MS, now)).toBe(false);
		expect(isRemoteAccessObservationStale(now + REMOTE_ACCESS_FUTURE_SKEW_MS + 1, now)).toBe(true);
	});

	it('formats all RustDesk statuses, verdicts, evidence sources, and endpoints without rule IDs', () => {
		const statuses: RustDeskObservationStatus[] = [
			'not_installed',
			'configured',
			'unconfigured',
			'ambiguous',
			'unreadable',
			'parse_error',
			'unavailable'
		];
		for (const status of statuses) {
			const badge = rustDeskStatusBadge(status);
			expect(badge.label.length).toBeGreaterThan(0);
			expect(badge.label).not.toMatch(RULE_ID_RE);
		}
		// This status is about the configuration file: a RustDesk without one still raises an alert.
		expect(rustDeskStatusBadge('not_installed').label).toBe('No configuration file');

		const verdicts: RustDeskRelayVerdictCode[] = [
			'trusted_match',
			'no_tenant_relay_configured',
			'observation_missing',
			'observation_stale',
			'relay_unknown',
			'host_mismatch',
			'port_mismatch',
			'key_mismatch'
		];
		for (const verdict of verdicts) {
			const badge = rustDeskVerdictBadge(verdict);
			expect(badge.label.length).toBeGreaterThan(0);
			expect(badge.summary.length).toBeGreaterThan(0);
			expect(badge.label).not.toMatch(RULE_ID_RE);
			expect(badge.summary).not.toMatch(RULE_ID_RE);
		}
		expect(rustDeskVerdictBadge('trusted_match').tone).toBe('ok');
		expect(rustDeskVerdictBadge('host_mismatch').tone).toBe('critical');
		expect(rustDeskVerdictBadge('key_mismatch').tone).toBe('critical');
		expect(rustDeskVerdictBadge('relay_unknown').tone).toBe('critical');
		expect(rustDeskVerdictBadge('observation_stale').tone).toBe('warn');

		expect(evidenceSourceLabel('installed_software')).toBe('Installed software');
		expect(evidenceSourceLabel('services')).toBe('Windows services');
		expect(evidenceSourceLabel('running_processes')).toBe('Running processes');
		expect(evidenceSourceLabel('custom_source')).toBe('Custom Source');

		expect(formatRustDeskEndpoint('rustdesk.example.com', 21116)).toBe(
			'rustdesk.example.com:21116'
		);
		expect(formatRustDeskEndpoint('2001:db8::1', 21116)).toBe('[2001:db8::1]:21116');
		expect(formatRustDeskEndpoint('rustdesk.example.com', null)).toBe('rustdesk.example.com');
		expect(formatRustDeskEndpoint(null, 21116)).toBe('—');
	});

	it('parses structured unapproved_remote_access detail safely and detects policy diffs', () => {
		const parsed = parseUnapprovedRemoteAccessDetail({
			catalog_version: '2026-12-22',
			evidence_sources: ['installed_software', 'running_processes'],
			tracked_sources: ['installed_software', 'running_processes'],
			unapproved_product_count: 2,
			products: [
				{
					product_id: 'anydesk',
					display_name: 'AnyDesk',
					evidence_sources: ['running_processes'],
					evidence: ['running_processes: anydesk.exe']
				},
				{
					product_id: 'rustdesk',
					display_name: 'RustDesk',
					evidence_sources: ['installed_software'],
					evidence: ['installed_software: RustDesk <img src=x onerror=alert(1)>'],
					rustdesk_relay_verdict: 'host_mismatch',
					rustdesk_observation_status: 'configured'
				}
			]
		});
		expect(parsed).not.toBeNull();
		expect(parsed?.catalogVersion).toBe('2026-12-22');
		expect(parsed?.unapprovedProductCount).toBe(2);
		expect(parsed?.products).toHaveLength(2);
		expect(parsed?.products[1]?.rustdeskRelayVerdict).toBe('host_mismatch');
		expect(parsed?.products[1]?.rustdeskObservationStatus).toBe('configured');
		expect(parsed?.products[1]?.evidence[0]).toBe(
			'installed_software: RustDesk <img src=x onerror=alert(1)>'
		);
		expect(parseUnapprovedRemoteAccessDetail({})).toBeNull();

		const base: TenantRemoteAccessPolicyResponse = {
			catalog_version: '2026-12-22',
			catalog: [],
			allowed_products: ['anydesk', 'teamviewer'],
			rustdesk_relay: {
				host: 'rustdesk.example.com',
				port: 21116,
				public_key: 'KeyA=='
			},
			updated_ms: 100
		};
		expect(
			remoteAccessPolicyChanged(base, ['teamviewer', 'anydesk'], {
				host: 'rustdesk.example.com',
				port: 21116,
				public_key: 'KeyA=='
			})
		).toBe(false);
		expect(remoteAccessPolicyChanged(base, ['anydesk'], base.rustdesk_relay)).toBe(true);
		expect(remoteAccessPolicyChanged(base, base.allowed_products, null)).toBe(true);
		expect(
			remoteAccessPolicyChanged(base, base.allowed_products, {
				host: 'rustdesk.example.com',
				port: 21117,
				public_key: 'KeyA=='
			})
		).toBe(true);
	});
});

describe('the RustDesk service and an ID that is not shown (P4.1a)', () => {
	const states: Record<RustDeskServiceState, string> = {
		not_registered: 'No RustDesk service',
		running: 'Running',
		stopped: 'Stopped',
		start_pending: 'Starting',
		stop_pending: 'Stopping',
		paused: 'Paused',
		unknown: 'Not known'
	};

	it('has words for every state, also for one of a newer server (PR-311)', () => {
		for (const [state, label] of Object.entries(states))
			expect(rustDeskServiceLabel(state as RustDeskServiceState)).toBe(label);
		expect(rustDeskServiceLabel('later' as RustDeskServiceState)).toBe('Not known');
		expect(rustDeskServiceLabel(undefined)).toBe('Not known');
	});

	it('says why there is no ID, and that one is withheld before anything else (PR-312, MT-271)', () => {
		const summary = (problem: RustDeskIdProblem | null, withheld = false) =>
			({
				rustdesk_client_id_problem: problem,
				rustdesk_client_id_withheld: withheld
			}) as DeviceRemoteAccessSummary;
		const problems: Record<RustDeskIdProblem, RegExp> = {
			no_service: /not installed as a service/,
			not_trusted: /did not start RustDesk/,
			no_answer: /did not answer/,
			not_canonical: /not a number/
		};
		for (const [problem, text] of Object.entries(problems))
			expect(rustDeskIdText(summary(problem as RustDeskIdProblem))).toMatch(text);
		expect(rustDeskIdText(summary(null))).toBeNull();
		expect(rustDeskIdText(summary(null, true))).toMatch(/^Not shown/);
	});
});

describe('audited RustDesk connect URI validation and operator guidance (P4.1b, MT-273, MT-276)', () => {
	it('parses and formats strict raw-ASCII rustdesk:// URIs preserving leading zeros', () => {
		for (const id of ['000001', '123456', '001234567', '987654321', '1234567890123456']) {
			expect(isCanonicalRustDeskClientId(id)).toBe(true);
			const uri = formatRustDeskLaunchUri(id);
			expect(uri).toBe(`rustdesk://${id}`);
			expect(parseRustDeskLaunchUri(uri)).toBe(id);
		}

		for (const badId of [
			'',
			null,
			undefined,
			'12345',
			'12345678901234567',
			'123 456',
			' 123456',
			'123456 ',
			'abcdef',
			'١٢٣٤٥٦',
			'１２３４５６'
		]) {
			expect(isCanonicalRustDeskClientId(badId)).toBe(false);
			expect(formatRustDeskLaunchUri(badId)).toBeNull();
		}

		for (const badUri of [
			'',
			null,
			undefined,
			'rustdesk://',
			'rustdesk://12345',
			'rustdesk://12345678901234567',
			'RUSTDESK://123456789',
			'RustDesk://123456789',
			'https://123456789',
			'javascript:123456789',
			'rustdesk://user@123456789',
			'rustdesk://123456789:21116',
			'rustdesk://123456789/',
			'rustdesk://123456789/path',
			'rustdesk://123456789?password=secret',
			'rustdesk://123456789#frag',
			'rustdesk://123456%37',
			'rustdesk://123456\\789',
			' rustdesk://123456789',
			'rustdesk://123456789 ',
			'rustdesk://123456\n',
			'rustdesk://١٢٣٤٥٦'
		]) {
			expect(parseRustDeskLaunchUri(badUri), String(badUri)).toBeNull();
		}
	});

	it('produces plain-text attention notices for stopped service, relay mismatch (--silent-install), and ambiguous user-profile file without rule IDs', () => {
		expect(rustDeskServiceAttention('running')).toBeNull();
		const stopped = rustDeskServiceAttention('stopped');
		expect(stopped?.tone).toBe('warn');
		expect(stopped?.message).toMatch(/stopped/i);
		expect(stopped?.message).not.toMatch(RULE_ID_RE);

		const notReg = rustDeskServiceAttention('not_registered');
		expect(notReg?.tone).toBe('critical');
		expect(notReg?.message).not.toMatch(RULE_ID_RE);

		const makeSummary = (
			status: RustDeskObservationStatus,
			verdict: RustDeskRelayVerdictCode
		): DeviceRemoteAccessSummary => ({
			collected_at_ms: 1,
			time_source: 'server_estimate',
			received_at_ms: 1,
			processes_status: 'ok',
			running_process_count: 1,
			rustdesk_status: status,
			rustdesk_server_host: null,
			rustdesk_server_port: null,
			rustdesk_relay_host: null,
			rustdesk_public_key: null,
			rustdesk_relay_verdict: verdict,
			rustdesk_client_id: '123456789',
			rustdesk_client_id_withheld: false,
			rustdesk_client_id_problem: null,
			rustdesk_service_version: null,
			rustdesk_service_state: 'running'
		});

		expect(rustDeskRelayAttention(makeSummary('configured', 'trusted_match'))).toBeNull();

		const mismatch = rustDeskRelayAttention(makeSummary('configured', 'host_mismatch'));
		expect(mismatch?.tone).toBe('critical');
		expect(mismatch?.message).toContain('--silent-install');
		expect(mismatch?.message).not.toMatch(RULE_ID_RE);

		const ambiguous = rustDeskRelayAttention(makeSummary('ambiguous', 'relay_unknown'));
		expect(ambiguous?.tone).toBe('critical');
		expect(ambiguous?.message).toContain('AppData\\Roaming\\RustDesk\\config\\RustDesk2.toml');
		expect(ambiguous?.message).not.toMatch(RULE_ID_RE);

		expect(RUSTDESK_CONNECT_SECURITY_NOTE).toMatch(/no RustDesk password/i);
		expect(RUSTDESK_CONNECT_SECURITY_NOTE).not.toMatch(RULE_ID_RE);

		for (const code of [
			'rustdesk_id_changed',
			'rustdesk_unavailable',
			'device_revoked',
			'device_agent_removed',
			'permission_denied',
			'conflict',
			'unavailable',
			'unknown_code'
		]) {
			const msg = rustDeskConnectErrorMessage(code, 'Fallback error.');
			expect(msg.length).toBeGreaterThan(0);
			expect(msg).not.toMatch(RULE_ID_RE);
		}
	});
});
