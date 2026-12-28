import { describe, expect, it } from 'vitest';
import type {
	DeviceInfo,
	DevicePlacementResponse,
	DeviceRemoteAccessSummary,
	DeviceSummary,
	DeviceUninstallRecord,
	DeviceUninstallRequestInfo,
	FleetDeviceInfo
} from './types';

const SAMPLE_UNINSTALL_RECORD: DeviceUninstallRecord = {
	id: 'rec-1',
	report_id: 'rep-1',
	site_id: 'site-1',
	device_id: 'dev-1',
	device_hostname: 'PC-01',
	agent_version: '0.1.0',
	source: 'local',
	mechanism: 'msi',
	actor: {
		kind: 'windows_account',
		operator_id: null,
		operator_display_name: null,
		name: 'CONTOSO\\admin',
		sid: 'S-1-5-21-1-2-3-500'
	},
	uninstall_request_id: null,
	reported_at_ms: 1_800_000_001_000,
	time_source: 'server_estimate',
	confirmed_at_ms: 1_800_000_002_000
};

const SAMPLE_UNINSTALL_REQUEST: DeviceUninstallRequestInfo = {
	id: 'req-1',
	device_id: 'dev-1',
	requested_by: 'op-1',
	requested_by_display_name: 'Alice',
	status: 'pending',
	requested_at_ms: 1_800_000_000_000,
	dispatched_at_ms: null,
	resolved_at_ms: null
};

const SAMPLE_REMOTE_ACCESS: DeviceRemoteAccessSummary = {
	collected_at_ms: 1_800_000_000_000,
	time_source: 'server_estimate',
	received_at_ms: 1_800_000_000_100,
	processes_status: 'ok',
	running_process_count: 1,
	rustdesk_status: 'not_installed',
	rustdesk_server_host: null,
	rustdesk_server_port: null,
	rustdesk_relay_host: null,
	rustdesk_public_key: null,
	rustdesk_relay_verdict: 'observation_missing',
	rustdesk_client_id: null,
	rustdesk_client_id_withheld: false,
	rustdesk_client_id_problem: null,
	rustdesk_service_version: null,
	rustdesk_service_state: null
};

describe('generated API wire types (F651, F160, MT-141.3, MT-145.3, MT-186.8)', () => {
	it('accepts present null, omitted, and non-null values on optional nullable device properties', () => {
		const summaryBase = {
			id: 'dev-1',
			site_id: 'site-1',
			hostname: 'PC-01',
			os_family: 'windows' as const,
			os_version: '10.0.26100',
			arch: 'x86_64' as const,
			agent_version: '0.1.0',
			ring: 'standard' as const,
			connected: true,
			enrolled_ms: 1_800_000_000_000,
			last_seen_ms: 1_800_000_001_000,
			revoked_ms: null
		};
		const summaryOmitted: DeviceSummary = { ...summaryBase };
		const summaryNull: DeviceSummary = { ...summaryBase, agent_removed_ms: null };
		const summarySet: DeviceSummary = { ...summaryBase, agent_removed_ms: 1_800_000_002_000 };

		const infoBase = {
			...summaryBase,
			enrollment_token_id: null,
			capabilities: {},
			reported_policy_sha256: null,
			last_protocol_version: 1
		};
		const infoOmitted: DeviceInfo = { ...infoBase };
		const infoNull: DeviceInfo = {
			...infoBase,
			agent_removed_ms: null,
			terminal_tree_left_ms: null,
			agent_removal: null,
			pending_uninstall_request: null,
			remote_access: null
		};
		const infoSet: DeviceInfo = {
			...infoBase,
			agent_removed_ms: 1_800_000_002_000,
			terminal_tree_left_ms: 1_800_000_003_000,
			agent_removal: SAMPLE_UNINSTALL_RECORD,
			pending_uninstall_request: SAMPLE_UNINSTALL_REQUEST,
			remote_access: SAMPLE_REMOTE_ACCESS
		};

		const fleetBase = {
			tenant_id: 'ten-1',
			tenant_name: 'Clinic',
			device_id: 'dev-1',
			site_id: 'site-1',
			hostname: 'PC-01',
			ring: 'standard' as const,
			connected: true,
			last_seen_ms: 1_800_000_001_000,
			revoked: false
		};
		const fleetOmitted: FleetDeviceInfo = { ...fleetBase };
		const fleetNull: FleetDeviceInfo = { ...fleetBase, agent_removed_ms: null };
		const fleetSet: FleetDeviceInfo = { ...fleetBase, agent_removed_ms: 1_800_000_002_000 };

		const placement: DevicePlacementResponse = {
			placement: {
				device_id: 'dev-1',
				site_id: 'site-1',
				ring: 'critical',
				tags: [],
				tenant_revision: 2
			},
			weakened: false,
			changes_patching: false,
			warnings: [],
			kept_devices: 1,
			hash_changed: false,
			compiled_version: 2,
			compiled_sha256: 'a'.repeat(64)
		};

		expect(summaryOmitted.agent_removed_ms).toBeUndefined();
		expect(summaryNull.agent_removed_ms).toBeNull();
		expect(summarySet.agent_removed_ms).toBe(1_800_000_002_000);

		expect(infoOmitted.remote_access).toBeUndefined();
		expect(infoNull.agent_removal).toBeNull();
		expect(infoNull.pending_uninstall_request).toBeNull();
		expect(infoNull.terminal_tree_left_ms).toBeNull();
		expect(infoNull.remote_access).toBeNull();
		expect(infoSet.agent_removal?.id).toBe('rec-1');
		expect(infoSet.pending_uninstall_request?.id).toBe('req-1');
		expect(infoSet.remote_access?.rustdesk_status).toBe('not_installed');

		expect(fleetOmitted.agent_removed_ms).toBeUndefined();
		expect(fleetNull.agent_removed_ms).toBeNull();
		expect(fleetSet.agent_removed_ms).toBe(1_800_000_002_000);
		expect(placement.kept_devices).toBe(1);
	});
});
