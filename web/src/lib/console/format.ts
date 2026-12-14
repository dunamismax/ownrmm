import type {
	ActivationStatus,
	AdapterKind,
	AdapterStatus,
	BitLockerConversionStatus,
	BitLockerLockStatus,
	BitLockerProtectionStatus,
	DeviceRing,
	EnrollmentTokenInfo,
	EsuStatus,
	FirmwareKind,
	InventoryTimeSource,
	JoinKind,
	ObservationStatus,
	ReadinessCheckStatus,
	SecureBootServicingStatus,
	ServiceStartType,
	ServiceState,
	SmartStatus,
	TriState
} from '#lib/api/types.ts';

export type BadgeTone = 'ok' | 'warn' | 'critical' | 'info' | 'neutral';

export function badgeClass(tone: BadgeTone): string {
	switch (tone) {
		case 'ok':
			return 'badge badge-ok';
		case 'warn':
			return 'badge badge-warn';
		case 'critical':
			return 'badge badge-critical';
		case 'info':
			return 'badge badge-info';
		case 'neutral':
			return 'badge';
	}
}

export function formatDateTime(ms: number | null | undefined): string {
	if (ms === null || ms === undefined) return 'Never';
	return new Date(ms).toLocaleString();
}

export function formatUtcDate(ms: number | null | undefined): string {
	if (ms === null || ms === undefined) return '—';
	const date = new Date(ms);
	const y = date.getUTCFullYear();
	const m = String(date.getUTCMonth() + 1).padStart(2, '0');
	const d = String(date.getUTCDate()).padStart(2, '0');
	return `${y}-${m}-${d}`;
}

/** Formats KiB values into human-readable binary units with fixed precision. */
export function formatKib(kib: number): string {
	if (!Number.isFinite(kib) || kib < 0) return '—';
	const gib = kib / (1024 * 1024);
	if (gib >= 1024) return `${(gib / 1024).toFixed(2)} TiB`;
	if (gib >= 1) return `${gib.toFixed(1)} GiB`;
	const mib = kib / 1024;
	if (mib >= 1) return `${mib.toFixed(0)} MiB`;
	return `${kib} KiB`;
}

export function shortId(id: string): string {
	return id.length > 8 ? id.slice(0, 8) : id;
}

export function deviceStatus(device: {
	connected: boolean;
	revoked?: boolean;
	revoked_ms?: number | null;
}): { label: string; tone: BadgeTone } {
	if (device.revoked === true || (device.revoked_ms !== undefined && device.revoked_ms !== null)) {
		return { label: 'Revoked', tone: 'critical' };
	}
	if (device.connected) {
		return { label: 'Online', tone: 'ok' };
	}
	return { label: 'Offline', tone: 'neutral' };
}

export function tokenStatus(
	token: EnrollmentTokenInfo,
	nowMs: number = Date.now()
): { label: string; tone: BadgeTone; active: boolean } {
	if (token.revoked_ms !== null) {
		return { label: 'Revoked', tone: 'critical', active: false };
	}
	if (nowMs >= token.expires_ms) {
		return { label: 'Expired', tone: 'warn', active: false };
	}
	if (token.uses >= token.max_uses) {
		return { label: 'Exhausted', tone: 'neutral', active: false };
	}
	return { label: 'Active', tone: 'ok', active: true };
}

export function ringLabel(ring: DeviceRing): string {
	switch (ring) {
		case 'canary':
			return 'Canary';
		case 'standard':
			return 'Standard';
		case 'critical':
			return 'Critical';
	}
}

export function timeSourceLabel(source: InventoryTimeSource): string {
	return source === 'server_estimate' ? 'server-estimated time' : 'device clock';
}

export function observationBadge(status: ObservationStatus): { label: string; tone: BadgeTone } {
	switch (status) {
		case 'ok':
			return { label: 'Observed', tone: 'ok' };
		case 'partial':
			return { label: 'Partial', tone: 'warn' };
		case 'not_applicable':
			return { label: 'Not applicable', tone: 'neutral' };
		case 'access_denied':
			return { label: 'Access denied', tone: 'warn' };
		case 'unavailable':
			return { label: 'Unavailable', tone: 'neutral' };
	}
}

export function triStateBadge(value: TriState): { label: string; tone: BadgeTone } {
	switch (value) {
		case 'yes':
			return { label: 'Yes', tone: 'ok' };
		case 'no':
			return { label: 'No', tone: 'warn' };
		case 'unknown':
			return { label: 'Unknown', tone: 'neutral' };
		case 'not_applicable':
			return { label: 'Not applicable', tone: 'neutral' };
	}
}

export function readinessCheckBadge(status: ReadinessCheckStatus): {
	label: string;
	tone: BadgeTone;
} {
	switch (status) {
		case 'pass':
			return { label: 'Pass', tone: 'ok' };
		case 'fail':
			return { label: 'Fail', tone: 'critical' };
		case 'unknown':
			return { label: 'Unknown', tone: 'warn' };
		case 'not_applicable':
			return { label: 'Not applicable', tone: 'neutral' };
	}
}

export function esuStatusBadge(status: EsuStatus): { label: string; tone: BadgeTone } {
	switch (status) {
		case 'activated':
			return { label: 'Activated', tone: 'ok' };
		case 'expired':
			return { label: 'Expired', tone: 'critical' };
		case 'absent':
			return { label: 'Not enrolled', tone: 'warn' };
		case 'unknown':
			return { label: 'Unknown', tone: 'neutral' };
		case 'not_applicable':
			return { label: 'Not applicable', tone: 'neutral' };
	}
}

export function secureBootServicingLabel(status: SecureBootServicingStatus): string {
	switch (status) {
		case 'not_started':
			return 'Not started';
		case 'in_progress':
			return 'In progress';
		case 'updated':
			return 'Updated';
		case 'unknown':
			return 'Unknown';
		case 'not_applicable':
			return 'Not applicable';
	}
}

export function smartBadge(status: SmartStatus): { label: string; tone: BadgeTone } {
	switch (status) {
		case 'healthy':
			return { label: 'Healthy', tone: 'ok' };
		case 'degraded':
			return { label: 'Degraded', tone: 'warn' };
		case 'failing':
			return { label: 'Failing', tone: 'critical' };
		case 'unsupported':
			return { label: 'Unsupported', tone: 'neutral' };
		case 'unknown':
			return { label: 'Unknown', tone: 'neutral' };
	}
}

export function bitLockerSummary(
	conversion: BitLockerConversionStatus,
	protection: BitLockerProtectionStatus,
	lock: BitLockerLockStatus
): string {
	const conv = conversion.replaceAll('_', ' ');
	return `${conv} (protection: ${protection}, ${lock})`;
}

export function firmwareLabel(kind: FirmwareKind): string {
	switch (kind) {
		case 'uefi':
			return 'UEFI';
		case 'bios':
			return 'Legacy BIOS';
		case 'unknown':
			return 'Unknown';
	}
}

export function activationLabel(status: ActivationStatus): string {
	return status.replaceAll('_', ' ');
}

export function joinKindLabel(kind: JoinKind): string {
	switch (kind) {
		case 'workgroup':
			return 'Workgroup';
		case 'active_directory':
			return 'Active Directory';
		case 'entra_id':
			return 'Microsoft Entra ID';
		case 'hybrid_entra_id':
			return 'Hybrid Entra ID';
		case 'unknown':
			return 'Unknown';
	}
}

export function adapterKindLabel(kind: AdapterKind): string {
	switch (kind) {
		case 'ethernet':
			return 'Ethernet';
		case 'wifi':
			return 'Wi-Fi';
		case 'loopback':
			return 'Loopback';
		case 'tunnel':
			return 'Tunnel';
		case 'virtual':
			return 'Virtual';
		case 'other':
			return 'Other';
	}
}

export function adapterStatusBadge(status: AdapterStatus): { label: string; tone: BadgeTone } {
	switch (status) {
		case 'up':
			return { label: 'Up', tone: 'ok' };
		case 'down':
			return { label: 'Down', tone: 'neutral' };
		case 'disconnected':
			return { label: 'Disconnected', tone: 'warn' };
		case 'unknown':
			return { label: 'Unknown', tone: 'neutral' };
	}
}

export function serviceStateBadge(state: ServiceState): { label: string; tone: BadgeTone } {
	switch (state) {
		case 'running':
			return { label: 'Running', tone: 'ok' };
		case 'stopped':
			return { label: 'Stopped', tone: 'neutral' };
		case 'start_pending':
			return { label: 'Starting', tone: 'info' };
		case 'stop_pending':
			return { label: 'Stopping', tone: 'warn' };
		case 'paused':
			return { label: 'Paused', tone: 'warn' };
		case 'unknown':
			return { label: 'Unknown', tone: 'neutral' };
	}
}

export function serviceStartTypeLabel(startType: ServiceStartType): string {
	switch (startType) {
		case 'auto':
			return 'Automatic';
		case 'auto_delayed':
			return 'Automatic (delayed)';
		case 'manual':
			return 'Manual';
		case 'disabled':
			return 'Disabled';
		case 'boot':
			return 'Boot';
		case 'system':
			return 'System';
		case 'unknown':
			return 'Unknown';
	}
}
