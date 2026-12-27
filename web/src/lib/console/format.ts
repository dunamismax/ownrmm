import type {
	ActivationStatus,
	AdapterKind,
	AdapterStatus,
	BitLockerConversionStatus,
	BitLockerLockStatus,
	BitLockerProtectionStatus,
	DeviceRing,
	DeviceUninstallRequestResponse,
	DeviceUninstallRequestStatus,
	EnrollmentTokenInfo,
	EsuStatus,
	FirmwareKind,
	Interpreter,
	InventoryTimeSource,
	JobState,
	JoinKind,
	ObservationStatus,
	OsFamily,
	ReadinessCheckStatus,
	ScriptParameter,
	SecureBootServicingStatus,
	ServiceStartType,
	ServiceState,
	SmartStatus,
	TriState,
	UninstallActorInfo,
	UninstallMechanism,
	UninstallRecordActorKind,
	UninstallSource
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

/** The time of day alone, for something that happens within the hour. */
export function formatTime(ms: number): string {
	return new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

/** A day in the browser's own time, written so that no one can mistake the month for the day. */
export function formatDay(ms: number): string {
	return new Date(ms).toLocaleDateString(undefined, {
		day: 'numeric',
		month: 'long',
		year: 'numeric'
	});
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

export function isAgentRemoved(device: { agent_removed_ms?: number | null }): boolean {
	return device.agent_removed_ms !== undefined && device.agent_removed_ms !== null;
}

export function deviceStatus(device: {
	connected: boolean;
	revoked?: boolean;
	revoked_ms?: number | null;
	agent_removed_ms?: number | null;
}): { label: string; tone: BadgeTone } {
	if (device.revoked === true || (device.revoked_ms !== undefined && device.revoked_ms !== null)) {
		return { label: 'Revoked', tone: 'critical' };
	}
	if (isAgentRemoved(device)) {
		return { label: 'Agent removed', tone: 'warn' };
	}
	if (device.connected) {
		return { label: 'Online', tone: 'ok' };
	}
	return { label: 'Offline', tone: 'neutral' };
}

export function uninstallSourceLabel(source: UninstallSource): string {
	switch (source) {
		case 'local':
			return 'Local uninstall';
		case 'remote_operator':
			return 'Remote operator';
	}
}

export function uninstallMechanismLabel(mechanism: UninstallMechanism): string {
	switch (mechanism) {
		case 'cli':
			return 'Command line';
		case 'script':
			return 'Uninstall script';
		case 'msi':
			return 'Windows Installer (MSI)';
		case 'service_command':
			return 'Remote service command';
		case 'unknown':
			return 'Unknown';
	}
}

export function uninstallActorKindLabel(kind: UninstallRecordActorKind): string {
	switch (kind) {
		case 'operator':
			return 'Operator';
		case 'windows_account':
			return 'Windows account';
		case 'unix_user':
			return 'Unix user';
		case 'system':
			return 'System';
		case 'unknown':
			return 'Unknown';
	}
}

export function formatUninstallActor(actor: UninstallActorInfo | null | undefined): string {
	if (!actor) return 'Unknown';
	switch (actor.kind) {
		case 'operator': {
			const display = actor.operator_display_name?.trim();
			if (display) return display;
			if (actor.operator_id) return `Operator (${shortId(actor.operator_id)})`;
			return 'Unknown';
		}
		case 'windows_account':
		case 'unix_user': {
			const name = actor.name?.trim();
			return name ? name : 'Unknown';
		}
		case 'system': {
			const name = actor.name?.trim();
			return name ? name : 'System';
		}
		case 'unknown':
			return 'Unknown';
	}
}

export function uninstallRequestStatusLabel(status: DeviceUninstallRequestStatus): string {
	switch (status) {
		case 'pending':
			return 'Pending confirmation';
		case 'confirmed':
			return 'Confirmed';
		case 'superseded_local':
			return 'Superseded by local uninstall';
		case 'device_revoked':
			return 'Device revoked';
		case 'tenant_archived':
			return 'Tenant archived';
	}
}

export function uninstallConflictMessage(code: string): string | null {
	switch (code) {
		case 'device_already_removed':
			return 'This device has already reported that its agent was removed.';
		case 'device_revoked':
			return 'This device is revoked and cannot receive an uninstall request.';
		case 'conflict':
			return 'This tenant is archived and read-only; uninstall requests cannot be created.';
		default:
			return null;
	}
}

export function uninstallRequestSummary(response: DeviceUninstallRequestResponse): string {
	if (response.already_pending) {
		if (response.dispatched) {
			return 'An uninstall request was already pending and has been sent again to the connected agent. Status will change to Agent removed once removal is confirmed.';
		}
		if (response.device_connected && response.agent_supports_uninstall === false) {
			return 'An uninstall request is already pending. The connected agent version does not support remote uninstall commands.';
		}
		return 'An uninstall request is already pending for this device. It will be sent when a compatible agent connects.';
	}
	if (response.dispatched) {
		return 'Remote uninstall requested and sent to the connected agent. Status will change to Agent removed once removal is confirmed.';
	}
	if (response.device_connected && response.agent_supports_uninstall === false) {
		return 'Remote uninstall request saved, but the connected agent version does not support remote uninstall commands.';
	}
	return 'Remote uninstall request queued. It will be sent when a compatible agent connects, and the device remains offline until removal is confirmed.';
}

export function jobAgentRemovedMessage(code: string): string | null {
	if (code === 'device_agent_removed') {
		return 'Cannot queue a job because the agent has been removed from one or more selected devices.';
	}
	return null;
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

export const FINAL_JOB_STATES: ReadonlySet<JobState> = new Set<JobState>([
	'finished',
	'timed_out',
	'cancelled',
	'failed_to_start',
	'interrupted',
	'expired',
	'refused',
	'lost',
	'revoked'
]);

export function isFinalJobState(state: JobState): boolean {
	return FINAL_JOB_STATES.has(state);
}

export function jobStateBadge(
	state: JobState,
	exitCode: number | null = null
): { label: string; tone: BadgeTone } {
	switch (state) {
		case 'queued':
			return { label: 'Queued', tone: 'neutral' };
		case 'sent':
			return { label: 'Sent', tone: 'info' };
		case 'acknowledged':
			return { label: 'Acknowledged', tone: 'info' };
		case 'granted':
			return { label: 'Start granted', tone: 'info' };
		case 'running':
			return { label: 'Running', tone: 'info' };
		case 'finished':
			if (exitCode !== null && exitCode !== 0) {
				return { label: `Finished (exit ${exitCode})`, tone: 'warn' };
			}
			return { label: 'Finished', tone: 'ok' };
		case 'timed_out':
			return { label: 'Timed out', tone: 'critical' };
		case 'cancelled':
			return { label: 'Cancelled', tone: 'warn' };
		case 'failed_to_start':
			return { label: 'Failed to start', tone: 'critical' };
		case 'interrupted':
			return { label: 'Interrupted', tone: 'critical' };
		case 'expired':
			return { label: 'Expired', tone: 'warn' };
		case 'refused':
			return { label: 'Refused', tone: 'critical' };
		case 'lost':
			return { label: 'Lost', tone: 'critical' };
		case 'revoked':
			return { label: 'Revoked', tone: 'critical' };
	}
}

export function jobStateDescription(
	state: JobState,
	details: {
		refusal_reason?: string | null;
		/** Set when the check of the signature on the PC ended the job, or has it wait (MT-167, MT-172). */
		check_reason?: string | null;
		restore_lost_ms?: number | null;
		cancelled_ms?: number | null;
		cancel_resolved_ms?: number | null;
	} = {}
): string {
	if (details.check_reason && state === 'queued') {
		return 'The PC cannot run this now, by its check of the signature. It is asked again until the job ends.';
	}
	if (details.check_reason && isFinalJobState(state)) {
		return 'The PC checked who had signed this script, and did not run it.';
	}
	const cancelRequested = details.cancelled_ms !== null && details.cancelled_ms !== undefined;
	const cancelResolved =
		details.cancel_resolved_ms !== null && details.cancel_resolved_ms !== undefined;
	switch (state) {
		case 'queued':
			if (cancelRequested && !cancelResolved) {
				return 'Cancellation has been requested and is awaiting delivery and resolution on the device.';
			}
			return 'Queued on the server and waiting for the target device to connect and accept the offer.';
		case 'sent':
			if (cancelRequested && !cancelResolved) {
				return 'Cancellation has been requested and is awaiting delivery and resolution on the device.';
			}
			return 'Offered to the device and waiting for durable acknowledgement.';
		case 'acknowledged':
			if (cancelRequested && !cancelResolved) {
				return 'Cancellation has been requested and is awaiting delivery and resolution on the device.';
			}
			return 'Accepted into the device journal and waiting for a single-use start grant.';
		case 'granted':
			if (cancelRequested) {
				return cancelResolved
					? 'Single-use start grant issued. Cancellation was requested earlier; waiting for the final outcome.'
					: 'Single-use start grant issued; cancellation has been requested and is awaiting delivery and resolution on the device.';
			}
			return 'Single-use start grant issued; waiting for process startup confirmation.';
		case 'running':
			if (cancelRequested) {
				return cancelResolved
					? 'Running on the target device. Cancellation was requested earlier; waiting for the final outcome.'
					: 'Running on the target device. Cancellation has been requested and is awaiting delivery and resolution on the device.';
			}
			return 'Running on the target device.';
		case 'finished':
			if (cancelRequested) {
				return cancelResolved
					? 'Completed on the target device before a cancellation request took effect.'
					: 'Completed on the target device after a cancellation was requested. Cancellation resolution has not been recorded.';
			}
			return 'Completed on the target device.';
		case 'timed_out':
			return 'Exceeded its timeout; the agent terminated the process tree.';
		case 'cancelled':
			if (cancelRequested && !cancelResolved) {
				return 'Cancelled before starting. Cleanup cancellation is awaiting delivery and resolution on the device.';
			}
			return 'Cancelled by an operator before completing.';
		case 'failed_to_start':
			return 'The device could not start the requested interpreter or load its parameters.';
		case 'interrupted':
			return 'The device or agent stopped while the job was running, or its start grant could not be verified after restart.';
		case 'expired':
			return 'Reached its queue expiry deadline before receiving a start grant and will not run.';
		case 'refused':
			return details.refusal_reason
				? `Refused by the device (${details.refusal_reason}).`
				: 'Refused by the device.';
		case 'lost':
			if (details.restore_lost_ms !== null && details.restore_lost_ms !== undefined) {
				return 'Ended as lost during restore quarantine so uncertain work cannot run twice (PR-139, PR-148).';
			}
			return 'Result was lost after a device journal change, unknown reminder, or 30-day window (PR-139).';
		case 'revoked':
			return 'Ended because the target device or tenant was revoked.';
	}
}

export function interpreterLabel(interpreter: Interpreter): string {
	switch (interpreter) {
		case 'powershell':
			return 'PowerShell';
		case 'cmd':
			return 'CMD';
		case 'bash':
			return 'Bash';
		case 'sh':
			return 'sh';
		case 'zsh':
			return 'Zsh';
		case 'python3':
			return 'Python 3';
		case 'osascript':
			return 'AppleScript';
	}
}

export function compatibleOsFamilies(interpreter: Interpreter): OsFamily[] {
	switch (interpreter) {
		case 'powershell':
		case 'cmd':
			return ['windows'];
		case 'osascript':
			return ['macos'];
		case 'bash':
		case 'sh':
		case 'zsh':
		case 'python3':
			return ['macos', 'linux'];
	}
}

export function osFamilyLabel(os: OsFamily): string {
	switch (os) {
		case 'windows':
			return 'Windows';
		case 'macos':
			return 'macOS';
		case 'linux':
			return 'Linux';
	}
}

export function formatBytes(bytes: number | null | undefined): string {
	if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes < 0) return '—';
	if (bytes < 1024) return `${bytes} B`;
	const kib = bytes / 1024;
	if (kib < 1024) return `${kib.toFixed(1)} KiB`;
	return `${(kib / 1024).toFixed(2)} MiB`;
}

/** Decodes unpadded base64url bytes into a Uint8Array without crashing on malformed input. */
export function decodeBase64UrlToBytes(b64url: string): Uint8Array {
	if (b64url === '') return new Uint8Array(0);
	const normalized = b64url.replace(/-/g, '+').replace(/_/g, '/');
	const padLen = (4 - (normalized.length % 4)) % 4;
	const padded = normalized + '='.repeat(padLen);
	try {
		const binary = atob(padded);
		const out = new Uint8Array(binary.length);
		for (let i = 0; i < binary.length; i += 1) {
			out[i] = binary.charCodeAt(i);
		}
		return out;
	} catch {
		return new Uint8Array(0);
	}
}

const utf8Decoder = new TextDecoder('utf-8', { fatal: false });
const utf8Encoder = new TextEncoder();

export function decodeOutputChunk(b64url: string): { text: string; byteLength: number } {
	const bytes = decodeBase64UrlToBytes(b64url);
	return {
		text: utf8Decoder.decode(bytes),
		byteLength: bytes.byteLength
	};
}

/** Runtime value produced by Svelte 5 `bind:value` on `<input type="number">` (number, string, or null when cleared). */
export type NumericInputValue = string | number | null | undefined;

export type BoundedIntegerResult =
	{ status: 'empty' } | { status: 'ok'; value: number } | { status: 'invalid' };

/**
 * Parses a Svelte 5 `<input type="number">` bound value into a safe integer within optional
 * inclusive `[min, max]` bounds without calling `.trim()` on runtime numbers or `null`.
 */
export function parseBoundedIntegerInput(
	raw: NumericInputValue,
	bounds: { min?: number; max?: number } = {}
): BoundedIntegerResult {
	if (raw === null || raw === undefined) {
		return { status: 'empty' };
	}
	let parsed: number;
	if (typeof raw === 'number') {
		parsed = raw;
	} else {
		const trimmed = raw.trim();
		if (trimmed === '') {
			return { status: 'empty' };
		}
		if (!/^-?\d+$/.test(trimmed)) {
			return { status: 'invalid' };
		}
		parsed = Number(trimmed);
	}
	if (!Number.isSafeInteger(parsed)) {
		return { status: 'invalid' };
	}
	const normalized = parsed === 0 ? 0 : parsed;
	if (bounds.min !== undefined && normalized < bounds.min) {
		return { status: 'invalid' };
	}
	if (bounds.max !== undefined && normalized > bounds.max) {
		return { status: 'invalid' };
	}
	return { status: 'ok', value: normalized };
}

/** Validates a single typed script parameter value against PR-71 / P1.4d rules before submission. */
export function validateScriptParameterValue(
	param: ScriptParameter,
	rawValue: string
): string | null {
	if (rawValue.includes('\0')) {
		return `${param.name} must not contain NUL bytes.`;
	}
	if (rawValue === '') {
		if (param.required && (param.default === null || param.default === undefined)) {
			return `${param.name} is required.`;
		}
		return null;
	}
	switch (param.type) {
		case 'string': {
			const maxLen = param.max_len ?? 4096;
			const bytes = utf8Encoder.encode(rawValue).byteLength;
			if (bytes > maxLen) {
				return `${param.name} must be at most ${maxLen} bytes (currently ${bytes}).`;
			}
			return null;
		}
		case 'integer': {
			if (!/^-?\d+$/.test(rawValue.trim())) {
				return `${param.name} must be a whole integer.`;
			}
			const parsed = Number(rawValue.trim());
			if (!Number.isSafeInteger(parsed)) {
				return `${param.name} is outside safe integer range.`;
			}
			if (param.min !== null && param.min !== undefined && parsed < param.min) {
				return `${param.name} must be at least ${param.min}.`;
			}
			if (param.max !== null && param.max !== undefined && parsed > param.max) {
				return `${param.name} must be at most ${param.max}.`;
			}
			return null;
		}
		case 'boolean': {
			if (rawValue !== 'true' && rawValue !== 'false') {
				return `${param.name} must be true or false.`;
			}
			return null;
		}
		case 'choice': {
			if (param.choices && !param.choices.includes(rawValue)) {
				return `${param.name} must be one of: ${param.choices.join(', ')}.`;
			}
			return null;
		}
	}
}

/** Generates a UUID v4 request_id for PR-158 job idempotency. */
export function generateRequestId(): string {
	if (typeof globalThis.crypto?.randomUUID === 'function') {
		return globalThis.crypto.randomUUID();
	}
	const bytes = new Uint8Array(16);
	globalThis.crypto.getRandomValues(bytes);
	bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
	bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
	const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
	return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
