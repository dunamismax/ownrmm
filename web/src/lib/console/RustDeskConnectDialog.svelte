<script lang="ts" module>
	import { parseRustDeskLaunchUri } from './remote-access.ts';

	export type RustDeskConnectTarget = {
		tenantId: string;
		deviceId: string;
		hostname: string | null;
		tenantName?: string | null;
	};

	/**
	 * Opens a strictly validated `rustdesk://<id>` URI via a detached `<a rel="noopener noreferrer">`
	 * click (strict CSP safe: zero inline style, iframe, form, `window.open`, or history mutation).
	 */
	export function defaultLaunchRustDeskUri(uri: string): void {
		if (parseRustDeskLaunchUri(uri) === null) return;
		const anchor = document.createElement('a');
		anchor.href = uri;
		anchor.rel = 'noopener noreferrer';
		anchor.click();
	}
</script>

<script lang="ts">
	import type { DeviceInfo } from '#lib/api/types.ts';
	import { ConsoleApiError, DuplicateSubmissionError, RequestCancelledError } from './api.ts';
	import { badgeClass, formatDateTime, isAgentRemoved, shortId } from './format.ts';
	import {
		formatRustDeskEndpoint,
		isCanonicalRustDeskClientId,
		isRemoteAccessObservationStale,
		RUSTDESK_CONNECT_SECURITY_NOTE,
		rustDeskConnectErrorMessage,
		rustDeskIdText,
		rustDeskRelayAttention,
		rustDeskServiceAttention,
		rustDeskServiceLabel,
		rustDeskStatusBadge,
		rustDeskVerdictBadge
	} from './remote-access.ts';
	import { consoleStore } from './store.svelte.ts';

	let {
		target = null,
		onclose,
		launchUri = defaultLaunchRustDeskUri
	}: {
		target: RustDeskConnectTarget | null;
		onclose: () => void;
		launchUri?: (uri: string) => void;
	} = $props();

	let dialogEl: HTMLDialogElement | undefined = $state();
	let device = $state<DeviceInfo | null>(null);
	let loading = $state(false);
	let submitting = $state(false);
	let loadError = $state<string | null>(null);
	let connectError = $state<string | null>(null);
	let verifiedLaunchUri = $state<string | null>(null);
	let auditRecordedMs = $state<number | null>(null);
	let loadSeq = 0;

	const remoteAccess = $derived(device?.remote_access ?? null);
	const deviceGone = $derived(
		device !== null && (device.revoked_ms !== null || isAgentRemoved(device))
	);
	const displayedClientId = $derived(
		remoteAccess !== null && isCanonicalRustDeskClientId(remoteAccess.rustdesk_client_id)
			? remoteAccess.rustdesk_client_id
			: null
	);
	const observationStale = $derived(
		remoteAccess !== null && isRemoteAccessObservationStale(remoteAccess.received_at_ms)
	);
	const serviceAttention = $derived(
		remoteAccess !== null ? rustDeskServiceAttention(remoteAccess.rustdesk_service_state) : null
	);
	const relayAttention = $derived(
		remoteAccess !== null ? rustDeskRelayAttention(remoteAccess) : null
	);
	const canLaunch = $derived(
		!loading &&
			!submitting &&
			device !== null &&
			!deviceGone &&
			remoteAccess !== null &&
			remoteAccess.rustdesk_status !== 'not_installed' &&
			remoteAccess.rustdesk_service_state !== 'not_registered' &&
			displayedClientId !== null &&
			verifiedLaunchUri === null
	);

	function resetState() {
		loadSeq += 1;
		device = null;
		loading = false;
		submitting = false;
		loadError = null;
		connectError = null;
		verifiedLaunchUri = null;
		auditRecordedMs = null;
	}

	async function loadDevice(current: RustDeskConnectTarget) {
		const seq = ++loadSeq;
		loading = true;
		loadError = null;
		try {
			const fresh = await consoleStore.api.getDevice(current.tenantId, current.deviceId);
			if (seq !== loadSeq) return;
			device = fresh;
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (seq !== loadSeq) return;
			loadError =
				error instanceof ConsoleApiError
					? error.message
					: 'Could not load current RustDesk details for this device.';
		} finally {
			if (seq === loadSeq) {
				loading = false;
			}
		}
	}

	$effect(() => {
		const current = target;
		if (!current) {
			resetState();
			if (dialogEl?.open) {
				dialogEl.close();
			}
			return;
		}
		resetState();
		if (dialogEl && !dialogEl.open) {
			dialogEl.showModal();
		}
		void loadDevice(current);
	});

	function closeDialog() {
		resetState();
		if (dialogEl?.open) {
			dialogEl.close();
		}
		onclose();
	}

	function handleNativeClose() {
		// Ensure closing via Escape or native dialog dismissal clears verifiedLaunchUri and notifies parent.
		if (target !== null) {
			resetState();
			onclose();
		}
	}

	async function handleConnect() {
		const current = target;
		const expectedId = displayedClientId;
		if (!current || !expectedId || !canLaunch) return;

		submitting = true;
		connectError = null;
		try {
			const response = await consoleStore.api.connectRustDesk(current.tenantId, current.deviceId, {
				expected_rustdesk_client_id: expectedId
			});
			// Guard against target closing or changing while request was in flight.
			if (target?.tenantId !== current.tenantId || target?.deviceId !== current.deviceId) return;

			const parsedId = parseRustDeskLaunchUri(response.launch_uri);
			if (
				parsedId === null ||
				parsedId !== expectedId ||
				!isCanonicalRustDeskClientId(response.rustdesk_client_id) ||
				response.rustdesk_client_id !== expectedId
			) {
				connectError = 'The server returned an unexpected RustDesk launch URI. Launch was blocked.';
				return;
			}

			verifiedLaunchUri = response.launch_uri;
			auditRecordedMs = response.audit_recorded_ms;
			launchUri(response.launch_uri);
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError) {
				return;
			}
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (target?.tenantId !== current.tenantId || target?.deviceId !== current.deviceId) return;
			if (error instanceof ConsoleApiError) {
				connectError = rustDeskConnectErrorMessage(error.code, error.message);
				if (error.status === 409 && error.code === 'rustdesk_id_changed') {
					void loadDevice(current);
				}
			} else {
				connectError =
					'Could not record the RustDesk launch request. No launch occurred; try again shortly.';
			}
		} finally {
			submitting = false;
		}
	}
</script>

<dialog
	bind:this={dialogEl}
	class="dialog connect-dialog"
	aria-labelledby="rustdesk-connect-title"
	data-rustdesk-connect-dialog="true"
	onclose={handleNativeClose}
>
	{#if target}
		<div class="section-grid">
			<div class="heading-row">
				<div>
					<h2 id="rustdesk-connect-title">Connect with RustDesk</h2>
					<p class="text-muted">
						<strong>
							{device?.hostname ?? target.hostname ?? `Unnamed (${shortId(target.deviceId)})`}
						</strong>
						{#if target.tenantName}
							· {target.tenantName}
						{/if}
					</p>
				</div>
			</div>

			{#if loading && !device}
				<p class="text-muted" role="status">Checking current RustDesk state…</p>
			{:else if loadError}
				<div class="notice notice-critical" role="alert">{loadError}</div>
			{:else if deviceGone && device}
				<div class="notice notice-critical" role="alert">
					{device.revoked_ms !== null
						? 'This device has been revoked and can no longer be connected to.'
						: 'This device’s agent has been removed and can no longer be connected to.'}
				</div>
			{:else if !remoteAccess}
				<div class="notice notice-warn" role="status" data-rustdesk-dialog-unavailable="true">
					No RustDesk observation has been reported by this PC yet. Wait for the agent to report
					RustDesk status and ID before connecting.
				</div>
			{:else}
				{const rdStatus = $derived(rustDeskStatusBadge(remoteAccess.rustdesk_status))}
				{const rdVerdict = $derived(rustDeskVerdictBadge(remoteAccess.rustdesk_relay_verdict))}

				<div class="row-actions" data-rustdesk-dialog-badges="true">
					<span class={badgeClass(rdStatus.tone)}>Config: {rdStatus.label}</span>
					<span
						class={badgeClass(rdVerdict.tone)}
						data-rustdesk-dialog-verdict={remoteAccess.rustdesk_relay_verdict}
					>
						{rdVerdict.label}
					</span>
					{#if observationStale}
						<span class="badge badge-warn" data-rustdesk-dialog-freshness="stale">Stale</span>
					{:else}
						<span class="badge badge-ok" data-rustdesk-dialog-freshness="fresh">Fresh</span>
					{/if}
				</div>

				<dl class="kv-grid">
					<div class="kv-item">
						<dt class="kv-label">RustDesk ID</dt>
						<dd class="kv-value" data-rustdesk-dialog-id="true">
							{#if displayedClientId}
								<code>{displayedClientId}</code>
							{:else}
								{rustDeskIdText(remoteAccess) ?? 'Not reported'}
							{/if}
						</dd>
					</div>
					<div class="kv-item">
						<dt class="kv-label">RustDesk service</dt>
						<dd class="kv-value" data-rustdesk-dialog-service="true">
							{rustDeskServiceLabel(remoteAccess.rustdesk_service_state)}
						</dd>
					</div>
					{#if remoteAccess.rustdesk_server_host}
						<div class="kv-item">
							<dt class="kv-label">Observed server</dt>
							<dd class="kv-value">
								<code>
									{formatRustDeskEndpoint(
										remoteAccess.rustdesk_server_host,
										remoteAccess.rustdesk_server_port
									)}
								</code>
							</dd>
						</div>
					{/if}
					{#if remoteAccess.rustdesk_relay_host}
						<div class="kv-item">
							<dt class="kv-label">Observed explicit relay</dt>
							<dd class="kv-value"><code>{remoteAccess.rustdesk_relay_host}</code></dd>
						</div>
					{/if}
					<div class="kv-item">
						<dt class="kv-label">Last reported</dt>
						<dd class="kv-value">
							{formatDateTime(remoteAccess.received_at_ms)}{observationStale ? ' (stale)' : ''}
						</dd>
					</div>
				</dl>

				{#if serviceAttention}
					<div
						class={serviceAttention.tone === 'critical'
							? 'notice notice-critical'
							: serviceAttention.tone === 'warn'
								? 'notice notice-warn'
								: 'notice notice-info'}
						role="status"
						data-rustdesk-dialog-service-notice="true"
					>
						{serviceAttention.message}
					</div>
				{/if}

				{#if relayAttention}
					<div
						class={relayAttention.tone === 'critical'
							? 'notice notice-critical'
							: relayAttention.tone === 'warn'
								? 'notice notice-warn'
								: 'notice notice-info'}
						role="status"
						data-rustdesk-dialog-relay-notice="true"
					>
						{relayAttention.message}
					</div>
				{/if}

				{#if observationStale && remoteAccess.rustdesk_relay_verdict !== 'observation_stale'}
					<div class="notice notice-warn" role="status" data-rustdesk-dialog-stale-notice="true">
						The latest RustDesk observation is stale. Details shown above may be out of date.
					</div>
				{/if}

				{#if remoteAccess.rustdesk_status === 'not_installed'}
					<div class="notice notice-warn" role="status" data-rustdesk-dialog-unavailable="true">
						No RustDesk configuration file was found on this PC, so OwnRMM cannot launch a session.
					</div>
				{:else if !displayedClientId && remoteAccess.rustdesk_service_state !== 'not_registered'}
					<div class="notice notice-warn" role="status" data-rustdesk-dialog-unavailable="true">
						{rustDeskIdText(remoteAccess) ??
							'No canonical numeric RustDesk ID has been reported for this PC yet.'}
					</div>
				{/if}

				<p class="field-hint" data-rustdesk-dialog-security-note="true">
					{RUSTDESK_CONNECT_SECURITY_NOTE}
				</p>
			{/if}

			{#if connectError}
				<div class="notice notice-critical" role="alert" data-rustdesk-dialog-error="true">
					{connectError}
				</div>
			{/if}

			{#if verifiedLaunchUri}
				<div class="notice notice-ok" role="status" data-rustdesk-launch-confirmed="true">
					<strong>Launch request recorded</strong>
					{#if auditRecordedMs !== null}
						at {formatDateTime(auditRecordedMs)}
					{/if}. OwnRMM recorded this launch request only and cannot verify whether RustDesk opened
					or a remote session took place.
				</div>
				<div class="row-actions">
					<!-- eslint-disable svelte/no-navigation-without-resolve -- canonical external rustdesk:// URI verified by parseRustDeskLaunchUri -->
					<a
						href={verifiedLaunchUri}
						rel="noopener noreferrer"
						class="button button-primary"
						data-rustdesk-fallback-link="true"
					>
						Open in RustDesk
					</a>
					<!-- eslint-enable svelte/no-navigation-without-resolve -->
					<button type="button" class="button" onclick={closeDialog}>Close</button>
				</div>
			{:else}
				<div class="row-actions">
					<button type="button" class="button" onclick={closeDialog}>Cancel</button>
					<button
						type="button"
						class="button"
						disabled={loading || submitting}
						onclick={() => {
							if (target) void loadDevice(target);
						}}
					>
						{loading ? 'Refreshing…' : 'Refresh'}
					</button>
					<button
						type="button"
						class="button button-primary"
						disabled={!canLaunch}
						data-rustdesk-confirm-connect="true"
						onclick={handleConnect}
					>
						{submitting ? 'Recording audit…' : 'Open in RustDesk'}
					</button>
				</div>
			{/if}
		</div>
	{/if}
</dialog>

<style>
	.connect-dialog {
		width: min(calc(100% - 2rem), 38rem);
	}

	.section-grid {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		min-width: 0;
		gap: 1rem;
	}

	.heading-row {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-start;
		justify-content: space-between;
		gap: 0.75rem;
	}

	.row-actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.75rem;
	}

	h2 {
		font-size: 1.25rem;
		font-weight: 650;
		line-height: 1.3;
	}

	p {
		overflow-wrap: anywhere;
	}
</style>
