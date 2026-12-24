<script lang="ts">
	import type { DeviceSignedModeInfo } from '#lib/api/types.ts';
	import { ConsoleApiError, RequestCancelledError } from '#lib/console/api.ts';
	import { formatDateTime } from '#lib/console/format.ts';
	import {
		describeContainment,
		describeTrustChange,
		describeTrustChangeKind,
		TRUST_CHANGE_STATE_WORDS
	} from '#lib/console/signing.ts';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	// What one PC says about signed-script mode (MT-165, SI-38). It shows no key and no trust line: an administrator
	// takes those from the root holder's tool, never from here (SI-6).
	let {
		tenantId,
		deviceId,
		refresh
	}: { tenantId: string; deviceId: string; refresh: string | null } = $props();

	let shown = $state.raw<{ deviceId: string; info: DeviceSignedModeInfo } | null>(null);
	let failed = $state(false);
	let latest = 0;

	const info = $derived(shown?.deviceId === deviceId ? shown.info : null);
	const text = $derived(info === null ? null : describeContainment(info.state));

	$effect(() => {
		void refresh;
		void load(tenantId, deviceId);
	});

	async function load(tenant: string, device: string) {
		const seq = ++latest;
		try {
			const read = await consoleStore.api.getDeviceSignedMode(tenant, device);
			if (seq !== latest) return;
			shown = { deviceId: device, info: read };
			failed = false;
		} catch (error) {
			if (seq !== latest || error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			failed = true;
		}
	}
</script>

<section
	class="panel section-grid"
	aria-labelledby="device-signed-mode-heading"
	data-testid="device-signed-mode"
>
	<h2 id="device-signed-mode-heading">Signed scripts</h2>
	{#if failed}
		<div class="notice notice-warn" role="note">
			Could not read what this PC says about signed scripts.
		</div>
	{/if}
	{#if info !== null && text !== null}
		<p>
			<span class={['badge', text.tone !== 'neutral' && `badge-${text.tone}`]}>{text.label}</span>
		</p>
		<p>{text.detail}</p>
		{#if info.newest_list === false}
			<p>It holds an older list of signing keys than this tenant's newest.</p>
		{/if}
		{#if info.change !== null}
			<p data-testid="device-trust-change">
				Signed by the root holder: <strong>{describeTrustChangeKind(info.change.kind)}.</strong>
				{TRUST_CHANGE_STATE_WORDS[info.change.state].label}. {describeTrustChange(info.change)}
			</p>
		{/if}
		{#if info.reported_ms !== null}
			<dl class="kv-grid">
				<div class="kv-item">
					<dt class="kv-label">The PC said so</dt>
					<dd class="kv-value">{formatDateTime(info.reported_ms)}</dd>
				</div>
				{#if info.list_expires_ms !== null}
					<div class="kv-item">
						<dt class="kv-label">Its list of signing keys ends</dt>
						<dd class="kv-value">{formatDateTime(info.list_expires_ms)}</dd>
					</div>
				{/if}
			</dl>
		{/if}
	{/if}
</section>
