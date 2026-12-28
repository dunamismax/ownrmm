<script lang="ts">
	import type { TenantSignedModeInfo } from '#lib/api/types.ts';
	import { ConsoleApiError, RequestCancelledError } from '#lib/console/api.ts';
	import { containmentCounts, describeContainment } from '#lib/console/signing.ts';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	// What a tenant's PCs say about signed-script mode, counted (MT-165, SI-38). Each PC speaks for itself.
	let {
		tenantId,
		listSerial,
		onloaded
	}: {
		tenantId: string;
		listSerial: number | null;
		onloaded?: (info: TenantSignedModeInfo | null) => void;
	} = $props();

	let info = $state.raw<TenantSignedModeInfo | null>(null);
	let failed = $state(false);
	let latest = 0;

	const counts = $derived(info === null ? [] : containmentCounts(info));

	$effect(() => {
		void listSerial;
		void load(tenantId);
	});

	async function load(tenant: string) {
		const seq = ++latest;
		info = null;
		failed = false;
		onloaded?.(null);
		try {
			const read = await consoleStore.api.getTenantSignedMode(tenant);
			if (seq === latest) {
				info = read;
				onloaded?.(read);
			}
		} catch (error) {
			if (seq !== latest || error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			failed = true;
			onloaded?.(null);
		}
	}
</script>

<div data-testid="signed-mode-counts">
	<h3>What the PCs say</h3>
	{#if failed}
		<div class="notice notice-warn" role="note">Could not read what the PCs say.</div>
	{:else if info !== null}
		<ul class="counts">
			{#each counts as { state, count } (state)}
				<li><strong>{count}</strong> {describeContainment(state).label}</li>
			{:else}
				<li>This tenant has no PCs.</li>
			{/each}
			{#if info.contained > 0 || info.protection_enforced > 0}
				<li data-testid="signed-mode-protection-count">
					<strong>{info.protection_enforced}</strong>
					{info.protection_enforced === 1 ? 'is' : 'are'} protected against weakening
				</li>
			{/if}
			{#if info.older_list > 0}
				<li><strong>{info.older_list}</strong> of them with an older list of signing keys</li>
			{/if}
		</ul>
	{/if}
</div>

<style>
	.counts {
		display: grid;
		gap: 0.25rem;
	}
</style>
