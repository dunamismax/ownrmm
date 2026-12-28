<script lang="ts">
	import type { TenantSignedModeInfo, TenantSigningInfo } from '#lib/api/types.ts';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import { formatDateTime } from '#lib/console/format.ts';
	import { KEY_LIST_FILE_BYTES, listStatus } from '#lib/console/signing.ts';
	import RequireSignatures from '#lib/console/signing/RequireSignatures.svelte';
	import SignedModeCounts from '#lib/console/signing/SignedModeCounts.svelte';
	import SigningWalkthrough from '#lib/console/signing/SigningWalkthrough.svelte';
	import TakenBack from '#lib/console/signing/TakenBack.svelte';
	import TrustChanges from '#lib/console/signing/TrustChanges.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	// Who may sign scripts for a tenant (MT-163). The list is made and signed by the root holder's tool, offline.
	let {
		tenantId,
		tenantName,
		signing,
		canManage,
		canTakeBack,
		onchanged
	}: {
		tenantId: string;
		tenantName: string;
		signing: TenantSigningInfo;
		canManage: boolean;
		canTakeBack: boolean;
		onchanged: (signing: TenantSigningInfo) => void;
	} = $props();

	let saving = $state(false);
	let notice = $state<string | null>(null);
	let problem = $state<string | null>(null);
	/** A file under another root key, kept until somebody has said that this is what they want. */
	let otherRoot = $state<string | null>(null);
	let modeCounts = $state.raw<TenantSignedModeInfo | null>(null);

	const list = $derived(signing.key_list);
	const status = $derived(listStatus(list, Date.now()));
	const showWalkthrough = $derived(
		signing.signed_script_mode &&
			(list === null || (modeCounts !== null && modeCounts.contained === 0))
	);

	async function upload(event: Event) {
		const input = event.currentTarget as HTMLInputElement;
		const file = input.files?.[0];
		input.value = '';
		if (!file) return;
		notice = null;
		problem = null;
		otherRoot = null;
		if (file.size > KEY_LIST_FILE_BYTES) {
			problem = 'This file is too large to be a list of signing keys.';
			return;
		}
		await store(await file.text(), false);
	}

	async function store(text: string, replaceRoot: boolean) {
		saving = true;
		problem = null;
		try {
			const stored = await consoleStore.api.updateTenantSigning(tenantId, {
				file: text,
				replace_root: replaceRoot
			});
			otherRoot = null;
			notice = 'Stored the list of signing keys.';
			onchanged(stored);
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError) {
				if (error.status === 401) return;
				if (error.code === 'signing_root_differs') {
					otherRoot = text;
					return;
				}
				problem = error.message;
			} else {
				problem = 'Could not store the list.';
			}
		} finally {
			saving = false;
		}
	}

	function download() {
		if (!list) return;
		const url = URL.createObjectURL(new Blob([list.envelope], { type: 'application/json' }));
		const link = document.createElement('a');
		link.href = url;
		link.download = `signing-keys-${list.serial}.json`;
		link.click();
		URL.revokeObjectURL(url);
	}
</script>

<section class="panel" aria-labelledby="signing-keys-heading" data-testid="signing-keys">
	<h2 id="signing-keys-heading">Signing keys</h2>
	<p class="text-muted">
		Who may sign scripts for {tenantName}. The list is signed offline with the tenant's root key. A
		PC in signed-script mode checks each script against it before it runs.
	</p>
	<dl class="kv-grid">
		<div class="kv-item">
			<dt class="kv-label">Tenant identifier, for the signing tool</dt>
			<dd class="kv-value"><code>{tenantId}</code></dd>
		</div>
		{#if list}
			<div class="kv-item">
				<dt class="kv-label">Signed</dt>
				<dd class="kv-value">{formatDateTime(list.signed_ms)}</dd>
			</div>
			<div class="kv-item">
				<dt class="kv-label">Ends</dt>
				<dd class="kv-value">{formatDateTime(list.expires_ms)}</dd>
			</div>
		{/if}
	</dl>
	{#if showWalkthrough}
		<SigningWalkthrough
			{tenantId}
			{tenantName}
			hasKeyList={list !== null}
			containedCount={modeCounts?.contained ?? null}
			heading="h3"
			context="signing-keys"
		/>
	{:else if status === 'none'}
		<div class="notice notice-info" role="note">
			This tenant has no list yet, so its scripts cannot be signed. The guide <code>
				docs/signing.md
			</code> says how to make a root key and the first list.
		</div>
	{/if}
	{#if status === 'ended'}
		<div class="notice notice-critical" role="note">
			This list has ended. No script can be signed until the root holder signs a new one.
		</div>
	{:else if status === 'ending'}
		<div class="notice notice-warn" role="note">
			This list ends soon. Ask the root holder to sign a new one.
		</div>
	{/if}
	{#if list}
		<ul class="signer-list">
			{#each list.keys as key (key.key_id)}
				<li>{key.name} <span class="text-muted">key <code>{key.key_id}</code></span></li>
			{:else}
				<li>Nobody may sign.</li>
			{/each}
		</ul>
	{/if}
	<SignedModeCounts
		{tenantId}
		listSerial={list?.serial ?? null}
		onloaded={(read) => {
			modeCounts = read;
		}}
	/>
	<RequireSignatures {tenantId} {tenantName} {signing} {canManage} {onchanged} />
	{#if notice}
		<div class="notice notice-ok" role="status">{notice}</div>
	{/if}
	{#if problem}
		<div class="notice notice-critical" role="alert">{problem}</div>
	{/if}
	{#if otherRoot !== null}
		<div class="notice notice-warn" role="alert">
			<p>
				This list was signed by <strong>another root key</strong> than the one stored for this
				tenant. Storing it changes this server alone. A PC that trusts the old root key goes on
				trusting it, and gets no newer list, until the old root key has signed the change for it:
				<code>signing replace-root</code>.
			</p>
			<div class="row-actions">
				<button type="button" class="button" disabled={saving} onclick={() => (otherRoot = null)}>
					Keep the old one
				</button>
				<button
					type="button"
					class="button button-danger"
					disabled={saving}
					onclick={() => otherRoot !== null && void store(otherRoot, true)}
				>
					Replace the root key
				</button>
			</div>
		</div>
	{/if}
	<div class="row-actions">
		{#if list}
			<button type="button" class="button" onclick={download}>Download the current list</button>
		{/if}
	</div>
	{#if canManage}
		<div class="field">
			<label for="signing-list-file">Upload a new list (key-list.json)</label>
			<input
				id="signing-list-file"
				type="file"
				accept=".json,application/json"
				disabled={saving}
				onchange={upload}
			/>
		</div>
	{/if}
	{#if canTakeBack}
		<TakenBack {tenantId} listSerial={list?.serial ?? null} />
	{/if}
	<TrustChanges {tenantId} listSerial={list?.serial ?? null} {canManage} />
</section>

<style>
	.signer-list {
		display: grid;
		gap: 0.25rem;
		overflow-wrap: anywhere;
	}
</style>
