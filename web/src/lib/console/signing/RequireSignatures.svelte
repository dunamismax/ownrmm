<script lang="ts">
	import type { TenantSigningInfo } from '#lib/api/types.ts';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import { canSignRuns } from '#lib/console/signing.ts';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	// Whether this server sends the tenant's PCs a script that nobody has signed (MT-166). It is a rule for the server
	// alone: a PC joins signed-script mode on the PC (SI-38, SI-39), and this page must not suggest otherwise.
	let {
		tenantId,
		tenantName,
		signing,
		canManage,
		onchanged
	}: {
		tenantId: string;
		tenantName: string;
		signing: TenantSigningInfo;
		canManage: boolean;
		onchanged: (signing: TenantSigningInfo) => void;
	} = $props();

	let dialog = $state<HTMLDialogElement | null>(null);
	let saving = $state(false);
	let notice = $state<string | null>(null);
	let problem = $state<string | null>(null);

	const required = $derived(signing.signed_script_mode);
	const signable = $derived(canSignRuns(signing, Date.now()));

	async function save() {
		const wanted = !required;
		saving = true;
		notice = null;
		problem = null;
		try {
			const stored = await consoleStore.api.requireSignatures(tenantId, wanted);
			notice = wanted
				? 'This server now sends only signed scripts.'
				: 'This server sends scripts without a signature again.';
			onchanged(stored);
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError) {
				if (error.status === 401) return;
				problem = error.message;
			} else {
				problem = 'Could not change this.';
			}
		} finally {
			saving = false;
			dialog?.close();
		}
	}
</script>

<div data-testid="require-signatures">
	<h3>What this server sends</h3>
	<p>
		{#if required}
			Only scripts that an operator has signed. A rule runs once somebody has signed it, on the
			Rules page.
		{:else}
			Every script, signed or not.
		{/if}
	</p>
	<p class="text-muted">
		This is a rule for the server and changes nothing on a PC. A PC checks signatures once somebody
		has told it, on the PC, which root key to trust.
	</p>
	{#if notice}
		<div class="notice notice-ok" role="status">{notice}</div>
	{/if}
	{#if problem}
		<div class="notice notice-critical" role="alert">{problem}</div>
	{/if}
	{#if canManage}
		<div class="row-actions">
			<button
				type="button"
				class="button"
				disabled={saving || (!required && !signable)}
				onclick={() => dialog?.showModal()}
			>
				{required ? 'Allow scripts without a signature' : 'Require a signature on every script'}
			</button>
		</div>
		{#if !required && !signable}
			<p class="field-hint">This needs a list of signing keys that is good now.</p>
		{/if}
	{/if}
</div>

<dialog bind:this={dialog} class="dialog" aria-labelledby="require-signatures-title">
	<div class="dialog-body">
		{#if required}
			<h2 id="require-signatures-title">Allow scripts without a signature?</h2>
			<p>
				For {tenantName}, <strong>unsigned scripts can be queued and sent again</strong>, and rules
				can be enabled without a signature. Any unexpired unsigned script job still waiting from
				before this change also becomes sendable. Nothing changes on a PC: a PC in signed-script
				mode goes on refusing unsigned scripts.
			</p>
		{:else}
			<h2 id="require-signatures-title">Require a signature on every script?</h2>
			<p>For {tenantName}, from now on:</p>
			<ul>
				<li>
					<strong>Every waiting (queued) unsigned script job is cancelled</strong> immediately. One that
					a PC has already accepted still runs there.
				</li>
				<li>
					<strong>Every rule that is not signed stops</strong> within about a minute, and raises an alert.
					Sign it on the Rules page to switch it on again.
				</li>
				<li>Nothing changes on a PC. One that has not joined signed-script mode checks nothing.</li>
			</ul>
		{/if}
		<div class="row-actions">
			<button type="button" class="button" disabled={saving} onclick={() => dialog?.close()}>
				Cancel
			</button>
			<button
				type="button"
				class={['button', required ? 'button-danger' : 'button-primary']}
				disabled={saving}
				onclick={save}
			>
				{required ? 'Allow them' : 'Require signatures'}
			</button>
		</div>
	</div>
</dialog>

<style>
	.dialog-body {
		display: grid;
		gap: 1rem;
	}
</style>
