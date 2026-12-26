<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import type { TenantTerminalPolicy } from '#lib/api/types.ts';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	// Whether technicians may open terminals in a tenant (MT-68, MT-162). It says nothing on a server that opens none (MT-243).
	// The parent makes a new one for another tenant.
	let {
		tenantId,
		tenantName,
		canManage
	}: { tenantId: string; tenantName: string; canManage: boolean } = $props();

	let dialog = $state<HTMLDialogElement | null>(null);
	let policy = $state<TenantTerminalPolicy | null>(null);
	let saving = $state(false);
	let notice = $state<string | null>(null);
	let problem = $state<string | null>(null);

	const allowed = $derived(policy?.technician_terminals ?? false);

	function say(error: unknown): void {
		if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError) return;
		if (error instanceof ConsoleApiError) {
			if (error.status !== 401) problem = error.message;
		} else {
			problem = 'Could not reach the server.';
		}
	}

	onMount(() => {
		const asked = new AbortController();
		consoleStore.api
			.getTerminalPolicy(
				untrack(() => tenantId),
				asked.signal
			)
			.then((read) => (policy = read))
			.catch(say);
		return () => asked.abort();
	});

	async function save(wanted: boolean) {
		saving = true;
		notice = null;
		problem = null;
		try {
			policy = await consoleStore.api.setTechnicianTerminals(tenantId, wanted);
			notice = wanted
				? 'Technicians can open terminals now.'
				: 'Technicians cannot open terminals any more. Those that they had open have ended.';
		} catch (error) {
			say(error);
		} finally {
			saving = false;
			dialog?.close();
		}
	}
</script>

{#if policy?.offered}
	<section
		class="panel section-grid"
		aria-labelledby="technician-terminals-title"
		data-testid="technician-terminals"
	>
		<h2 id="technician-terminals-title">Terminals</h2>
		<p>
			{#if policy.signed_script_mode}
				{tenantName} runs signed scripts only, so nobody opens a terminal there. The setting below counts
				once that is turned off.
			{:else if allowed}
				Administrators and technicians can open a terminal on the PCs of {tenantName}.
			{:else}
				Only administrators can open a terminal on the PCs of {tenantName}.
			{/if}
		</p>
		{#if notice}
			<div class="notice notice-ok" role="status">{notice}</div>
		{/if}
		{#if problem}
			<div class="notice notice-critical" role="alert">{problem}</div>
		{/if}
		{#if canManage}
			<div class="row-actions">
				{#if allowed}
					<button type="button" class="button" disabled={saving} onclick={() => void save(false)}>
						Do not let technicians open terminals
					</button>
				{:else}
					<button
						type="button"
						class="button"
						disabled={saving}
						onclick={() => dialog?.showModal()}
					>
						Let technicians open terminals
					</button>
				{/if}
			</div>
		{/if}
	</section>

	<dialog bind:this={dialog} class="dialog" aria-labelledby="allow-terminals-title">
		<div class="section-grid">
			<h3 id="allow-terminals-title">Let technicians open terminals?</h3>
			<p>
				Every technician of {tenantName} can then open a shell as <code>SYSTEM</code> on each of its PCs
				and type anything into it. Nobody approves that, as somebody does with a script. Opening and end
				are recorded, and what was typed is not.
			</p>
			<div class="row-actions">
				<button type="button" class="button" disabled={saving} onclick={() => dialog?.close()}>
					Cancel
				</button>
				<button
					type="button"
					class="button button-danger"
					disabled={saving}
					onclick={() => void save(true)}
				>
					Let them
				</button>
			</div>
		</div>
	</dialog>
{/if}
