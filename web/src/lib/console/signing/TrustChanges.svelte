<script lang="ts">
	import { resolve } from '$app/paths';
	import type {
		StoredTrustChanges,
		TrustChangeInfo,
		TrustChangesPage,
		TrustChangeState
	} from '#lib/api/types.ts';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import { formatDateTime } from '#lib/console/format.ts';
	import {
		describeLeftOut,
		describeTrustChange,
		describeTrustChangeKind,
		TRUST_CHANGE_STATES,
		TRUST_CHANGE_STATE_WORDS,
		TRUST_CHANGES_FILE_BYTES
	} from '#lib/console/signing.ts';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	// Trust changes that a root holder signed (MT-174, MT-175). The server carries them, and each PC judges its own. So
	// this page never says that a PC is safe: it says what the PC reported.
	let {
		tenantId,
		listSerial,
		canManage
	}: { tenantId: string; listSerial: number | null; canManage: boolean } = $props();

	let page = $state.raw<TrustChangesPage | null>(null);
	let items = $state.raw<TrustChangeInfo[]>([]);
	let only = $state<TrustChangeState | ''>('');
	let failed = $state(false);
	let busy = $state(false);
	let stored = $state.raw<StoredTrustChanges | null>(null);
	let notice = $state<string | null>(null);
	let problem = $state<string | null>(null);
	let taking = $state.raw<TrustChangeInfo | null>(null);
	let dialog = $state<HTMLDialogElement | null>(null);
	let latest = 0;

	const counts = $derived(
		TRUST_CHANGE_STATES.map((state) => ({ state, count: page?.[state] ?? 0 })).filter(
			({ count }) => count > 0
		)
	);

	$effect(() => {
		void listSerial;
		void load(tenantId, only, null);
	});

	async function load(tenant: string, state: TrustChangeState | '', after: string | null) {
		const seq = ++latest;
		failed = false;
		try {
			const read = await consoleStore.api.listTrustChanges(tenant, {
				...(state === '' ? {} : { state }),
				...(after === null ? {} : { after })
			});
			if (seq !== latest) return;
			items = after === null ? read.items : [...items, ...read.items];
			page = read;
		} catch (error) {
			if (seq !== latest || error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			failed = true;
		}
	}

	/** Runs one request, and shows what went wrong. */
	async function attempt(work: () => Promise<void>, otherwise: string) {
		busy = true;
		notice = null;
		problem = null;
		try {
			await work();
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError) {
				if (error.status === 401) return;
				problem = error.message;
			} else {
				problem = otherwise;
			}
		} finally {
			busy = false;
		}
	}

	const download = () =>
		attempt(async () => {
			const made = await consoleStore.api.getTrustPcs(tenantId);
			if (made.pcs === 0) {
				notice = 'No PC of this tenant says that it is in signed-script mode, so there is no file.';
				return;
			}
			const url = URL.createObjectURL(new Blob([made.file], { type: 'application/json' }));
			const link = document.createElement('a');
			link.href = url;
			link.download = 'pcs.json';
			link.click();
			URL.revokeObjectURL(url);
			notice = `The file has ${made.pcs === 1 ? '1 PC' : `${made.pcs} PCs`}.`;
		}, 'Could not make the file of PCs.');

	async function upload(event: Event) {
		const input = event.currentTarget as HTMLInputElement;
		const file = input.files?.[0];
		input.value = '';
		if (!file) return;
		stored = null;
		if (file.size > TRUST_CHANGES_FILE_BYTES) {
			notice = null;
			problem = 'This file is too large to be one of signed changes.';
			return;
		}
		await attempt(async () => {
			stored = await consoleStore.api.storeTrustChanges(tenantId, await file.text());
			await load(tenantId, only, null);
		}, 'Could not store the changes.');
	}

	const takeOff = () =>
		attempt(async () => {
			const change = taking;
			dialog?.close();
			if (change === null) return;
			await consoleStore.api.cancelTrustChange(tenantId, change.device_id);
			notice = `Taken off this server: the change for ${change.hostname}.`;
			await load(tenantId, only, null);
		}, 'Could not take the change off this server.');
</script>

<div data-testid="trust-changes">
	<h3 id="trust-changes-heading">Change what PCs trust</h3>
	<p class="text-muted">
		Only the root key that a PC trusts can take it out of signed-script mode from far away, or give
		it another root key. Its holder names the PCs in the signing tool and signs offline: <code>
			signing leave
		</code>
		or <code>signing replace-root</code>. The tool needs the file of PCs from here.
	</p>
	{#if notice}
		<div class="notice notice-ok" role="status">{notice}</div>
	{/if}
	{#if problem}
		<div class="notice notice-critical" role="alert">{problem}</div>
	{/if}
	{#if stored}
		<div
			class={['notice', stored.left_out.length > 0 ? 'notice-warn' : 'notice-ok']}
			role="status"
			data-testid="stored-trust-changes"
		>
			<p>
				{describeTrustChangeKind(stored.kind)}: stored for {stored.stored === 1
					? '1 PC'
					: `${stored.stored} PCs`}. Each gets it as soon as it is connected, until {formatDateTime(
					stored.expires_ms
				)}.
			</p>
			{#if stored.kind === 'leave' && stored.stored > 0}
				<p>
					Once a PC has left, it runs whatever this server sends, and scripts that wait without a
					signature are sent to it.
				</p>
			{/if}
			{#if stored.removals.length > 0}
				<p>
					<strong>The agent will be removed</strong> from these PCs once they have left, because somebody
					asked for that before:
				</p>
				<ul>
					{#each stored.removals as pc (pc.device_id)}
						<li>{pc.hostname}</li>
					{/each}
				</ul>
			{/if}
			{#if stored.left_out.length > 0}
				<p>Not stored:</p>
				<ul>
					{#each stored.left_out as pc (pc.device_id)}
						<li><strong>{pc.hostname}</strong>: {describeLeftOut(pc.reason)}</li>
					{/each}
				</ul>
			{/if}
		</div>
	{/if}
	<div class="row-actions">
		<button type="button" class="button" disabled={busy} onclick={download}>
			Download the file of PCs
		</button>
	</div>
	{#if canManage}
		<div class="field">
			<label for="trust-changes-file">Upload signed changes (trust-changes-….json)</label>
			<input
				id="trust-changes-file"
				type="file"
				accept=".json,application/json"
				disabled={busy}
				onchange={upload}
			/>
		</div>
	{/if}
	{#if failed}
		<div class="notice notice-warn" role="note">Could not read how far the changes have come.</div>
	{/if}
	{#if page !== null && counts.length > 0}
		<ul class="counts" data-testid="trust-change-counts">
			{#each counts as { state, count } (state)}
				<li><strong>{count}</strong> {TRUST_CHANGE_STATE_WORDS[state].label.toLowerCase()}</li>
			{/each}
		</ul>
		<div class="row-actions">
			<label for="trust-changes-state">Show</label>
			<select id="trust-changes-state" class="select" bind:value={only}>
				<option value="">All</option>
				{#each TRUST_CHANGE_STATES as state (state)}
					<option value={state}>{TRUST_CHANGE_STATE_WORDS[state].label}</option>
				{/each}
			</select>
			<button type="button" class="button" onclick={() => void load(tenantId, only, null)}>
				Refresh changes
			</button>
		</div>
		<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
		<div class="table-scroll" role="region" aria-labelledby="trust-changes-heading" tabindex="0">
			<table class="data-table">
				<thead>
					<tr>
						<th scope="col">PC</th>
						<th scope="col">Site</th>
						<th scope="col">Change</th>
						<th scope="col">What the PC says</th>
						<th scope="col">Good until</th>
						{#if canManage}<th scope="col">Action</th>{/if}
					</tr>
				</thead>
				<tbody>
					{#each items as change (change.device_id)}
						{const words = $derived(TRUST_CHANGE_STATE_WORDS[change.state])}
						<tr data-trust-change={change.device_id}>
							<th scope="row">
								<a
									href={resolve('/devices/[tenantId]/[deviceId]', {
										tenantId,
										deviceId: change.device_id
									})}
								>
									{change.hostname}
								</a>
							</th>
							<td>{change.site_name ?? ''}</td>
							<td>{describeTrustChangeKind(change.kind)}</td>
							<td>
								<span class={['badge', words.tone !== 'neutral' && `badge-${words.tone}`]}>
									{words.label}
								</span>
								<span class="text-muted">{describeTrustChange(change)}</span>
							</td>
							<td>{formatDateTime(change.expires_ms)}</td>
							{#if canManage}
								<td>
									{#if change.state !== 'carried_out'}
										<button
											type="button"
											class="button"
											disabled={busy}
											aria-label="Take off the change for {change.hostname}"
											onclick={() => {
												taking = change;
												dialog?.showModal();
											}}
										>
											Take off
										</button>
									{/if}
								</td>
							{/if}
						</tr>
					{:else}
						<tr><td colspan={canManage ? 6 : 5}>None in this state.</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
		{#if page.next_cursor !== null}
			<div class="row-actions">
				<button
					type="button"
					class="button"
					onclick={() => void load(tenantId, only, page?.next_cursor ?? null)}
				>
					Show more changes
				</button>
			</div>
		{/if}
		<p class="field-hint">
			This is each PC's own word, passed on by the server. On the PC, <code>
				ownrmm-agent trust show
			</code> says the truth.
		</p>
	{/if}
</div>

<dialog bind:this={dialog} class="dialog" aria-labelledby="take-off-title">
	<div class="dialog-body">
		<h2 id="take-off-title">Take this change off the server?</h2>
		<p>
			This server then no longer sends it to <strong>{taking?.hostname}</strong>. If it was sent
			already, the PC may have it. Whoever has the file or a backup of this server still has it
			until it ends.
		</p>
		<div class="row-actions">
			<button type="button" class="button" onclick={() => dialog?.close()}>Keep it</button>
			<button type="button" class="button button-danger" disabled={busy} onclick={takeOff}>
				Take it off
			</button>
		</div>
	</div>
</dialog>

<style>
	.counts,
	.dialog-body {
		display: grid;
		gap: 0.25rem;
	}
	.dialog-body {
		gap: 1rem;
	}
</style>
