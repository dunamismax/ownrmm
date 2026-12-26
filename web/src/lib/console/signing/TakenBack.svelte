<script lang="ts">
	import type {
		CreatedSigningRequest,
		SignatureWithdrawalInfo,
		WithdrawnSignatures
	} from '#lib/api/types.ts';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import { formatDateTime } from '#lib/console/format.ts';
	import {
		describePending,
		describeRuleWithdrawal,
		describeWithdrawalReach,
		describeWithdrawn,
		WITHDRAWALS_FILE_BYTES
	} from '#lib/console/signing.ts';
	import SignPanel from '#lib/console/signing/SignPanel.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	// Signatures that an operator took back in the signing tool (MT-177). The server carries them and each PC judges its
	// own, so this page never says that something cannot run: it says what the PCs reported.
	let { tenantId, listSerial }: { tenantId: string; listSerial: number | null } = $props();

	let items = $state.raw<SignatureWithdrawalInfo[]>([]);
	let next = $state<string | null>(null);
	let failed = $state(false);
	let busy = $state(false);
	let done = $state.raw<WithdrawnSignatures | null>(null);
	let notice = $state<string | null>(null);
	let problem = $state<string | null>(null);
	let code = $state.raw<CreatedSigningRequest | null>(null);
	let latest = 0;

	$effect(() => {
		void listSerial;
		done = null;
		void load(tenantId, null);
	});

	$effect(() => {
		// A code is for one tenant.
		void tenantId;
		code = null;
	});

	async function load(tenant: string, after: string | null) {
		const seq = ++latest;
		failed = false;
		try {
			const read = await consoleStore.api.listSignatureWithdrawals(tenant, after);
			if (seq !== latest) return;
			items = after === null ? read.items : [...items, ...read.items];
			next = read.next_cursor;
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

	const askForCode = () =>
		attempt(async () => {
			done = null;
			code = await consoleStore.api.createWithdrawalCode(tenantId);
		}, 'Could not make a code for the signing tool.');

	/** The tool has handed in a file. Only the tool was told what the server stored of it, and the list says what is here. */
	async function handedIn() {
		await load(tenantId, null);
		return () => {
			code = null;
			notice =
				'The signing tool has handed in a file. What this server stored of it is listed on this page, with how many PCs have it. If nothing new is listed, nothing was stored.';
		};
	}

	const download = () =>
		attempt(async () => {
			const made = await consoleStore.api.getSignedStatements(tenantId);
			if (made.statements === 0) {
				notice = 'Nothing that you may take back is signed and stored on this server now.';
				return;
			}
			const url = URL.createObjectURL(new Blob([made.file], { type: 'application/json' }));
			const link = document.createElement('a');
			link.href = url;
			link.download = 'signed-statements.json';
			link.click();
			URL.revokeObjectURL(url);
			const left = made.left_out === 0 ? '' : ` ${made.left_out} more did not fit.`;
			notice = `The file has ${made.statements === 1 ? '1 signature' : `${made.statements} signatures`}.${left}`;
		}, 'Could not make the file of what is signed.');

	async function upload(event: Event) {
		const input = event.currentTarget as HTMLInputElement;
		const file = input.files?.[0];
		input.value = '';
		if (!file) return;
		done = null;
		if (file.size > WITHDRAWALS_FILE_BYTES) {
			notice = null;
			problem = 'This file is too large to be one that takes signatures back.';
			return;
		}
		await attempt(async () => {
			done = await consoleStore.api.withdrawSignatures(tenantId, await file.text());
			await load(tenantId, null);
		}, 'Could not store what was taken back.');
	}
</script>

<div data-testid="taken-back">
	<h3 id="taken-back-heading">Take back a signature</h3>
	<p class="text-muted">
		Cancelling a job or disabling a rule stops this server. The signature itself stays good until
		its end for anybody who has a copy, in a backup for one. An operator takes it back in the
		signing tool, <code>signing take-back</code>, which sends it here with a code.
		<strong>A PC refuses the script only once it has the withdrawal.</strong>
	</p>
	{#if notice}
		<div class="notice notice-ok" role="status">{notice}</div>
	{/if}
	{#if problem}
		<div class="notice notice-critical" role="alert">{problem}</div>
	{/if}
	{#if done}
		<div
			class={['notice', done.stored > 0 ? 'notice-ok' : 'notice-warn']}
			role="status"
			data-testid="stored-withdrawals"
		>
			<p>
				{#if done.stored > 0}
					Stored. Each PC gets it as soon as it is connected. The list below says which have it.
				{:else}
					Nothing was stored.
				{/if}
				{#if done.cancelled_jobs > 0}
					{done.cancelled_jobs === 1 ? '1 job was' : `${done.cancelled_jobs} jobs were`} cancelled here.
				{/if}
				{#if done.over > 0}
					{done.over} of what the file takes back had ended already.
				{/if}
				{#if done.no_such_pc > 0}
					{done.no_such_pc} in the file {done.no_such_pc === 1 ? 'is' : 'are'} for a PC that this tenant
					does not have any more.
				{/if}
			</p>
			{#if done.rules.length > 0}
				<ul>
					{#each done.rules as rule (rule.rule_id)}
						<li>{describeRuleWithdrawal(rule)}</li>
					{/each}
				</ul>
			{/if}
		</div>
	{/if}
	{#if code}
		{#key code.id}
			<SignPanel
				{tenantId}
				request={code}
				subject="withdrawal"
				heading="h4"
				use={handedIn}
				onclosed={() => (code = null)}
			/>
		{/key}
	{:else}
		<div class="row-actions">
			<button
				type="button"
				class="button button-primary"
				disabled={busy}
				onclick={() => void askForCode()}
			>
				Get a code for the signing tool
			</button>
		</div>
	{/if}
	<div class="field">
		<label for="withdrawals-file">
			Or upload what was taken back (taken-back-….json): if the tool could not send it, or after
			this server was restored from a backup
		</label>
		<input
			id="withdrawals-file"
			type="file"
			accept=".json,application/json"
			disabled={busy}
			onchange={upload}
		/>
	</div>
	<div class="row-actions">
		<button type="button" class="button" disabled={busy} onclick={download}>
			Download what is signed
		</button>
	</div>
	<p class="field-hint">
		The download is for a signature that somebody else made, or when the tool has lost its record.
		The tool lists what it signed itself.
	</p>
	{#if failed}
		<div class="notice notice-warn" role="note">Could not read what was taken back.</div>
	{/if}
	{#if items.length > 0}
		<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
		<div class="table-scroll" role="region" aria-labelledby="taken-back-heading" tabindex="0">
			<table class="data-table">
				<thead>
					<tr>
						<th scope="col">Taken back</th>
						<th scope="col">Signed until</th>
						<th scope="col">By</th>
						<th scope="col">What the PCs say</th>
						<th scope="col">Needed until</th>
					</tr>
				</thead>
				<tbody>
					{#each items as item (item.id)}
						{const reach = $derived(describeWithdrawalReach(item))}
						<tr data-withdrawal={item.id}>
							<th scope="row">{describeWithdrawn(item)}</th>
							<td>{formatDateTime(item.withdrawn_signed_ms)}</td>
							<td>
								{item.signer ?? 'A key that is not on the list now'}
								<span class="text-muted">
									key <code>{item.key_id}</code>, {formatDateTime(item.signed_ms)}
								</span>
							</td>
							<td>
								<span class={['badge', reach.tone !== 'neutral' && `badge-${reach.tone}`]}>
									{reach.label}
								</span>
								{#if reach.more}
									<span class="text-muted">{reach.more}</span>
								{/if}
								{#if item.signer !== null && item.pending_pcs.length > 0}
									<ul class="pending">
										{#each item.pending_pcs as pc (pc.device_id)}
											<li>{pc.hostname}: {describePending(pc)}</li>
										{/each}
										{#if item.pending > item.pending_pcs.length}
											<li>and {item.pending - item.pending_pcs.length} more</li>
										{/if}
									</ul>
								{/if}
							</td>
							<td>{formatDateTime(item.ends_ms)}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
		<div class="row-actions">
			<button type="button" class="button" onclick={() => void load(tenantId, null)}>
				Refresh what was taken back
			</button>
			{#if next !== null}
				<button type="button" class="button" onclick={() => void load(tenantId, next)}>
					Show older ones
				</button>
			{/if}
		</div>
		<p class="field-hint">
			This is each PC's own word, passed on by the server. On the PC, <code>
				ownrmm-agent trust show
			</code> says the truth.
		</p>
	{/if}
</div>

<style>
	.pending {
		display: grid;
		gap: 0.25rem;
	}
</style>
