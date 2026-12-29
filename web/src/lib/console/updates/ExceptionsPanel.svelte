<script lang="ts">
	import type { DeviceSummary, SiteInfo, UpdateExceptionInfo } from '#lib/api/types.ts';
	import { tick } from 'svelte';
	import { ConsoleApiError, DuplicateSubmissionError, RequestCancelledError } from '../api.ts';
	import { formatDateTime, shortId } from '../format.ts';
	import type { PolicyNameResolvers } from '../policy.ts';
	import { consoleStore } from '../store.svelte.ts';
	import {
		keyLabel,
		makeTarget,
		MAX_REASON_CHARS,
		parseUpdateKey,
		reasonError,
		refusalText,
		whoText,
		type ListNotes,
		type TargetLevel
	} from '../updates.ts';
	import TargetPicker from './TargetPicker.svelte';

	let {
		tenantId,
		canRecord,
		sites,
		devices,
		notes = {},
		resolvers = {}
	}: {
		tenantId: string;
		canRecord: boolean;
		sites: ReadonlyArray<SiteInfo>;
		devices: ReadonlyArray<DeviceSummary>;
		notes?: ListNotes;
		resolvers?: PolicyNameResolvers;
	} = $props();

	let items = $state.raw<UpdateExceptionInfo[]>([]);
	let cursor = $state<string | null>(null);
	let loading = $state(false);
	let problem = $state<string | null>(null);
	let problemEl = $state<HTMLDivElement | null>(null);
	let headingEl = $state<HTMLHeadingElement | null>(null);
	let hasFailed = $state(false);
	let notice = $state<string | null>(null);
	let noticeEl = $state<HTMLDivElement | null>(null);
	let typedKey = $state('');
	let level = $state<TargetLevel>('tenant');
	let targetId = $state('');
	let reason = $state('');
	let closeMissing = $state(false);
	let errors = $state<{ key?: string; target?: string; reason?: string }>({});
	let saving = $state(false);
	let turn = 0;

	const ownId = $derived(consoleStore.session?.operator.id ?? null);

	$effect(() => {
		void load(tenantId);
	});

	async function load(forTenant: string, after?: string) {
		const mine = ++turn;
		loading = true;
		problem = null;
		try {
			const page = await consoleStore.api.listUpdateExceptions(forTenant, after);
			if (mine !== turn) return;
			items = after === undefined ? page.items : [...items, ...page.items];
			cursor = page.next_cursor;
			hasFailed = false;
			// With the last page, the button that was pressed goes away.
			if (after !== undefined && cursor === null) headingEl?.focus();
		} catch (error) {
			if (mine !== turn || error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			hasFailed = true;
			problem = error instanceof ConsoleApiError ? error.message : 'Could not read the exceptions.';
		} finally {
			if (mine === turn) loading = false;
		}
	}

	async function record(event: SubmitEvent) {
		event.preventDefault();
		if (saving) return;
		const key = parseUpdateKey(typedKey);
		const target = makeTarget(level, targetId);
		errors = {
			key:
				key === null ? 'Enter a number such as KB5031234, or an update’s identifier.' : undefined,
			target: target === null ? 'Choose what it is for.' : undefined,
			reason: reasonError(reason) ?? undefined
		};
		if (key === null || target === null || errors.reason !== undefined) return;
		const forTenant = tenantId;
		saving = true;
		problem = null;
		notice = null;
		try {
			await consoleStore.api.createUpdateException(forTenant, {
				key,
				target,
				reason: reason.trim(),
				...(closeMissing ? { close_missing: true } : {})
			});
			if (forTenant !== tenantId) return;
			notice = closeMissing
				? `Recorded a closing exception about ${keyLabel(key)}.`
				: `Recorded an exception about ${keyLabel(key)}.`;
			typedKey = '';
			reason = '';
			closeMissing = false;
			await tick();
			noticeEl?.focus();
			await load(forTenant);
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			problem = error instanceof ConsoleApiError ? refusalText(error) : 'Could not record it.';
		} finally {
			saving = false;
			if (problem !== null) void tick().then(() => problemEl?.focus());
		}
	}

	function targetText(item: UpdateExceptionInfo): string {
		if (item.target_id === null) return 'All PCs of the tenant';
		const name =
			item.level === 'site'
				? resolvers.siteNames?.get(item.target_id)
				: resolvers.deviceNames?.get(item.target_id);
		return `${item.level === 'site' ? 'Site' : 'PC'}: ${name ?? shortId(item.target_id)}`;
	}
</script>

<div class="stack">
	<div>
		<h2 id="update-exceptions-heading" tabindex="-1" bind:this={headingEl}>Exceptions</h2>
		<p class="field-hint">
			An exception says why an update is late or missing, for whoever asks later. It holds nothing
			back and changes no policy. It cannot be changed or removed: a wrong one is answered with
			another.
		</p>
	</div>

	{#if problem}
		<div class="notice notice-critical" role="alert" tabindex="-1" bind:this={problemEl}>
			{problem}
		</div>
	{/if}
	{#if notice}
		<div class="notice notice-ok" role="status" tabindex="-1" bind:this={noticeEl}>{notice}</div>
	{/if}

	{#if canRecord}
		<form class="stack" novalidate aria-label="Record an exception" onsubmit={record}>
			<div class="form-grid">
				<div class="field">
					<label for="update-exception-key">KB number or update identifier</label>
					<input
						id="update-exception-key"
						type="text"
						autocomplete="off"
						spellcheck="false"
						placeholder="KB5031234"
						maxlength="64"
						aria-invalid={errors.key ? 'true' : undefined}
						aria-describedby={errors.key ? 'update-exception-key-error' : undefined}
						bind:value={typedKey}
					/>
					{#if errors.key}
						<p id="update-exception-key-error" class="field-error" role="alert">{errors.key}</p>
					{/if}
				</div>
				<TargetPicker
					bind:level
					bind:id={targetId}
					levels={['tenant', 'site', 'device']}
					{sites}
					{devices}
					includesRevoked
					{notes}
					error={errors.target ?? null}
					idPrefix="update-exception"
				/>
			</div>
			<div class="field">
				<label for="update-exception-reason">Reason</label>
				<input
					id="update-exception-reason"
					type="text"
					autocomplete="off"
					maxlength={MAX_REASON_CHARS}
					aria-invalid={errors.reason ? 'true' : undefined}
					aria-describedby={errors.reason ? 'update-exception-reason-error' : undefined}
					bind:value={reason}
				/>
				{#if errors.reason}
					<p id="update-exception-reason-error" class="field-error" role="alert">
						{errors.reason}
					</p>
				{/if}
			</div>
			<label class="check">
				<input type="checkbox" bind:checked={closeMissing} />
				Close matching missing updates that Windows no longer offers (for example, an update withdrawn
				from a WSUS server)
			</label>
			<div>
				<button type="submit" class="button button-primary" disabled={saving}>
					{saving ? 'Recording…' : 'Record it'}
				</button>
			</div>
		</form>
	{/if}

	{#if loading && items.length === 0}
		<p class="text-muted" role="status">Loading exceptions…</p>
	{:else if items.length === 0 && hasFailed}
		<p class="text-muted">The exceptions could not be read.</p>
	{:else if items.length === 0 && cursor === null}
		<p class="text-muted">No exception is recorded.</p>
	{:else}
		<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
		<div
			class="table-scroll"
			role="region"
			aria-labelledby="update-exceptions-heading"
			tabindex="0"
		>
			<table class="data-table">
				<thead>
					<tr>
						<th scope="col">About</th>
						<th scope="col">For</th>
						<th scope="col">Reason</th>
						<th scope="col">Recorded</th>
					</tr>
				</thead>
				<tbody>
					{#each items as item (item.id)}
						<tr>
							<th scope="row">
								{keyLabel(item.key)}
								{#if item.closes_missing}
									<span class="badge">Closes missing</span>
								{/if}
							</th>
							<td>{targetText(item)}</td>
							<td class="reason-cell">{item.reason}</td>
							<td>
								{formatDateTime(item.recorded_ms)}
								<span class="field-hint block">{whoText(item.recorded_by, ownId)}</span>
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}
	{#if cursor}
		<div>
			<button
				type="button"
				class="button"
				aria-busy={loading}
				onclick={() => !loading && void load(tenantId, cursor ?? undefined)}
			>
				{loading ? 'Loading…' : 'Load more exceptions'}
			</button>
		</div>
	{/if}
</div>

<style>
	.stack {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1rem;
		min-width: 0;
	}

	.form-grid {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 15rem), 1fr));
		align-items: start;
		gap: 1rem;
	}

	h2 {
		margin: 0;
		font-size: 1.25rem;
		font-weight: 650;
	}

	.block {
		display: block;
	}

	.reason-cell {
		min-width: 12rem;
		white-space: normal;
		overflow-wrap: anywhere;
	}
</style>
