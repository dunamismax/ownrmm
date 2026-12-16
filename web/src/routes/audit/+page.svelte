<script lang="ts">
	import { onMount } from 'svelte';
	import type { AuditEvent } from '#lib/api/types.ts';
	import { ConsoleApiError, RequestCancelledError } from '#lib/console/api.ts';
	import ConsoleShell from '#lib/console/ConsoleShell.svelte';
	import { canReadPlatformAudit, canReadTenantAudit } from '#lib/console/permissions.ts';
	import SignInView from '#lib/console/SignInView.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	let ready = $state(false);
	let scope = $state<'platform' | 'tenant'>('platform');
	let events = $state<AuditEvent[]>([]);
	let nextCursor = $state<string | null>(null);
	let loading = $state(false);
	let errorMessage = $state<string | null>(null);
	let filterText = $state('');
	let loadSeq = 0;

	const filteredEvents = $derived.by(() => {
		const q = filterText.trim().toLowerCase();
		if (q === '') return events;
		return events.filter((entry) => {
			const detailText = JSON.stringify(entry.detail).toLowerCase();
			return (
				entry.action.toLowerCase().includes(q) ||
				(entry.target_kind?.toLowerCase().includes(q) ?? false) ||
				(entry.target_id?.toLowerCase().includes(q) ?? false) ||
				entry.entry_hash.toLowerCase().includes(q) ||
				detailText.includes(q)
			);
		});
	});

	const session = $derived(consoleStore.session);
	const selectedTenantId = $derived(consoleStore.selectedTenantId);
	const allowPlatform = $derived(canReadPlatformAudit(session));
	const allowTenant = $derived(canReadTenantAudit(session, selectedTenantId));
	const effectiveScope = $derived(
		scope === 'platform' && allowPlatform
			? 'platform'
			: allowTenant
				? 'tenant'
				: allowPlatform
					? 'platform'
					: null
	);

	onMount(() => {
		ready = true;
		void consoleStore.ensureLoaded({ forceCheck: true });
	});

	$effect(() => {
		if (consoleStore.status !== 'signed_in') {
			loadSeq += 1;
			scope = 'platform';
			events = [];
			nextCursor = null;
			loading = false;
			errorMessage = null;
			filterText = '';
			return;
		}
		const activeScope = effectiveScope;
		const tenantId = selectedTenantId;
		if (activeScope === null) {
			loadSeq += 1;
			events = [];
			nextCursor = null;
			loading = false;
			errorMessage = null;
			return;
		}
		void loadEvents(activeScope, tenantId);
	});

	async function loadEvents(
		activeScope: 'platform' | 'tenant',
		tenantId: string | null,
		after?: string
	) {
		const seq = ++loadSeq;
		loading = true;
		errorMessage = null;
		try {
			const page =
				activeScope === 'platform'
					? await consoleStore.api.listPlatformAudit(after)
					: await consoleStore.api.listTenantAudit(tenantId ?? '', after);
			if (seq !== loadSeq || effectiveScope !== activeScope) return;
			if (activeScope === 'tenant' && consoleStore.selectedTenantId !== tenantId) return;
			events = after ? [...events, ...page.items] : page.items;
			nextCursor = page.next_cursor;
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (seq !== loadSeq) return;
			errorMessage =
				error instanceof ConsoleApiError ? error.message : 'Could not load audit records.';
		} finally {
			if (seq === loadSeq) {
				loading = false;
			}
		}
	}

	function formatTime(ms: number): string {
		return new Date(ms).toLocaleString();
	}
</script>

<svelte:head>
	<title>Audit log · OwnRMM</title>
</svelte:head>

{#if consoleStore.status === 'signed_in' && session}
	<ConsoleShell current="/audit">
		<div class="heading-row">
			<h1>Audit log</h1>
			{#if allowPlatform && allowTenant}
				<div class="row" role="group" aria-label="Audit chain">
					<button
						type="button"
						class="button {effectiveScope === 'platform' ? 'button-primary' : ''}"
						aria-pressed={effectiveScope === 'platform'}
						onclick={() => {
							scope = 'platform';
						}}
					>
						Platform chain
					</button>
					<button
						type="button"
						class="button {effectiveScope === 'tenant' ? 'button-primary' : ''}"
						aria-pressed={effectiveScope === 'tenant'}
						onclick={() => {
							scope = 'tenant';
						}}
					>
						Tenant chain
					</button>
				</div>
			{/if}
		</div>

		{#if effectiveScope === null}
			<section class="panel" aria-labelledby="audit-restricted">
				<h2 id="audit-restricted">Access restricted</h2>
				<p class="text-muted">
					Your role in the selected tenant does not include audit log access.
				</p>
			</section>
		{:else}
			{#if errorMessage}
				<div class="notice notice-critical" role="alert">{errorMessage}</div>
			{/if}

			<section class="section-grid" aria-labelledby="audit-table-heading">
				<div class="heading-row">
					<h2 id="audit-table-heading">
						{effectiveScope === 'platform' ? 'Platform audit entries' : 'Tenant audit entries'}
					</h2>
					<div class="field filter-field">
						<label for="audit-filter">Filter loaded entries</label>
						<input
							id="audit-filter"
							type="search"
							placeholder="Action, job ID, hash…"
							autocomplete="off"
							bind:value={filterText}
						/>
						<p class="field-hint" role="status">
							{loading
								? 'Loading audit entries…'
								: `${filteredEvents.length} of ${events.length} loaded ${events.length === 1 ? 'entry' : 'entries'}`}
						</p>
					</div>
				</div>

				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div class="table-scroll" role="region" aria-labelledby="audit-table-heading" tabindex="0">
					<table class="data-table">
						<thead>
							<tr>
								<th scope="col" class="numeric">Seq</th>
								<th scope="col">Time</th>
								<th scope="col">Action</th>
								<th scope="col">Actor</th>
								<th scope="col">Target</th>
								<th scope="col">Detail</th>
								<th scope="col">Entry hash</th>
							</tr>
						</thead>
						<tbody>
							{#each filteredEvents as entry (entry.seq)}
								<tr>
									<th scope="row" class="numeric">{entry.seq}</th>
									<td class="numeric">{formatTime(entry.time_ms)}</td>
									<td><code>{entry.action}</code></td>
									<td>{entry.actor_kind}{entry.actor_id ? ` · ${entry.actor_id}` : ''}</td>
									<td>
										{entry.target_kind ?? '—'}{entry.target_id ? ` · ${entry.target_id}` : ''}
									</td>
									<td class="detail-cell"><code>{JSON.stringify(entry.detail)}</code></td>
									<td><code>{entry.entry_hash}</code></td>
								</tr>
							{:else}
								<tr>
									<td colspan="7" class="text-muted">
										{loading
											? 'Loading audit entries…'
											: events.length > 0
												? 'No loaded audit entries match that filter.'
												: 'No audit entries yet.'}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>

				{#if nextCursor}
					<div class="row">
						<button
							type="button"
							class="button"
							disabled={loading}
							onclick={() => loadEvents(effectiveScope, selectedTenantId, nextCursor ?? undefined)}
						>
							Load older entries
						</button>
					</div>
				{/if}
			</section>
		{/if}
	</ConsoleShell>
{:else if consoleStore.status === 'loading'}
	<main class="loading-page" data-ready={ready}>
		<p class="text-muted" role="status">Checking session…</p>
	</main>
{:else}
	<main data-ready={ready}>
		<SignInView />
	</main>
{/if}

<style>
	.loading-page {
		min-height: 100dvh;
		display: grid;
		place-items: center;
		padding: 2rem;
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
		align-items: center;
		justify-content: space-between;
		gap: 1rem;
	}

	.row {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
	}

	h1 {
		font-size: 2rem;
		font-weight: 650;
		letter-spacing: -0.03em;
		line-height: 1.2;
	}

	h2 {
		font-size: 1.25rem;
		font-weight: 650;
		line-height: 1.3;
	}

	.filter-field {
		min-width: min(100%, 16rem);
	}

	.detail-cell {
		white-space: normal;
		min-width: 18rem;
		max-width: 34rem;
		overflow-wrap: anywhere;
	}
</style>
