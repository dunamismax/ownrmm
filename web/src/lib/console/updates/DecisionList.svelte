<script lang="ts">
	import type { EndedUpdateDecisionInfo, UpdateDecisionInfo } from '#lib/api/types.ts';
	import { ConsoleApiError, RequestCancelledError } from '../api.ts';
	import { badgeClass, formatDateTime, shortId } from '../format.ts';
	import { formatApiTarget, policyLevelLabel, type PolicyNameResolvers } from '../policy.ts';
	import { consoleStore } from '../store.svelte.ts';
	import { RINGS } from '../update-policy.ts';
	import { decisionKindLabel, decisionKindTone, keyLabel, limitText, whoText } from '../updates.ts';

	let {
		tenantId,
		decisions,
		isIncomplete = false,
		hasFailed = false,
		loading,
		canWithdraw,
		titles = new Map(),
		resolvers = {},
		idPrefix,
		onwithdraw
	}: {
		/** `null` lists the decisions for every tenant. */
		tenantId: string | null;
		decisions: ReadonlyArray<UpdateDecisionInfo>;
		isIncomplete?: boolean;
		/** Whether the decisions could not be read, so that an empty list says nothing. */
		hasFailed?: boolean;
		loading: boolean;
		canWithdraw: (decision: UpdateDecisionInfo) => boolean;
		/** The titles that are known, by UpdateID. */
		titles?: ReadonlyMap<string, string>;
		resolvers?: PolicyNameResolvers;
		idPrefix: string;
		/** With the button that was pressed. */
		onwithdraw: (decision: UpdateDecisionInfo, by: HTMLElement) => void;
	} = $props();

	let ended = $state.raw<EndedUpdateDecisionInfo[] | null>(null);
	let endedCursor = $state<string | null>(null);
	let loadingEnded = $state(false);
	let endedError = $state<string | null>(null);
	let historyEl = $state<HTMLHeadingElement | null>(null);
	let turn = 0;

	const ownId = $derived(consoleStore.session?.operator.id ?? null);

	// Another tenant, or a decision that was made or ended: what was read of the history is old.
	$effect(() => {
		void tenantId;
		void decisions;
		turn += 1;
		ended = null;
		endedCursor = null;
		endedError = null;
		loadingEnded = false;
	});

	async function loadEnded(after?: string) {
		if (loadingEnded) return;
		const mine = turn;
		loadingEnded = true;
		endedError = null;
		try {
			const page = await consoleStore.api.listEndedUpdateDecisions(tenantId, after);
			if (mine !== turn) return;
			ended = after === undefined ? page.items : [...(ended ?? []), ...page.items];
			endedCursor = page.next_cursor;
			// The button that was pressed goes away.
			if (after === undefined) historyEl?.focus();
		} catch (error) {
			if (mine !== turn || error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			endedError = error instanceof ConsoleApiError ? error.message : 'Could not read the history.';
		} finally {
			if (mine === turn) loadingEnded = false;
		}
	}

	/** Its site, tag or PC may be gone, so the history has the target as text. */
	function endedTarget(item: EndedUpdateDecisionInfo): string {
		const { level, target } = item;
		if (target === null) return policyLevelLabel(level);
		const name =
			level === 'ring'
				? RINGS.find((ring) => ring === target)
				: level === 'site'
					? resolvers.siteNames?.get(target)
					: level === 'tag'
						? resolvers.tagNames?.get(target)
						: resolvers.deviceNames?.get(target);
		return `${policyLevelLabel(level)}: ${name ?? shortId(target)}`;
	}

	function endLabel(item: EndedUpdateDecisionInfo): string {
		switch (item.ended) {
			case 'withdrawn':
				return 'Withdrawn';
			case 'replaced':
				return 'Replaced by another decision';
			case 'target_deleted':
				return 'Its tag or site was deleted';
		}
	}
</script>

<div class="stack">
	<h2 id={`${idPrefix}-heading`}>Decisions in force</h2>
	{#if loading && decisions.length === 0}
		<p class="text-muted" role="status">Loading decisions…</p>
	{:else if decisions.length === 0}
		<p class="text-muted">
			{#if hasFailed}
				The decisions could not be read.
			{:else if tenantId === null}
				No decision is in force for all tenants. A tenant can have its own.
			{:else}
				This tenant has no decision of its own in force. Decisions for all tenants are not listed
				here.
			{/if}
		</p>
	{:else}
		{#if isIncomplete}
			<p class="notice notice-warn">Not every decision could be read. There are more than these.</p>
		{/if}
		<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
		<div class="table-scroll" role="region" aria-labelledby={`${idPrefix}-heading`} tabindex="0">
			<table class="data-table">
				<thead>
					<tr>
						<th scope="col">About</th>
						<th scope="col">Decision</th>
						<th scope="col">For</th>
						<th scope="col">Reason</th>
						<th scope="col">Decided</th>
						<th scope="col">Action</th>
					</tr>
				</thead>
				<tbody>
					{#each decisions as decision (decision.id)}
						{const limit = $derived(limitText(decision))}
						<tr data-decision={decision.id}>
							<th scope="row" class="about-cell">
								{#if decision.key.startsWith('update:')}
									{titles.get(decision.key.slice(7)) ?? 'One update'}
									<span class="field-hint block"><code>{decision.key.slice(7)}</code></span>
								{:else}
									{keyLabel(decision.key)}
								{/if}
							</th>
							<td>
								<span class={badgeClass(decisionKindTone(decision.decision))}>
									{decisionKindLabel(decision.decision)}
								</span>
								{#if decision.locked}<span class="badge badge-warn">Locked</span>{/if}
								{#if limit}<span class="field-hint block">{limit}</span>{/if}
							</td>
							<td>
								{decision.target ? formatApiTarget(decision.target, resolvers) : 'All tenants'}
							</td>
							<td class="reason-cell">{decision.reason}</td>
							<td>
								{formatDateTime(decision.decided_ms)}
								<span class="field-hint block">
									{whoText(decision.decided_by, ownId)} · version {decision.version}
								</span>
							</td>
							<td>
								{#if canWithdraw(decision)}
									<button
										type="button"
										class="button"
										aria-label={`Withdraw the decision about ${keyLabel(decision.key)} for ${
											decision.target ? formatApiTarget(decision.target, resolvers) : 'all tenants'
										}`}
										onclick={(event) => onwithdraw(decision, event.currentTarget)}
									>
										Withdraw…
									</button>
								{:else}
									<span class="field-hint">
										{decision.locked ? 'An administrator can end it' : 'Read only'}
									</span>
								{/if}
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}

	<h2 id={`${idPrefix}-history-heading`} tabindex="-1" bind:this={historyEl}>History</h2>
	{#if endedError}
		<div class="notice notice-critical" role="alert">{endedError}</div>
	{/if}
	{#if ended === null}
		<div>
			<button
				type="button"
				class="button"
				aria-busy={loadingEnded}
				onclick={() => void loadEnded()}
			>
				{loadingEnded ? 'Loading…' : 'Show decisions that ended'}
			</button>
		</div>
	{:else}
		{#if ended.length === 0}
			<p class="text-muted" role="status">
				{endedCursor ? 'Nothing on this page. There is more.' : 'No decision has ended yet.'}
			</p>
		{:else}
			<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
			<div
				class="table-scroll"
				role="region"
				aria-labelledby={`${idPrefix}-history-heading`}
				tabindex="0"
			>
				<table class="data-table">
					<thead>
						<tr>
							<th scope="col">About</th>
							<th scope="col">Decision</th>
							<th scope="col">For</th>
							<th scope="col">Reason</th>
							<th scope="col">How it ended</th>
						</tr>
					</thead>
					<tbody>
						{#each ended as item (item.id)}
							{const limit = $derived(limitText(item))}
							<tr>
								<th scope="row">{keyLabel(item.key)}</th>
								<td>
									{decisionKindLabel(item.decision)}{item.locked ? ', locked' : ''}
									{#if limit}<span class="field-hint block">{limit}</span>{/if}
								</td>
								<td>{endedTarget(item)}</td>
								<td class="reason-cell">
									{item.reason}
									<span class="field-hint block">
										{whoText(item.decided_by, ownId)}, {formatDateTime(item.decided_ms)}
									</span>
								</td>
								<td class="reason-cell">
									{endLabel(item)}{item.ended_reason ? `: ${item.ended_reason}` : ''}
									<span class="field-hint block">
										{whoText(item.ended_by, ownId)}, {formatDateTime(item.ended_ms)}
									</span>
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		{/if}
		{#if endedCursor}
			<div>
				<button
					type="button"
					class="button"
					aria-busy={loadingEnded}
					onclick={() => void loadEnded(endedCursor ?? undefined)}
				>
					{loadingEnded ? 'Loading…' : 'Load more of the history'}
				</button>
			</div>
		{/if}
	{/if}
</div>

<style>
	.stack {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1rem;
		min-width: 0;
	}

	h2 {
		margin: 0;
		font-size: 1.25rem;
		font-weight: 650;
	}

	.block {
		display: block;
	}

	.about-cell {
		min-width: 11rem;
		max-width: 18rem;
		white-space: normal;
		overflow-wrap: anywhere;
	}

	.reason-cell {
		min-width: 12rem;
		max-width: 28rem;
		white-space: normal;
		overflow-wrap: anywhere;
	}
</style>
