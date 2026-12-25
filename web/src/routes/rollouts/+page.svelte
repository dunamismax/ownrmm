<script lang="ts">
	import { onMount, tick } from 'svelte';
	import type { AgentReleasesResponse, AgentRolloutInfo } from '#lib/api/types.ts';
	import { ConsoleApiError, RequestCancelledError } from '#lib/console/api.ts';
	import ConsoleShell from '#lib/console/ConsoleShell.svelte';
	import { badgeClass, formatDateTime } from '#lib/console/format.ts';
	import { listReleases, listRollouts } from '#lib/console/rollout-api.ts';
	import {
		CANNOT_SERVE,
		canRollOutAgent,
		isOpen,
		rolloutStateLabel,
		rolloutStateTone
	} from '#lib/console/rollouts.ts';
	import RolloutView from '#lib/console/rollouts/RolloutView.svelte';
	import StartRollout from '#lib/console/rollouts/StartRollout.svelte';
	import SignInView from '#lib/console/SignInView.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	let ready = $state(false);
	let releases = $state.raw<AgentReleasesResponse | null>(null);
	let rollouts = $state.raw<AgentRolloutInfo[] | null>(null);
	let cursor = $state<string | null>(null);
	let loading = $state(false);
	let loadingMore = $state(false);
	let problem = $state<string | null>(null);
	let notice = $state<string | null>(null);
	let noticeEl = $state<HTMLDivElement | null>(null);
	let titleEl = $state<HTMLHeadingElement | null>(null);
	let problemEl = $state<HTMLDivElement | null>(null);
	let listEl = $state<HTMLHeadingElement | null>(null);
	/** One that was opened from the list. Without it the open one is shown. */
	let chosenId = $state<string | null>(null);
	let turn = 0;

	const session = $derived(consoleStore.session);
	const isAllowed = $derived(canRollOutAgent(session));
	const openOne = $derived(rollouts?.find((one) => isOpen(one.state)) ?? null);
	const shownId = $derived(chosenId ?? openOne?.id ?? null);
	const canServe = $derived(releases?.can_serve ?? false);

	onMount(() => {
		ready = true;
		void consoleStore.ensureLoaded({ forceCheck: true });
	});

	$effect(() => {
		if (consoleStore.status === 'signed_in' && isAllowed) {
			void load();
			return;
		}
		turn += 1;
		releases = null;
		rollouts = null;
		cursor = null;
		problem = null;
		notice = null;
		chosenId = null;
	});

	function isSilent(error: unknown): boolean {
		return (
			error instanceof RequestCancelledError ||
			(error instanceof ConsoleApiError && error.status === 401)
		);
	}

	async function load() {
		const mine = ++turn;
		loading = true;
		loadingMore = false;
		problem = null;
		try {
			const [held, page] = await Promise.all([
				listReleases(consoleStore.api),
				listRollouts(consoleStore.api)
			]);
			if (mine !== turn) return;
			releases = held;
			rollouts = page.items;
			cursor = page.next_cursor;
		} catch (error) {
			if (mine !== turn || isSilent(error)) return;
			problem = error instanceof ConsoleApiError ? error.message : 'Could not read the rollouts.';
		} finally {
			if (mine === turn) loading = false;
		}
	}

	/** The button that was pressed goes away with the message. */
	async function retry() {
		await load();
		await tick();
		(problemEl ?? titleEl)?.focus();
	}

	async function loadMore() {
		const after = cursor;
		if (after === null || loadingMore || loading) return;
		const mine = turn;
		loadingMore = true;
		problem = null;
		try {
			const page = await listRollouts(consoleStore.api, after);
			if (mine !== turn) return;
			const known = new Set(rollouts?.map((one) => one.id));
			rollouts = [...(rollouts ?? []), ...page.items.filter((one) => !known.has(one.id))];
			cursor = page.next_cursor;
			// With the last page, the button that was pressed goes away.
			if (cursor === null) listEl?.focus();
		} catch (error) {
			if (mine !== turn || isSilent(error)) return;
			problem = error instanceof ConsoleApiError ? error.message : 'Could not read more rollouts.';
		} finally {
			if (mine === turn) loadingMore = false;
		}
	}

	async function started(id: string, words: string) {
		chosenId = id;
		notice = words;
		void load();
		await tick();
		noticeEl?.focus();
	}

	/** A rollout that is over stays on the page, and its row in the list is as new as what is shown of it. */
	function wasRead(rollout: AgentRolloutInfo) {
		if (!isOpen(rollout.state)) chosenId = rollout.id;
		rollouts = rollouts?.map((one) => (one.id === rollout.id ? rollout : one)) ?? null;
		// A list that is under way can be older than this.
		if (loading) void load();
	}

	/** Somebody else was faster. */
	async function foundOpen(words: string) {
		// Not one that was opened earlier: theirs.
		chosenId = null;
		await load();
		problem ??= words;
		await tick();
		problemEl?.focus();
	}

	/** Another one is shown, and the reader is taken to it. */
	async function show(id: string) {
		chosenId = id;
		notice = null;
		await tick();
		document.getElementById('rollout-shown')?.focus();
	}
</script>

<svelte:head>
	<title>Agent rollouts · OwnRMM</title>
</svelte:head>

{#if consoleStore.status === 'signed_in' && session}
	<ConsoleShell current="/rollouts">
		<div>
			<h1 tabindex="-1" bind:this={titleEl}>Agent rollouts</h1>
			<p class="text-muted">
				How a new version of OwnRMM’s own agent reaches the PCs of every tenant, ring after ring.
				Each PC checks the release’s signature itself, and goes back to its old version by itself if
				the new one does not work.
			</p>
		</div>

		{#if !isAllowed}
			<section class="panel">
				<p>
					Only a super admin rolls out the agent, because one version goes to every tenant. What a
					single PC says about its updates is on that PC’s page.
				</p>
			</section>
		{:else}
			{#if problem}
				<div class="notice notice-critical" role="alert" tabindex="-1" bind:this={problemEl}>
					{problem}
					<button type="button" class="button" disabled={loading} onclick={() => void retry()}>
						Try again
					</button>
				</div>
			{/if}
			{#if notice}
				<div
					class="notice notice-ok"
					role="status"
					tabindex="-1"
					bind:this={noticeEl}
					data-testid="rollouts-notice"
				>
					{notice}
				</div>
			{/if}

			{#if rollouts === null || releases === null}
				{#if loading}<p class="text-muted" role="status">Loading the rollouts…</p>{/if}
			{:else}
				{#if !openOne}
					{#if !canServe}
						<div class="notice notice-warn" data-testid="rollouts-cannot-serve">{CANNOT_SERVE}</div>
					{:else if releases.releases.length === 0}
						<div class="notice notice-info" data-testid="rollouts-no-release">
							The release store is empty. Whoever runs the server puts a signed release into it with
							<code>ownrmm-cli release add</code>.
						</div>
					{:else}
						<StartRollout
							releases={releases.releases}
							onstarted={(id, words) => void started(id, words)}
							onopen={(words) => void foundOpen(words)}
						/>
					{/if}
				{/if}

				{#if shownId}
					<div id="rollout-shown" class="shown" tabindex="-1" role="group" aria-label="One rollout">
						{#if openOne && shownId !== openOne.id}
							<p>
								An earlier rollout.
								<button
									type="button"
									class="button"
									onclick={() => openOne && void show(openOne.id)}
								>
									Show the open one
								</button>
							</p>
						{/if}
						{#key shownId}
							<RolloutView
								rolloutId={shownId}
								{canServe}
								onread={wasRead}
								onrefresh={() => void load()}
							/>
						{/key}
					</div>
				{/if}

				<section class="panel stack" aria-labelledby="rollouts-list">
					<h2 id="rollouts-list" tabindex="-1" bind:this={listEl}>All rollouts</h2>
					{#if rollouts.length === 0}
						<p class="text-muted">There has been none.</p>
					{:else}
						<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
						<div class="table-scroll" role="region" aria-labelledby="rollouts-list" tabindex="0">
							<table class="data-table">
								<thead>
									<tr>
										<th scope="col">Version</th>
										<th scope="col">State</th>
										<th scope="col">Started</th>
										<th scope="col">Reason</th>
										<th scope="col">Action</th>
									</tr>
								</thead>
								<tbody>
									{#each rollouts as one (one.id)}
										<tr aria-selected={one.id === shownId ? 'true' : undefined}>
											<th scope="row">{one.version}</th>
											<td>
												<span class={badgeClass(rolloutStateTone(one.state))}>
													{rolloutStateLabel(one.state)}
												</span>
											</td>
											<td>{formatDateTime(one.started_ms)}</td>
											<td class="text-cell">{one.reason}</td>
											<td>
												{#if one.id === shownId}
													Shown above
												{:else}
													<button
														type="button"
														class="button"
														aria-label={`Show the rollout of ${one.version} from ${formatDateTime(one.started_ms)}`}
														onclick={() => void show(one.id)}
													>
														Show
													</button>
												{/if}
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
								aria-busy={loadingMore}
								onclick={() => void loadMore()}
							>
								{loadingMore ? 'Loading…' : 'Load more rollouts'}
							</button>
						</div>
					{/if}
				</section>
			{/if}
		{/if}
	</ConsoleShell>
{:else if consoleStore.status === 'loading'}
	<main class="loading-shell" data-ready={ready}>
		<p class="text-muted" role="status">Checking your session…</p>
	</main>
{:else}
	<main data-ready={ready}>
		<SignInView />
	</main>
{/if}

<style>
	h1 {
		margin: 0 0 0.25rem;
		font-size: 2rem;
		font-weight: 700;
		line-height: 1.2;
	}

	h2 {
		margin: 0;
		font-size: 1.25rem;
		font-weight: 650;
	}

	.stack,
	.shown {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1rem;
		min-width: 0;
	}

	.text-cell {
		min-width: 14rem;
		white-space: normal;
		overflow-wrap: anywhere;
	}

	.loading-shell {
		min-height: 100dvh;
		display: grid;
		place-items: center;
		padding: 2rem;
	}
</style>
