<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { resolve } from '$app/paths';
	import type {
		DeviceSummary,
		OfferedUpdateInfo,
		SiteInfo,
		TagInfo,
		TenantUpdateInfo,
		UpdateDecisionInfo,
		WindowsHoldResponse
	} from '#lib/api/types.ts';
	import { ConsoleApiError, RequestCancelledError } from '#lib/console/api.ts';
	import ConsoleShell from '#lib/console/ConsoleShell.svelte';
	import { badgeClass, ringLabel, shortId } from '#lib/console/format.ts';
	import {
		canDecideUpdates,
		canEditGlobalPolicy,
		canManagePolicies,
		canSeePolicies
	} from '#lib/console/permissions.ts';
	import { formatApiTarget, type PolicyNameResolvers } from '#lib/console/policy.ts';
	import SignInView from '#lib/console/SignInView.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';
	import { RINGS } from '#lib/console/update-policy.ts';
	import {
		classificationLabel,
		coversUpdate,
		decisionKindLabel,
		decisionKindTone,
		decisionsAbout,
		evidenceText,
		kbList,
		limitText,
		patchDecisionLabel,
		patchDecisionTone,
		PATCH_DECISIONS,
		pcs,
		ringTotal,
		severityLabel,
		severityTone,
		updateTitle,
		type ListNotes
	} from '#lib/console/updates.ts';
	import DecisionList from '#lib/console/updates/DecisionList.svelte';
	import WindowsHolds from '#lib/console/updates/WindowsHolds.svelte';
	import AgentsNotice from '#lib/console/updates/AgentsNotice.svelte';
	import DecisionPanel from '#lib/console/updates/DecisionPanel.svelte';
	import ExceptionsPanel from '#lib/console/updates/ExceptionsPanel.svelte';

	type TabId = 'updates' | 'decisions' | 'exceptions' | 'global';
	type Panel = {
		update: OfferedUpdateInfo | null;
		withdraw: UpdateDecisionInfo | null;
	} & ({ scope: 'tenant'; tenantId: string } | { scope: 'global' });

	/** A tenant has at most 2,000 decisions (WU-97), 100 on a page. */
	const MAX_DECISION_PAGES = 25;
	/** 100 sites, tags or PCs on a page. */
	const MAX_PLACE_PAGES = 25;

	let ready = $state(false);
	let activeTab = $state<TabId>('updates');

	let updates = $state.raw<TenantUpdateInfo[]>([]);
	let updatesCursor = $state<string | null>(null);
	let decisions = $state.raw<UpdateDecisionInfo[]>([]);
	let isDecisionsCut = $state(false);
	let sites = $state.raw<SiteInfo[]>([]);
	let tags = $state.raw<TagInfo[]>([]);
	let devices = $state.raw<DeviceSummary[]>([]);
	let notes = $state.raw<ListNotes>({});
	let hasFailed = $state(false);
	let loading = $state(false);
	let loadingMore = $state(false);
	let problem = $state<string | null>(null);

	let globalDecisions = $state.raw<UpdateDecisionInfo[] | null>(null);
	let isGlobalCut = $state(false);
	let loadingGlobal = $state(false);
	let globalProblem = $state<string | null>(null);

	let search = $state('');
	let panel = $state.raw<Panel | null>(null);
	let notice = $state<string | null>(null);
	let noticeEl = $state<HTMLDivElement | null>(null);
	let offeredEl = $state<HTMLHeadingElement | null>(null);
	let openedBy: HTMLElement | null = null;
	let turn = 0;
	let holds = $state.raw<WindowsHoldResponse | null>(null);
	let holdsProblem = $state<string | null>(null);
	let holdsTurn = 0;
	let placesTurn = 0;
	let globalTurn = 0;

	const session = $derived(consoleStore.session);
	const tenantId = $derived(consoleStore.selectedTenantId);
	const tenant = $derived(consoleStore.selectedTenant);
	const isArchived = $derived(tenant?.archived ?? false);
	const canView = $derived(canSeePolicies(session, tenantId));
	const canDecide = $derived(canDecideUpdates(session, tenantId, isArchived));
	const canLock = $derived(canManagePolicies(session, tenantId, isArchived));
	const canGlobal = $derived(canEditGlobalPolicy(session));

	const tabs = $derived.by((): ReadonlyArray<{ id: TabId; label: string }> => {
		const list: Array<{ id: TabId; label: string }> = [];
		if (canView) {
			list.push(
				{ id: 'updates', label: 'Offered updates' },
				{ id: 'decisions', label: 'Decisions' },
				{ id: 'exceptions', label: 'Exceptions' }
			);
		}
		if (canGlobal) list.push({ id: 'global', label: 'All tenants' });
		return list;
	});
	const tab = $derived(tabs.some((known) => known.id === activeTab) ? activeTab : tabs[0]?.id);

	const resolvers = $derived.by((): PolicyNameResolvers => ({
		tenantName: tenant?.name,
		siteNames: new Map(sites.map((site) => [site.id, site.name])),
		tagNames: new Map(tags.map((tag) => [tag.id, tag.name])),
		deviceNames: new Map(
			devices.map((device) => [device.id, device.hostname ?? `Unnamed (${shortId(device.id)})`])
		)
	}));

	/** The names of the updates that were read, for the decisions about an identifier. */
	const titles = $derived(
		new Map(updates.map(({ update }) => [update.update_id, updateTitle(update)]))
	);

	const shownUpdates = $derived.by(() => {
		const wanted = search.trim().toLowerCase();
		if (wanted === '') return updates;
		return updates.filter(({ update }) =>
			`${updateTitle(update)} ${kbList(update)} ${update.update_id}`.toLowerCase().includes(wanted)
		);
	});

	onMount(() => {
		ready = true;
		const wanted = new URLSearchParams(window.location.search).get('tab');
		if (wanted === 'decisions' || wanted === 'exceptions' || wanted === 'global') {
			activeTab = wanted;
		}
		void consoleStore.ensureLoaded({ forceCheck: true });
	});

	$effect(() => {
		const isSignedIn = consoleStore.status === 'signed_in';
		const wanted = tenantId;
		turn += 1;
		updates = [];
		holdsTurn += 1;
		holds = null;
		holdsProblem = null;
		updatesCursor = null;
		decisions = [];
		isDecisionsCut = false;
		sites = [];
		tags = [];
		devices = [];
		notes = {};
		placesTurn += 1;
		hasFailed = false;
		loading = false;
		loadingMore = false;
		problem = null;
		notice = null;
		panel = null;
		search = '';
		if (isSignedIn && wanted && canView) {
			void loadTenant(wanted);
			void loadPlaces(wanted);
		}
	});

	$effect(() => {
		if (consoleStore.status !== 'signed_in') {
			globalTurn += 1;
			globalDecisions = null;
			globalProblem = null;
			loadingGlobal = false;
			return;
		}
		if (tab === 'global' && canGlobal && globalDecisions === null && !loadingGlobal) {
			if (globalProblem === null) void loadGlobal();
		}
	});

	/** Reads a whole list, as far as `most` pages, and says whether there is more. */
	async function readAll<T>(
		most: number,
		read: (after: string | undefined) => Promise<{ items: T[]; next_cursor: string | null }>
	): Promise<{ items: T[]; isCut: boolean }> {
		const items: T[] = [];
		let after: string | undefined;
		for (let page = 0; page < most; page += 1) {
			const answer = await read(after);
			items.push(...answer.items);
			if (answer.next_cursor === null) return { items, isCut: false };
			after = answer.next_cursor;
		}
		return { items, isCut: true };
	}

	const readDecisions = (of: string | null) =>
		readAll(MAX_DECISION_PAGES, (after) => consoleStore.api.listUpdateDecisions(of, after));

	function isSilent(error: unknown): boolean {
		return (
			error instanceof RequestCancelledError ||
			(error instanceof ConsoleApiError && error.status === 401)
		);
	}

	/** Apart from the list: if one of the two cannot be read, the other still says what it knows. */
	async function loadHolds(of: string) {
		const mine = ++holdsTurn;
		holdsProblem = null;
		try {
			const next = await consoleStore.api.getWindowsHolds(of);
			if (mine === holdsTurn) holds = next;
		} catch (error) {
			if (mine !== holdsTurn || isSilent(error)) return;
			holdsProblem = error instanceof ConsoleApiError ? error.message : 'no answer.';
		}
	}

	async function loadTenant(of: string) {
		void loadHolds(of);
		const mine = ++turn;
		loading = true;
		loadingMore = false;
		problem = null;
		try {
			const [page, decided] = await Promise.all([
				consoleStore.api.listUpdates(of),
				readDecisions(of)
			]);
			if (mine !== turn) return;
			updates = page.items;
			updatesCursor = page.next_cursor;
			decisions = decided.items;
			isDecisionsCut = decided.isCut;
			hasFailed = false;
		} catch (error) {
			if (mine !== turn || isSilent(error)) return;
			hasFailed = true;
			problem = error instanceof ConsoleApiError ? error.message : 'Could not read the updates.';
		} finally {
			if (mine === turn) loading = false;
		}
	}

	const LOADING = 'Still loading…';

	/** What a decision can be for, and the names in the lists. It comes later than the updates, which need none of it. */
	async function loadPlaces(of: string) {
		const mine = ++placesTurn;
		const api = consoleStore.api;
		notes = { site: LOADING, tag: LOADING, device: LOADING };
		const load = async <T,>(
			level: 'site' | 'tag' | 'device',
			read: (after: string | undefined) => Promise<{ items: T[]; next_cursor: string | null }>,
			keep: (items: T[]) => void
		) => {
			let note: string | undefined;
			try {
				const { items, isCut } = await readAll(MAX_PLACE_PAGES, read);
				if (mine !== placesTurn) return;
				keep(items);
				if (isCut) note = `There are more than the ${items.length.toLocaleString()} listed here.`;
			} catch (error) {
				if (mine !== placesTurn || isSilent(error)) return;
				note = 'This list could not be read. Refresh the page to try again.';
			}
			notes = { ...notes, [level]: note };
		};
		await Promise.all([
			load(
				'site',
				(after) => api.listSites(of, after),
				(items: SiteInfo[]) => (sites = items)
			),
			load(
				'tag',
				(after) => api.listTags(of, after === undefined ? undefined : Number(after)),
				(items: TagInfo[]) => (tags = items)
			),
			load(
				'device',
				(after) => api.listTenantDevices(of, { includeRevoked: true, after }),
				(items: DeviceSummary[]) => (devices = items)
			)
		]);
	}

	async function loadMore() {
		const of = tenantId;
		const after = updatesCursor;
		if (!of || !after || loadingMore) return;
		const mine = turn;
		loadingMore = true;
		problem = null;
		try {
			const page = await consoleStore.api.listUpdates(of, after);
			if (mine !== turn) return;
			const known = new Set(updates.map(({ update }) => `${update.update_id}:${update.revision}`));
			updates = [
				...updates,
				...page.items.filter(({ update }) => !known.has(`${update.update_id}:${update.revision}`))
			];
			updatesCursor = page.next_cursor;
			// With the last page, the button that was pressed goes away.
			if (updatesCursor === null) offeredEl?.focus();
		} catch (error) {
			if (mine !== turn || isSilent(error)) return;
			problem = error instanceof ConsoleApiError ? error.message : 'Could not read more updates.';
		} finally {
			if (mine === turn) loadingMore = false;
		}
	}

	async function loadGlobal() {
		const mine = ++globalTurn;
		loadingGlobal = true;
		globalProblem = null;
		try {
			const read = await readDecisions(null);
			if (mine !== globalTurn) return;
			globalDecisions = read.items;
			isGlobalCut = read.isCut;
		} catch (error) {
			if (mine !== globalTurn || isSilent(error)) return;
			globalProblem =
				error instanceof ConsoleApiError ? error.message : 'Could not read the decisions.';
		} finally {
			if (mine === globalTurn) loadingGlobal = false;
		}
	}

	function open(next: Panel, by: HTMLElement) {
		openedBy = by;
		notice = null;
		panel = next;
	}

	async function close() {
		panel = null;
		await tick();
		openedBy?.focus();
	}

	/** Bound to its own panel, because another one can be open when the server answers. */
	const finisher = (saved: Panel) => (text: string) => void finish(saved, text);

	/** A panel saved something. Meanwhile another tab, tenant or panel can have been opened, and that one stays. */
	async function finish(saved: Panel, text: string) {
		if (saved.scope === 'global') void loadGlobal();
		else if (tenantId === saved.tenantId) void loadTenant(saved.tenantId);
		if (saved.scope === 'tenant' && tenantId !== saved.tenantId) return;
		notice = text;
		if (panel !== null && panel !== saved) return;
		const wasOpen = panel === saved;
		panel = null;
		await tick();
		if (wasOpen) noticeEl?.focus();
	}

	function showTab(id: TabId) {
		if (id === tab) return;
		activeTab = id;
		panel = null;
		notice = null;
	}

	function handleTabKeydown(event: KeyboardEvent, index: number) {
		const count = tabs.length;
		let next: number | null = null;
		if (event.key === 'ArrowRight') next = (index + 1) % count;
		else if (event.key === 'ArrowLeft') next = (index - 1 + count) % count;
		else if (event.key === 'Home') next = 0;
		else if (event.key === 'End') next = count - 1;
		const target = next === null ? undefined : tabs[next];
		if (!target) return;
		event.preventDefault();
		showTab(target.id);
		document.getElementById(`updates-tab-${target.id}`)?.focus();
	}
</script>

<svelte:head>
	<title>Updates · OwnRMM</title>
</svelte:head>

{#if consoleStore.status === 'signed_in' && session}
	<ConsoleShell current="/updates">
		<div class="row spread">
			<div>
				<h1>Windows updates</h1>
				<p class="text-muted">
					See what Windows offers the PCs of a tenant, and approve, hold or decline single updates.
					Rings, kinds and maintenance windows are set in the
					<a href={resolve('/policies?family=windows_update')}>Windows Update policies</a>. View
					fleet-wide status on
					<a href={resolve('/compliance?tab=patching')}>Patch compliance</a> and
					<a href={resolve('/compliance?tab=reboots')}>Pending reboots</a>.
				</p>
			</div>
			{#if tenantId && canView && tab !== 'global'}
				<button
					type="button"
					class="button"
					disabled={loading}
					onclick={() => {
						if (!tenantId) return;
						void loadTenant(tenantId);
						void loadPlaces(tenantId);
					}}
				>
					Refresh
				</button>
			{/if}
		</div>

		<AgentsNotice tenantId={tab === 'global' ? null : tenantId} />
		{#if tenantId && canView && tab !== 'global'}
			<WindowsHolds {tenantId} {holds} problem={holdsProblem} />
		{/if}

		{#if isArchived && tab !== 'global'}
			<div class="notice notice-info" role="status">
				This tenant is archived, so nothing can be decided here.
			</div>
		{/if}
		{#if problem && tab !== 'global'}
			<div class="notice notice-critical" role="alert">{problem}</div>
		{/if}
		{#if notice}
			<div
				class="notice notice-ok"
				role="status"
				tabindex="-1"
				bind:this={noticeEl}
				data-testid="updates-notice"
			>
				{notice}
			</div>
		{/if}

		{#if !tab}
			<section class="panel">
				<p class="text-muted">Select a tenant from the top bar to see its updates.</p>
			</section>
		{:else}
			<div class="tabs" role="tablist" aria-label="Update sections">
				{#each tabs as known, index (known.id)}
					<button
						id={`updates-tab-${known.id}`}
						type="button"
						class="tab"
						role="tab"
						aria-selected={tab === known.id}
						aria-controls={`updates-tabpanel-${known.id}`}
						tabindex={tab === known.id ? 0 : -1}
						onclick={() => showTab(known.id)}
						onkeydown={(event) => handleTabKeydown(event, index)}
					>
						{known.label}
					</button>
				{/each}
			</div>

			<div
				id={`updates-tabpanel-${tab}`}
				role="tabpanel"
				aria-labelledby={`updates-tab-${tab}`}
				class="stack"
			>
				{#if panel}
					{#key panel}
						<DecisionPanel
							tenantId={panel.scope === 'global' ? null : panel.tenantId}
							update={panel.update}
							withdraw={panel.withdraw}
							canLock={panel.scope === 'global' || canLock}
							{sites}
							{tags}
							{devices}
							{notes}
							{resolvers}
							ondone={finisher(panel)}
							onclose={() => void close()}
						/>
					{/key}
				{/if}

				{#if tab === 'updates'}
					<section class="panel stack" aria-labelledby="offered-heading">
						<div class="row spread">
							<div>
								<h2 id="offered-heading" tabindex="-1" bind:this={offeredEl}>Offered updates</h2>
								<p class="field-hint">
									From the last report of each PC, the newest release first. An update that a PC has
									installed is no longer offered there.
								</p>
							</div>
							<div class="field search">
								<label for="updates-search">Find in this list</label>
								<input
									id="updates-search"
									type="search"
									placeholder="Title, KB number or identifier"
									bind:value={search}
								/>
							</div>
						</div>

						{#if loading && updates.length === 0}
							<p class="text-muted" role="status">Loading updates…</p>
						{:else if updates.length === 0}
							<p class="text-muted" role="status">
								{updatesCursor
									? 'Nothing on this page, but there is more.'
									: hasFailed
										? 'Nothing could be read.'
										: 'No PC of this tenant reports an update that Windows offers.'}
							</p>
						{:else if shownUpdates.length === 0}
							<p class="text-muted" role="status">
								Nothing in the list matches{updatesCursor ? '. There is more to load' : ''}.
							</p>
						{:else}
							<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
							<div
								class="table-scroll"
								role="region"
								aria-labelledby="offered-heading"
								tabindex="0"
							>
								<table class="data-table">
									<thead>
										<tr>
											<th scope="col">Update</th>
											<th scope="col">Released</th>
											<th scope="col">Offered to</th>
											<th scope="col">By policy, on how many PCs</th>
											<th scope="col">Decisions of this tenant</th>
											{#if canDecide}<th scope="col">Action</th>{/if}
										</tr>
									</thead>
									<tbody>
										{#each shownUpdates as item (`${item.update.update_id}:${item.update.revision}`)}
											{const made = $derived(decisionsAbout(item.update, decisions))}
											<tr>
												<th scope="row" class="text-cell">
													{updateTitle(item.update)}
													<span class="field-hint block">
														{kbList(item.update)} · revision {item.update.revision}
														{#if item.update.optional}· optional{/if}
														{#if item.update.beta}· beta{/if}
													</span>
													<span class="kind">
														{classificationLabel(item.update.classification)}
														{#if item.update.severity}
															<span class={badgeClass(severityTone(item.update.severity))}>
																{severityLabel(item.update.severity)}
															</span>
														{/if}
													</span>
												</th>
												<td>{evidenceText(item.update.evidence)}</td>
												<td>
													{pcs(ringTotal(item.offered))}
													<span class="field-hint block">
														{RINGS.filter((ring) => item.offered[ring] > 0)
															.map((ring) => `${ringLabel(ring)} ${item.offered[ring]}`)
															.join(' · ')}
													</span>
												</td>
												<td>
													{#each PATCH_DECISIONS.filter((known) => (item.decisions[known] ?? 0) > 0) as known (known)}
														<span class="block">
															<span class={badgeClass(patchDecisionTone(known))}>
																{patchDecisionLabel(known)}
															</span>
															{item.decisions[known]}
														</span>
													{/each}
												</td>
												<td>
													{#each made as decision (decision.id)}
														{const limit = $derived(limitText(decision))}
														{const covers = $derived(coversUpdate(decision, item.update))}
														<span class="block">
															<span class={badgeClass(decisionKindTone(decision.decision))}>
																{decisionKindLabel(decision.decision)}
															</span>
															{decision.target ? formatApiTarget(decision.target, resolvers) : ''}
															{#if decision.locked}(locked){/if}
															{#if covers === 'no'}
																<strong class="block">Not for this one: only {limit}</strong>
															{:else if limit}
																<span class="field-hint block">
																	{limit}{covers === 'depends'
																		? ', by the date that each PC reports'
																		: ''}
																</span>
															{/if}
														</span>
													{:else}
														<span class="field-hint">{hasFailed ? 'Not read' : 'None'}</span>
													{/each}
												</td>
												{#if canDecide}
													<td>
														<button
															type="button"
															class="button"
															aria-label={`Decide about ${updateTitle(item.update)}`}
															onclick={(event) =>
																tenantId &&
																open(
																	{
																		scope: 'tenant',
																		tenantId,
																		update: item.update,
																		withdraw: null
																	},
																	event.currentTarget
																)}
														>
															Decide…
														</button>
													</td>
												{/if}
											</tr>
										{/each}
									</tbody>
								</table>
							</div>
						{/if}
						{#if updatesCursor}
							<div>
								<button
									type="button"
									class="button"
									aria-busy={loadingMore}
									onclick={() => void loadMore()}
								>
									{loadingMore ? 'Loading…' : 'Load more updates'}
								</button>
							</div>
						{/if}
					</section>
				{:else if tab === 'decisions' && tenantId}
					<section class="panel stack" aria-label="Decisions of the tenant">
						{#if canDecide}
							<div>
								<button
									type="button"
									class="button button-primary"
									onclick={(event) =>
										open(
											{ scope: 'tenant', tenantId, update: null, withdraw: null },
											event.currentTarget
										)}
								>
									Decide by number…
								</button>
								<p class="field-hint">
									For an update that no PC has reported yet, a hold or a decline can be made in
									advance. An approval needs a PC that reports it.
								</p>
							</div>
						{/if}
						<DecisionList
							{tenantId}
							{decisions}
							isIncomplete={isDecisionsCut}
							{titles}
							{loading}
							canWithdraw={(decision) => canDecide && (canLock || !decision.locked)}
							{resolvers}
							idPrefix="tenant-decisions"
							{hasFailed}
							onwithdraw={(decision, by) =>
								open({ scope: 'tenant', tenantId, update: null, withdraw: decision }, by)}
						/>
					</section>
				{:else if tab === 'exceptions' && tenantId}
					<section class="panel" aria-label="Exceptions of the tenant">
						{#key tenantId}
							<ExceptionsPanel
								{tenantId}
								canRecord={canDecide}
								{sites}
								{devices}
								{notes}
								{resolvers}
							/>
						{/key}
					</section>
				{:else if tab === 'global'}
					<section class="panel stack" aria-label="Decisions for all tenants">
						<div>
							<button
								type="button"
								class="button button-primary"
								onclick={(event) =>
									open({ scope: 'global', update: null, withdraw: null }, event.currentTarget)}
							>
								Decide for all tenants…
							</button>
							<p class="field-hint">
								It counts in every tenant, present and future, unless a narrower level decides
								otherwise. Lock it to rule that out.
							</p>
						</div>
						{#if globalProblem}
							<div class="notice notice-critical" role="alert">
								{globalProblem}
								<button type="button" class="button" onclick={() => void loadGlobal()}>
									Try again
								</button>
							</div>
						{:else}
							<DecisionList
								tenantId={null}
								decisions={globalDecisions ?? []}
								isIncomplete={isGlobalCut}
								loading={loadingGlobal || globalDecisions === null}
								canWithdraw={() => canGlobal}
								idPrefix="global-decisions"
								onwithdraw={(decision, by) =>
									open({ scope: 'global', update: null, withdraw: decision }, by)}
							/>
						{/if}
					</section>
				{/if}
			</div>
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

	.stack {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1.25rem;
		min-width: 0;
	}

	.row {
		display: flex;
		flex-wrap: wrap;
		align-items: start;
		gap: 1rem;
	}

	.row > * {
		min-width: 0;
	}

	.spread {
		justify-content: space-between;
	}

	.search {
		flex: 0 1 20rem;
	}

	.block {
		display: block;
	}

	.kind {
		display: block;
		margin-top: 0.25rem;
		font-weight: 400;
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
