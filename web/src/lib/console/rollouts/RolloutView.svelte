<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { SvelteMap } from 'svelte/reactivity';
	import { resolve } from '$app/paths';
	import type {
		AgentRolloutInfo,
		AgentRolloutResponse,
		AgentRolloutTargetInfo
	} from '#lib/api/types.ts';
	import { ConsoleApiError, DuplicateSubmissionError, RequestCancelledError } from '../api.ts';
	import { badgeClass, formatDateTime, ringLabel, shortId } from '../format.ts';
	import {
		changeRollout,
		listTargets,
		readRollout,
		setAside,
		type TargetFilter
	} from '../rollout-api.ts';
	import {
		asidePc,
		canSetAside,
		countLabel,
		isOpen,
		MAX_ASIDE,
		MAX_OFFERS,
		orderedCounts,
		rolloutRefusal,
		rolloutStateLabel,
		rolloutStateTone,
		situation,
		TARGET_STATES,
		targetBadge,
		targetDetail,
		targetStateLabel,
		waitingText
	} from '../rollouts.ts';
	import { consoleStore } from '../store.svelte.ts';
	import { MAX_REASON_CHARS, pcs, reasonError, whoText } from '../updates.ts';

	let {
		rolloutId,
		canServe,
		onread,
		onrefresh
	}: {
		rolloutId: string;
		canServe: boolean;
		/** What the server says of it now, for the page's list. */
		onread: (rollout: AgentRolloutInfo) => void;
		/** The reader wants everything on the page anew. */
		onrefresh: () => void;
	} = $props();

	const ID = 'rollout';

	let detail = $state.raw<AgentRolloutResponse | null>(null);
	let readMs = $state<number | null>(null);
	let filter = $state<TargetFilter | null>(null);
	let targets = $state.raw<AgentRolloutTargetInfo[]>([]);
	let cursor = $state<string | null>(null);
	let loading = $state(false);
	/** The list could not be read, which is not the same as an empty one. */
	let isListLost = $state(false);
	let loadingMore = $state(false);
	let problem = $state<string | null>(null);
	let notice = $state<string | null>(null);
	let busy = $state<'pause' | 'resume' | 'end' | 'aside' | null>(null);
	let isEnding = $state(false);
	let isAsideOpen = $state(false);
	let reason = $state('');
	let reasonProblem = $state<string | null>(null);
	const chosen = new SvelteMap<string, AgentRolloutTargetInfo>();

	let noticeEl = $state<HTMLDivElement | null>(null);
	let problemEl = $state<HTMLDivElement | null>(null);
	let endEl = $state<HTMLHeadingElement | null>(null);
	let endButton = $state<HTMLButtonElement | null>(null);
	let asideEl = $state<HTMLHeadingElement | null>(null);
	let asideButton = $state<HTMLButtonElement | null>(null);
	let pcsEl = $state<HTMLHeadingElement | null>(null);
	let turn = 0;
	/** What the rows on the page were asked for: what holds an open one up, and everything of one that is over. */
	let listed = $state<TargetFilter>('blocking');

	const rollout = $derived(detail?.rollout ?? null);
	const open = $derived(rollout !== null && isOpen(rollout.state));
	const ownId = $derived(consoleStore.session?.operator.id ?? null);
	const choosable = $derived(rollout ? targets.filter((pc) => canSetAside(pc, rollout.state)) : []);

	onMount(() => {
		void load();
		return () => {
			turn += 1;
		};
	});

	function isSilent(error: unknown): boolean {
		return (
			error instanceof RequestCancelledError ||
			(error instanceof ConsoleApiError && error.status === 401)
		);
	}

	function say(error: unknown, otherwise: string): string {
		if (error instanceof DuplicateSubmissionError) {
			return 'Another change is still under way. Try again in a moment.';
		}
		return error instanceof ConsoleApiError ? rolloutRefusal(error) : otherwise;
	}

	/** Reads the numbers and the first page of the list together. What was chosen belongs to the old list. */
	async function load(wanted: TargetFilter | null = filter) {
		const mine = ++turn;
		loading = true;
		loadingMore = false;
		problem = null;
		try {
			const next = await readRollout(consoleStore.api, rolloutId);
			if (mine !== turn) return;
			const which = wanted ?? (isOpen(next.rollout.state) ? 'blocking' : 'all');
			const page = await listTargets(consoleStore.api, rolloutId, which);
			if (mine !== turn) return;
			detail = next;
			onread(next.rollout);
			targets = page.items;
			listed = which;
			cursor = page.next_cursor;
			isListLost = false;
			readMs = Date.now();
			chosen.clear();
			isAsideOpen = false;
		} catch (error) {
			if (mine !== turn || isSilent(error)) return;
			problem = say(error, 'Could not read the rollout.');
			// The old rows would stand under the new choice.
			if (wanted !== null && wanted !== listed) {
				listed = wanted;
				targets = [];
				cursor = null;
				chosen.clear();
				isListLost = true;
			}
		} finally {
			if (mine === turn) loading = false;
		}
	}

	async function loadMore() {
		const after = cursor;
		if (after === null || loadingMore || loading) return;
		const mine = turn;
		loadingMore = true;
		problem = null;
		try {
			const page = await listTargets(consoleStore.api, rolloutId, listed, after);
			if (mine !== turn) return;
			const known = new Set(targets.map((pc) => pc.device_id));
			targets = [...targets, ...page.items.filter((pc) => !known.has(pc.device_id))];
			cursor = page.next_cursor;
			// With the last page, the button that was pressed goes away.
			if (cursor === null) pcsEl?.focus();
		} catch (error) {
			if (mine !== turn || isSilent(error)) return;
			problem = say(error, 'Could not read more PCs.');
		} finally {
			if (mine === turn) loadingMore = false;
		}
	}

	/** A button is disabled while it works, which costs it the focus. Without anything to say, it gets that back. */
	async function focusAfter(pressed: Element | null) {
		await tick();
		const message = noticeEl ?? problemEl;
		if (message) message.focus();
		else if (pressed instanceof HTMLElement) pressed.focus();
	}

	async function change(to: 'pause' | 'resume' | 'end') {
		if (busy) return;
		const pressed = document.activeElement;
		busy = to;
		problem = null;
		notice = null;
		try {
			const next = await changeRollout(consoleStore.api, rolloutId, to);
			isEnding = false;
			// It is done, also if reading everything anew fails.
			if (detail) detail = { ...detail, rollout: next };
			onread(next);
			await load();
			notice =
				to === 'pause'
					? 'Paused. No new offers or ring openings.'
					: to === 'resume'
						? detail && !detail.is_stopped && !problem
							? 'The rollout goes on.'
							: 'The pause ended. Any stop still applies.'
						: 'Ended. Nothing more is offered.';
		} catch (error) {
			if (isSilent(error)) return;
			await failed(error, 'Could not change the rollout.');
		} finally {
			busy = null;
			void focusAfter(pressed);
		}
	}

	/** Says why. What is on the page is old after a conflict, so it is read again first. */
	async function failed(error: unknown, otherwise: string) {
		const words = say(error, otherwise);
		if (error instanceof ConsoleApiError && error.status === 409) {
			await load();
		}
		problem = words;
	}

	function choose(pc: AgentRolloutTargetInfo, isChosen: boolean) {
		if (isChosen) chosen.set(pc.device_id, pc);
		else chosen.delete(pc.device_id);
		if (chosen.size === 0) isAsideOpen = false;
	}

	async function openAside() {
		isAsideOpen = true;
		isEnding = false;
		notice = null;
		await tick();
		asideEl?.focus();
	}

	async function closeAside() {
		isAsideOpen = false;
		await tick();
		asideButton?.focus();
	}

	async function openEnd() {
		isEnding = true;
		isAsideOpen = false;
		notice = null;
		await tick();
		endEl?.focus();
	}

	async function closeEnd() {
		isEnding = false;
		await tick();
		endButton?.focus();
	}

	async function saveAside(event: SubmitEvent) {
		event.preventDefault();
		if (busy || chosen.size === 0 || chosen.size > MAX_ASIDE) return;
		reasonProblem = reasonError(reason);
		if (reasonProblem) {
			document.getElementById(`${ID}-aside-reason`)?.focus();
			return;
		}
		const pressed = document.activeElement;
		busy = 'aside';
		problem = null;
		notice = null;
		const count = chosen.size;
		try {
			detail = await setAside(consoleStore.api, rolloutId, {
				pcs: [...chosen.values()].map(asidePc),
				reason: reason.trim()
			});
			reason = '';
			chosen.clear();
			isAsideOpen = false;
			await load();
			notice = `${pcs(count)} set aside.`;
		} catch (error) {
			if (isSilent(error)) return;
			await failed(error, 'Could not set the PCs aside.');
		} finally {
			busy = null;
			void focusAfter(pressed);
		}
	}

	function nameOf(pc: AgentRolloutTargetInfo): string {
		return pc.hostname ?? `Unnamed (${shortId(pc.device_id)})`;
	}
</script>

<section class="panel stack" aria-labelledby={`${ID}-title`} data-testid={`${ID}-view`}>
	<div class="row spread">
		<div>
			<h2 id={`${ID}-title`}>
				{rollout ? `Version ${rollout.version}` : 'Rollout'}
			</h2>
			{#if rollout}
				<p>
					<span class={badgeClass(rolloutStateTone(rollout.state))}>
						{rolloutStateLabel(rollout.state)}
					</span>
				</p>
			{/if}
		</div>
		<div class="row">
			{#if rollout && open}
				{#if rollout.state === 'running'}
					<button
						type="button"
						class="button"
						disabled={busy !== null}
						onclick={() => void change('pause')}
					>
						{busy === 'pause' ? 'Pausing…' : 'Pause'}
					</button>
				{:else}
					<button
						type="button"
						class="button button-primary"
						disabled={busy !== null}
						onclick={() => void change('resume')}
					>
						{busy === 'resume' ? 'Going on…' : 'Go on'}
					</button>
				{/if}
				<button
					type="button"
					class="button"
					disabled={busy !== null || isEnding}
					bind:this={endButton}
					onclick={() => void openEnd()}
				>
					End…
				</button>
			{/if}
			<button
				type="button"
				class="button"
				disabled={busy !== null}
				aria-busy={loading}
				onclick={() => {
					notice = null;
					// The list after the view: what is shown stays, whatever is new in the list.
					void load().then(onrefresh);
				}}
			>
				Refresh
			</button>
		</div>
	</div>

	{#if problem}
		<div
			class="notice notice-critical"
			role="alert"
			tabindex="-1"
			bind:this={problemEl}
			data-testid={`${ID}-problem`}
		>
			{problem}
		</div>
	{/if}
	{#if notice}
		<div
			class="notice notice-ok"
			role="status"
			tabindex="-1"
			bind:this={noticeEl}
			data-testid={`${ID}-notice`}
		>
			{notice}
		</div>
	{/if}

	{#if isEnding && rollout && open}
		<div class="stack confirm" data-testid={`${ID}-end`}>
			<h3 tabindex="-1" bind:this={endEl}>End the rollout of {rollout.version}?</h3>
			<p>
				It never goes on after this. PCs that do not have the version yet keep the one they run. A
				PC that has begun its update can still finish it. To hold it only for a while, pause it.
			</p>
			<div class="row">
				<button
					type="button"
					class="button button-danger"
					disabled={busy !== null}
					onclick={() => void change('end')}
				>
					{busy === 'end' ? 'Ending…' : 'End the rollout'}
				</button>
				<button
					type="button"
					class="button"
					disabled={busy !== null}
					onclick={() => void closeEnd()}
				>
					Keep it
				</button>
			</div>
		</div>
	{/if}

	{#if !detail || !rollout}
		{#if loading}<p class="text-muted" role="status">Loading the rollout…</p>{/if}
	{:else}
		<div class="stack tight" data-testid={`${ID}-situation`}>
			{#each situation(detail, canServe) as line (line.text)}
				<div class={['notice', `notice-${line.tone}`]}>{line.text}</div>
			{/each}
		</div>

		<dl class="kv-grid">
			<div class="kv-item">
				<dt class="kv-label">Started</dt>
				<dd class="kv-value">
					{formatDateTime(rollout.started_ms)}, {whoText(rollout.started_by, ownId)}
				</dd>
			</div>
			<div class="kv-item">
				<dt class="kv-label">Reason</dt>
				<dd class="kv-value">{rollout.reason}</dd>
			</div>
			<div class="kv-item">
				<dt class="kv-label">A PC passes</dt>
				<dd class="kv-value">{waitingText(rollout.waiting_hours)}</dd>
			</div>
			{#if rollout.changed_ms !== rollout.started_ms}
				<div class="kv-item">
					<dt class="kv-label">{rolloutStateLabel(rollout.state)} since</dt>
					<dd class="kv-value">
						{formatDateTime(rollout.changed_ms)}, {rollout.changed_by === null
							? 'the server'
							: whoText(rollout.changed_by, ownId)}
					</dd>
				</div>
			{/if}
			{#if readMs !== null}
				<div class="kv-item">
					<dt class="kv-label">These numbers are from</dt>
					<dd class="kv-value"><span aria-live="polite">{formatDateTime(readMs)}</span></dd>
				</div>
			{/if}
		</dl>

		<h3 id={`${ID}-rings`}>Rings</h3>
		<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
		<div class="table-scroll" role="region" aria-labelledby={`${ID}-rings`} tabindex="0">
			<table class="data-table">
				<thead>
					<tr>
						<th scope="col">Ring</th>
						<th scope="col">Open since</th>
						<th scope="col">PCs</th>
						<th scope="col" class="numeric">Holding it up</th>
					</tr>
				</thead>
				<tbody>
					{#each detail.rings as ring (ring.ring)}
						<tr>
							<th scope="row">{ringLabel(ring.ring)}</th>
							<td>{ring.opened_ms === null ? 'Closed' : formatDateTime(ring.opened_ms)}</td>
							<td>
								<div class="counts">
									{#each orderedCounts(ring.counts) as count (`${count.state}:${count.has_passed}:${count.is_set_aside}`)}
										<span class={badgeClass(targetBadge(count).tone)}>
											{countLabel(count)}: {count.pcs.toLocaleString()}
										</span>
									{:else}
										None
									{/each}
								</div>
							</td>
							<td class="numeric">{ring.blocking.toLocaleString()}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>

		<div class="row spread">
			<h3 id={`${ID}-pcs`} tabindex="-1" bind:this={pcsEl}>PCs</h3>
			<div class="field filter">
				<label for={`${ID}-filter`}>Show</label>
				<select
					id={`${ID}-filter`}
					value={listed}
					disabled={busy !== null}
					onchange={(event) => {
						filter = event.currentTarget.value as TargetFilter;
						notice = null;
						void load(filter);
					}}
				>
					<option value="blocking">Those that hold it up</option>
					<option value="all">All</option>
					{#each TARGET_STATES as state (state)}
						<option value={state}>{targetStateLabel(state)}</option>
					{/each}
				</select>
			</div>
		</div>

		{#if targets.length === 0}
			<p class="text-muted" role="status">
				{loading
					? 'Loading the PCs…'
					: isListLost
						? 'Nothing could be read.'
						: cursor
							? 'None on this page, but there is more.'
							: 'None.'}
			</p>
		{:else}
			<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
			<div class="table-scroll" role="region" aria-labelledby={`${ID}-pcs`} tabindex="0">
				<table class="data-table" aria-busy={loading}>
					<thead>
						<tr>
							{#if choosable.length > 0}<th scope="col">Choose</th>{/if}
							<th scope="col">PC</th>
							<th scope="col">Ring</th>
							<th scope="col">State</th>
							<th scope="col">Runs</th>
							<th scope="col">Last seen</th>
							<th scope="col" class="numeric">Offers</th>
						</tr>
					</thead>
					<tbody>
						{#each targets as pc (pc.device_id)}
							{const badge = $derived(targetBadge(pc))}
							{const more = $derived(targetDetail(pc, rollout))}
							<tr aria-selected={chosen.has(pc.device_id) ? 'true' : undefined}>
								{#if choosable.length > 0}
									<td>
										{#if canSetAside(pc, rollout.state)}
											<label class="check">
												<input
													type="checkbox"
													aria-label={`Choose ${nameOf(pc)} of ${pc.tenant_name}`}
													checked={chosen.has(pc.device_id)}
													disabled={busy !== null || loading}
													onchange={(event) => choose(pc, event.currentTarget.checked)}
												/>
											</label>
										{/if}
									</td>
								{/if}
								<th scope="row" class="text-cell">
									<a
										href={resolve('/devices/[tenantId]/[deviceId]', {
											tenantId: pc.tenant_id,
											deviceId: pc.device_id
										})}
									>
										{nameOf(pc)}
									</a>
									<span class="field-hint block">
										{pc.tenant_name}
										{#if pc.is_gone}
											· revoked, without its agent, or in an archived tenant
										{/if}
									</span>
								</th>
								<td>{ringLabel(pc.ring)}</td>
								<td class="text-cell">
									<span class={badgeClass(badge.tone)}>{badge.label}</span>
									{#if more}<span class="field-hint block">{more}</span>{/if}
									{#if pc.aside_ms !== null}
										<span class="field-hint block">
											Set aside {formatDateTime(pc.aside_ms)}{pc.aside_by
												? `, ${whoText(pc.aside_by, ownId)}`
												: ''}: {pc.aside_reason}
										</span>
									{/if}
								</td>
								<td>{pc.agent_version ?? 'Unknown'}</td>
								<td>{formatDateTime(pc.last_seen_ms)}</td>
								<td class="numeric">{pc.offers} of {MAX_OFFERS}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		{/if}

		<div class="row">
			{#if cursor}
				<button
					type="button"
					class="button"
					aria-busy={loadingMore}
					onclick={() => void loadMore()}
				>
					{loadingMore ? 'Loading…' : 'Load more PCs'}
				</button>
			{/if}
			{#if choosable.length > 0}
				<button
					type="button"
					class="button"
					disabled={chosen.size === 0 || busy !== null || isAsideOpen}
					aria-describedby={`${ID}-aside-hint`}
					bind:this={asideButton}
					onclick={() => void openAside()}
				>
					Set aside{chosen.size > 0 ? ` (${chosen.size})` : ''}…
				</button>
			{/if}
		</div>
		{#if choosable.length > 0}
			<p id={`${ID}-aside-hint`} class="field-hint">
				Set a PC aside to clear its own block. This does not lift a stop on a version.
			</p>
		{/if}

		{#if isAsideOpen && chosen.size > 0}
			<form class="stack confirm" novalidate aria-label="Set aside" onsubmit={saveAside}>
				<h3 tabindex="-1" bind:this={asideEl}>Set {pcs(chosen.size)} aside?</h3>
				<ul>
					{#each chosen.values() as pc (pc.device_id)}
						{const more = $derived(targetDetail(pc, rollout))}
						<li>
							{nameOf(pc)}, {pc.tenant_name}: {targetBadge(pc).label}{more ? `, ${more}` : ''}
						</li>
					{/each}
				</ul>
				<p>
					This counts for the state that each PC has now. If one fails in another way, it holds the
					rollout up again. A PC that went back is never offered this version again. Any stop on the
					version still applies.
				</p>
				{#if chosen.size > MAX_ASIDE}
					<div class="notice notice-warn" role="alert">
						At most {MAX_ASIDE} PCs at once. Choose fewer.
					</div>
				{/if}
				<div class="field">
					<label for={`${ID}-aside-reason`}>Reason</label>
					<input
						id={`${ID}-aside-reason`}
						type="text"
						autocomplete="off"
						maxlength={MAX_REASON_CHARS}
						disabled={busy !== null}
						aria-invalid={reasonProblem ? 'true' : undefined}
						aria-describedby={reasonProblem
							? `${ID}-aside-error ${ID}-aside-reason-hint`
							: `${ID}-aside-reason-hint`}
						bind:value={reason}
						oninput={() => {
							reasonProblem = null;
						}}
					/>
					{#if reasonProblem}
						<p id={`${ID}-aside-error`} class="field-error" role="alert">{reasonProblem}</p>
					{/if}
					<p id={`${ID}-aside-reason-hint`} class="field-hint">
						Kept with each PC, and in the audit log of its tenant.
					</p>
				</div>
				<div class="row">
					<button
						type="submit"
						class="button button-danger"
						disabled={busy !== null || chosen.size > MAX_ASIDE}
					>
						{busy === 'aside' ? 'Saving…' : `Set ${pcs(chosen.size)} aside`}
					</button>
					<button
						type="button"
						class="button"
						disabled={busy !== null}
						onclick={() => void closeAside()}
					>
						Cancel
					</button>
				</div>
			</form>
		{/if}
	{/if}
</section>

<style>
	.stack {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1rem;
		min-width: 0;
	}

	.tight {
		gap: 0.5rem;
	}

	.row {
		display: flex;
		flex-wrap: wrap;
		align-items: start;
		gap: 0.75rem;
	}

	.row > * {
		min-width: 0;
	}

	.spread {
		justify-content: space-between;
	}

	.filter {
		flex: 0 1 18rem;
	}

	.confirm {
		padding: 1rem;
		border: 1px solid var(--line-strong);
		border-radius: var(--radius-control);
	}

	.counts {
		display: flex;
		flex-wrap: wrap;
		gap: 0.375rem;
		min-width: 16rem;
	}

	.block {
		display: block;
	}

	.text-cell {
		min-width: 14rem;
		white-space: normal;
		overflow-wrap: anywhere;
	}

	h2 {
		margin: 0 0 0.375rem;
		font-size: 1.25rem;
		font-weight: 650;
	}

	h3 {
		margin: 0;
		font-size: 1.0625rem;
		font-weight: 650;
	}

	ul {
		margin: 0;
		padding-left: 1.25rem;
		list-style: disc;
		overflow-wrap: anywhere;
	}
</style>
