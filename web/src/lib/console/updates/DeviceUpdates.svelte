<script lang="ts">
	import { tick } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { resolve } from '$app/paths';
	import type {
		DeviceUpdateInfo,
		DeviceUpdatesResponse,
		JobSummary,
		OfferedUpdateInfo
	} from '#lib/api/types.ts';
	import { ConsoleApiError, RequestCancelledError } from '../api.ts';
	import { badgeClass, formatDateTime } from '../format.ts';
	import { installReasonText, MAX_INSTALL_UPDATES } from '../installs.ts';
	import { lastRestartText } from '../restarts.ts';
	import { consoleStore } from '../store.svelte.ts';
	import {
		attentionText,
		causeText,
		classificationLabel,
		evidenceText,
		holdText,
		hresultText,
		incompleteText,
		kbList,
		PC_ONLY_REPORTS,
		patchDecisionLabel,
		patchDecisionTone,
		scanResultLabel,
		severityLabel,
		severityTone,
		sourceLabel,
		updateTitle
	} from '../updates.ts';
	import DecisionPanel from './DecisionPanel.svelte';
	import InstallPanel from './InstallPanel.svelte';
	import RestartSection from './RestartSection.svelte';
	import DevicePatchHistorySection from '../patch-compliance/DevicePatchHistorySection.svelte';

	let {
		tenantId,
		deviceId,
		deviceName,
		canDecide,
		canLock
	}: {
		tenantId: string;
		deviceId: string;
		deviceName: string;
		canDecide: boolean;
		canLock: boolean;
	} = $props();

	/** `null` as the update asks for its number. */
	type Deciding = { deviceId: string; update: OfferedUpdateInfo | null };

	let answer = $state.raw<DeviceUpdatesResponse | null>(null);
	let loading = $state(false);
	let problem = $state<string | null>(null);
	let notice = $state<string | null>(null);
	let noticeEl = $state<HTMLDivElement | null>(null);
	let deciding = $state.raw<Deciding | null>(null);
	/** The updates that are ticked, by name. */
	const chosen = new SvelteSet<string>();
	/** What the open request names. */
	type Installing = { deviceId: string; updates: DeviceUpdateInfo[] };
	let installing = $state.raw<Installing | null>(null);
	/** Its request is on its way, so nothing else may take its place. */
	let sendingInstall = $state(false);
	let askedJob = $state.raw<JobSummary | null>(null);
	let openedBy: HTMLElement | null = null;
	let turn = 0;

	const snapshot = $derived(answer?.snapshot ?? null);
	/** Only an agent that says so, and no agent that ships does yet (`WU-147`). */
	const canInstall = $derived(canDecide && (answer?.can_install ?? false));
	const ticked = $derived(
		snapshot?.updates.filter((item) => item.install_refusal === null && chosen.has(nameOf(item))) ??
			[]
	);
	const target = $derived({ level: 'device' as const, device_id: deviceId });
	const resolvers = $derived({ deviceNames: new Map([[deviceId, deviceName]]) });

	$effect(() => {
		answer = null;
		notice = null;
		deciding = null;
		installing = null;
		sendingInstall = false;
		askedJob = null;
		chosen.clear();
		void load(tenantId, deviceId);
	});

	async function load(ofTenant: string, ofDevice: string) {
		const mine = ++turn;
		loading = true;
		problem = null;
		try {
			const next = await consoleStore.api.getDeviceUpdates(ofTenant, ofDevice);
			if (mine === turn) answer = next;
		} catch (error) {
			if (mine !== turn || error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			problem = error instanceof ConsoleApiError ? error.message : 'Could not read the updates.';
		} finally {
			if (mine === turn) loading = false;
		}
	}

	function nameOf({ update }: DeviceUpdateInfo): string {
		return `${update.update_id}:${update.revision}`;
	}

	function choose(item: DeviceUpdateInfo, isChosen: boolean) {
		if (isChosen) chosen.add(nameOf(item));
		else chosen.delete(nameOf(item));
	}

	function openInstall(by: HTMLElement) {
		openedBy = by;
		notice = null;
		askedJob = null;
		deciding = null;
		installing = { deviceId, updates: ticked };
	}

	async function asked(saved: Installing, job: JobSummary) {
		if (installing !== saved) return;
		installing = null;
		sendingInstall = false;
		askedJob = job;
		chosen.clear();
		notice = 'The PC is asked to install. What becomes of it is on the page of the job.';
		void load(tenantId, deviceId);
		await tick();
		noticeEl?.focus();
	}

	/** A panel that is gone says nothing about the one that is open now. */
	const teller = (saved: Installing) => (isSending: boolean) => {
		if (installing === saved) sendingInstall = isSending;
	};

	const asker = (saved: Installing) => (job: JobSummary) => void asked(saved, job);

	const finisher = (saved: Deciding) => (text: string) => void finish(saved, text);

	/** Another update can have been opened while this one was saved, and that one stays. */
	async function finish(saved: Deciding, text: string) {
		if (saved.deviceId !== deviceId) return;
		notice = text;
		askedJob = null;
		void load(tenantId, deviceId);
		if (deciding !== saved) return;
		deciding = null;
		await tick();
		noticeEl?.focus();
	}

	function open(update: OfferedUpdateInfo | null, by: HTMLElement) {
		openedBy = by;
		notice = null;
		installing = null;
		deciding = { deviceId, update };
	}

	async function close() {
		deciding = null;
		installing = null;
		await tick();
		openedBy?.focus();
	}
</script>

<div class="stack">
	<div class="heading-row">
		<div>
			<h2>Windows updates</h2>
			<p class="field-hint">What Windows offered this PC, and what its policy says about it.</p>
		</div>
		<div class="actions">
			{#if canInstall}
				<button
					type="button"
					class="button"
					disabled={sendingInstall || ticked.length === 0 || ticked.length > MAX_INSTALL_UPDATES}
					onclick={(event) => openInstall(event.currentTarget)}
				>
					Install chosen now…
				</button>
			{/if}
			{#if canDecide}
				<button
					type="button"
					class="button"
					disabled={sendingInstall}
					onclick={(event) => open(null, event.currentTarget)}
				>
					Decide by number…
				</button>
			{/if}
			<button
				type="button"
				class="button"
				disabled={loading}
				onclick={() => void load(tenantId, deviceId)}
			>
				Refresh updates
			</button>
		</div>
	</div>

	{#if answer?.active && !answer.acts_on_policy}
		<div class="notice notice-warn" data-testid="updates-not-yet">{PC_ONLY_REPORTS}</div>
	{/if}

	{#if problem}
		<div class="notice notice-critical" role="alert">{problem}</div>
	{/if}

	<!-- Whoever may decide about updates may ask for a restart: the two rows name the same roles (MT-69). -->
	{#if canDecide && answer?.can_restart}
		{#key deviceId}
			<RestartSection
				{tenantId}
				{deviceId}
				{deviceName}
				{answer}
				onreload={() => void load(tenantId, deviceId)}
			/>
		{/key}
	{/if}

	{#if notice}
		<div class="notice notice-ok" role="status" tabindex="-1" bind:this={noticeEl}>
			{notice}
			{#if askedJob}
				<a href={resolve('/jobs/[tenantId]/[jobId]', { tenantId, jobId: askedJob.id })}>
					Open the job
				</a>
			{/if}
		</div>
	{/if}

	{#if deciding}
		{#key deciding}
			<DecisionPanel
				{tenantId}
				update={deciding.update}
				fixedTarget={target}
				{canLock}
				{resolvers}
				ondone={finisher(deciding)}
				onclose={() => void close()}
			/>
		{/key}
	{/if}

	{#if installing}
		{#key installing}
			<InstallPanel
				{tenantId}
				{deviceId}
				{deviceName}
				updates={installing.updates}
				onsending={teller(installing)}
				ondone={asker(installing)}
				onrefused={() => void load(tenantId, deviceId)}
				onclose={() => void close()}
			/>
		{/key}
	{/if}

	{#if loading && !answer}
		<p class="text-muted" role="status">Loading updates…</p>
	{:else if answer}
		{#if !answer.active}
			<p class="text-muted">
				This PC is revoked or its agent was removed, so nothing is shown of its updates.
			</p>
		{:else if answer.unreadable}
			<div class="notice notice-critical">
				The last report of this PC cannot be read by this server, so nothing of it is shown.
			</div>
		{:else if answer.received_ms === null}
			<p class="text-muted">This PC has not reported anything about Windows updates yet.</p>
		{:else}
			{#if answer.hold}
				{const hold = $derived(holdText(answer.hold))}
				{const isAlarm = $derived(hold.tone === 'critical' || hold.tone === 'warn')}
				<div
					class={isAlarm ? `notice notice-${hold.tone}` : 'stack'}
					data-testid="windows-hold"
					data-state={answer.hold.state}
				>
					<p>
						Windows’ own updating:
						<span class={badgeClass(hold.tone)}>{hold.label}</span>
					</p>
					<p class={isAlarm ? undefined : 'field-hint'}>{hold.text}</p>
				</div>
			{/if}
			<dl class="kv-grid">
				<div class="kv-item">
					<dt class="kv-label">Last report</dt>
					<dd class="kv-value">{formatDateTime(answer.received_ms)}</dd>
				</div>
				{#if answer.attempt}
					{const result = $derived(scanResultLabel(answer.attempt.result))}
					<div class="kv-item">
						<dt class="kv-label">Last search for updates</dt>
						<dd class="kv-value">
							<span class={badgeClass(result.tone)}>{result.label}</span>
							{formatDateTime(answer.attempt.finished_ms)}
							{#if answer.attempt.hresult !== null}
								<code>{hresultText(answer.attempt.hresult)}</code>
							{/if}
						</dd>
					</div>
				{/if}
				{#if snapshot}
					<div class="kv-item">
						<dt class="kv-label">The list below is from</dt>
						<dd class="kv-value">
							{formatDateTime(snapshot.observed_ms)}
							{#if !snapshot.current}<span class="badge badge-warn">Old</span>{/if}
						</dd>
					</div>
					<div class="kv-item">
						<dt class="kv-label">Where it asks</dt>
						<dd class="kv-value">{sourceLabel(snapshot.source)}</dd>
					</div>
				{/if}
				{#if answer.can_restart || answer.last_restart}
					<div class="kv-item">
						<dt class="kv-label">Last restart by OwnRMM</dt>
						<dd class="kv-value" data-testid="last-restart">
							{lastRestartText(answer.last_restart)}
						</dd>
					</div>
				{/if}
				<div class="kv-item">
					<dt class="kv-label">Next maintenance window</dt>
					<dd class="kv-value">
						{answer.next_window
							? `${formatDateTime(answer.next_window.start_ms)} to ${formatDateTime(answer.next_window.end_ms)}`
							: 'None is known'}
					</dd>
				</div>
			</dl>

			{#if snapshot && snapshot.incomplete.length > 0}
				<div class="notice notice-warn">
					<strong>The list may not be complete:</strong>
					<ul>
						{#each snapshot.incomplete as reason (reason)}
							<li>{incompleteText(reason)}</li>
						{/each}
					</ul>
				</div>
			{/if}

			{#if !snapshot}
				<p class="text-muted">No search has succeeded yet, so there is no list of updates.</p>
			{:else if snapshot.updates.length === 0}
				<p class="text-muted">Windows offered no updates.</p>
			{:else}
				{#if snapshot.offered > snapshot.updates.length}
					<p class="field-hint">
						{snapshot.updates.length} of {snapshot.offered} offered updates are listed.
					</p>
				{/if}
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div
					class="table-scroll"
					role="region"
					aria-label="Updates that this PC was offered"
					tabindex="0"
				>
					<table class="data-table">
						<thead>
							<tr>
								<th scope="col">Update</th>
								<th scope="col">Released</th>
								<th scope="col">Kind</th>
								<th scope="col">By policy</th>
								<th scope="col">Why</th>
								{#if canInstall}<th scope="col">Install</th>{/if}
								{#if canDecide}<th scope="col">Action</th>{/if}
							</tr>
						</thead>
						<tbody>
							{#each snapshot.updates as item (`${item.update.update_id}:${item.update.revision}`)}
								<tr>
									<th scope="row" class="text-cell">
										{updateTitle(item.update)}
										<span class="field-hint block">
											{kbList(item.update)} · revision {item.update.revision}
											{#if item.update.optional}· optional{/if}
											{#if item.update.beta}· beta{/if}
											{#if item.downloaded}· downloaded{/if}
											{#if item.hidden}· hidden on the PC{/if}
										</span>
									</th>
									<td>{evidenceText(item.update.evidence)}</td>
									<td>
										{classificationLabel(item.update.classification)}
										{#if item.update.severity}
											<span class={badgeClass(severityTone(item.update.severity))}>
												{severityLabel(item.update.severity)}
											</span>
										{/if}
									</td>
									<td>
										<span class={badgeClass(patchDecisionTone(item.decision))}>
											{patchDecisionLabel(item.decision)}
										</span>
										{#if item.eligible_at_ms !== null}
											<span class="field-hint block">
												until {formatDateTime(item.eligible_at_ms)}
											</span>
										{/if}
									</td>
									<td class="text-cell">
										{causeText(item.cause)}
										{#if item.attention}
											<span class="field-hint block">
												Needs a person: {attentionText(item.attention)}
											</span>
										{/if}
									</td>
									{#if canInstall}
										<td class={{ 'reason-cell': item.install_refusal !== null }}>
											{#if item.install_refusal === null}
												<label class="check">
													<input
														type="checkbox"
														checked={chosen.has(nameOf(item))}
														aria-label={`Choose ${updateTitle(item.update)}`}
														onchange={(event) => choose(item, event.currentTarget.checked)}
													/>
													Choose
												</label>
											{:else}
												{installReasonText(item.install_refusal)}
											{/if}
										</td>
									{/if}
									{#if canDecide}
										<td>
											<button
												type="button"
												class="button"
												aria-label={`Decide about ${updateTitle(item.update)}`}
												disabled={sendingInstall}
												onclick={(event) => open(item.update, event.currentTarget)}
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
		{/if}
	{/if}

	<DevicePatchHistorySection {tenantId} {deviceId} canCloseMissing={canDecide} />
</div>

<style>
	.stack {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1rem;
		min-width: 0;
	}

	.heading-row {
		display: flex;
		flex-wrap: wrap;
		align-items: start;
		justify-content: space-between;
		gap: 1rem;
	}

	.actions {
		display: flex;
		flex-wrap: wrap;
		gap: 0.75rem;
	}

	h2 {
		margin: 0;
		font-size: 1.25rem;
		font-weight: 650;
	}

	ul {
		margin: 0.375rem 0 0;
		padding-left: 1.25rem;
		list-style: disc;
	}

	.block {
		display: block;
	}

	.reason-cell {
		min-width: 12rem;
		white-space: normal;
	}

	.text-cell {
		min-width: 14rem;
		white-space: normal;
		overflow-wrap: anywhere;
	}
</style>
