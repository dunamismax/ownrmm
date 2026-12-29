<script lang="ts">
	import { tick } from 'svelte';
	import type {
		DevicePatchHistoryEntry,
		DevicePatchHistoryResponse,
		PatchEvidenceLifecycleState
	} from '#lib/api/types.ts';
	import { ConsoleApiError, DuplicateSubmissionError, RequestCancelledError } from '../api.ts';
	import { badgeClass, formatDateTime, ringLabel, shortId, timeSourceLabel } from '../format.ts';
	import {
		COMMERCIAL_ESU_CAVEAT,
		esuCoverageDetail,
		evidenceLifecycleMeta,
		exceptionSourceLabel,
		formatExceptionSummary,
		formatLatencyDays,
		formatLatencyShare,
		formatServicingRelease,
		formatTargetDays,
		LATENCY_SEVERITY_ROWS,
		latencyBucketMeta,
		latencyShareTone,
		outcomeOperationLabel,
		outcomeStateMeta,
		outsideReasonLabel,
		patchControlLabel,
		patchDeviceStateMeta,
		patchServicingMeta,
		restartPolicyLabel,
		restartProblemMeta,
		restartStateMeta,
		storedEvidenceText,
		unverifiedDetailNotes,
		updateManagerLabel
	} from '../patch-compliance.ts';
	import { lastRestartText } from '../restarts.ts';
	import { consoleStore } from '../store.svelte.ts';
	import {
		attentionText,
		causeText,
		classificationLabel,
		hresultText,
		MAX_REASON_CHARS,
		patchDecisionLabel,
		patchDecisionTone,
		reasonError,
		refusalText,
		scanResultLabel,
		severityLabel,
		severityTone,
		sourceLabel,
		updateKey
	} from '../updates.ts';

	let {
		tenantId,
		deviceId,
		canCloseMissing = false
	}: {
		tenantId: string;
		deviceId: string;
		canCloseMissing?: boolean;
	} = $props();

	let history = $state.raw<DevicePatchHistoryResponse | null>(null);
	let loading = $state(false);
	let problem = $state<string | null>(null);
	let stateFilter = $state<PatchEvidenceLifecycleState | ''>('');
	let search = $state('');
	let expandedUpdates = $state<Record<string, boolean>>({});

	// Inline closing-exception form (`WU-112` item 3, `MT-291`)
	let closingEntry = $state.raw<DevicePatchHistoryEntry | null>(null);
	let closeReason = $state('');
	let closeReasonError = $state<string | null>(null);
	let closeSubmitting = $state(false);
	let closeNotice = $state<string | null>(null);
	let closeNoticeEl = $state<HTMLDivElement | null>(null);
	let closeProblem = $state<string | null>(null);

	let activeController: AbortController | null = null;
	let turn = 0;

	const filteredUpdates = $derived.by(() => {
		if (!history) return [];
		const q = search.trim().toLowerCase();
		return history.updates.filter((entry) => {
			if (stateFilter !== '' && entry.state !== stateFilter) return false;
			if (q === '') return true;
			const kbs = entry.kb_numbers.map((n) => `kb${n}`).join(' ');
			return `${entry.title} ${kbs} ${entry.update_id}`.toLowerCase().includes(q);
		});
	});

	$effect(() => {
		const t = tenantId;
		const d = deviceId;
		history = null;
		problem = null;
		stateFilter = '';
		search = '';
		expandedUpdates = {};
		closingEntry = null;
		closeReason = '';
		closeReasonError = null;
		closeNotice = null;
		closeProblem = null;
		void load(t, d);
		return () => {
			activeController?.abort();
		};
	});

	async function load(ofTenant: string, ofDevice: string) {
		activeController?.abort();
		const controller = new AbortController();
		activeController = controller;
		const mine = ++turn;
		loading = true;
		problem = null;
		try {
			const res = await consoleStore.api.getDevicePatchHistory(
				ofTenant,
				ofDevice,
				controller.signal
			);
			if (mine === turn) history = res;
		} catch (error) {
			if (mine !== turn || error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			problem =
				error instanceof ConsoleApiError ? error.message : 'Could not load device patch history.';
		} finally {
			if (mine === turn) loading = false;
		}
	}

	function toggleRevisions(updateId: string) {
		expandedUpdates = {
			...expandedUpdates,
			[updateId]: !expandedUpdates[updateId]
		};
	}

	function startCloseMissing(entry: DevicePatchHistoryEntry) {
		closingEntry = entry;
		closeReason = '';
		closeReasonError = null;
		closeProblem = null;
		closeNotice = null;
	}

	async function submitCloseMissing(event: SubmitEvent) {
		event.preventDefault();
		if (!closingEntry || closeSubmitting) return;
		const err = reasonError(closeReason);
		closeReasonError = err;
		if (err !== null) return;

		const targetEntry = closingEntry;
		const forTenant = tenantId;
		const forDevice = deviceId;
		closeSubmitting = true;
		closeProblem = null;
		try {
			await consoleStore.api.createUpdateException(forTenant, {
				key: updateKey(targetEntry.update_id),
				target: { level: 'device', device_id: forDevice },
				reason: closeReason.trim(),
				close_missing: true
			});
			if (forTenant !== tenantId || forDevice !== deviceId) return;
			closingEntry = null;
			closeReason = '';
			closeNotice = `Closed missing update "${targetEntry.title || targetEntry.update_id}" with a recorded exception.`;
			await tick();
			closeNoticeEl?.focus();
			await load(forTenant, forDevice);
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			closeProblem =
				error instanceof ConsoleApiError ? refusalText(error) : 'Could not close missing update.';
		} finally {
			closeSubmitting = false;
		}
	}

	function formatKbs(entry: DevicePatchHistoryEntry): string {
		if (entry.kb_numbers.length === 0) return 'No KB number';
		const joined = entry.kb_numbers.map((n) => `KB${n}`).join(', ');
		return entry.kb_truncated ? `${joined} (more not shown)` : joined;
	}
</script>

<section
	class="history-root"
	aria-labelledby="device-patch-history-heading"
	data-testid="device-patch-history"
>
	<div class="heading-row">
		<div>
			<h2 id="device-patch-history-heading">Patch compliance &amp; rolling-year history</h2>
			<p class="field-hint">
				Microsoft servicing status, 12-month patch latency against tenant targets, and every
				recorded update revision, exception, and install attempt from the last year.
			</p>
		</div>
		<button
			type="button"
			class="button"
			disabled={loading}
			onclick={() => void load(tenantId, deviceId)}
		>
			{loading ? 'Refreshing…' : 'Refresh history'}
		</button>
	</div>

	{#if problem}
		<div class="notice notice-critical" role="alert">{problem}</div>
	{/if}

	{#if closeNotice}
		<div
			class="notice notice-ok"
			role="status"
			tabindex="-1"
			bind:this={closeNoticeEl}
			data-testid="close-missing-notice"
		>
			{closeNotice}
		</div>
	{/if}

	{#if loading && !history}
		<p class="text-muted" role="status">Loading patch compliance history…</p>
	{:else if history}
		{const dev = $derived(history.device)}
		{const stateMeta = $derived(patchDeviceStateMeta(dev.state))}
		{const servMeta = $derived(patchServicingMeta(dev.servicing.status))}
		{const unverifiedNotes = $derived(unverifiedDetailNotes(dev))}
		{const esuNote = $derived(esuCoverageDetail(dev.servicing))}

		<!-- Summary grid (`WU-111`) -->
		<div class="summary-block">
			<div class="badge-row">
				<span class={badgeClass(stateMeta.tone)} data-testid="device-patch-state-badge">
					{stateMeta.label}
				</span>
				<span class={badgeClass(servMeta.tone)} data-testid="device-servicing-badge">
					{servMeta.label}{dev.servicing.status === 'esu_covered' && dev.servicing.esu_year !== null
						? ` · Year ${dev.servicing.esu_year}`
						: ''}
				</span>
				<span class={badgeClass(latencyShareTone(dev.latency))} data-testid="device-latency-share">
					12-month share: {formatLatencyShare(dev.latency)}
				</span>
			</div>

			{#if unverifiedNotes.length > 0}
				<div class="notice notice-warn" data-testid="device-unverified-notes">
					{#each unverifiedNotes as note (note)}
						<p class="note-line">{note}</p>
					{/each}
				</div>
			{/if}

			{#if esuNote}
				<p class="field-hint" data-testid="device-esu-detail">{esuNote}</p>
			{/if}

			{#if dev.servicing.consumer_esu_caveat}
				<p class="field-hint" data-testid="device-esu-caveat">{COMMERCIAL_ESU_CAVEAT}</p>
			{/if}

			{#if dev.restart_problem}
				{const pMeta = $derived(restartProblemMeta(dev.restart_problem))}
				<div class={`notice notice-${pMeta.tone}`} role="status">
					<strong>{pMeta.label}:</strong>
					{pMeta.guidance}
				</div>
			{/if}

			<dl class="kv-grid">
				<div class="kv-item">
					<dt class="kv-label">OS release &amp; servicing</dt>
					<dd class="kv-value">
						{formatServicingRelease(dev.servicing)}
						{#if dev.servicing.servicing_end_date}
							<span class="field-hint numeric block">
								Standard end: {dev.servicing.servicing_end_date}
							</span>
						{/if}
					</dd>
				</div>

				<div class="kv-item">
					<dt class="kv-label">Last complete scan</dt>
					<dd class="kv-value numeric" data-testid="device-last-complete-scan">
						{#if dev.last_complete_scan_observed_ms !== null}
							{formatDateTime(dev.last_complete_scan_observed_ms)}
							{#if dev.last_complete_scan_time_source}
								<span class="field-hint block">
									{timeSourceLabel(dev.last_complete_scan_time_source)}
								</span>
							{/if}
						{:else}
							Never completed
						{/if}
					</dd>
				</div>

				<div class="kv-item">
					<dt class="kv-label">Latest scan attempt</dt>
					<dd class="kv-value numeric" data-testid="device-latest-attempt">
						{#if dev.latest_attempt}
							{const resMeta = $derived(scanResultLabel(dev.latest_attempt.result))}
							<span class={badgeClass(resMeta.tone)}>{resMeta.label}</span>
							{formatDateTime(dev.latest_attempt.finished_ms)}
							{#if dev.latest_attempt.hresult !== null}
								<code>{hresultText(dev.latest_attempt.hresult)}</code>
							{/if}
						{:else}
							None recorded
						{/if}
					</dd>
				</div>

				<div class="kv-item">
					<dt class="kv-label">Effective ring</dt>
					<dd class="kv-value">{ringLabel(dev.ring)}</dd>
				</div>

				<div class="kv-item">
					<dt class="kv-label">Source &amp; manager</dt>
					<dd class="kv-value">
						{dev.source ? sourceLabel(dev.source) : 'Not reported'}
						<span class="field-hint block">{updateManagerLabel(dev.manager)}</span>
					</dd>
				</div>

				<div class="kv-item">
					<dt class="kv-label">Control &amp; restart policy</dt>
					<dd class="kv-value">
						{patchControlLabel(dev.control, dev.control_held_reason)}
						<span class="field-hint block">{restartPolicyLabel(dev.restart_policy)}</span>
					</dd>
				</div>

				<div class="kv-item">
					<dt class="kv-label">Next eligible window</dt>
					<dd class="kv-value numeric" data-testid="device-next-window">
						{dev.next_window
							? `${formatDateTime(dev.next_window.start_ms)} to ${formatDateTime(dev.next_window.end_ms)}`
							: 'None known'}
					</dd>
				</div>

				<div class="kv-item">
					<dt class="kv-label">Last missed window</dt>
					<dd class="kv-value numeric" data-testid="device-missed-window">
						{dev.missed_window
							? `${formatDateTime(dev.missed_window.start_ms)} to ${formatDateTime(dev.missed_window.end_ms)}`
							: 'None'}
					</dd>
				</div>

				<div class="kv-item">
					<dt class="kv-label">Restart state &amp; last OwnRMM restart</dt>
					<dd class="kv-value">
						{#if dev.restart_state}
							{const rsMeta = $derived(restartStateMeta(dev.restart_state))}
							<span class={badgeClass(rsMeta.tone)}>{rsMeta.label}</span>
						{:else}
							<span class="text-muted">Not reported</span>
						{/if}
						<span class="field-hint block">{lastRestartText(dev.last_restart)}</span>
					</dd>
				</div>
			</dl>
		</div>

		<!-- Device 12-month latency summary -->
		<details class="sub-panel" open>
			<summary class="disclosure-summary">
				12-month latency by severity (overall: {formatLatencyShare(
					history.latency_by_severity.overall
				)},
				{history.latency_by_severity.overall.met} met, {history.latency_by_severity.overall.missed}
				missed)
			</summary>
			<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
			<div
				class="table-scroll"
				role="region"
				aria-label="Device 12-month patch latency by severity"
				tabindex="0"
			>
				<table class="data-table">
					<thead>
						<tr>
							<th scope="col">Severity</th>
							<th scope="col" class="numeric">Tenant target</th>
							<th scope="col" class="numeric">Met</th>
							<th scope="col" class="numeric">Missed</th>
							<th scope="col" class="numeric">Not due</th>
							<th scope="col" class="numeric">Outside targets</th>
							<th scope="col">Exceptions</th>
							<th scope="col" class="numeric">Share</th>
						</tr>
					</thead>
					<tbody>
						{#each LATENCY_SEVERITY_ROWS as row (row.key)}
							{const counts = $derived(history.latency_by_severity[row.key])}
							<tr>
								<th scope="row">{row.label}</th>
								<td class="numeric">
									{row.targetKey ? formatTargetDays(history.targets[row.targetKey]) : '—'}
								</td>
								<td class="numeric">{counts.met.toLocaleString()}</td>
								<td class="numeric">{counts.missed.toLocaleString()}</td>
								<td class="numeric">{counts.not_due.toLocaleString()}</td>
								<td class="numeric">{counts.outside.toLocaleString()}</td>
								<td>{formatExceptionSummary(counts)}</td>
								<td class="numeric">
									<span class={badgeClass(latencyShareTone(counts))}>
										{formatLatencyShare(counts)}
									</span>
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		</details>

		<!-- Closing-exception inline form (`MT-291`, `WU-112` item 3) -->
		{#if closingEntry && canCloseMissing}
			<form
				class="sub-panel close-form"
				novalidate
				aria-label="Close no-longer-offered missing update"
				onsubmit={submitCloseMissing}
				data-testid="close-missing-form"
			>
				<h3>Close missing update with exception</h3>
				<p class="field-hint">
					Closing <strong>{closingEntry.title || closingEntry.update_id}</strong> records an append-only
					exception with your reason and marks this no-longer-offered update as closed by operator. It
					never converts a missed target into met.
				</p>
				{#if closeProblem}
					<div class="notice notice-critical" role="alert">{closeProblem}</div>
				{/if}
				<div class="field">
					<label for="close-missing-reason">Reason</label>
					<input
						id="close-missing-reason"
						type="text"
						maxlength={MAX_REASON_CHARS}
						autocomplete="off"
						aria-invalid={closeReasonError ? 'true' : undefined}
						aria-describedby={closeReasonError ? 'close-missing-reason-error' : undefined}
						bind:value={closeReason}
					/>
					{#if closeReasonError}
						<p id="close-missing-reason-error" class="field-error" role="alert">
							{closeReasonError}
						</p>
					{/if}
				</div>
				<div class="form-actions">
					<button type="submit" class="button button-primary" disabled={closeSubmitting}>
						{closeSubmitting ? 'Closing…' : 'Record exception & close missing'}
					</button>
					<button
						type="button"
						class="button"
						disabled={closeSubmitting}
						onclick={() => {
							closingEntry = null;
							closeReasonError = null;
							closeProblem = null;
						}}
					>
						Cancel
					</button>
				</div>
			</form>
		{/if}

		<!-- Rolling-year updates table -->
		<div class="section-grid">
			<div class="filter-row">
				<div class="field">
					<label for="history-state-filter">Filter by status</label>
					<select id="history-state-filter" bind:value={stateFilter}>
						<option value="">All recorded updates ({history.updates.length})</option>
						<option value="missing">Missing</option>
						<option value="verified">Verified</option>
						<option value="superseded">Superseded</option>
						<option value="no_longer_offered">No longer offered</option>
						<option value="closed_by_operator">Closed by operator</option>
						<option value="out_of_scope">Out of scope</option>
					</select>
				</div>
				<div class="field search-field">
					<label for="history-search">Find update</label>
					<input
						id="history-search"
						type="search"
						placeholder="Title, KB number, or update ID"
						bind:value={search}
					/>
				</div>
			</div>

			{#if filteredUpdates.length === 0}
				<p class="text-muted">
					{history.updates.length === 0
						? 'No rolling-year update history has been recorded for this PC yet.'
						: 'No updates match the current filter.'}
				</p>
			{:else}
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div
					class="table-scroll"
					role="region"
					aria-label="Rolling-year update history"
					tabindex="0"
				>
					<table class="data-table" data-patch-history-table="true">
						<thead>
							<tr>
								<th scope="col">Update &amp; revisions</th>
								<th scope="col">Release evidence</th>
								<th scope="col">Status</th>
								<th scope="col">Latency &amp; target</th>
								<th scope="col">Policy &amp; exceptions</th>
							</tr>
						</thead>
						<tbody>
							{#each filteredUpdates as entry (entry.update_id)}
								{const lifeMeta = $derived(evidenceLifecycleMeta(entry.state))}
								{const latMeta = $derived(latencyBucketMeta(entry.latency_bucket))}
								{const isExpanded = $derived(Boolean(expandedUpdates[entry.update_id]))}
								{const canCloseThis = $derived(
									canCloseMissing && entry.state === 'missing' && !entry.currently_offered
								)}
								<tr data-history-update-row={entry.update_id}>
									<th scope="row" class="text-cell">
										<div class="cell-stack">
											<span>{entry.title || `Update ${shortId(entry.update_id)}`}</span>
											<span class="field-hint">
												{formatKbs(entry)} · {classificationLabel(entry.classification)}
												{#if entry.optional}· optional{/if}
												{#if entry.beta}· beta{/if}
											</span>
											<div class="cell-meta">
												{#if entry.severity}
													<span class={badgeClass(severityTone(entry.severity))}>
														{severityLabel(entry.severity)}
													</span>
												{:else}
													<span class="badge">Not rated</span>
													{#if entry.target_days !== null && (entry.classification === 'security_updates' || entry.classification === 'critical_updates')}
														<span class="field-hint">Uses Critical target</span>
													{/if}
												{/if}
												<button
													type="button"
													class="link-button"
													aria-expanded={isExpanded}
													onclick={() => toggleRevisions(entry.update_id)}
												>
													{isExpanded ? 'Hide' : 'Show'}
													{entry.revisions.length}
													{entry.revisions.length === 1 ? 'revision' : 'revisions'}
												</button>
											</div>
										</div>
									</th>
									<td class="text-cell">
										<div class="cell-stack">
											<span>
												{storedEvidenceText(entry.release_evidence_kind, entry.release_evidence_ms)}
											</span>
											{#if entry.first_offered_at_ms !== null}
												<span class="field-hint numeric">
													First offered: {formatDateTime(entry.first_offered_at_ms)}
												</span>
											{/if}
										</div>
									</td>
									<td>
										<div class="cell-stack">
											<div>
												<span class={badgeClass(lifeMeta.tone)}>{lifeMeta.label}</span>
											</div>
											{#if entry.currently_offered}
												<span class="field-hint">Currently offered</span>
											{:else if entry.state === 'missing'}
												<span class="field-hint">Not currently offered</span>
											{/if}
											{#if entry.verified_at_ms !== null}
												<span class="field-hint numeric">
													Verified {formatDateTime(entry.verified_at_ms)}
													{#if entry.verified_by_operation}
														({outcomeOperationLabel(entry.verified_by_operation)})
													{/if}
												</span>
											{:else if entry.closed_at_ms !== null}
												<span class="field-hint numeric">
													Closed {formatDateTime(entry.closed_at_ms)}
												</span>
											{/if}
											{#if canCloseThis}
												<div>
													<button
														type="button"
														class="button button-compact"
														onclick={() => startCloseMissing(entry)}
														data-close-missing={entry.update_id}
													>
														Close missing…
													</button>
												</div>
											{/if}
										</div>
									</td>
									<td>
										<div class="cell-stack">
											<div>
												<span class={badgeClass(latMeta.tone)}>{latMeta.label}</span>
											</div>
											{#if entry.latency_days !== null}
												<span class="numeric">
													Days to patch: <strong>{formatLatencyDays(entry.latency_days)}</strong>
												</span>
											{/if}
											{#if entry.target_days !== null}
												<span class="field-hint numeric">
													Target: {formatTargetDays(entry.target_days)}
													{#if entry.due_ms !== null}
														(due {formatDateTime(entry.due_ms)})
													{/if}
												</span>
											{/if}
											{#if entry.outside_reason}
												<span class="field-hint">{outsideReasonLabel(entry.outside_reason)}</span>
											{/if}
										</div>
									</td>
									<td class="text-cell">
										<div class="cell-stack">
											{#if entry.last_decision}
												<div>
													<span class={badgeClass(patchDecisionTone(entry.last_decision))}>
														{patchDecisionLabel(entry.last_decision)}
													</span>
												</div>
											{/if}
											{#if entry.decision_cause}
												<span class="field-hint">{causeText(entry.decision_cause)}</span>
											{/if}
											{#if entry.attention}
												<span class="field-hint">
													Needs attention: {attentionText(entry.attention)}
												</span>
											{/if}
											{#each entry.exceptions as ex (ex.id)}
												<div class="exception-chip">
													<span class="badge badge-info">
														{exceptionSourceLabel(ex.source)}{ex.active ? '' : ' (historical)'}
													</span>
													{#if ex.closes_missing}
														<span class="badge">Closes missing</span>
													{/if}
													<span class="field-hint block">
														{ex.actor_display_name ?? shortId(ex.actor_id)} ·
														{formatDateTime(ex.recorded_ms)}: {ex.reason}
													</span>
												</div>
											{/each}
										</div>
									</td>
								</tr>
								{#if isExpanded}
									<tr class="revision-row" data-revision-row={entry.update_id}>
										<td colspan="5">
											<div class="revision-box">
												<p class="field-hint">
													Update ID: <code>{entry.update_id}</code>
												</p>
												<div class="table-scroll">
													<table class="data-table">
														<thead>
															<tr>
																<th scope="col" class="numeric">Revision</th>
																<th scope="col">State</th>
																<th scope="col">Release evidence</th>
																<th scope="col">First / last offered</th>
																<th scope="col">Verified / closed</th>
															</tr>
														</thead>
														<tbody>
															{#each entry.revisions as rev (rev.revision)}
																{const revMeta = $derived(evidenceLifecycleMeta(rev.state))}
																<tr>
																	<th scope="row" class="numeric">{rev.revision}</th>
																	<td>
																		<span class={badgeClass(revMeta.tone)}>{revMeta.label}</span>
																		{#if rev.currently_offered}
																			<span class="field-hint block">Offered</span>
																		{/if}
																	</td>
																	<td>
																		{storedEvidenceText(
																			rev.release_evidence_kind,
																			rev.release_evidence_ms
																		)}
																	</td>
																	<td class="numeric">
																		{rev.first_offered_at_ms !== null
																			? formatDateTime(rev.first_offered_at_ms)
																			: '—'}
																		{#if rev.last_offered_at_ms !== null}
																			<span class="field-hint block">
																				Last: {formatDateTime(rev.last_offered_at_ms)}
																			</span>
																		{/if}
																	</td>
																	<td class="numeric">
																		{#if rev.verified_at_ms !== null}
																			Verified {formatDateTime(rev.verified_at_ms)}
																			{#if rev.verified_time_source}
																				<span class="field-hint block">
																					{timeSourceLabel(rev.verified_time_source)}
																				</span>
																			{/if}
																		{:else if rev.closed_at_ms !== null}
																			Closed {formatDateTime(rev.closed_at_ms)}
																		{:else}
																			—
																		{/if}
																		{#if rev.closed_by_update_id}
																			<span class="field-hint block">
																				Superseded by <code>
																					{shortId(rev.closed_by_update_id)}
																				</code>
																				rev {rev.closed_by_revision}
																			</span>
																		{/if}
																	</td>
																</tr>
															{/each}
														</tbody>
													</table>
												</div>
											</div>
										</td>
									</tr>
								{/if}
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		</div>

		<!-- Applicable exceptions & holds on this PC (`WU-107`, `P3.3` Criterion 3) -->
		{#if history.exceptions.length > 0}
			<div class="sub-panel" data-testid="device-exceptions-summary">
				<h3>Recorded exceptions &amp; holds ({history.exceptions.length})</h3>
				<ul class="exceptions-summary-list">
					{#each history.exceptions as ex (ex.id)}
						<li class="exceptions-summary-item">
							<span class="badge badge-info">
								{exceptionSourceLabel(ex.source)}{ex.active ? '' : ' (historical)'}
							</span>
							{#if ex.closes_missing}
								<span class="badge">Closes missing</span>
							{/if}
							<code>{ex.key}</code>
							<span>
								Recorded by <strong>{ex.actor_display_name ?? shortId(ex.actor_id)}</strong>
								on {formatDateTime(ex.recorded_ms)}: {ex.reason}
							</span>
						</li>
					{/each}
				</ul>
			</div>
		{/if}

		<!-- Recent outcomes disclosure -->
		{#if history.recent_outcomes.length > 0}
			<details class="sub-panel">
				<summary class="disclosure-summary">
					Recent install &amp; observation outcomes ({history.recent_outcomes.length} of
					{history.outcomes_total.toLocaleString()}{history.outcomes_truncated
						? ', newest shown'
						: ''})
				</summary>
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div class="table-scroll" role="region" aria-label="Recent patch outcomes" tabindex="0">
					<table class="data-table">
						<thead>
							<tr>
								<th scope="col">Operation</th>
								<th scope="col">Update / revision</th>
								<th scope="col">Outcome</th>
								<th scope="col">Changed</th>
								<th scope="col">Error / policy</th>
							</tr>
						</thead>
						<tbody>
							{#each history.recent_outcomes as outcome (outcome.outcome_id)}
								{const oMeta = $derived(outcomeStateMeta(outcome.state))}
								<tr>
									<th scope="row">{outcomeOperationLabel(outcome.operation)}</th>
									<td>
										<code>{shortId(outcome.update_id)}</code> rev {outcome.revision}
									</td>
									<td>
										<span class={badgeClass(oMeta.tone)}>{oMeta.label}</span>
									</td>
									<td class="numeric">
										{formatDateTime(outcome.changed_ms)}
										<span class="field-hint block">
											{timeSourceLabel(outcome.changed_time_source)}
										</span>
									</td>
									<td>
										{#if outcome.hresult !== null}
											<code>{hresultText(outcome.hresult)}</code>
										{/if}
										{#if outcome.policy_sha256}
											<span class="field-hint block">
												Policy <code>{shortId(outcome.policy_sha256)}</code>
											</span>
										{/if}
										{#if outcome.hresult === null && outcome.policy_sha256 === null}
											<span class="text-muted">—</span>
										{/if}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			</details>
		{/if}
	{/if}
</section>

<style>
	.history-root {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1rem;
		padding-top: 1.25rem;
		border-top: 1px solid var(--line);
		min-width: 0;
	}

	.heading-row {
		display: flex;
		flex-wrap: wrap;
		align-items: start;
		justify-content: space-between;
		gap: 1rem;
	}

	h2 {
		margin: 0;
		font-size: 1.25rem;
		font-weight: 650;
	}

	h3 {
		margin: 0;
		font-size: 1rem;
		font-weight: 650;
	}

	.summary-block {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.75rem;
		min-width: 0;
	}

	.badge-row {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.5rem;
	}

	.note-line {
		margin: 0.15rem 0;
	}

	.sub-panel {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.75rem;
		padding: 0.85rem 1rem;
		border: 1px solid var(--line);
		border-radius: var(--radius-control);
		background-color: var(--surface);
		min-width: 0;
	}

	.disclosure-summary {
		font-weight: 600;
		cursor: pointer;
	}

	.close-form {
		background-color: var(--surface-raised);
	}

	.form-actions {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
	}

	.section-grid {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.75rem;
		min-width: 0;
	}

	.filter-row {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-end;
		gap: 0.85rem;
	}

	.filter-row .field {
		min-width: 12rem;
		flex: 0 1 16rem;
	}

	.search-field {
		flex: 1 1 16rem;
	}

	.cell-stack {
		display: grid;
		gap: 0.2rem;
	}

	.cell-meta {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.4rem;
		font-size: 0.8125rem;
	}

	.text-cell {
		min-width: 12rem;
		white-space: normal;
		overflow-wrap: anywhere;
	}

	.block {
		display: block;
	}

	.exception-chip {
		margin-top: 0.25rem;
		padding-top: 0.25rem;
		border-top: 1px solid var(--line);
	}

	.revision-row td {
		background-color: var(--surface-sunken);
		padding: 0.85rem 1rem;
	}

	.revision-box {
		display: grid;
		gap: 0.5rem;
	}

	.button-compact {
		min-height: 2rem;
		padding: 0.2rem 0.65rem;
		font-size: 0.8125rem;
	}

	.link-button {
		padding: 0;
		border: 0;
		background: transparent;
		color: var(--accent);
		font: inherit;
		font-weight: 600;
		text-align: left;
		text-decoration: underline;
		text-decoration-thickness: from-font;
		text-underline-offset: 0.18em;
		cursor: pointer;
	}

	.link-button:hover {
		color: var(--accent-strong);
	}

	.exceptions-summary-list {
		display: grid;
		gap: 0.45rem;
		margin: 0;
		padding: 0;
		list-style: none;
	}

	.exceptions-summary-item {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.45rem;
		font-size: 0.875rem;
		white-space: normal;
		overflow-wrap: anywhere;
	}
</style>
