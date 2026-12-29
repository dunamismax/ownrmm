<script lang="ts">
	import { resolve } from '$app/paths';
	import type { DeviceBackupResponse } from '#lib/api/types.ts';
	import { ConsoleApiError, RequestCancelledError } from '../api.ts';
	import { alertEffectiveStatusMeta, alertSeverityMeta } from '../alerts.ts';
	import {
		backupDeviceHealthMeta,
		backupErrorCategoryLabel,
		backupJobHealthMeta,
		backupMonitorModeLabel,
		backupOutcomeLabel,
		backupPlaceLabel,
		backupRecoveryBadge,
		backupScopeLabel,
		backupUnknownReasonLabel,
		FAILED_RESTORE_NOTE,
		formatBackupAgeMs,
		MOVED_DATA_FOLDER_GUIDANCE,
		RECOVERY_UNTESTED_NOTE
	} from '../backups.ts';
	import { badgeClass, formatDateTime, timeSourceLabel } from '../format.ts';
	import { consoleStore } from '../store.svelte.ts';

	let {
		tenantId,
		deviceId
	}: {
		tenantId: string;
		deviceId: string;
	} = $props();

	let backup = $state.raw<DeviceBackupResponse | null>(null);
	let loading = $state(false);
	let errorMessage = $state<string | null>(null);

	let controller: AbortController | null = null;
	let reqSeq = 0;

	const hasAnyFailedJob = $derived(
		backup?.installations.some((inst) =>
			inst.jobs.some((job) => job.health === 'failed' || job.health === 'error')
		) ?? false
	);

	$effect(() => {
		const t = tenantId;
		const d = deviceId;
		if (!t || !d) return;
		void loadBackup(t, d);
		return () => {
			controller?.abort();
		};
	});

	async function loadBackup(t: string, d: string) {
		controller?.abort();
		const active = new AbortController();
		controller = active;
		const seq = ++reqSeq;
		loading = true;
		errorMessage = null;
		try {
			const res = await consoleStore.api.getDeviceBackup(t, d, active.signal);
			if (seq !== reqSeq) return;
			backup = res;
		} catch (error) {
			if (error instanceof RequestCancelledError || seq !== reqSeq) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			errorMessage =
				error instanceof ConsoleApiError
					? error.message
					: 'Could not load backup details for this device.';
		} finally {
			if (seq === reqSeq) loading = false;
		}
	}
</script>

<div class="device-backups" data-device-backups-panel="true">
	<div class="panel-head">
		<div>
			<h2>Backups (Duplicati)</h2>
			<p class="field-hint">
				Local Duplicati job outcomes reported by the agent. Sources are labelled without usernames
				and errors use fixed categories only.
			</p>
		</div>
		<div class="head-actions">
			<a
				href="{resolve('/compliance')}?tab=backups&tenant_id={encodeURIComponent(tenantId)}"
				class="button"
			>
				Tenant backups
			</a>
			<button
				type="button"
				class="button"
				disabled={loading}
				onclick={() => void loadBackup(tenantId, deviceId)}
			>
				{loading ? 'Refreshing…' : 'Refresh'}
			</button>
		</div>
	</div>

	{#if errorMessage}
		<div class="notice notice-critical" role="alert">{errorMessage}</div>
	{:else if loading && !backup}
		<p class="text-muted" role="status">Loading Duplicati backup details…</p>
	{:else if backup}
		{const statusMeta = $derived(backupDeviceHealthMeta(backup.status))}
		{const recoveryMeta = $derived(backupRecoveryBadge(backup.recovery_status))}

		<div class="badge-row" data-device-backup-badges="true">
			<span class={badgeClass(statusMeta.tone)} data-device-backup-status={backup.status}>
				{statusMeta.label}
			</span>
			<span
				class={badgeClass(recoveryMeta.tone)}
				data-device-backup-recovery={backup.recovery_status}
			>
				{recoveryMeta.label}
			</span>
			<span class="badge">Monitor mode: {backupMonitorModeLabel(backup.monitor_mode)}</span>
			{#if backup.report_stale}
				<span class="badge badge-warn" data-device-backup-stale="true">Report stale</span>
			{/if}
			{#if backup.coverage_incomplete}
				<span class="badge badge-warn" data-device-backup-incomplete="true">
					Incomplete coverage
				</span>
			{/if}
			{#if backup.report_state === 'not_found' && backup.program_present}
				<span class="badge badge-warn" data-device-backup-program-present="true">
					Program present
				</span>
			{/if}
		</div>

		<div class="notice notice-info" role="status">
			<strong>{recoveryMeta.label}.</strong>
			{RECOVERY_UNTESTED_NOTE}
		</div>

		{#if backup.active_alert}
			{const alert = $derived(backup.active_alert)}
			{const sev = $derived(alertSeverityMeta(alert.severity))}
			{const st = $derived(alertEffectiveStatusMeta(alert.effective_status))}
			<div
				class={alert.severity === 'high' || alert.severity === 'critical'
					? 'notice notice-critical'
					: 'notice notice-warn'}
				role="status"
				data-device-backup-active-alert={alert.alert_id}
			>
				<div class="alert-banner-row">
					<div class="alert-banner-copy">
						<strong>Active backup alert: {alert.title}</strong>
						<span class="badge-row">
							<span class={badgeClass(sev.tone)}>{sev.label}</span>
							<span class={badgeClass(st.tone)}>{st.label}</span>
						</span>
						<span class="field-hint">
							Opened {formatDateTime(alert.opened_ms)} · Last seen {formatDateTime(
								alert.last_seen_ms
							)}
						</span>
					</div>
					<a
						href="{resolve('/alerts')}?scope=tenant&tenant_id={encodeURIComponent(
							tenantId
						)}&alert_id={encodeURIComponent(alert.alert_id)}"
						class="button"
					>
						Inspect alert
					</a>
				</div>
			</div>
		{/if}

		{#if backup.report_stale}
			<div class="notice notice-warn" role="status" data-device-backup-stale-notice="true">
				The latest backup report is older than the {backup.settings.report_stale_after_hours}-hour
				freshness threshold. Last reported state is shown below until a fresh report arrives.
			</div>
		{/if}

		{#if backup.coverage_incomplete}
			<div class="notice notice-warn" role="status" data-device-backup-incomplete-notice="true">
				The latest report was incomplete, omitted jobs, or could not read one or more Duplicati
				databases. Any previously active alert stays open until a complete report arrives.
			</div>
		{/if}

		{#if backup.report_state === 'not_found' && backup.program_present}
			<div class="notice notice-warn" role="status" data-device-backup-moved-folder="true">
				{MOVED_DATA_FOLDER_GUIDANCE}
			</div>
		{:else if backup.report_state === 'not_found'}
			<div class="notice notice-info" role="status">
				No Duplicati installation was found in the default machine or user profile folders.
			</div>
		{:else if backup.report_state === 'unavailable'}
			<div class="notice notice-warn" role="status">
				The agent could not read Duplicati state during its latest check.
			</div>
		{:else if backup.status === 'no_report'}
			<div class="notice notice-info" role="status" data-device-backup-no-report="true">
				This PC has not sent a Duplicati backup report yet.
				{#if backup.monitor_mode === 'required'}
					In Required mode, an alert opens once the {backup.settings.no_report_grace_hours}-hour
					enrolment grace period passes.
				{:else if backup.monitor_mode === 'detected'}
					In Detected mode, no alert is opened until Duplicati is detected on this PC.
				{/if}
			</div>
		{/if}

		<dl class="kv-grid">
			<div class="kv-item">
				<dt class="kv-label">Last report received</dt>
				<dd class="kv-value numeric">
					{#if backup.report_received_ms !== null}
						{formatDateTime(backup.report_received_ms)}
						{#if backup.report_age_ms !== null}
							({formatBackupAgeMs(backup.report_age_ms)} ago)
						{/if}
					{:else}
						Never
					{/if}
				</dd>
			</div>
			<div class="kv-item">
				<dt class="kv-label">Collected on PC</dt>
				<dd class="kv-value numeric">
					{#if backup.report_collected_ms !== null}
						{formatDateTime(backup.report_collected_ms)}
						{#if backup.time_source}
							({timeSourceLabel(backup.time_source)})
						{/if}
					{:else}
						—
					{/if}
				</dd>
			</div>
			<div class="kv-item">
				<dt class="kv-label">Overdue threshold</dt>
				<dd class="kv-value numeric">{backup.settings.overdue_after_hours} hours</dd>
			</div>
			<div class="kv-item">
				<dt class="kv-label">Report freshness limit</dt>
				<dd class="kv-value numeric">{backup.settings.report_stale_after_hours} hours</dd>
			</div>
			<div class="kv-item">
				<dt class="kv-label">Evaluated at</dt>
				<dd class="kv-value numeric">{formatDateTime(backup.evaluated_at_ms)}</dd>
			</div>
		</dl>

		{#if backup.installations.length > 0}
			<div class="installations-list" aria-label="Duplicati installations">
				{#each backup.installations as inst (`${inst.place}:${inst.source_id}`)}
					<section
						class="subpanel section-grid"
						data-backup-installation={`${inst.place}:${inst.source_id}`}
					>
						<div class="inst-head">
							<div class="inst-title">
								<h3>{backupPlaceLabel(inst.place)}</h3>
								<div class="badge-row">
									<span class="badge">{backupScopeLabel(inst.scope_label)}</span>
									<span class="field-hint">
										Source ID <code>{inst.source_id}</code>
									</span>
									{#if inst.database_version !== null}
										<span class="field-hint numeric">DB schema v{inst.database_version}</span>
									{/if}
									{#if inst.jobs_omitted > 0}
										<span class="badge badge-warn" data-jobs-omitted={inst.jobs_omitted}>
											{inst.jobs_omitted}
											{inst.jobs_omitted === 1 ? 'job' : 'jobs'} omitted
										</span>
									{/if}
								</div>
							</div>
						</div>

						{#if inst.unreadable !== null}
							<div class="notice notice-warn" role="status">
								This Duplicati database could not be read:
								<strong>{backupUnknownReasonLabel(inst.unreadable)}</strong>.
							</div>
						{:else if inst.jobs.length === 0}
							<div class="notice notice-warn" role="status">
								Duplicati database was readable, but zero backup jobs are configured in this
								installation.
							</div>
						{:else}
							<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
							<div
								class="table-scroll"
								role="region"
								aria-label={`Backup jobs in ${backupPlaceLabel(inst.place)} (${inst.source_id})`}
								tabindex="0"
							>
								<table class="data-table">
									<thead>
										<tr>
											<th scope="col">Job</th>
											<th scope="col">Status</th>
											<th scope="col">Last outcome &amp; reason</th>
											<th scope="col">Last completed</th>
											<th scope="col">Last error category</th>
											<th scope="col">Recovery</th>
										</tr>
									</thead>
									<tbody>
										{#each inst.jobs as job (job.job_id)}
											{const jMeta = $derived(backupJobHealthMeta(job.health))}
											{const jRec = $derived(backupRecoveryBadge(job.recovery_status))}
											<tr data-backup-job-row={job.job_id} data-backup-job-health={job.health}>
												<th scope="row" class="numeric">Job #{job.job_id}</th>
												<td>
													<div class="badge-row">
														<span class={badgeClass(jMeta.tone)}>{jMeta.label}</span>
														{#if job.is_overdue && job.health !== 'overdue'}
															<span class="badge badge-critical">Overdue</span>
														{/if}
													</div>
												</td>
												<td>
													<div class="cell-stack">
														<span>{backupOutcomeLabel(job.outcome)}</span>
														{#if job.reason !== null}
															<span class="reason-text" data-backup-job-reason={job.reason}>
																{backupUnknownReasonLabel(job.reason)}
															</span>
														{/if}
														{#if job.estimated_last_run_ended_ms !== null}
															<span class="field-hint numeric">
																Run ended {formatDateTime(job.estimated_last_run_ended_ms)}
															</span>
														{:else if job.estimated_last_run_started_ms !== null}
															<span class="field-hint numeric">
																Run started {formatDateTime(job.estimated_last_run_started_ms)}
															</span>
														{/if}
													</div>
												</td>
												<td class="numeric">
													{#if job.estimated_last_completed_ms !== null}
														<div class="cell-stack">
															<span>{formatDateTime(job.estimated_last_completed_ms)}</span>
															{#if job.last_completed_age_ms !== null}
																<span class="field-hint">
																	{formatBackupAgeMs(job.last_completed_age_ms)} ago
																</span>
															{/if}
														</div>
													{:else}
														<span class="text-muted">Never</span>
													{/if}
												</td>
												<td>
													{#if job.last_error_category !== null}
														<div class="cell-stack">
															<span class="badge badge-warn">
																{backupErrorCategoryLabel(job.last_error_category)}
															</span>
															{#if job.estimated_last_error_ms !== null}
																<span class="field-hint numeric">
																	{formatDateTime(job.estimated_last_error_ms)}
																</span>
															{/if}
														</div>
													{:else}
														<span class="text-muted">None</span>
													{/if}
												</td>
												<td>
													<span class={badgeClass(jRec.tone)}>{jRec.label}</span>
												</td>
											</tr>
										{/each}
									</tbody>
								</table>
							</div>
						{/if}
					</section>
				{/each}
			</div>

			{#if hasAnyFailedJob}
				<p class="field-hint">{FAILED_RESTORE_NOTE}</p>
			{/if}
		{/if}

		{#if backup.missing_jobs.length > 0}
			<section
				class="subpanel section-grid"
				aria-labelledby="missing-backup-jobs-heading"
				data-missing-backup-jobs="true"
			>
				<div>
					<h3 id="missing-backup-jobs-heading">
						Previously seen jobs absent from incomplete report ({backup.missing_jobs.length})
					</h3>
					<p class="field-hint">
						These jobs were seen earlier and are retained until a complete report confirms their
						current state.
					</p>
				</div>
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div
					class="table-scroll"
					role="region"
					aria-labelledby="missing-backup-jobs-heading"
					tabindex="0"
				>
					<table class="data-table">
						<thead>
							<tr>
								<th scope="col">Source</th>
								<th scope="col">Source ID</th>
								<th scope="col">Job</th>
								<th scope="col">Last known status</th>
								<th scope="col" class="numeric">Last seen</th>
							</tr>
						</thead>
						<tbody>
							{#each backup.missing_jobs as missing (`${missing.place}:${missing.source_id}:${missing.job_id}`)}
								{const mMeta = $derived(backupJobHealthMeta(missing.last_health))}
								<tr>
									<td>{backupPlaceLabel(missing.place)}</td>
									<td><code>{missing.source_id}</code></td>
									<td class="numeric">Job #{missing.job_id}</td>
									<td><span class={badgeClass(mMeta.tone)}>{mMeta.label}</span></td>
									<td class="numeric">{formatDateTime(missing.last_seen_ms)}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			</section>
		{/if}
	{/if}
</div>

<style>
	.device-backups {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1rem;
		min-width: 0;
	}

	.panel-head {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-start;
		justify-content: space-between;
		gap: 0.75rem 1rem;
	}

	.panel-head h2 {
		margin: 0 0 0.25rem;
		font-size: 1.125rem;
	}

	.head-actions {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
	}

	.badge-row {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.45rem;
	}

	.alert-banner-row {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: 0.75rem;
	}

	.alert-banner-copy {
		display: grid;
		gap: 0.35rem;
	}

	.installations-list {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1rem;
		min-width: 0;
	}

	.section-grid {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.75rem;
		min-width: 0;
	}

	.inst-head {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: 0.5rem;
	}

	.inst-title {
		display: grid;
		gap: 0.35rem;
	}

	.inst-title h3 {
		margin: 0;
		font-size: 1rem;
	}

	.cell-stack {
		display: grid;
		gap: 0.2rem;
	}

	.reason-text {
		font-size: 0.8125rem;
		color: var(--muted);
		white-space: normal;
		overflow-wrap: anywhere;
	}
</style>
