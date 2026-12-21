<script lang="ts">
	import { tick } from 'svelte';
	import type {
		AlertRouteInfo,
		CreateAlertRouteRequest,
		UpdateAlertRouteRequest
	} from '#lib/api/types.ts';
	import {
		alertChannelMeta,
		deleteRouteConflictMessage,
		formatRouteConfigSummary,
		formatTestRouteError,
		formatTestRouteResult,
		routeLastDeliveryMeta
	} from '#lib/console/alert-routes.ts';
	import { alertSeverityMeta } from '#lib/console/alerts.ts';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import { badgeClass, formatDateTime } from '#lib/console/format.ts';
	import { consoleStore } from '#lib/console/store.svelte.ts';
	import AlertRouteForm from './AlertRouteForm.svelte';

	const PAGE_LIMIT = 50;

	let {
		tenantId,
		tenantName,
		archived = false,
		canManage = false
	}: {
		tenantId: string;
		tenantName: string;
		archived?: boolean;
		canManage?: boolean;
	} = $props();

	let routes = $state<AlertRouteInfo[]>([]);
	let nextCursor = $state<string | null>(null);
	let loading = $state(false);
	let loadingMore = $state(false);
	let listError = $state<string | null>(null);

	// Form state (create or edit inline panel).
	let formMode = $state<'create' | 'edit' | null>(null);
	let editingRoute = $state<AlertRouteInfo | null>(null);
	let formSubmitting = $state(false);
	let formServerError = $state<string | null>(null);

	// Panel-level feedback notice (create/update/delete/conflict).
	let statusNotice = $state<{
		tone: 'ok' | 'warn' | 'critical' | 'info';
		text: string;
		disableRouteTarget?: AlertRouteInfo;
	} | null>(null);

	// Per-route test-send state & latest redacted result (`AL-34`).
	let testingRouteId = $state<string | null>(null);
	let testResults = $state<
		Record<
			string,
			{
				tone: 'ok' | 'warn' | 'critical';
				summary: string;
				testedAtMs: number;
			}
		>
	>({});

	// Delete confirmation native `<dialog>`.
	let deleteTarget = $state<AlertRouteInfo | null>(null);
	let deleting = $state(false);
	let deleteDialogEl = $state<HTMLDialogElement | null>(null);

	let listController: AbortController | null = null;
	let listSeq = 0;

	async function loadRoutes(tid: string, options: { after?: string; append: boolean }) {
		if (!options.append) {
			listController?.abort();
		}
		const controller = new AbortController();
		if (!options.append) {
			listController = controller;
		}
		const seq = ++listSeq;
		if (options.append) {
			loadingMore = true;
		} else {
			loading = true;
			listError = null;
		}

		try {
			const page = await consoleStore.api.listAlertRoutes(
				tid,
				{ after: options.after, limit: PAGE_LIMIT },
				controller.signal
			);
			if (seq !== listSeq) return;
			if (options.append) {
				const seen = new Set(routes.map((r) => r.id));
				routes = [...routes, ...page.items.filter((r) => !seen.has(r.id))];
			} else {
				routes = page.items;
			}
			nextCursor = page.next_cursor;
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (seq !== listSeq) return;
			listError =
				error instanceof ConsoleApiError
					? error.message
					: 'Could not load tenant notification routes.';
		} finally {
			if (seq === listSeq) {
				loading = false;
				loadingMore = false;
			}
		}
	}

	$effect(() => {
		const tid = tenantId;
		// Reset form, test results, and notices on tenant change.
		formMode = null;
		editingRoute = null;
		formServerError = null;
		statusNotice = null;
		testResults = {};
		deleteTarget = null;

		if (consoleStore.status !== 'signed_in') {
			listController?.abort();
			routes = [];
			nextCursor = null;
			return;
		}

		void loadRoutes(tid, { append: false });
		return () => {
			listController?.abort();
		};
	});

	function openCreateForm() {
		if (!canManage) return;
		formMode = 'create';
		editingRoute = null;
		formServerError = null;
		statusNotice = null;
	}

	function openEditForm(route: AlertRouteInfo) {
		if (!canManage) return;
		formMode = 'edit';
		editingRoute = route;
		formServerError = null;
		statusNotice = null;
	}

	function closeForm() {
		formMode = null;
		editingRoute = null;
		formServerError = null;
	}

	async function handleCreate(payload: CreateAlertRouteRequest) {
		formSubmitting = true;
		formServerError = null;
		try {
			const created = await consoleStore.api.createAlertRoute(tenantId, payload);
			formMode = null;
			editingRoute = null;
			statusNotice = {
				tone: 'ok',
				text: `Notification route "${created.name}" created.`
			};
			await loadRoutes(tenantId, { append: false });
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError) {
				return;
			}
			formServerError =
				error instanceof ConsoleApiError ? error.message : 'Could not create notification route.';
		} finally {
			formSubmitting = false;
		}
	}

	async function handleUpdate(routeId: string, payload: UpdateAlertRouteRequest) {
		formSubmitting = true;
		formServerError = null;
		try {
			const updated = await consoleStore.api.updateAlertRoute(tenantId, routeId, payload);
			formMode = null;
			editingRoute = null;
			statusNotice = {
				tone: 'ok',
				text: `Notification route "${updated.name}" updated.`
			};
			await loadRoutes(tenantId, { append: false });
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError) {
				return;
			}
			formServerError =
				error instanceof ConsoleApiError ? error.message : 'Could not update notification route.';
		} finally {
			formSubmitting = false;
		}
	}

	async function handleDisableInstead(route: AlertRouteInfo) {
		if (!canManage || formSubmitting) return;
		formSubmitting = true;
		try {
			const updated = await consoleStore.api.updateAlertRoute(tenantId, route.id, {
				enabled: false
			});
			statusNotice = {
				tone: 'ok',
				text: `Notification route "${updated.name}" disabled. Historical delivery records are preserved.`
			};
			await loadRoutes(tenantId, { append: false });
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError) {
				return;
			}
			statusNotice = {
				tone: 'critical',
				text:
					error instanceof ConsoleApiError ? error.message : 'Could not disable notification route.'
			};
		} finally {
			formSubmitting = false;
		}
	}

	async function handleTestRoute(route: AlertRouteInfo) {
		if (!canManage || testingRouteId !== null) return;
		testingRouteId = route.id;
		try {
			const response = await consoleStore.api.testAlertRoute(tenantId, route.id);
			const formatted = formatTestRouteResult(response);
			testResults = {
				...testResults,
				[route.id]: {
					tone: formatted.tone,
					summary: formatted.summary,
					testedAtMs: Date.now()
				}
			};
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError) {
				return;
			}
			const formatted =
				error instanceof ConsoleApiError
					? formatTestRouteError(error)
					: { tone: 'critical' as const, summary: 'Could not send test notification.' };
			testResults = {
				...testResults,
				[route.id]: {
					tone: formatted.tone,
					summary: formatted.summary,
					testedAtMs: Date.now()
				}
			};
		} finally {
			testingRouteId = null;
		}
	}

	async function requestDelete(route: AlertRouteInfo) {
		if (!canManage) return;
		deleteTarget = route;
		await tick();
		if (deleteDialogEl && !deleteDialogEl.open) {
			deleteDialogEl.showModal();
		}
	}

	function cancelDelete() {
		if (deleting) return;
		if (deleteDialogEl?.open) {
			deleteDialogEl.close();
		}
		deleteTarget = null;
	}

	async function confirmDelete() {
		const target = deleteTarget;
		if (!target || deleting) return;
		deleting = true;
		try {
			await consoleStore.api.deleteAlertRoute(tenantId, target.id);
			if (deleteDialogEl?.open) {
				deleteDialogEl.close();
			}
			deleteTarget = null;
			if (editingRoute?.id === target.id) {
				closeForm();
			}
			statusNotice = {
				tone: 'ok',
				text: `Notification route "${target.name}" deleted.`
			};
			await loadRoutes(tenantId, { append: false });
		} catch (error) {
			if (deleteDialogEl?.open) {
				deleteDialogEl.close();
			}
			deleteTarget = null;
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError) {
				return;
			}
			if (error instanceof ConsoleApiError && error.status === 409) {
				const guidance =
					deleteRouteConflictMessage(error.code) ??
					'This route cannot be deleted right now. Disable it instead to stop future deliveries.';
				statusNotice = {
					tone: 'warn',
					text: guidance,
					disableRouteTarget: target.enabled ? target : undefined
				};
			} else {
				statusNotice = {
					tone: 'critical',
					text:
						error instanceof ConsoleApiError
							? error.message
							: 'Could not delete notification route.'
				};
			}
		} finally {
			deleting = false;
		}
	}
</script>

<section class="section-grid" aria-labelledby="alert-routes-heading" data-alert-routes-panel="true">
	<div class="section-head">
		<div>
			<h2 id="alert-routes-heading">Notification routes — {tenantName}</h2>
			<p class="field-hint">
				Per-tenant outbound alert destinations. Secrets are encrypted at rest and never returned by
				the API; all outbound requests enforce HTTPS/TLS and private-network SSRF protections.
			</p>
		</div>
		<div class="head-actions">
			<button
				type="button"
				class="button"
				disabled={loading}
				onclick={() => void loadRoutes(tenantId, { append: false })}
			>
				{loading ? 'Refreshing…' : 'Refresh routes'}
			</button>
			{#if canManage && formMode === null}
				<button
					type="button"
					class="button button-primary"
					data-new-alert-route="true"
					onclick={openCreateForm}
				>
					New notification route
				</button>
			{/if}
		</div>
	</div>

	{#if archived}
		<div class="notice notice-info" role="status" data-routes-archived-notice="true">
			Tenant <strong>{tenantName}</strong> is archived. Notification routes are read-only and cannot be
			created, edited, deleted, or tested.
		</div>
	{/if}

	{#if listError}
		<div class="notice notice-critical" role="alert">{listError}</div>
	{/if}

	{#if statusNotice}
		<div
			class={statusNotice.tone === 'ok'
				? 'notice notice-ok'
				: statusNotice.tone === 'warn'
					? 'notice notice-warn'
					: statusNotice.tone === 'info'
						? 'notice notice-info'
						: 'notice notice-critical'}
			role={statusNotice.tone === 'critical' ? 'alert' : 'status'}
			data-routes-status-notice={statusNotice.tone}
		>
			<span>{statusNotice.text}</span>
			{#if statusNotice.disableRouteTarget && canManage}
				{const target = $derived(statusNotice.disableRouteTarget)}
				<button
					type="button"
					class="button button-inline"
					disabled={formSubmitting}
					data-disable-route-instead={target.id}
					onclick={() => void handleDisableInstead(target)}
				>
					Disable "{target.name}" instead
				</button>
			{/if}
		</div>
	{/if}

	{#if formMode !== null && canManage}
		<AlertRouteForm
			mode={formMode}
			existing={editingRoute}
			submitting={formSubmitting}
			serverError={formServerError}
			onCreate={handleCreate}
			onUpdate={handleUpdate}
			onCancel={closeForm}
		/>
	{/if}

	<!-- Routes table -->
	<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
	<div class="table-scroll" role="region" aria-labelledby="alert-routes-heading" tabindex="0">
		<table class="data-table" data-alert-routes-table="true">
			<thead>
				<tr>
					<th scope="col">Route</th>
					<th scope="col">Channel</th>
					<th scope="col">Routing</th>
					<th scope="col">Delivery health</th>
					{#if canManage}
						<th scope="col">Actions</th>
					{/if}
				</tr>
			</thead>
			<tbody>
				{#each routes as route (route.id)}
					{const chMeta = $derived(alertChannelMeta(route.channel))}
					{const sevMeta = $derived(alertSeverityMeta(route.min_severity))}
					{const healthMeta = $derived(routeLastDeliveryMeta(route.last_delivery_status))}
					{const testResult = $derived(testResults[route.id])}
					<tr
						data-alert-route-row={route.id}
						data-route-channel={route.channel}
						data-route-enabled={route.enabled ? 'true' : 'false'}
						aria-selected={editingRoute?.id === route.id ? 'true' : undefined}
					>
						<th scope="row" class="route-cell">
							<div class="cell-stack">
								<span class="route-name">{route.name}</span>
								<span class="field-hint route-summary">
									<code>{formatRouteConfigSummary(route.config)}</code>
								</span>
								<div class="badge-row">
									{#if route.has_secret}
										<span class="badge badge-info" data-route-has-secret="true">Secret stored</span>
									{:else}
										<span class="badge" data-route-has-secret="false">No secret</span>
									{/if}
								</div>
							</div>
						</th>
						<td>
							<div class="cell-stack">
								<span class="badge badge-info">{chMeta.label}</span>
								{#if route.channel_supported}
									<span class="badge badge-ok" data-channel-supported="true">Adapter active</span>
								{:else}
									<span class="badge badge-warn" data-channel-supported="false">
										Adapter pending
									</span>
								{/if}
							</div>
						</td>
						<td>
							<div class="cell-stack">
								{#if route.enabled}
									<span class="badge badge-ok">Enabled</span>
								{:else}
									<span class="badge">Disabled</span>
								{/if}
								<span class={badgeClass(sevMeta.tone)}>Min: {sevMeta.label}</span>
							</div>
						</td>
						<td class="health-cell">
							<div class="cell-stack">
								<span class={badgeClass(healthMeta.tone)}>{healthMeta.label}</span>
								{#if route.last_delivery_ms !== null}
									<span class="field-hint numeric">
										Last ok: {formatDateTime(route.last_delivery_ms)}
									</span>
								{/if}
								{#if route.consecutive_failures > 0 || route.permanent_failure_count > 0}
									<span class="field-hint numeric">
										Consecutive failures: {route.consecutive_failures.toLocaleString()} · Permanent:
										{route.permanent_failure_count.toLocaleString()}
									</span>
								{/if}
								{#if route.last_error_summary || route.last_error_code}
									<span class="field-hint">
										{#if route.last_error_summary}{route.last_error_summary}{/if}
										{#if route.last_error_code}
											<code>{route.last_error_code}</code>
										{/if}
									</span>
								{/if}
								{#if testResult}
									<div
										class={testResult.tone === 'ok'
											? 'notice notice-ok test-result-notice'
											: testResult.tone === 'warn'
												? 'notice notice-warn test-result-notice'
												: 'notice notice-critical test-result-notice'}
										role={testResult.tone === 'critical' ? 'alert' : 'status'}
										data-route-test-result={route.id}
										data-route-test-tone={testResult.tone}
									>
										{testResult.summary}
									</div>
								{/if}
							</div>
						</td>
						{#if canManage}
							<td>
								<div class="action-row">
									<button
										type="button"
										class="button button-compact"
										disabled={testingRouteId !== null}
										data-test-route={route.id}
										onclick={() => void handleTestRoute(route)}
									>
										{testingRouteId === route.id ? 'Testing…' : 'Test'}
									</button>
									<button
										type="button"
										class="button button-compact"
										disabled={formSubmitting}
										data-edit-route={route.id}
										onclick={() => openEditForm(route)}
									>
										Edit
									</button>
									<button
										type="button"
										class="button button-danger button-compact"
										disabled={deleting}
										data-delete-route={route.id}
										onclick={() => void requestDelete(route)}
									>
										Delete
									</button>
								</div>
							</td>
						{/if}
					</tr>
				{:else}
					<tr>
						<td colspan={canManage ? 5 : 4} class="text-muted">
							{#if loading}
								Loading notification routes…
							{:else}
								No notification routes configured for this tenant yet.
							{/if}
						</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>

	{#if nextCursor}
		<div class="pager-row">
			<button
				type="button"
				class="button"
				disabled={loadingMore || loading}
				data-load-more-routes="true"
				onclick={() => void loadRoutes(tenantId, { after: nextCursor ?? undefined, append: true })}
			>
				{loadingMore ? 'Loading more…' : 'Load more routes'}
			</button>
		</div>
	{/if}

	<dialog
		class="dialog"
		bind:this={deleteDialogEl}
		aria-labelledby="delete-route-dialog-title"
		oncancel={(event) => {
			event.preventDefault();
			cancelDelete();
		}}
	>
		<div class="dialog-body">
			<h3 id="delete-route-dialog-title">Delete notification route</h3>
			{#if deleteTarget}
				<p>
					Delete <strong>{deleteTarget.name}</strong>
					({alertChannelMeta(deleteTarget.channel).label})? Routes with historical delivery records
					cannot be deleted and must be disabled instead.
				</p>
			{/if}
			<div class="dialog-actions">
				<button
					type="button"
					class="button button-danger"
					disabled={deleting}
					data-confirm-delete-route="true"
					onclick={() => void confirmDelete()}
				>
					{deleting ? 'Deleting…' : 'Delete route'}
				</button>
				<button type="button" class="button" disabled={deleting} onclick={cancelDelete}>
					Cancel
				</button>
			</div>
		</div>
	</dialog>
</section>

<style>
	.section-grid {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.85rem;
		min-width: 0;
	}

	.section-head {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-start;
		justify-content: space-between;
		gap: 0.75rem;
		min-width: 0;
	}

	.section-head h2 {
		margin: 0 0 0.25rem;
		font-size: 1.125rem;
		overflow-wrap: anywhere;
	}

	.head-actions {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
	}

	.cell-stack {
		display: grid;
		gap: 0.25rem;
		justify-items: start;
	}

	.badge-row {
		display: flex;
		flex-wrap: wrap;
		gap: 0.35rem;
	}

	.route-cell,
	.health-cell {
		white-space: normal;
		min-width: 13rem;
		overflow-wrap: anywhere;
	}

	.route-name {
		font-weight: 600;
		overflow-wrap: anywhere;
	}

	.route-summary {
		overflow-wrap: anywhere;
	}

	.test-result-notice {
		padding: 0.4rem 0.65rem;
		font-size: 0.8125rem;
		margin-top: 0.25rem;
	}

	.action-row {
		display: flex;
		flex-wrap: wrap;
		gap: 0.4rem;
	}

	.button-compact {
		min-height: 2.25rem;
		padding: 0.2rem 0.7rem;
		font-size: 0.8125rem;
	}

	.button-inline {
		margin-left: 0.5rem;
		min-height: 2.25rem;
		padding: 0.2rem 0.75rem;
	}

	.pager-row {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
	}

	.dialog-body {
		display: grid;
		gap: 1rem;
	}

	.dialog-body h3 {
		margin: 0;
		font-size: 1.125rem;
	}

	.dialog-body p {
		margin: 0;
		overflow-wrap: anywhere;
	}

	.dialog-actions {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
	}

	.numeric {
		font-variant-numeric: tabular-nums;
	}
</style>
