<script lang="ts">
	import type { AlertDeliveryInfo } from '#lib/api/types.ts';
	import { alertChannelMeta, alertDeliveryStatusMeta } from '#lib/console/alert-routes.ts';
	import { ConsoleApiError, RequestCancelledError } from '#lib/console/api.ts';
	import { badgeClass, formatDateTime } from '#lib/console/format.ts';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	const DELIVERIES_LIMIT = 50;

	let {
		tenantId,
		alertId,
		refreshNonce = 0
	}: {
		tenantId: string;
		alertId: string;
		refreshNonce?: number;
	} = $props();

	let deliveries = $state<AlertDeliveryInfo[]>([]);
	let truncated = $state(false);
	let loading = $state(false);
	let errorMessage = $state<string | null>(null);

	let activeController: AbortController | null = null;
	let requestSeq = 0;

	async function loadDeliveries(tid: string, aid: string) {
		activeController?.abort();
		const controller = new AbortController();
		activeController = controller;
		const seq = ++requestSeq;
		loading = true;
		errorMessage = null;

		try {
			const response = await consoleStore.api.listAlertDeliveries(
				tid,
				aid,
				{ limit: DELIVERIES_LIMIT },
				controller.signal
			);
			if (seq !== requestSeq) return;
			deliveries = response.deliveries;
			truncated = response.truncated;
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (seq !== requestSeq) return;
			errorMessage =
				error instanceof ConsoleApiError
					? error.message
					: 'Could not load notification delivery history.';
		} finally {
			if (seq === requestSeq) {
				loading = false;
			}
		}
	}

	$effect(() => {
		const tid = tenantId;
		const aid = alertId;
		// Re-run when the parent triggers an explicit incident refresh.
		const _nonce = refreshNonce;
		void _nonce;

		if (consoleStore.status !== 'signed_in') {
			activeController?.abort();
			deliveries = [];
			truncated = false;
			errorMessage = null;
			return;
		}

		void loadDeliveries(tid, aid);
		return () => {
			activeController?.abort();
		};
	});
</script>

<div
	class="sub-panel"
	aria-labelledby="alert-deliveries-heading"
	data-alert-deliveries-panel="true"
>
	<div class="section-head">
		<h3 id="alert-deliveries-heading">
			Notification deliveries ({deliveries.length.toLocaleString()}{truncated ? '+' : ''})
		</h3>
		<button
			type="button"
			class="button button-compact"
			disabled={loading}
			onclick={() => void loadDeliveries(tenantId, alertId)}
		>
			{loading ? 'Refreshing…' : 'Refresh deliveries'}
		</button>
	</div>

	{#if errorMessage}
		<div class="notice notice-critical" role="alert">{errorMessage}</div>
	{/if}

	{#if truncated}
		<div class="notice notice-info" role="status" data-deliveries-truncated="true">
			Showing the latest {DELIVERIES_LIMIT} delivery attempts for this incident; older attempts are retained
			in PostgreSQL.
		</div>
	{/if}

	<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
	<div class="table-scroll" role="region" aria-labelledby="alert-deliveries-heading" tabindex="0">
		<table class="data-table" data-alert-deliveries-table="true">
			<thead>
				<tr>
					<th scope="col">Route</th>
					<th scope="col">Channel</th>
					<th scope="col">Status</th>
					<th scope="col" class="numeric">Attempts</th>
					<th scope="col" class="numeric">HTTP</th>
					<th scope="col">Diagnostics</th>
					<th scope="col" class="numeric">Timestamps</th>
				</tr>
			</thead>
			<tbody>
				{#each deliveries as delivery (delivery.id)}
					{const stMeta = $derived(alertDeliveryStatusMeta(delivery.status))}
					{const chMeta = $derived(alertChannelMeta(delivery.channel))}
					<tr data-alert-delivery-row={delivery.id} data-delivery-status={delivery.status}>
						<th scope="row" class="route-name-cell">
							<span>{delivery.route_name}</span>
						</th>
						<td>
							<span class="badge badge-info">{chMeta.label}</span>
						</td>
						<td>
							<div class="cell-stack">
								<span class={badgeClass(stMeta.tone)}>{stMeta.label}</span>
								{#if delivery.rate_limit_deferrals > 0}
									<span class="field-hint numeric">
										Deferred {delivery.rate_limit_deferrals.toLocaleString()}× (rate limit)
									</span>
								{/if}
							</div>
						</td>
						<td class="numeric">
							{delivery.attempt_count.toLocaleString()} / {delivery.max_attempts.toLocaleString()}
						</td>
						<td class="numeric">
							{delivery.last_http_status !== null ? delivery.last_http_status : '—'}
						</td>
						<td class="diag-cell">
							{#if delivery.last_error_summary || delivery.last_error_code}
								<div class="cell-stack">
									{#if delivery.last_error_summary}
										<span>{delivery.last_error_summary}</span>
									{/if}
									{#if delivery.last_error_code}
										<span class="field-hint"><code>{delivery.last_error_code}</code></span>
									{/if}
								</div>
							{:else}
								<span class="text-muted">—</span>
							{/if}
						</td>
						<td class="numeric">
							<div class="cell-stack">
								<span>Queued {formatDateTime(delivery.created_ms)}</span>
								{#if delivery.completed_ms !== null}
									<span class="text-muted">Completed {formatDateTime(delivery.completed_ms)}</span>
								{:else if delivery.next_attempt_ms !== null}
									<span class="text-muted">Next {formatDateTime(delivery.next_attempt_ms)}</span>
								{/if}
							</div>
						</td>
					</tr>
				{:else}
					<tr>
						<td colspan="7" class="text-muted">
							{#if loading}
								Loading notification deliveries…
							{:else}
								No outbound notification deliveries recorded for this incident.
							{/if}
						</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
</div>

<style>
	.sub-panel {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.75rem;
		padding-top: 0.875rem;
		border-top: 1px solid var(--line);
		min-width: 0;
	}

	.section-head {
		display: flex;
		flex-wrap: wrap;
		align-items: baseline;
		justify-content: space-between;
		gap: 0.75rem;
		min-width: 0;
	}

	.section-head h3 {
		margin: 0;
		font-size: 1rem;
	}

	.cell-stack {
		display: grid;
		gap: 0.2rem;
	}

	.route-name-cell,
	.diag-cell {
		white-space: normal;
		min-width: 10rem;
		overflow-wrap: anywhere;
	}

	.button-compact {
		min-height: 2.25rem;
		padding: 0.2rem 0.7rem;
		font-size: 0.8125rem;
	}

	.numeric {
		font-variant-numeric: tabular-nums;
	}
</style>
