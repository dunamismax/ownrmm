<script lang="ts">
	import { onMount } from 'svelte';
	import { resolve } from '$app/paths';
	import type { SiteInfo, SoftwareSearchHit } from '#lib/api/types.ts';
	import { ConsoleApiError, RequestCancelledError } from '#lib/console/api.ts';
	import ConsoleShell from '#lib/console/ConsoleShell.svelte';
	import { badgeClass, formatDateTime, shortId, timeSourceLabel } from '#lib/console/format.ts';
	import SignInView from '#lib/console/SignInView.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	let ready = $state(false);
	let nameQuery = $state('');
	let versionQuery = $state('');
	let siteFilter = $state('');
	let includeRevoked = $state(false);

	let sites = $state<SiteInfo[]>([]);
	let hits = $state<SoftwareSearchHit[]>([]);
	let nextCursor = $state<string | null>(null);
	let loading = $state(false);
	let errorMessage = $state<string | null>(null);
	let hasSearched = $state(false);

	let searchSeq = 0;
	let sitesSeq = 0;

	const session = $derived(consoleStore.session);
	const selectedTenantId = $derived(consoleStore.selectedTenantId);

	onMount(() => {
		ready = true;
		void consoleStore.ensureLoaded({ forceCheck: true });
	});

	$effect(() => {
		if (consoleStore.status !== 'signed_in') {
			searchSeq += 1;
			sitesSeq += 1;
			sites = [];
			hits = [];
			nextCursor = null;
			loading = false;
			errorMessage = null;
			hasSearched = false;
			nameQuery = '';
			versionQuery = '';
			siteFilter = '';
			includeRevoked = false;
			return;
		}
		const tenantId = selectedTenantId;
		// Clear immediately on tenant switch so no previous-tenant software row can ever appear.
		sites = [];
		hits = [];
		nextCursor = null;
		siteFilter = '';
		errorMessage = null;
		hasSearched = false;

		if (!tenantId) {
			searchSeq += 1;
			sitesSeq += 1;
			loading = false;
			return;
		}

		void loadSites(tenantId);
		void runSearch(tenantId, {
			name: nameQuery.trim(),
			version: versionQuery.trim(),
			siteId: '',
			includeRevoked
		});
	});

	async function loadSites(tenantId: string) {
		const seq = ++sitesSeq;
		try {
			const page = await consoleStore.api.listSites(tenantId);
			if (seq !== sitesSeq || consoleStore.selectedTenantId !== tenantId) return;
			sites = page.items;
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
		}
	}

	async function runSearch(
		tenantId: string,
		filters: {
			name: string;
			version: string;
			siteId: string;
			includeRevoked: boolean;
		},
		after?: string
	) {
		const seq = ++searchSeq;
		loading = true;
		errorMessage = null;
		try {
			const page = await consoleStore.api.searchTenantSoftware(tenantId, {
				name: filters.name !== '' ? filters.name : undefined,
				version: filters.version !== '' ? filters.version : undefined,
				siteId: filters.siteId !== '' ? filters.siteId : undefined,
				includeRevoked: filters.includeRevoked,
				after
			});
			if (seq !== searchSeq || consoleStore.selectedTenantId !== tenantId) return;
			if (after) {
				const seen = new Set(hits.map((item) => item.id));
				hits = [...hits, ...page.items.filter((item) => !seen.has(item.id))];
			} else {
				hits = page.items;
			}
			nextCursor = page.next_cursor;
			hasSearched = true;
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (seq !== searchSeq || consoleStore.selectedTenantId !== tenantId) return;
			errorMessage =
				error instanceof ConsoleApiError ? error.message : 'Could not search installed software.';
		} finally {
			if (seq === searchSeq && consoleStore.selectedTenantId === tenantId) {
				loading = false;
			}
		}
	}

	function handleSubmit(event: SubmitEvent) {
		event.preventDefault();
		if (!selectedTenantId) return;
		void runSearch(selectedTenantId, {
			name: nameQuery.trim(),
			version: versionQuery.trim(),
			siteId: siteFilter,
			includeRevoked
		});
	}

	function handleClear() {
		nameQuery = '';
		versionQuery = '';
		siteFilter = '';
		includeRevoked = false;
		if (!selectedTenantId) return;
		void runSearch(selectedTenantId, {
			name: '',
			version: '',
			siteId: '',
			includeRevoked: false
		});
	}
</script>

<svelte:head>
	<title>Software inventory · OwnRMM</title>
</svelte:head>

{#if consoleStore.status === 'signed_in' && session}
	<ConsoleShell current="/software">
		<div class="heading-row">
			<div>
				<h1>Software inventory</h1>
				<p class="text-muted">
					Search installed software reported by devices in the selected tenant by product name and
					installed version.
				</p>
			</div>
		</div>

		{#if !selectedTenantId}
			<section class="panel section-grid" aria-labelledby="no-tenant-software">
				<h2 id="no-tenant-software">No tenant selected</h2>
				<p class="text-muted">Select a tenant to search its reported software inventory.</p>
			</section>
		{:else}
			<section class="panel section-grid" aria-labelledby="software-search-heading">
				<h2 id="software-search-heading">Search filters</h2>
				<form class="search-form" onsubmit={handleSubmit} novalidate>
					<div class="field">
						<label for="software-name-input">Software name</label>
						<input
							id="software-name-input"
							type="text"
							autocomplete="off"
							maxlength="128"
							placeholder="e.g. Contoso PDF Reader"
							bind:value={nameQuery}
						/>
					</div>
					<div class="field">
						<label for="software-version-input">Installed version</label>
						<input
							id="software-version-input"
							type="text"
							autocomplete="off"
							maxlength="64"
							placeholder="e.g. 2.0.0"
							bind:value={versionQuery}
						/>
					</div>
					<div class="field">
						<label for="software-site-select">Site</label>
						<select id="software-site-select" bind:value={siteFilter}>
							<option value="">All sites</option>
							{#each sites as site (site.id)}
								<option value={site.id}>{site.name}</option>
							{/each}
						</select>
					</div>
					<label class="check">
						<input type="checkbox" bind:checked={includeRevoked} />
						Include revoked devices
					</label>
					<div class="row-actions">
						<button type="submit" class="button button-primary" disabled={loading}>
							{loading ? 'Searching…' : 'Search software'}
						</button>
						<button type="button" class="button" disabled={loading} onclick={handleClear}>
							Clear
						</button>
					</div>
				</form>
			</section>

			{#if errorMessage}
				<div class="notice notice-critical" role="alert">{errorMessage}</div>
			{/if}

			<section class="section-grid" aria-labelledby="software-results-heading">
				<div class="heading-row">
					<h2 id="software-results-heading">Reported software</h2>
					<p class="field-hint numeric-text" role="status">
						{loading ? 'Searching…' : hasSearched ? `${hits.length} matching installation(s)` : ''}
					</p>
				</div>

				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div
					class="table-scroll"
					role="region"
					aria-labelledby="software-results-heading"
					tabindex="0"
				>
					<table class="data-table">
						<thead>
							<tr>
								<th scope="col">Software</th>
								<th scope="col">Version</th>
								<th scope="col">Scope</th>
								<th scope="col">Device</th>
								<th scope="col">Site</th>
								<th scope="col" class="numeric">Inventory time</th>
							</tr>
						</thead>
						<tbody>
							{#each hits as hit (hit.id)}
								<tr>
									<th scope="row">
										<div class="cell-stack">
											<span>{hit.package.name}</span>
											{#if hit.package.publisher}
												<span class="field-hint">{hit.package.publisher}</span>
											{/if}
										</div>
									</th>
									<td>
										{#if hit.package.version !== ''}
											<code class="numeric-text">{hit.package.version}</code>
										{:else}
											<span class="text-muted">—</span>
										{/if}
									</td>
									<td>
										<div class="cell-stack">
											<span>{hit.package.scope} · {hit.package.arch}</span>
											{#if hit.package.account_name}
												<span class="field-hint">User: {hit.package.account_name}</span>
											{/if}
										</div>
									</td>
									<td>
										<div class="device-cell">
											<a
												href={resolve('/devices/[tenantId]/[deviceId]', {
													tenantId: selectedTenantId,
													deviceId: hit.device_id
												})}
											>
												{hit.hostname ?? `Unnamed (${shortId(hit.device_id)})`}
											</a>
											<span class={badgeClass(hit.connected ? 'ok' : 'neutral')}>
												{hit.connected ? 'Online' : 'Offline'}
											</span>
										</div>
									</td>
									<td>{hit.site_name}</td>
									<td class="numeric">
										<div class="cell-stack right-stack">
											<span>{formatDateTime(hit.collected_at_ms)}</span>
											<span class="field-hint">
												{timeSourceLabel(hit.time_source)} · received
												{formatDateTime(hit.received_at_ms)}
											</span>
										</div>
									</td>
								</tr>
							{:else}
								<tr>
									<td colspan="6" class="text-muted">
										{loading
											? 'Searching software inventory…'
											: 'No reported software matched these filters. Devices awaiting their first inventory appear once they report.'}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>

				{#if nextCursor}
					<div class="row-actions">
						<button
							type="button"
							class="button"
							disabled={loading}
							onclick={() => {
								if (selectedTenantId && nextCursor) {
									void runSearch(
										selectedTenantId,
										{
											name: nameQuery.trim(),
											version: versionQuery.trim(),
											siteId: siteFilter,
											includeRevoked
										},
										nextCursor
									);
								}
							}}
						>
							Load more results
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
		align-items: flex-end;
		justify-content: space-between;
		gap: 1rem;
	}

	.search-form {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-end;
		gap: 0.875rem;
	}

	.search-form .field {
		min-width: min(100%, 12rem);
		flex: 1 1 13rem;
	}

	.row-actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.5rem;
	}

	.cell-stack {
		display: grid;
		gap: 0.125rem;
	}

	.right-stack {
		justify-items: end;
	}

	.device-cell {
		display: inline-flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.5rem;
	}

	.numeric-text {
		font-variant-numeric: tabular-nums;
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
</style>
