<script lang="ts">
	import { onMount } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { resolve } from '$app/paths';
	import type {
		CreatedEnrollmentToken,
		EnrollmentTokenInfo,
		Page,
		SiteInfo,
		TenantInfo
	} from '#lib/api/types.ts';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import ConsoleShell from '#lib/console/ConsoleShell.svelte';
	import {
		badgeClass,
		formatDateTime,
		parseBoundedIntegerInput,
		shortId,
		tokenStatus,
		type NumericInputValue
	} from '#lib/console/format.ts';
	import {
		canManageEnrollmentTokens,
		canManageSites,
		canSeeEnrollmentTokens
	} from '#lib/console/permissions.ts';
	import SignInView from '#lib/console/SignInView.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	let ready = $state(false);
	let tenantInfo = $state<TenantInfo | null>(null);

	// Sites state
	let sites = $state<SiteInfo[]>([]);
	let sitesNextCursor = $state<string | null>(null);
	let loadingSites = $state(false);
	let sitesError = $state<string | null>(null);
	let siteNotice = $state<string | null>(null);

	// Create site form
	let newSiteName = $state('');
	let creatingSite = $state(false);
	let createSiteError = $state<string | null>(null);

	// Rename site state
	let editingSiteId = $state<string | null>(null);
	let renameSiteName = $state('');
	let renamingSite = $state(false);
	// The editor may move to another row before the submitted rename finishes.
	let pendingRenameId: string | null = null;
	let deletingSiteId = $state<string | null>(null);

	// Enrollment tokens state (super_admin and tenant_admin only)
	let tokens = $state<EnrollmentTokenInfo[]>([]);
	let tokensNextCursor = $state<string | null>(null);
	let loadingTokens = $state(false);
	let tokensError = $state<string | null>(null);
	let tokenNotice = $state<string | null>(null);
	let tokenSiteFilter = $state<string>('');

	// Create enrollment token form
	let tokenSiteId = $state<string>('');
	let tokenLifetimeChoice = $state<string>('default');
	let tokenMaxUses = $state<NumericInputValue>(1);
	let creatingToken = $state(false);
	let createTokenError = $state<string | null>(null);
	let issuedToken = $state<CreatedEnrollmentToken | null>(null);
	let copiedToken = $state(false);
	let revokingTokenId = $state<string | null>(null);

	let loadSeq = 0;
	let tokenLoadSeq = 0;

	// MT-104 allows 500 sites. One extra ID marks overflow if sites turn over while
	// a response is pending. Never evict a deletion and let the old reply undo it.
	const siteLimit = 500;
	const changedDuringLoad = new SvelteSet<string>();
	const changedDuringCreate = new SvelteSet<string>();

	function noteSiteChange(id: string) {
		if (loadingSites && changedDuringLoad.size <= siteLimit) changedDuringLoad.add(id);
		if (creatingSite && changedDuringCreate.size <= siteLimit) changedDuringCreate.add(id);
	}

	function applySitePage(page: Page<SiteInfo>, append: boolean) {
		if (changedDuringLoad.size > siteLimit) {
			sitesError = 'Too many sites changed while loading. Refresh sites to see the latest list.';
			return;
		}
		// A fresh first page replaces the previous list, except for changes acknowledged
		// since this read began. Changed IDs absent from the current list were deleted.
		const kept = append ? sites : sites.filter((item) => changedDuringLoad.has(item.id));
		const seen = new Set([...changedDuringLoad, ...kept.map((item) => item.id)]);
		const merged = [...kept, ...page.items.filter((item) => !seen.has(item.id))];
		if (changedDuringLoad.size > 0) merged.sort((a, b) => a.name.localeCompare(b.name));
		sites = merged;
		sitesNextCursor = page.next_cursor;
		if (!merged.some((item) => item.id === tokenSiteId)) {
			tokenSiteId = merged[0]?.id ?? '';
		}
	}

	const session = $derived(consoleStore.session);
	const selectedTenantId = $derived(consoleStore.selectedTenantId);
	const isArchived = $derived(
		tenantInfo?.archived ?? consoleStore.selectedTenant?.archived ?? false
	);
	const allowManageSites = $derived(canManageSites(session, selectedTenantId, isArchived));
	const allowSeeTokens = $derived(canSeeEnrollmentTokens(session, selectedTenantId));
	const allowManageTokens = $derived(
		canManageEnrollmentTokens(session, selectedTenantId, isArchived)
	);
	const siteNameById = $derived(new Map(sites.map((site) => [site.id, site.name])));

	onMount(() => {
		ready = true;
		void consoleStore.ensureLoaded({ forceCheck: true });
	});

	$effect(() => {
		changedDuringLoad.clear();
		changedDuringCreate.clear();
		pendingRenameId = null;
		if (consoleStore.status !== 'signed_in') {
			loadSeq += 1;
			tokenLoadSeq += 1;
			tenantInfo = null;
			sites = [];
			sitesNextCursor = null;
			loadingSites = false;
			sitesError = null;
			siteNotice = null;
			newSiteName = '';
			createSiteError = null;
			editingSiteId = null;
			renameSiteName = '';
			tokens = [];
			tokensNextCursor = null;
			loadingTokens = false;
			tokensError = null;
			tokenNotice = null;
			tokenSiteFilter = '';
			tokenSiteId = '';
			createTokenError = null;
			issuedToken = null;
			copiedToken = false;
			return;
		}
		const tenantId = selectedTenantId;
		const canReadTokens = allowSeeTokens;
		// Clear immediately on tenant switch so no previous-tenant site or token remains visible.
		tenantInfo = null;
		sites = [];
		sitesNextCursor = null;
		sitesError = null;
		siteNotice = null;
		createSiteError = null;
		editingSiteId = null;
		renameSiteName = '';
		tokens = [];
		tokensNextCursor = null;
		tokensError = null;
		tokenNotice = null;
		tokenSiteFilter = '';
		tokenSiteId = '';
		createTokenError = null;
		issuedToken = null;
		copiedToken = false;

		if (!tenantId) {
			loadSeq += 1;
			tokenLoadSeq += 1;
			loadingSites = false;
			loadingTokens = false;
			return;
		}

		void loadTenantAndSites(tenantId);
		if (canReadTokens) {
			void loadTokens(tenantId, '');
		}
	});

	async function loadTenantAndSites(tenantId: string) {
		const seq = ++loadSeq;
		changedDuringLoad.clear();
		loadingSites = true;
		sitesError = null;
		try {
			const [info, page] = await Promise.all([
				consoleStore.api.getTenant(tenantId),
				consoleStore.api.listSites(tenantId)
			]);
			if (seq !== loadSeq || consoleStore.selectedTenantId !== tenantId) return;
			tenantInfo = info;
			applySitePage(page, false);
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (seq !== loadSeq || consoleStore.selectedTenantId !== tenantId) return;
			sitesError =
				error instanceof ConsoleApiError ? error.message : 'Could not load tenant sites.';
		} finally {
			if (seq === loadSeq && consoleStore.selectedTenantId === tenantId) {
				changedDuringLoad.clear();
				loadingSites = false;
			}
		}
	}

	async function loadMoreSites() {
		const tenantId = selectedTenantId;
		if (!tenantId || !sitesNextCursor || loadingSites) return;
		const seq = ++loadSeq;
		const cursor = sitesNextCursor;
		changedDuringLoad.clear();
		loadingSites = true;
		sitesError = null;
		try {
			const page = await consoleStore.api.listSites(tenantId, cursor);
			if (seq !== loadSeq || consoleStore.selectedTenantId !== tenantId) return;
			applySitePage(page, true);
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (seq !== loadSeq || consoleStore.selectedTenantId !== tenantId) return;
			sitesError = error instanceof ConsoleApiError ? error.message : 'Could not load more sites.';
		} finally {
			if (seq === loadSeq && consoleStore.selectedTenantId === tenantId) {
				changedDuringLoad.clear();
				loadingSites = false;
			}
		}
	}

	async function loadTokens(tenantId: string, siteId: string, after?: string) {
		const seq = ++tokenLoadSeq;
		loadingTokens = true;
		tokensError = null;
		try {
			const page = await consoleStore.api.listEnrollmentTokens(tenantId, {
				siteId: siteId !== '' ? siteId : undefined,
				after
			});
			if (seq !== tokenLoadSeq || consoleStore.selectedTenantId !== tenantId) return;
			if (after) {
				const seen = new Set(tokens.map((t) => t.id));
				tokens = [...tokens, ...page.items.filter((t) => !seen.has(t.id))];
			} else {
				tokens = page.items;
			}
			tokensNextCursor = page.next_cursor;
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (seq !== tokenLoadSeq || consoleStore.selectedTenantId !== tenantId) return;
			tokensError =
				error instanceof ConsoleApiError ? error.message : 'Could not load enrollment tokens.';
		} finally {
			if (seq === tokenLoadSeq && consoleStore.selectedTenantId === tenantId) {
				loadingTokens = false;
			}
		}
	}

	async function handleCreateSite(event: SubmitEvent) {
		event.preventDefault();
		const tenantId = selectedTenantId;
		if (creatingSite || !tenantId) return;
		createSiteError = null;
		siteNotice = null;
		const name = newSiteName.trim();
		if (name === '') {
			createSiteError = 'Enter a site name.';
			return;
		}
		creatingSite = true;
		try {
			const created = await consoleStore.api.createSite(tenantId, { name });
			if (consoleStore.selectedTenantId !== tenantId) return;
			newSiteName = '';
			// A refresh can show this site before its own creation reply arrives.
			// A rename or deletion of that row has the last word.
			if (changedDuringCreate.size > siteLimit) {
				siteNotice = 'Site created. Refresh sites to see the latest list.';
				return;
			}
			if (changedDuringCreate.has(created.id)) return;
			noteSiteChange(created.id);
			if (!sites.some((item) => item.id === created.id)) {
				sites = [...sites, created].sort((a, b) => a.name.localeCompare(b.name));
			}
			if (tokenSiteId === '') {
				tokenSiteId = created.id;
			}
			siteNotice = `Site "${created.name}" created.`;
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			createSiteError =
				error instanceof ConsoleApiError ? error.message : 'Could not create the site.';
		} finally {
			changedDuringCreate.clear();
			creatingSite = false;
		}
	}

	function beginRename(site: SiteInfo) {
		editingSiteId = site.id;
		renameSiteName = site.name;
		sitesError = null;
		siteNotice = null;
	}

	async function handleRenameSite(event: SubmitEvent, siteId: string) {
		event.preventDefault();
		const tenantId = selectedTenantId;
		if (renamingSite || !tenantId) return;
		sitesError = null;
		siteNotice = null;
		const name = renameSiteName.trim();
		if (name === '') {
			sitesError = 'Site name cannot be empty.';
			return;
		}
		renamingSite = true;
		pendingRenameId = siteId;
		try {
			const updated = await consoleStore.api.renameSite(tenantId, siteId, { name });
			if (consoleStore.selectedTenantId !== tenantId || pendingRenameId !== siteId) return;
			noteSiteChange(updated.id);
			sites = [...sites.filter((item) => item.id !== updated.id), updated].sort((a, b) =>
				a.name.localeCompare(b.name)
			);
			if (editingSiteId !== siteId) return;
			editingSiteId = null;
			renameSiteName = '';
			siteNotice = `Site renamed to "${updated.name}".`;
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			sitesError = error instanceof ConsoleApiError ? error.message : 'Could not rename the site.';
		} finally {
			pendingRenameId = null;
			renamingSite = false;
		}
	}

	async function handleDeleteSite(site: SiteInfo) {
		const tenantId = selectedTenantId;
		if (deletingSiteId !== null || !tenantId) return;
		sitesError = null;
		siteNotice = null;
		deletingSiteId = site.id;
		try {
			await consoleStore.api.deleteSite(tenantId, site.id);
			if (consoleStore.selectedTenantId !== tenantId) return;
			noteSiteChange(site.id);
			if (pendingRenameId === site.id) pendingRenameId = null;
			sites = sites.filter((item) => item.id !== site.id);
			if (editingSiteId === site.id) editingSiteId = null;
			if (tokenSiteId === site.id) tokenSiteId = sites[0]?.id ?? '';
			siteNotice = `Site "${site.name}" deleted.`;
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			sitesError =
				error instanceof ConsoleApiError && error.status === 409
					? `Cannot delete "${site.name}" while devices or enrollment tokens reference it.`
					: error instanceof ConsoleApiError
						? error.message
						: 'Could not delete the site.';
		} finally {
			deletingSiteId = null;
		}
	}

	async function handleCreateToken(event: SubmitEvent) {
		event.preventDefault();
		const tenantId = selectedTenantId;
		if (creatingToken || !tenantId) return;
		createTokenError = null;
		tokenNotice = null;
		copiedToken = false;

		if (tokenSiteId === '') {
			createTokenError = 'Choose a site before creating an enrollment token.';
			return;
		}
		const parsedUses = parseBoundedIntegerInput(tokenMaxUses, { min: 1, max: 10_000 });
		if (parsedUses.status !== 'ok') {
			createTokenError = 'Maximum uses must be a whole number from 1 to 10,000.';
			return;
		}
		const lifetimeS = tokenLifetimeChoice === 'default' ? null : Number(tokenLifetimeChoice);

		creatingToken = true;
		issuedToken = null;
		try {
			const created = await consoleStore.api.createEnrollmentToken(tenantId, {
				site_id: tokenSiteId,
				lifetime_s: lifetimeS,
				max_uses: parsedUses.value
			});
			if (consoleStore.selectedTenantId !== tenantId) return;
			issuedToken = created;
			if (tokenSiteFilter === '' || tokenSiteFilter === created.enrollment_token.site_id) {
				tokens = [created.enrollment_token, ...tokens];
			}
			tokenNotice = 'Enrollment token issued. Copy it now — it will not be shown again.';
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			createTokenError =
				error instanceof ConsoleApiError ? error.message : 'Could not create the enrollment token.';
		} finally {
			creatingToken = false;
		}
	}

	async function handleRevokeToken(token: EnrollmentTokenInfo) {
		const tenantId = selectedTenantId;
		if (revokingTokenId !== null || !tenantId) return;
		tokensError = null;
		tokenNotice = null;
		revokingTokenId = token.id;
		try {
			const updated = await consoleStore.api.revokeEnrollmentToken(tenantId, token.id);
			if (consoleStore.selectedTenantId !== tenantId) return;
			tokens = tokens.map((item) => (item.id === updated.id ? updated : item));
			if (issuedToken?.enrollment_token.id === updated.id) {
				issuedToken = null;
				copiedToken = false;
			}
			tokenNotice = `Enrollment token ${shortId(updated.id)} revoked.`;
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			tokensError =
				error instanceof ConsoleApiError ? error.message : 'Could not revoke the enrollment token.';
		} finally {
			revokingTokenId = null;
		}
	}

	async function handleCopyIssuedToken() {
		if (!issuedToken) return;
		try {
			await navigator.clipboard.writeText(issuedToken.token);
			copiedToken = true;
		} catch {
			copiedToken = false;
		}
	}

	function handleTokenSiteFilterChange(event: Event) {
		const target = event.currentTarget as HTMLSelectElement;
		tokenSiteFilter = target.value;
		if (selectedTenantId && allowSeeTokens) {
			void loadTokens(selectedTenantId, tokenSiteFilter);
		}
	}
</script>

<svelte:head>
	<title>Sites &amp; tokens · OwnRMM</title>
</svelte:head>

{#if consoleStore.status === 'signed_in' && session}
	<ConsoleShell current="/sites">
		<div class="heading-row">
			<div>
				<h1>{allowSeeTokens ? 'Sites & enrollment tokens' : 'Sites'}</h1>
				<p class="text-muted">
					{#if allowSeeTokens}
						Organize devices by site and issue short-lived enrollment tokens bound to one tenant and
						site.
					{:else}
						Sites in the selected tenant.
					{/if}
				</p>
			</div>
		</div>

		{#if !selectedTenantId}
			<section class="panel section-grid" aria-labelledby="no-tenant-sites">
				<h2 id="no-tenant-sites">No tenant selected</h2>
				<p class="text-muted">Select or create a tenant to view sites and enrollment tokens.</p>
			</section>
		{:else}
			{#if isArchived}
				<div class="notice notice-warn" role="status">
					This tenant is archived and read-only. Sites and historical enrollment tokens cannot be
					modified.
				</div>
			{/if}

			<section class="panel section-grid" aria-labelledby="sites-heading">
				<div class="heading-row">
					<h2 id="sites-heading">Sites</h2>
					<button
						type="button"
						class="button"
						disabled={loadingSites}
						onclick={() => {
							if (selectedTenantId) void loadTenantAndSites(selectedTenantId);
						}}
					>
						Refresh sites
					</button>
				</div>

				{#if sitesError}
					<div class="notice notice-critical" role="alert">{sitesError}</div>
				{/if}
				{#if siteNotice}
					<div class="notice notice-ok" role="status">{siteNotice}</div>
				{/if}

				{#if allowManageSites}
					<form class="inline-form" onsubmit={handleCreateSite} novalidate>
						<div class="field">
							<label for="new-site-name">New site name</label>
							<input
								id="new-site-name"
								type="text"
								autocomplete="off"
								disabled={creatingSite}
								aria-invalid={createSiteError ? 'true' : undefined}
								aria-describedby={createSiteError ? 'new-site-error' : undefined}
								bind:value={newSiteName}
							/>
							{#if createSiteError}
								<p id="new-site-error" class="field-error">{createSiteError}</p>
							{/if}
						</div>
						<button type="submit" class="button button-primary" disabled={creatingSite}>
							{creatingSite ? 'Creating…' : 'Create site'}
						</button>
					</form>
				{/if}

				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div class="table-scroll" role="region" aria-labelledby="sites-heading" tabindex="0">
					<table class="data-table">
						<thead>
							<tr>
								<th scope="col">Site</th>
								<th scope="col">ID</th>
								<th scope="col" class="numeric">Created</th>
								<th scope="col">Actions</th>
							</tr>
						</thead>
						<tbody>
							{#each sites as site (site.id)}
								<tr>
									<th scope="row">
										{#if editingSiteId === site.id}
											<form
												class="rename-form"
												onsubmit={(event) => handleRenameSite(event, site.id)}
												novalidate
											>
												<label for="rename-site-{site.id}" class="sr-only">New name</label>
												<input
													id="rename-site-{site.id}"
													type="text"
													autocomplete="off"
													disabled={renamingSite}
													bind:value={renameSiteName}
												/>
												<button type="submit" class="button button-primary" disabled={renamingSite}>
													Save
												</button>
												<button
													type="button"
													class="button"
													disabled={renamingSite}
													onclick={() => {
														editingSiteId = null;
													}}
												>
													Cancel
												</button>
											</form>
										{:else}
											{site.name}
										{/if}
									</th>
									<td><code>{shortId(site.id)}</code></td>
									<td class="numeric">{formatDateTime(site.created_ms)}</td>
									<td>
										<div class="row-actions">
											<a
												href="{resolve('/devices')}?site={encodeURIComponent(site.id)}"
												class="button"
											>
												Devices
											</a>
											{#if allowManageSites && editingSiteId !== site.id}
												<button type="button" class="button" onclick={() => beginRename(site)}>
													Rename
												</button>
												<button
													type="button"
													class="button button-danger"
													disabled={deletingSiteId === site.id}
													onclick={() => handleDeleteSite(site)}
												>
													{deletingSiteId === site.id ? 'Deleting…' : 'Delete'}
												</button>
											{/if}
										</div>
									</td>
								</tr>
							{:else}
								<tr>
									<td colspan="4" class="text-muted">
										{loadingSites ? 'Loading sites…' : 'No sites in this tenant yet.'}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>

				{#if sitesNextCursor}
					<div class="row-actions">
						<button type="button" class="button" disabled={loadingSites} onclick={loadMoreSites}>
							Load more sites
						</button>
					</div>
				{/if}
			</section>

			{#if allowSeeTokens}
				<section class="panel section-grid" aria-labelledby="tokens-heading">
					<div class="heading-row">
						<div>
							<h2 id="tokens-heading">Enrollment tokens</h2>
							<p class="text-muted">
								Tokens bind new lab devices to one site. A stolen token cannot impersonate an
								already enrolled device.
							</p>
						</div>
						<div class="row-actions">
							<div class="field compact-field">
								<label for="token-filter-site">Filter by site</label>
								<select
									id="token-filter-site"
									value={tokenSiteFilter}
									onchange={handleTokenSiteFilterChange}
								>
									<option value="">All sites</option>
									{#each sites as site (site.id)}
										<option value={site.id}>{site.name}</option>
									{/each}
								</select>
							</div>
							<button
								type="button"
								class="button"
								disabled={loadingTokens}
								onclick={() => {
									if (selectedTenantId) void loadTokens(selectedTenantId, tokenSiteFilter);
								}}
							>
								Refresh tokens
							</button>
						</div>
					</div>

					{#if tokensError}
						<div class="notice notice-critical" role="alert">{tokensError}</div>
					{/if}
					{#if tokenNotice}
						<div class="notice notice-ok" role="status">{tokenNotice}</div>
					{/if}

					{#if issuedToken}
						<div class="secret-box" role="region" aria-label="Newly issued enrollment token">
							<span class="field-hint">
								Enrollment token (shown once — never stored in plaintext by OwnRMM)
							</span>
							<code class="secret-value" data-testid="issued-enrollment-token">
								{issuedToken.token}
							</code>
							<p class="field-hint">
								Site: {siteNameById.get(issuedToken.enrollment_token.site_id) ??
									shortId(issuedToken.enrollment_token.site_id)} · Max uses:
								{issuedToken.enrollment_token.max_uses} · Expires:
								{formatDateTime(issuedToken.enrollment_token.expires_ms)}
							</p>
							<div class="row-actions">
								<button type="button" class="button" onclick={handleCopyIssuedToken}>
									{copiedToken ? 'Copied' : 'Copy token'}
								</button>
								<button
									type="button"
									class="button"
									onclick={() => {
										issuedToken = null;
										copiedToken = false;
									}}
								>
									Dismiss
								</button>
							</div>
						</div>
					{/if}

					{#if allowManageTokens}
						{#if sites.length === 0}
							<p class="text-muted">Create a site above before issuing an enrollment token.</p>
						{:else}
							<form class="inline-form" onsubmit={handleCreateToken} novalidate>
								<div class="field">
									<label for="token-site-select">Site</label>
									<select id="token-site-select" disabled={creatingToken} bind:value={tokenSiteId}>
										{#each sites as site (site.id)}
											<option value={site.id}>{site.name}</option>
										{/each}
									</select>
								</div>
								<div class="field">
									<label for="token-lifetime-select">Lifetime</label>
									<select
										id="token-lifetime-select"
										disabled={creatingToken}
										bind:value={tokenLifetimeChoice}
									>
										<option value="3600">1 hour</option>
										<option value="default">24 hours (default)</option>
										<option value="604800">7 days</option>
										<option value="2592000">30 days</option>
									</select>
								</div>
								<div class="field narrow-field">
									<label for="token-max-uses">Max uses</label>
									<input
										id="token-max-uses"
										type="number"
										inputmode="numeric"
										min="1"
										max="10000"
										disabled={creatingToken}
										bind:value={tokenMaxUses}
									/>
								</div>
								<button type="submit" class="button button-primary" disabled={creatingToken}>
									{creatingToken ? 'Issuing…' : 'Create enrollment token'}
								</button>
							</form>
							{#if createTokenError}
								<div class="notice notice-critical" role="alert">{createTokenError}</div>
							{/if}
						{/if}
					{/if}

					<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
					<div class="table-scroll" role="region" aria-labelledby="tokens-heading" tabindex="0">
						<table class="data-table">
							<thead>
								<tr>
									<th scope="col">Token ID</th>
									<th scope="col">Site</th>
									<th scope="col">Status</th>
									<th scope="col" class="numeric">Uses</th>
									<th scope="col" class="numeric">Created</th>
									<th scope="col" class="numeric">Expires</th>
									{#if allowManageTokens}
										<th scope="col">Action</th>
									{/if}
								</tr>
							</thead>
							<tbody>
								{#each tokens as token (token.id)}
									{const status = $derived(tokenStatus(token))}
									<tr>
										<th scope="row"><code>{shortId(token.id)}</code></th>
										<td>{siteNameById.get(token.site_id) ?? shortId(token.site_id)}</td>
										<td><span class={badgeClass(status.tone)}>{status.label}</span></td>
										<td class="numeric">{token.uses} / {token.max_uses}</td>
										<td class="numeric">{formatDateTime(token.created_ms)}</td>
										<td class="numeric">{formatDateTime(token.expires_ms)}</td>
										{#if allowManageTokens}
											<td>
												{#if token.revoked_ms === null}
													<button
														type="button"
														class="button button-danger"
														disabled={revokingTokenId === token.id}
														onclick={() => handleRevokeToken(token)}
													>
														{revokingTokenId === token.id ? 'Revoking…' : 'Revoke'}
													</button>
												{:else}
													<span class="text-muted">Revoked</span>
												{/if}
											</td>
										{/if}
									</tr>
								{:else}
									<tr>
										<td colspan={allowManageTokens ? 7 : 6} class="text-muted">
											{loadingTokens ? 'Loading enrollment tokens…' : 'No enrollment tokens found.'}
										</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>

					{#if tokensNextCursor}
						<div class="row-actions">
							<button
								type="button"
								class="button"
								disabled={loadingTokens}
								onclick={() => {
									if (selectedTenantId && tokensNextCursor) {
										void loadTokens(selectedTenantId, tokenSiteFilter, tokensNextCursor);
									}
								}}
							>
								Load more tokens
							</button>
						</div>
					{/if}
				</section>
			{/if}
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

	.row-actions {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-end;
		gap: 0.5rem;
	}

	.inline-form {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-end;
		gap: 0.875rem;
	}

	.inline-form .field {
		min-width: min(100%, 12rem);
		flex: 1 1 12rem;
	}

	.inline-form .narrow-field {
		min-width: min(100%, 7rem);
		flex: 0 1 8rem;
	}

	.compact-field {
		min-width: min(100%, 11rem);
	}

	.rename-form {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.5rem;
	}

	.rename-form input {
		min-height: 2.5rem;
		padding: 0 0.75rem;
		border: 1px solid var(--line-strong);
		border-radius: var(--radius-control);
		background-color: var(--surface-sunken);
		color: var(--ink);
		font-size: 0.875rem;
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

	.sr-only {
		position: absolute;
		width: 1px;
		height: 1px;
		padding: 0;
		margin: -1px;
		overflow: hidden;
		clip: rect(0, 0, 0, 0);
		white-space: nowrap;
		border: 0;
	}
</style>
