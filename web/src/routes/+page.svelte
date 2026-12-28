<script lang="ts">
	import { onMount } from 'svelte';
	import { resolve } from '$app/paths';
	import type { CreateTenantRequest, Role, TenantInfo, TenantSigningInfo } from '#lib/api/types.ts';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import ConsoleShell from '#lib/console/ConsoleShell.svelte';
	import {
		canArchiveTenant,
		canCreateTenant,
		canManageTenantRoles,
		canReadGlobalScriptLibrary,
		canReadScriptLibrary,
		effectiveTenantRole,
		roleLabel
	} from '#lib/console/permissions.ts';
	import SigningWalkthrough from '#lib/console/signing/SigningWalkthrough.svelte';
	import SignInView from '#lib/console/SignInView.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	let ready = $state(false);

	// Create tenant form (super_admin only).
	let newTenantName = $state('');
	let createWithoutSignedMode = $state(false);
	let creatingTenant = $state(false);
	let tenantFormError = $state<string | null>(null);
	let tenantFormSuccess = $state<string | null>(null);

	// Selected tenant details (GET /api/v1/tenants/{tenant_id}).
	let activeTenant = $state<TenantInfo | null>(null);
	let activeTenantSigning = $state<TenantSigningInfo | null>(null);
	let loadingTenant = $state(false);
	let tenantLoadError = $state<string | null>(null);

	// Tenant role management form (super_admin or tenant_admin in selected tenant).
	let roleEmail = $state('');
	let roleChoice = $state<'tenant_admin' | 'technician' | 'auditor' | 'remove'>('technician');
	let savingRole = $state(false);
	let roleError = $state<string | null>(null);
	let roleSuccess = $state<string | null>(null);

	// Archive tenant confirmation dialog (super_admin only, irreversible per MT-7).
	let archiveDialog: HTMLDialogElement | undefined = $state();
	let archivingTenant = $state(false);
	let archiveError = $state<string | null>(null);
	let archiveSuccess = $state<string | null>(null);
	let loadingMoreTenants = $state(false);

	// Optional read-only session poll (GET /api/v1/session every 30s; never renews session per Q-45).
	let pollingEnabled = $state(false);
	let lastPollAt = $state<string | null>(null);
	let tenantLoadSeq = 0;

	const session = $derived(consoleStore.session);
	const selectedTenantId = $derived(consoleStore.selectedTenantId);
	const showCreateTenant = $derived(canCreateTenant(session));
	const isSelectedArchived = $derived(
		activeTenant?.archived ?? consoleStore.selectedTenant?.archived ?? false
	);
	const showManageRoles = $derived(
		canManageTenantRoles(session, selectedTenantId, isSelectedArchived)
	);
	const showArchiveTenant = $derived(
		selectedTenantId !== null && canArchiveTenant(session, isSelectedArchived)
	);
	const showScriptsLink = $derived(
		canReadScriptLibrary(session, selectedTenantId) || canReadGlobalScriptLibrary(session)
	);
	const selectedRole = $derived(effectiveTenantRole(session, selectedTenantId));
	const allSuperAdminTenants = $derived(consoleStore.superAdminTenants);
	const showOverviewWalkthrough = $derived(
		activeTenant !== null &&
			!activeTenant.archived &&
			activeTenant.signed_script_mode &&
			activeTenantSigning !== null &&
			activeTenantSigning.signed_script_mode &&
			activeTenantSigning.key_list === null
	);

	onMount(() => {
		ready = true;
		void consoleStore.ensureLoaded({ forceCheck: false });
	});

	// Clear all local state on sign-out and reload tenant details whenever the selected tenant changes.
	$effect(() => {
		if (consoleStore.status !== 'signed_in') {
			tenantLoadSeq += 1;
			activeTenant = null;
			activeTenantSigning = null;
			loadingTenant = false;
			tenantLoadError = null;
			newTenantName = '';
			createWithoutSignedMode = false;
			tenantFormError = null;
			tenantFormSuccess = null;
			roleEmail = '';
			roleChoice = 'technician';
			roleError = null;
			roleSuccess = null;
			archivingTenant = false;
			archiveError = null;
			archiveSuccess = null;
			pollingEnabled = false;
			lastPollAt = null;
			return;
		}
		const tenantId = selectedTenantId;
		roleError = null;
		roleSuccess = null;
		archiveError = null;
		archiveSuccess = null;
		activeTenantSigning = null;
		const seq = ++tenantLoadSeq;
		if (!tenantId) {
			activeTenant = null;
			loadingTenant = false;
			tenantLoadError = null;
			return;
		}
		loadingTenant = true;
		tenantLoadError = null;
		void consoleStore.api
			.getTenant(tenantId)
			.then((info) => {
				if (seq === tenantLoadSeq && consoleStore.selectedTenantId === tenantId) {
					activeTenant = info;
					if (info.signed_script_mode && !info.archived) {
						void consoleStore.api
							.getTenantSigning(tenantId)
							.then((signingInfo) => {
								if (seq === tenantLoadSeq && consoleStore.selectedTenantId === tenantId) {
									activeTenantSigning = signingInfo;
								}
							})
							.catch(() => {
								// Walkthrough prompt is supplementary; ignore transient read errors.
							});
					}
				}
			})
			.catch((error) => {
				if (error instanceof RequestCancelledError) return;
				if (error instanceof ConsoleApiError && error.status === 401) return;
				if (seq === tenantLoadSeq && consoleStore.selectedTenantId === tenantId) {
					activeTenant = null;
					tenantLoadError =
						error instanceof ConsoleApiError ? error.message : 'Could not load tenant details.';
				}
			})
			.finally(() => {
				if (seq === tenantLoadSeq && consoleStore.selectedTenantId === tenantId) {
					loadingTenant = false;
				}
			});
	});

	// Read-only polling timer: polls GET /api/v1/session ONLY; never calls POST /api/v1/session/activity.
	$effect(() => {
		if (consoleStore.status !== 'signed_in' || !pollingEnabled) return;
		const id = window.setInterval(() => {
			void consoleStore
				.refreshSession()
				.then((info) => {
					if (info) lastPollAt = new Date().toLocaleTimeString();
				})
				.catch(() => {
					// 401 signs out centrally via ConsoleStore.
				});
		}, 30_000);
		return () => window.clearInterval(id);
	});

	async function handleCreateTenant(event: SubmitEvent) {
		event.preventDefault();
		if (creatingTenant) return;
		tenantFormError = null;
		tenantFormSuccess = null;
		const name = newTenantName.trim();
		if (name === '') {
			tenantFormError = 'Enter a name for the new tenant.';
			return;
		}
		creatingTenant = true;
		try {
			const payload: CreateTenantRequest = createWithoutSignedMode
				? { name, signed_script_mode: false }
				: { name };
			const created = await consoleStore.api.createTenant(payload);
			newTenantName = '';
			createWithoutSignedMode = false;
			consoleStore.rememberTenant(created);
			tenantFormSuccess = `Tenant "${created.name}" created.`;
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			tenantFormError =
				error instanceof ConsoleApiError ? error.message : 'Could not create the tenant.';
		} finally {
			creatingTenant = false;
		}
	}

	async function handleSetTenantRole(event: SubmitEvent) {
		event.preventDefault();
		const tenantId = selectedTenantId;
		if (savingRole || !tenantId) return;
		roleError = null;
		roleSuccess = null;
		const email = roleEmail.trim();
		if (email === '') {
			roleError = 'Enter the operator’s exact email address.';
			return;
		}
		const role: Role | null = roleChoice === 'remove' ? null : roleChoice;
		savingRole = true;
		try {
			await consoleStore.api.setTenantRole(tenantId, { email, role });
			roleEmail = '';
			roleSuccess =
				role === null
					? `Role removal saved for ${email}.`
					: `Role ${roleLabel(role)} saved for ${email}.`;
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			roleError =
				error instanceof ConsoleApiError ? error.message : 'Could not update the tenant role.';
		} finally {
			savingRole = false;
		}
	}

	async function handleConfirmArchive() {
		const tenantId = selectedTenantId;
		if (archivingTenant || !tenantId) return;
		archiveDialog?.close();
		archiveError = null;
		archiveSuccess = null;
		archivingTenant = true;
		try {
			const archived = await consoleStore.api.archiveTenant(tenantId);
			if (consoleStore.selectedTenantId === tenantId) {
				activeTenant = archived.tenant;
			}
			consoleStore.markTenantArchived(archived.tenant);
			archiveSuccess = `Tenant "${archived.tenant.name}" archived (revoked ${archived.tokens_revoked} token(s), ${archived.devices_revoked} device(s), ${archived.jobs_revoked} job(s)).`;
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			archiveError =
				error instanceof ConsoleApiError ? error.message : 'Could not archive the tenant.';
		} finally {
			archivingTenant = false;
		}
	}

	async function handleLoadMoreTenants() {
		if (loadingMoreTenants) return;
		loadingMoreTenants = true;
		try {
			await consoleStore.loadMoreSuperAdminTenants();
		} catch {
			// Non-fatal pagination error.
		} finally {
			loadingMoreTenants = false;
		}
	}

	async function refreshReadOnly() {
		try {
			const info = await consoleStore.refreshSession();
			if (info) lastPollAt = new Date().toLocaleTimeString();
		} catch {
			// 401 handled centrally.
		}
	}

	function formatTime(ms: number | null): string {
		if (ms === null) return 'Not active';
		return new Date(ms).toLocaleTimeString();
	}
</script>

<svelte:head>
	<title>OwnRMM</title>
</svelte:head>

{#if consoleStore.status === 'signed_in' && session}
	<ConsoleShell current="/">
		<section aria-labelledby="overview-heading" class="section-grid">
			<div class="heading-row">
				<div>
					<h1 id="overview-heading">Overview</h1>
					<p class="text-muted">
						Signed in as <strong>{session.operator.display_name}</strong>
						(<code>{session.operator.email}</code>).
					</p>
				</div>
				<div class="poll-controls">
					<button type="button" class="button" onclick={refreshReadOnly}>Refresh session</button>
					<label class="check">
						<input type="checkbox" bind:checked={pollingEnabled} />
						Auto-refresh reads (30s)
					</label>
				</div>
			</div>

			<div class="summary-grid">
				<div class="panel stat-card">
					<span class="field-hint">Session ends</span>
					<p class="stat-value">{formatTime(session.expires_ms)}</p>
					<p class="field-hint">Idle sessions end after 60 minutes without an operator action.</p>
				</div>
				<div class="panel stat-card">
					<span class="field-hint">Step-up verification</span>
					<p class="stat-value">
						{#if session.step_up_until_ms !== null}
							Active until {formatTime(session.step_up_until_ms)}
						{:else}
							Requested when needed
						{/if}
					</p>
					<p class="field-hint">
						{#if lastPollAt}
							Last read refresh: {lastPollAt}
						{:else}
							High-risk changes prompt only when the server requires fresh verification.
						{/if}
					</p>
				</div>
			</div>
		</section>

		{#if activeTenant || loadingTenant || tenantLoadError || selectedTenantId}
			<section class="panel section-grid" aria-labelledby="tenant-heading">
				<div class="heading-row">
					<div>
						<h2 id="tenant-heading">
							{#if activeTenant}
								Tenant: {activeTenant.name}
							{:else if loadingTenant}
								Loading tenant…
							{:else}
								Selected tenant
							{/if}
						</h2>
						{#if activeTenant}
							<p class="text-muted">
								ID <code>{activeTenant.id}</code> · Your role:
								<strong>{roleLabel(activeTenant.role)}</strong>
							</p>
						{:else if selectedRole}
							<p class="text-muted">Your role: <strong>{roleLabel(selectedRole)}</strong></p>
						{/if}
					</div>
					{#if activeTenant}
						<div class="badge-group">
							<span class="badge {activeTenant.archived ? 'badge-warn' : 'badge-ok'}">
								{activeTenant.archived ? 'Archived' : 'Active'}
							</span>
							<span
								class="badge {activeTenant.signed_script_mode ? 'badge-info' : 'badge-warn'}"
								data-testid="tenant-signed-mode-badge"
							>
								{activeTenant.signed_script_mode ? 'Signed scripts' : 'Unsigned scripts allowed'}
							</span>
						</div>
					{/if}
				</div>

				{#if tenantLoadError}
					<div class="notice notice-critical" role="alert">{tenantLoadError}</div>
				{/if}
				{#if archiveError}
					<div class="notice notice-critical" role="alert">{archiveError}</div>
				{/if}
				{#if archiveSuccess}
					<div class="notice notice-ok" role="status">{archiveSuccess}</div>
				{/if}

				{#if activeTenant?.archived}
					<div class="notice notice-warn" role="status">
						This tenant is archived and read-only. All enrollment tokens and devices have been
						revoked, and tenant roles no longer grant access.
					</div>
				{/if}

				<div class="row-actions">
					<a href={resolve('/devices')} class="button">Browse devices</a>
					<a href={resolve('/software')} class="button">Search software</a>
					{#if showScriptsLink}
						<a href={resolve('/scripts')} class="button">Script library</a>
					{/if}
					<a href={resolve('/jobs')} class="button">Jobs</a>
					<a href={resolve('/sites')} class="button">Sites &amp; tokens</a>
					{#if showArchiveTenant && activeTenant}
						<button
							type="button"
							class="button button-danger"
							disabled={archivingTenant}
							onclick={() => archiveDialog?.showModal()}
						>
							{archivingTenant ? 'Archiving…' : 'Archive tenant'}
						</button>
					{/if}
				</div>

				{#if showOverviewWalkthrough && activeTenant}
					<div class="subpanel">
						<SigningWalkthrough
							tenantId={activeTenant.id}
							tenantName={activeTenant.name}
							hasKeyList={false}
							containedCount={null}
							heading="h3"
							context="overview"
						/>
					</div>
				{/if}

				{#if showManageRoles && selectedTenantId}
					<div class="subpanel">
						<h3>Manage tenant roles</h3>
						<p class="text-muted">
							Assign or remove a role for an operator in this tenant by exact email address.
						</p>
						{#if roleError}
							<div id="tenant-role-error" class="notice notice-critical" role="alert">
								{roleError}
							</div>
						{/if}
						{#if roleSuccess}
							<div class="notice notice-ok" role="status">{roleSuccess}</div>
						{/if}
						<form class="inline-form" onsubmit={handleSetTenantRole} novalidate>
							<div class="field">
								<label for="tenant-role-email">Operator email</label>
								<input
									id="tenant-role-email"
									type="email"
									autocomplete="off"
									disabled={savingRole}
									aria-invalid={roleError ? 'true' : undefined}
									aria-describedby={roleError ? 'tenant-role-error' : undefined}
									bind:value={roleEmail}
								/>
							</div>
							<div class="field">
								<label for="tenant-role-select">Role</label>
								<select id="tenant-role-select" disabled={savingRole} bind:value={roleChoice}>
									<option value="tenant_admin">Tenant admin</option>
									<option value="technician">Technician</option>
									<option value="auditor">Auditor</option>
									<option value="remove">Remove role</option>
								</select>
							</div>
							<button type="submit" class="button button-primary" disabled={savingRole}>
								{savingRole ? 'Saving role…' : 'Save role'}
							</button>
						</form>
					</div>
				{/if}
			</section>
		{:else}
			<section class="panel section-grid" aria-labelledby="no-tenants-heading">
				<h2 id="no-tenants-heading">Tenants</h2>
				<p class="text-muted">
					{#if showCreateTenant}
						No tenant is selected yet. Create a tenant below to manage roles and review tenant audit
						records.
					{:else}
						You do not currently hold a role in any active tenant.
					{/if}
				</p>
			</section>
		{/if}

		{#if showCreateTenant}
			<section class="panel section-grid" aria-labelledby="create-tenant-heading">
				<div>
					<h2 id="create-tenant-heading">Create tenant</h2>
					<p class="text-muted">New tenants start in signed-script mode.</p>
				</div>
				{#if tenantFormError}
					<div id="new-tenant-error" class="notice notice-critical" role="alert">
						{tenantFormError}
					</div>
				{/if}
				{#if tenantFormSuccess}
					<div class="notice notice-ok" role="status">{tenantFormSuccess}</div>
				{/if}
				<form class="section-grid" onsubmit={handleCreateTenant} novalidate>
					<div class="inline-form">
						<div class="field">
							<label for="new-tenant-name">Tenant name</label>
							<input
								id="new-tenant-name"
								type="text"
								autocomplete="off"
								disabled={creatingTenant}
								aria-invalid={tenantFormError ? 'true' : undefined}
								aria-describedby={tenantFormError ? 'new-tenant-error' : undefined}
								bind:value={newTenantName}
							/>
						</div>
						<button type="submit" class="button button-primary" disabled={creatingTenant}>
							{creatingTenant ? 'Creating…' : 'Create tenant'}
						</button>
					</div>
					<label class="check">
						<input
							id="create-without-signed-mode"
							type="checkbox"
							disabled={creatingTenant}
							bind:checked={createWithoutSignedMode}
						/>
						Create without signed-script mode
					</label>
					{#if createWithoutSignedMode}
						<div
							class="notice notice-warn"
							role="alert"
							data-testid="create-tenant-unsigned-warning"
						>
							Without signed-script mode, anyone who controls this server can run arbitrary unsigned
							scripts and open interactive terminals as <code>SYSTEM</code> on enrolled PCs. Fresh step-up
							verification is required to create a tenant without signed-script mode.
						</div>
					{/if}
				</form>
			</section>

			{#if allSuperAdminTenants.length > 0}
				<section class="section-grid" aria-labelledby="all-tenants-heading">
					<div class="heading-row">
						<h2 id="all-tenants-heading">All tenants</h2>
						<button
							type="button"
							class="button"
							onclick={() => void consoleStore.ensureSuperAdminTenants({ force: true })}
						>
							Refresh tenants
						</button>
					</div>
					<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
					<div
						class="table-scroll"
						role="region"
						aria-labelledby="all-tenants-heading"
						tabindex="0"
					>
						<table class="data-table">
							<thead>
								<tr>
									<th scope="col">Tenant</th>
									<th scope="col">Status</th>
									<th scope="col">Scripts</th>
									<th scope="col" class="numeric">Sites</th>
									<th scope="col" class="numeric">Active devices</th>
									<th scope="col">Action</th>
								</tr>
							</thead>
							<tbody>
								{#each allSuperAdminTenants as item (item.id)}
									<tr aria-selected={item.id === selectedTenantId}>
										<th scope="row">{item.name}</th>
										<td>
											<span class="badge {item.archived ? 'badge-warn' : 'badge-ok'}">
												{item.archived ? 'Archived' : 'Active'}
											</span>
										</td>
										<td>
											<span
												class="badge {item.signed_script_mode !== false
													? 'badge-info'
													: 'badge-warn'}"
											>
												{item.signed_script_mode !== false
													? 'Signed scripts'
													: 'Unsigned scripts allowed'}
											</span>
										</td>
										<td class="numeric">{item.sites}</td>
										<td class="numeric">{item.devices}</td>
										<td>
											<button
												type="button"
												class="button"
												disabled={item.id === selectedTenantId}
												onclick={() => consoleStore.switchTenant(item.id)}
											>
												{item.id === selectedTenantId ? 'Selected' : 'Select'}
											</button>
										</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
					{#if consoleStore.superAdminTenantsNextCursor}
						<div class="row-actions">
							<button
								type="button"
								class="button"
								disabled={loadingMoreTenants}
								onclick={handleLoadMoreTenants}
							>
								{loadingMoreTenants ? 'Loading…' : 'Load more tenants'}
							</button>
						</div>
					{/if}
				</section>
			{/if}
		{/if}

		<dialog bind:this={archiveDialog} class="dialog" aria-labelledby="archive-tenant-title">
			<div class="section-grid">
				<h2 id="archive-tenant-title">Archive tenant</h2>
				<p>
					Archiving <strong>{activeTenant?.name ?? 'this tenant'}</strong> is permanent and cannot be
					undone. Every enrollment token and device in the tenant will be revoked immediately, all active
					agent connections will close, unfinished jobs will end, and non-super-admin operators will lose
					access.
				</p>
				<div class="row-actions">
					<button type="button" class="button" onclick={() => archiveDialog?.close()}>
						Cancel
					</button>
					<button
						type="button"
						class="button button-danger"
						disabled={archivingTenant}
						onclick={handleConfirmArchive}
					>
						Confirm archive
					</button>
				</div>
			</div>
		</dialog>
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
		align-items: flex-start;
		justify-content: space-between;
		gap: 1rem;
	}

	.heading-row > * {
		min-width: 0;
		max-width: 100%;
	}

	.poll-controls {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.75rem;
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

	h3 {
		font-size: 1rem;
		font-weight: 650;
	}

	.summary-grid {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 16rem), 1fr));
		gap: 1rem;
	}

	.stat-card {
		display: grid;
		gap: 0.375rem;
	}

	.stat-value {
		font-size: 1.125rem;
		font-weight: 650;
		font-variant-numeric: tabular-nums;
	}

	.subpanel {
		display: grid;
		gap: 0.75rem;
		border-top: 1px solid var(--line);
		padding-top: 1rem;
	}

	.inline-form {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-end;
		gap: 0.875rem;
	}

	.inline-form .field {
		min-width: min(100%, 14rem);
		flex: 1 1 14rem;
	}

	.row-actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.75rem;
	}

	.badge-group {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.5rem;
	}
</style>
