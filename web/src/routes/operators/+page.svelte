<script lang="ts">
	import { onMount } from 'svelte';
	import { resolve } from '$app/paths';
	import type { OperatorInfo } from '#lib/api/types.ts';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import ConsoleShell from '#lib/console/ConsoleShell.svelte';
	import {
		canManageOperators,
		canModifyOperatorAuthority,
		canSeeOperators
	} from '#lib/console/permissions.ts';
	import SignInView from '#lib/console/SignInView.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	let ready = $state(false);
	let operators = $state<OperatorInfo[]>([]);
	let nextCursor = $state<string | null>(null);
	let loadingList = $state(false);
	let listError = $state<string | null>(null);

	// Create operator form.
	let newEmail = $state('');
	let newDisplayName = $state('');
	let newIsSuperAdmin = $state(false);
	let creating = $state(false);
	let createError = $state<string | null>(null);

	// One-time setup token display (OA-25: shown once and never stored).
	let issuedToken = $state<{
		email: string;
		token: string;
		expiresMs: number;
		recovered: boolean;
	} | null>(null);
	// OA-33: when a super_admin recovers themself, their session ends immediately; hold the one-time
	// recovery token on screen until they dismiss it or continue to /setup.
	let selfRecoveryToken = $state<{
		email: string;
		token: string;
		expiresMs: number;
	} | null>(null);
	let copiedToken = $state(false);

	// Edit operator panel (OA-22: all four fields sent together).
	let editing = $state<OperatorInfo | null>(null);
	let editEmail = $state('');
	let editDisplayName = $state('');
	let editIsSuperAdmin = $state(false);
	let editDisabled = $state(false);
	let savingEdit = $state(false);
	let editError = $state<string | null>(null);
	let actionNotice = $state<string | null>(null);

	// Recovery / reissue token confirmation panel (OA-26, OA-33).
	let tokenTarget = $state<OperatorInfo | null>(null);
	let issuingToken = $state(false);
	let tokenError = $state<string | null>(null);

	const session = $derived(consoleStore.session);
	const allowed = $derived(canSeeOperators(session));
	const canManage = $derived(canManageOperators(session));

	onMount(() => {
		ready = true;
		void consoleStore.ensureLoaded({ forceCheck: true });
	});

	$effect(() => {
		if (consoleStore.status === 'signed_in' && allowed) {
			selfRecoveryToken = null;
			void loadOperators();
		} else {
			// Clear all operator secrets, forms, dialogs and notices whenever signed out.
			operators = [];
			nextCursor = null;
			listError = null;
			newEmail = '';
			newDisplayName = '';
			newIsSuperAdmin = false;
			createError = null;
			issuedToken = null;
			copiedToken = false;
			editing = null;
			editEmail = '';
			editDisplayName = '';
			editIsSuperAdmin = false;
			editDisabled = false;
			editError = null;
			actionNotice = null;
			tokenTarget = null;
			tokenError = null;
		}
	});

	async function loadOperators(after?: string) {
		loadingList = true;
		listError = null;
		try {
			const page = await consoleStore.api.listOperators(after);
			operators = after ? [...operators, ...page.items] : page.items;
			nextCursor = page.next_cursor;
		} catch (error) {
			if (error instanceof ConsoleApiError && error.status === 401) return;
			listError =
				error instanceof ConsoleApiError ? error.message : 'Could not load the operators list.';
		} finally {
			loadingList = false;
		}
	}

	async function handleCreateOperator(event: SubmitEvent) {
		event.preventDefault();
		if (creating) return;
		createError = null;
		actionNotice = null;
		const email = newEmail.trim();
		const displayName = newDisplayName.trim();
		if (email === '' || displayName === '') {
			createError = 'Enter both an email address and a display name.';
			return;
		}
		creating = true;
		try {
			const created = await consoleStore.api.createOperator({
				email,
				display_name: displayName,
				is_super_admin: newIsSuperAdmin,
				setup_lifetime_s: null
			});
			newEmail = '';
			newDisplayName = '';
			newIsSuperAdmin = false;
			copiedToken = false;
			issuedToken = {
				email: created.operator.email,
				token: created.setup_token,
				expiresMs: created.setup_expires_ms,
				recovered: false
			};
			await loadOperators();
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			createError =
				error instanceof ConsoleApiError ? error.message : 'Could not create the operator.';
		} finally {
			creating = false;
		}
	}

	function startEdit(operator: OperatorInfo) {
		editing = operator;
		tokenTarget = null;
		editEmail = operator.email;
		editDisplayName = operator.display_name;
		editIsSuperAdmin = operator.is_super_admin;
		editDisabled = operator.disabled;
		editError = null;
		actionNotice = null;
	}

	async function handleSaveEdit(event: SubmitEvent) {
		event.preventDefault();
		if (savingEdit || !editing) return;
		editError = null;
		actionNotice = null;
		const target = editing;
		const email = editEmail.trim();
		const displayName = editDisplayName.trim();
		if (email === '' || displayName === '') {
			editError = 'Email address and display name are required.';
			return;
		}
		savingEdit = true;
		try {
			const updated = await consoleStore.api.changeOperator(target.id, {
				email,
				display_name: displayName,
				is_super_admin: editIsSuperAdmin,
				disabled: editDisabled
			});
			editing = null;
			actionNotice = `Updated ${updated.display_name} (${updated.email}).`;
			if (updated.id === session?.operator.id) {
				await consoleStore.refreshSession();
			}
			await loadOperators();
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			editError =
				error instanceof ConsoleApiError ? error.message : 'Could not update this operator.';
		} finally {
			savingEdit = false;
		}
	}

	function startIssueToken(operator: OperatorInfo) {
		tokenTarget = operator;
		editing = null;
		tokenError = null;
		actionNotice = null;
	}

	function operatorHasFactors(operator: OperatorInfo): boolean {
		return operator.password_totp || operator.passkeys > 0;
	}

	async function confirmIssueToken() {
		if (issuingToken || !tokenTarget) return;
		tokenError = null;
		const target = tokenTarget;
		const recover = operatorHasFactors(target);
		issuingToken = true;
		try {
			const issued = await consoleStore.api.issueSetupToken(target.id, {
				recover,
				setup_lifetime_s: null
			});
			tokenTarget = null;
			copiedToken = false;
			if (recover && target.id === session?.operator.id) {
				// OA-33: self-recovery ended this session in the same transaction; show the one-time
				// token before transitioning to sign-in or /setup instead of calling loadOperators().
				selfRecoveryToken = {
					email: target.email,
					token: issued.setup_token,
					expiresMs: issued.setup_expires_ms
				};
				consoleStore.handleSelfRecovery();
				return;
			}
			issuedToken = {
				email: target.email,
				token: issued.setup_token,
				expiresMs: issued.setup_expires_ms,
				recovered: recover
			};
			await loadOperators();
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			tokenError =
				error instanceof ConsoleApiError ? error.message : 'Could not issue a setup token.';
		} finally {
			issuingToken = false;
		}
	}

	async function copyIssuedToken() {
		const token = issuedToken?.token ?? selfRecoveryToken?.token;
		if (!token) return;
		try {
			await navigator.clipboard.writeText(token);
			copiedToken = true;
		} catch {
			// Token remains selectable in the secret box.
		}
	}

	function methodsSummary(operator: OperatorInfo): string {
		const parts: string[] = [];
		if (operator.password_totp) parts.push('Password + TOTP');
		if (operator.passkeys > 0) {
			parts.push(`${operator.passkeys} ${operator.passkeys === 1 ? 'passkey' : 'passkeys'}`);
		}
		return parts.length > 0 ? parts.join(', ') : 'None';
	}

	function formatExpiry(ms: number | null): string {
		if (ms === null) return 'None';
		return new Date(ms).toLocaleTimeString();
	}
</script>

<svelte:head>
	<title>Operators · OwnRMM</title>
</svelte:head>

{#if consoleStore.status === 'signed_in' && session}
	<ConsoleShell current="/operators">
		<h1>Operators</h1>

		{#if !allowed}
			<section class="panel" aria-labelledby="restricted-heading">
				<h2 id="restricted-heading">Access restricted</h2>
				<p class="text-muted">Only super administrators can view or manage operators.</p>
			</section>
		{:else}
			{#if issuedToken}
				<section class="panel section-grid" aria-labelledby="issued-token-heading">
					<h2 id="issued-token-heading">
						{issuedToken.recovered ? 'Recovery setup token issued' : 'Setup token issued'}
					</h2>
					<div class="notice notice-warn" role="status">
						Copy this setup token for <strong>{issuedToken.email}</strong> now. It is shown once and cannot
						be retrieved again. Send it separately from any link; the operator pastes it on the setup
						page.
					</div>
					<div class="secret-box">
						<span class="field-hint">
							One-time setup token (expires {formatExpiry(issuedToken.expiresMs)})
						</span>
						<code class="secret-value" data-testid="issued-setup-token">{issuedToken.token}</code>
						<div class="row">
							<button type="button" class="button button-primary" onclick={copyIssuedToken}>
								{copiedToken ? 'Copied token' : 'Copy setup token'}
							</button>
							<button
								type="button"
								class="button"
								onclick={() => {
									issuedToken = null;
								}}
							>
								Done
							</button>
						</div>
					</div>
				</section>
			{/if}

			{#if actionNotice}
				<div class="notice notice-ok" role="status">{actionNotice}</div>
			{/if}

			{#if canManage}
				<section class="panel section-grid" aria-labelledby="create-operator-heading">
					<h2 id="create-operator-heading">Create operator</h2>
					<p class="text-muted">
						New operators have no sign-in method until they complete setup with the one-time token.
					</p>
					{#if createError}
						<div class="notice notice-critical" role="alert">{createError}</div>
					{/if}
					<form class="create-form" onsubmit={handleCreateOperator} novalidate>
						<div class="field">
							<label for="new-op-email">Email address</label>
							<input
								id="new-op-email"
								type="email"
								autocomplete="off"
								disabled={creating}
								bind:value={newEmail}
							/>
						</div>
						<div class="field">
							<label for="new-op-name">Display name</label>
							<input
								id="new-op-name"
								type="text"
								autocomplete="off"
								disabled={creating}
								bind:value={newDisplayName}
							/>
						</div>
						<label class="check">
							<input type="checkbox" disabled={creating} bind:checked={newIsSuperAdmin} />
							Super administrator
						</label>
						<button type="submit" class="button button-primary" disabled={creating}>
							{creating ? 'Creating…' : 'Create operator'}
						</button>
					</form>
				</section>
			{/if}

			{#if editing && canManage}
				{const selfEdit = $derived(!canModifyOperatorAuthority(session, editing.id))}
				<section class="panel section-grid" aria-labelledby="edit-operator-heading">
					<h2 id="edit-operator-heading">Edit operator: {editing.display_name}</h2>
					{#if editError}
						<div class="notice notice-critical" role="alert">{editError}</div>
					{/if}
					{#if selfEdit}
						<div class="notice notice-info">
							You cannot disable or demote your own account. Another super administrator must make
							that change.
						</div>
					{/if}
					<form class="section-grid" onsubmit={handleSaveEdit} novalidate>
						<div class="create-form">
							<div class="field">
								<label for="edit-op-email">Email address</label>
								<input
									id="edit-op-email"
									type="email"
									disabled={savingEdit}
									bind:value={editEmail}
								/>
							</div>
							<div class="field">
								<label for="edit-op-name">Display name</label>
								<input
									id="edit-op-name"
									type="text"
									disabled={savingEdit}
									bind:value={editDisplayName}
								/>
							</div>
						</div>
						<div class="row">
							<label class="check">
								<input
									type="checkbox"
									disabled={savingEdit || selfEdit}
									bind:checked={editIsSuperAdmin}
								/>
								Super administrator
							</label>
							<label class="check">
								<input
									type="checkbox"
									disabled={savingEdit || selfEdit}
									bind:checked={editDisabled}
								/>
								Disabled
							</label>
						</div>
						<p class="field-hint">
							Changing disabled or super administrator status immediately ends all active sessions
							for this operator.
						</p>
						<div class="row">
							<button type="submit" class="button button-primary" disabled={savingEdit}>
								{savingEdit ? 'Saving…' : 'Save changes'}
							</button>
							<button
								type="button"
								class="button"
								disabled={savingEdit}
								onclick={() => {
									editing = null;
								}}
							>
								Cancel
							</button>
						</div>
					</form>
				</section>
			{/if}

			{#if tokenTarget && canManage}
				{const isRecover = $derived(operatorHasFactors(tokenTarget))}
				<section class="panel section-grid" aria-labelledby="token-target-heading">
					<h2 id="token-target-heading">
						{isRecover ? 'Recover operator' : 'Reissue setup token'}: {tokenTarget.display_name}
					</h2>
					{#if tokenError}
						<div class="notice notice-critical" role="alert">{tokenError}</div>
					{/if}
					{#if isRecover}
						<div class="notice notice-warn">
							Recovering <strong>{tokenTarget.email}</strong> will immediately remove every passkey, password,
							and authenticator seed, end all active sessions, and issue a new one-time setup token.
						</div>
					{:else}
						<p class="text-muted">
							Issuing a new setup token replaces any earlier unspent token for
							<strong>{tokenTarget.email}</strong>.
						</p>
					{/if}
					<div class="row">
						<button
							type="button"
							class="button {isRecover ? 'button-danger' : 'button-primary'}"
							disabled={issuingToken}
							onclick={confirmIssueToken}
						>
							{#if issuingToken}
								Issuing token…
							{:else if isRecover}
								Remove factors and issue recovery token
							{:else}
								Issue setup token
							{/if}
						</button>
						<button
							type="button"
							class="button"
							disabled={issuingToken}
							onclick={() => {
								tokenTarget = null;
							}}
						>
							Cancel
						</button>
					</div>
				</section>
			{/if}

			<section class="section-grid" aria-labelledby="operators-list-heading">
				<div class="heading-row">
					<h2 id="operators-list-heading">All operators</h2>
					<button
						type="button"
						class="button"
						disabled={loadingList}
						onclick={() => loadOperators()}
					>
						{loadingList ? 'Refreshing…' : 'Refresh'}
					</button>
				</div>

				{#if listError}
					<div class="notice notice-critical" role="alert">{listError}</div>
				{/if}

				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div
					class="table-scroll"
					role="region"
					aria-labelledby="operators-list-heading"
					tabindex="0"
				>
					<table class="data-table">
						<thead>
							<tr>
								<th scope="col">Name</th>
								<th scope="col">Email</th>
								<th scope="col">Role</th>
								<th scope="col">Status</th>
								<th scope="col">Sign-in methods</th>
								<th scope="col">Setup token</th>
								{#if canManage}
									<th scope="col">Actions</th>
								{/if}
							</tr>
						</thead>
						<tbody>
							{#each operators as operator (operator.id)}
								<tr>
									<th scope="row">{operator.display_name}</th>
									<td><code>{operator.email}</code></td>
									<td>{operator.is_super_admin ? 'Super admin' : 'Operator'}</td>
									<td>
										<span class="badge {operator.disabled ? 'badge-critical' : 'badge-ok'}">
											{operator.disabled ? 'Disabled' : 'Active'}
										</span>
									</td>
									<td>{methodsSummary(operator)}</td>
									<td class="numeric">{formatExpiry(operator.setup_expires_ms)}</td>
									{#if canManage}
										<td>
											<div class="row">
												<button type="button" class="button" onclick={() => startEdit(operator)}>
													Edit
												</button>
												{#if !operator.disabled}
													<button
														type="button"
														class="button"
														onclick={() => startIssueToken(operator)}
													>
														{operatorHasFactors(operator) ? 'Recover' : 'Issue token'}
													</button>
												{/if}
											</div>
										</td>
									{/if}
								</tr>
							{:else}
								<tr>
									<td colspan={canManage ? 7 : 6} class="text-muted">
										{loadingList ? 'Loading operators…' : 'No operators found.'}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>

				{#if nextCursor}
					<div class="row">
						<button
							type="button"
							class="button"
							disabled={loadingList}
							onclick={() => loadOperators(nextCursor ?? undefined)}
						>
							Load more operators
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
{:else if selfRecoveryToken}
	<main class="recovery-page" data-ready={ready}>
		<section class="panel section-grid" aria-labelledby="self-recovery-heading">
			<h1 id="self-recovery-heading">Self-recovery token issued</h1>
			<div class="notice notice-warn" role="status">
				Your previous factors and active sessions for <strong>{selfRecoveryToken.email}</strong>
				have been removed. Copy this setup token now — it is shown once and cannot be retrieved again.
			</div>
			<div class="secret-box">
				<span class="field-hint">
					One-time setup token (expires {formatExpiry(selfRecoveryToken.expiresMs)})
				</span>
				<code class="secret-value" data-testid="self-recovery-token">
					{selfRecoveryToken.token}
				</code>
				<div class="row">
					<button type="button" class="button button-primary" onclick={copyIssuedToken}>
						{copiedToken ? 'Copied token' : 'Copy setup token'}
					</button>
					<a
						href={resolve('/setup')}
						class="button"
						onclick={() => {
							selfRecoveryToken = null;
						}}
					>
						Continue to account setup
					</a>
					<button
						type="button"
						class="button"
						onclick={() => {
							selfRecoveryToken = null;
						}}
					>
						Done
					</button>
				</div>
			</div>
		</section>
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

	.recovery-page {
		width: min(100%, 34rem);
		margin-inline: auto;
		padding: 2.5rem 1.25rem 4rem;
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
		align-items: center;
		justify-content: space-between;
		gap: 1rem;
	}

	.create-form {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-end;
		gap: 0.875rem;
	}

	.create-form .field {
		min-width: min(100%, 14rem);
		flex: 1 1 14rem;
	}

	.row {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
		align-items: center;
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
