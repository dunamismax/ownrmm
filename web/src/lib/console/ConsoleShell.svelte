<script lang="ts">
	import { onMount, type Snippet } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import ThemeSwitch from '#lib/design/ThemeSwitch.svelte';
	import Wordmark from '#lib/design/Wordmark.svelte';
	import {
		canEditGlobalPolicy,
		canReadGlobalScriptLibrary,
		canReadScriptLibrary,
		canSeeAnyAudit,
		canSeeEnrollmentTokens,
		canSeeOperators,
		canSeePolicies,
		effectiveTenantRole,
		roleLabel
	} from './permissions.ts';
	import { canRollOutAgent } from './rollouts.ts';
	import StepUpDialog from './StepUpDialog.svelte';
	import { consoleStore } from './store.svelte.ts';

	type NavRoute =
		| '/'
		| '/devices'
		| '/alerts'
		| '/compliance'
		| '/policies'
		| '/updates'
		| '/rollouts'
		| '/software'
		| '/scripts'
		| '/rules'
		| '/jobs'
		| '/sites'
		| '/operators'
		| '/audit'
		| '/account';

	let { current, children }: { current: NavRoute; children: Snippet } = $props();

	let ready = $state(false);
	let signingOut = $state(false);
	let signOutError = $state<string | null>(null);

	const session = $derived(consoleStore.session);
	const tenants = $derived(consoleStore.tenants);
	const showPolicies = $derived(
		canSeePolicies(session, consoleStore.selectedTenantId) || canEditGlobalPolicy(session)
	);
	const showScripts = $derived(
		canReadScriptLibrary(session, consoleStore.selectedTenantId) ||
			canReadGlobalScriptLibrary(session)
	);
	const showOperators = $derived(canSeeOperators(session));
	const showRollouts = $derived(canRollOutAgent(session));
	const showAudit = $derived(canSeeAnyAudit(session, consoleStore.selectedTenantId));
	const showTokenLabel = $derived(canSeeEnrollmentTokens(session, consoleStore.selectedTenantId));
	const currentRole = $derived(
		session?.operator.is_super_admin
			? 'Super admin'
			: (() => {
					const role = effectiveTenantRole(session, consoleStore.selectedTenantId);
					return role ? roleLabel(role) : 'Operator';
				})()
	);

	onMount(() => {
		ready = true;
		// Q-45, Q-77: renew a session ONLY on real operator interaction after >= 60s of reads-only,
		// never on a timer.
		const onGesture = (event: Event) => {
			if (event.isTrusted) {
				consoleStore.recordUserGesture();
			}
		};
		window.addEventListener('keydown', onGesture, { passive: true });
		window.addEventListener('pointerdown', onGesture, { passive: true });
		return () => {
			window.removeEventListener('keydown', onGesture);
			window.removeEventListener('pointerdown', onGesture);
		};
	});

	$effect(() => {
		if (consoleStore.status === 'signed_in' && session?.operator.is_super_admin) {
			void consoleStore.ensureSuperAdminTenants();
		}
	});

	async function handleSignOut() {
		if (signingOut) return;
		signingOut = true;
		signOutError = null;
		try {
			await consoleStore.signOut();
			await goto(resolve('/'));
		} catch {
			signOutError = 'Could not reach the server to sign out. Try again.';
		} finally {
			signingOut = false;
		}
	}

	function handleTenantChange(event: Event) {
		const target = event.currentTarget as HTMLSelectElement;
		consoleStore.switchTenant(target.value === '' ? null : target.value);
	}
</script>

<div class="shell">
	<a href="#main-content" class="skip-link">Skip to main content</a>
	<header class="topbar">
		<div class="topbar-inner">
			<div class="topbar-brand">
				<a href={resolve('/')} class="brand-link" aria-label="OwnRMM overview">
					<Wordmark />
				</a>
				<nav aria-label="Console" class="nav">
					<a
						href={resolve('/')}
						class="nav-link"
						aria-current={current === '/' ? 'page' : undefined}
					>
						Overview
					</a>
					<a
						href={resolve('/devices')}
						class="nav-link"
						aria-current={current === '/devices' ? 'page' : undefined}
					>
						Devices
					</a>
					<a
						href={resolve('/alerts')}
						class="nav-link"
						aria-current={current === '/alerts' ? 'page' : undefined}
					>
						Alerts
					</a>
					<a
						href={resolve('/compliance')}
						class="nav-link"
						aria-current={current === '/compliance' ? 'page' : undefined}
					>
						Compliance
					</a>
					{#if showPolicies}
						<a
							href={resolve('/policies')}
							class="nav-link"
							aria-current={current === '/policies' ? 'page' : undefined}
						>
							Policies
						</a>
						<a
							href={resolve('/updates')}
							class="nav-link"
							aria-current={current === '/updates' ? 'page' : undefined}
						>
							Updates
						</a>
					{/if}
					{#if showRollouts}
						<a
							href={resolve('/rollouts')}
							class="nav-link"
							aria-current={current === '/rollouts' ? 'page' : undefined}
						>
							Agent rollouts
						</a>
					{/if}
					<a
						href={resolve('/software')}
						class="nav-link"
						aria-current={current === '/software' ? 'page' : undefined}
					>
						Software
					</a>
					{#if showScripts}
						<a
							href={resolve('/scripts')}
							class="nav-link"
							aria-current={current === '/scripts' ? 'page' : undefined}
						>
							Scripts
						</a>
					{/if}
					<a
						href={resolve('/rules')}
						class="nav-link"
						aria-current={current === '/rules' ? 'page' : undefined}
					>
						Rules
					</a>
					<a
						href={resolve('/jobs')}
						class="nav-link"
						aria-current={current === '/jobs' ? 'page' : undefined}
					>
						Jobs
					</a>
					<a
						href={resolve('/sites')}
						class="nav-link"
						aria-current={current === '/sites' ? 'page' : undefined}
					>
						{showTokenLabel ? 'Sites & tokens' : 'Sites'}
					</a>
					{#if showOperators}
						<a
							href={resolve('/operators')}
							class="nav-link"
							aria-current={current === '/operators' ? 'page' : undefined}
						>
							Operators
						</a>
					{/if}
					{#if showAudit}
						<a
							href={resolve('/audit')}
							class="nav-link"
							aria-current={current === '/audit' ? 'page' : undefined}
						>
							Audit
						</a>
					{/if}
					<a
						href={resolve('/account')}
						class="nav-link"
						aria-current={current === '/account' ? 'page' : undefined}
					>
						Account
					</a>
				</nav>
			</div>

			<div class="topbar-controls">
				{#if tenants.length > 0}
					<div class="tenant-picker">
						<label for="shell-tenant-select" class="sr-only">Active tenant</label>
						<select
							id="shell-tenant-select"
							aria-label="Active tenant"
							value={consoleStore.selectedTenantId ?? ''}
							onchange={handleTenantChange}
						>
							{#each tenants as tenant (tenant.tenant_id)}
								<option value={tenant.tenant_id}>
									{tenant.name} ({roleLabel(tenant.role)}){tenant.archived ? ' · Archived' : ''}
								</option>
							{/each}
						</select>
					</div>
				{/if}

				{#if session}
					<div class="operator-meta">
						<span class="operator-name">{session.operator.display_name}</span>
						<span class="badge badge-info">{currentRole}</span>
					</div>
				{/if}

				<ThemeSwitch />

				<button type="button" class="button" disabled={signingOut} onclick={handleSignOut}>
					{signingOut ? 'Signing out…' : 'Sign out'}
				</button>
			</div>
		</div>
	</header>

	<main id="main-content" class="shell-main" tabindex="-1" data-ready={ready}>
		{#if signOutError}
			<div class="notice notice-critical" role="alert">{signOutError}</div>
		{/if}
		{@render children()}
	</main>

	<StepUpDialog />
</div>

<style>
	.shell {
		min-height: 100dvh;
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		grid-template-rows: auto 1fr;
	}

	.topbar {
		border-bottom: 1px solid var(--line);
		background-color: var(--surface-raised);
	}

	.topbar-inner {
		width: min(100%, 72rem);
		margin-inline: auto;
		padding: 0.75rem 1.25rem;
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: 0.875rem;
	}

	.topbar-brand {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 1rem;
		min-width: 0;
		max-width: 100%;
	}

	.brand-link {
		display: inline-flex;
		align-items: center;
		text-decoration: none;
	}

	.brand-link :global(img) {
		width: 8.5rem;
		height: auto;
	}

	.nav {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.25rem;
		min-width: 0;
		max-width: 100%;
	}

	.topbar-controls {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.75rem;
		min-width: 0;
		max-width: 100%;
	}

	.tenant-picker {
		min-width: 0;
		max-width: 100%;
	}

	.tenant-picker select {
		max-width: 100%;
		min-height: 2.5rem;
		padding: 0 0.75rem;
		border: 1px solid var(--line-strong);
		border-radius: var(--radius-control);
		background-color: var(--surface-sunken);
		color: var(--ink);
		font-size: 0.875rem;
	}

	.operator-meta {
		display: inline-flex;
		align-items: center;
		gap: 0.5rem;
	}

	.operator-name {
		font-size: 0.875rem;
		font-weight: 600;
	}

	.shell-main {
		width: min(100%, 72rem);
		min-width: 0;
		margin-inline: auto;
		padding: 2rem 1.25rem 4rem;
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1.5rem;
		align-content: start;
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
