<script lang="ts">
	import { resolve } from '$app/paths';
	import { walkthroughStepStatuses, type WalkthroughStepStatus } from '#lib/console/signing.ts';

	// First-operator signed-script mode setup walkthrough (MT-277 item 6, SI-6).
	let {
		tenantId,
		tenantName,
		hasKeyList,
		containedCount = null,
		heading = 'h3',
		context = 'signing-keys'
	}: {
		tenantId: string;
		tenantName: string;
		hasKeyList: boolean;
		containedCount?: number | null;
		heading?: 'h2' | 'h3';
		context?: 'overview' | 'signing-keys';
	} = $props();

	let copiedTenantId = $state(false);
	let copyNotice = $state<string | null>(null);

	const steps = $derived(walkthroughStepStatuses(hasKeyList, containedCount));

	function stepBadgeClass(status: WalkthroughStepStatus): string {
		if (status === 'done') return 'badge badge-ok';
		if (status === 'next') return 'badge badge-info';
		return 'badge';
	}

	function stepBadgeLabel(status: WalkthroughStepStatus): string {
		if (status === 'done') return 'Done';
		if (status === 'next') return 'Next';
		return 'Pending';
	}

	async function copyTenantId() {
		copyNotice = null;
		try {
			await navigator.clipboard.writeText(tenantId);
			copiedTenantId = true;
			copyNotice = 'Tenant ID copied.';
		} catch {
			copiedTenantId = false;
			copyNotice = 'Could not copy automatically. Select and copy the tenant ID shown above.';
		}
	}
</script>

<section
	class="walkthrough"
	aria-labelledby="signing-walkthrough-heading"
	data-testid="signing-walkthrough"
>
	<div class="walkthrough-header">
		<svelte:element this={heading} id="signing-walkthrough-heading">
			Set up signed-script mode for {tenantName}
		</svelte:element>
		{#if !hasKeyList}
			<p class="text-muted">
				This tenant has no list yet. Because it starts in signed-script mode, scripts cannot be
				signed until you finish the setup steps below.
			</p>
		{:else}
			<p class="text-muted">
				A key list is stored for this tenant. Finish joining a Windows PC into signed-script mode,
				then sign and run a first script.
			</p>
		{/if}
	</div>

	<div class="tenant-id-box">
		<div class="tenant-id-line">
			<span class="field-hint">Tenant identifier</span>
			<code data-testid="walkthrough-tenant-id">{tenantId}</code>
		</div>
		<button type="button" class="button" onclick={copyTenantId}>
			{copiedTenantId ? 'Copied tenant ID' : 'Copy tenant ID'}
		</button>
	</div>
	{#if copyNotice}
		<p class="field-hint" role="status">{copyNotice}</p>
	{/if}

	<div class="notice notice-warn" role="note" data-testid="walkthrough-trust-warning">
		<strong>Never trust a trust line shown by a server.</strong> Take the
		<code>ownrmm-trust-v1…</code> trust line only from the signing tool on the offline machine that holds
		this tenant’s root key.
	</div>

	<ol class="walkthrough-steps">
		<li class="walkthrough-step" data-testid="walkthrough-step-1">
			<div class="step-heading">
				<span class="step-title">1. Create the tenant root key offline</span>
				<span class={stepBadgeClass(steps.rootKey)}>{stepBadgeLabel(steps.rootKey)}</span>
			</div>
			<p>
				On an offline PC that does not run the OwnRMM agent, run
				<code>ownrmm-cli signing new-root &lt;folder&gt;</code> and enter tenant ID
				<code>{tenantId}</code> when prompted. Keep the root key folder offline, and never trust a trust
				line shown by any server.
			</p>
		</li>

		<li class="walkthrough-step" data-testid="walkthrough-step-2">
			<div class="step-heading">
				<span class="step-title">2. Create an operator key and upload the first key list</span>
				<span class={stepBadgeClass(steps.keyList)}>{stepBadgeLabel(steps.keyList)}</span>
			</div>
			<p>
				On your own PC, run <code>ownrmm-cli signing new-key</code> to create your operator key,
				include it when signing the list (<code>ownrmm-cli signing new-root &lt;folder&gt;</code> or
				<code>ownrmm-cli signing keys &lt;folder&gt;</code>), register the tenant with
				<code>ownrmm-cli signing add-tenant</code> using the tool’s trust line, and upload
				<code>key-list.json</code>
				{#if context === 'overview'}
					on <a href={resolve('/scripts')}>Scripts (Signing keys)</a>.
				{:else}
					below under <strong>Upload a new list (key-list.json)</strong>.
				{/if}
			</p>
		</li>

		<li class="walkthrough-step" data-testid="walkthrough-step-3">
			<div class="step-heading">
				<span class="step-title">3. Enroll or join a Windows PC</span>
				<span class={stepBadgeClass(steps.enrollPc)}>{stepBadgeLabel(steps.enrollPc)}</span>
			</div>
			<p>
				Create an enrollment token on <a href={resolve('/sites')}>Sites &amp; tokens</a>, install or
				join a Windows PC with the trust line printed by the signing tool (<code>
					trust-line.txt
				</code>), and confirm on <a href={resolve('/devices')}>Devices</a>
				that it reports <strong>Runs only signed scripts</strong> (<code>contained</code>).
			</p>
		</li>

		<li class="walkthrough-step" data-testid="walkthrough-step-4">
			<div class="step-heading">
				<span class="step-title">4. Sign and run a first script</span>
				<span class={stepBadgeClass(steps.firstScript)}>{stepBadgeLabel(steps.firstScript)}</span>
			</div>
			<p>
				{#if context === 'overview'}
					Open <a href={resolve('/scripts')}>Scripts</a>, choose a script,
				{:else}
					Choose a script above,
				{/if}
				press <strong>Sign and run</strong>, and run <code>ownrmm-cli sign</code> on your own PC with
				the one-time code shown in the console.
			</p>
		</li>
	</ol>
</section>

<style>
	.walkthrough {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		min-width: 0;
		gap: 0.875rem;
		padding: 1rem;
		border: 1px solid var(--line);
		border-radius: var(--radius-panel);
		background-color: var(--surface);
	}

	.walkthrough-header {
		display: grid;
		gap: 0.25rem;
	}

	.tenant-id-box {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: 0.75rem;
		padding: 0.75rem 1rem;
		border: 1px solid var(--line);
		border-radius: var(--radius-control);
		background-color: var(--surface-sunken);
	}

	.tenant-id-line {
		display: grid;
		min-width: 0;
		gap: 0.125rem;
	}

	.walkthrough-steps {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.75rem;
		margin: 0;
		padding: 0;
		list-style: none;
	}

	.walkthrough-step {
		display: grid;
		gap: 0.375rem;
		min-width: 0;
		padding: 0.75rem 1rem;
		border: 1px solid var(--line);
		border-radius: var(--radius-control);
		background-color: var(--surface-raised);
		overflow-wrap: anywhere;
	}

	.step-heading {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: 0.5rem;
	}

	.step-title {
		font-weight: 600;
		color: var(--ink);
	}
</style>
