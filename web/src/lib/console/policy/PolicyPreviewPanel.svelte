<script lang="ts">
	import type { GlobalPolicyPreviewResponse, PolicyPreviewResponse } from '#lib/api/types.ts';
	import { shortId } from '../format.ts';
	import {
		DEFENDER_FAMILY,
		formatApiTarget,
		parseCompiledDefenderDocument,
		settingPathLabel,
		weakeningKindLabel,
		weakeningPassLabel,
		type PolicyNameResolvers
	} from '../policy.ts';
	import type { PolicyFamily } from '../policy-family.ts';
	import { parseCompiledUpdatePolicy, WINDOWS_UPDATE_FAMILY } from '../update-policy.ts';
	import ProtectionPreviewSection from '../protection/ProtectionPreviewSection.svelte';
	import EffectivePolicyView from './EffectivePolicyView.svelte';
	import UpdatePolicyView from './UpdatePolicyView.svelte';
	import UpdateWarnings from './UpdateWarnings.svelte';

	let {
		actionTitle,
		family = 'defender',
		showsBoth = false,
		confirmLabel = 'Confirm & save',
		destructive = false,
		tenantPreview = null,
		globalPreview = null,
		tenantId = null,
		canSignExceptions = false,
		resolvers = {},
		stale = false,
		conflictMessage = null,
		commitError = null,
		committing = false,
		refreshing = false,
		idPrefix = 'policy-preview',
		onconfirm,
		onrefresh,
		ondismiss
	}: {
		actionTitle: string;
		/** The family whose predicted settings are shown. */
		family?: PolicyFamily;
		/** For a change of a tag or of a PC's place, which can alter the policies of both families. */
		showsBoth?: boolean;
		confirmLabel?: string;
		destructive?: boolean;
		tenantPreview?: PolicyPreviewResponse | null;
		globalPreview?: GlobalPolicyPreviewResponse | null;
		tenantId?: string | null;
		canSignExceptions?: boolean;
		resolvers?: PolicyNameResolvers;
		stale?: boolean;
		conflictMessage?: string | null;
		commitError?: string | null;
		committing?: boolean;
		refreshing?: boolean;
		idPrefix?: string;
		onconfirm: () => void;
		onrefresh: () => void;
		ondismiss: () => void;
	} = $props();

	let inspectedKey = $state<string>('');
	let allowSaveWithoutTenantExceptions = $state(false);

	// Automatically pick the first sample device (or first target baseline when empty scope) when a new preview arrives.
	$effect(() => {
		if (!tenantPreview) {
			inspectedKey = '';
			return;
		}
		if (tenantPreview.sample_devices.length > 0) {
			const firstDevice = tenantPreview.sample_devices[0];
			inspectedKey = firstDevice ? `device:${firstDevice.device_id}` : '';
		} else if (tenantPreview.target_previews.length > 0) {
			inspectedKey = 'target:0';
		} else {
			inspectedKey = '';
		}
	});

	const requiresStepUp = $derived(
		tenantPreview?.requires_step_up ?? globalPreview?.requires_step_up ?? false
	);
	const weakens = $derived(
		tenantPreview?.weakens_defender ?? globalPreview?.weakens_defender ?? false
	);
	const changesPatching = $derived(
		tenantPreview?.changes_patching ?? globalPreview?.changes_patching ?? false
	);
	const warnings = $derived(tenantPreview?.warnings ?? globalPreview?.warnings ?? []);
	const protection = $derived(tenantPreview?.protection ?? null);
	const needsProtectionSignature = $derived(
		protection !== null && protection.signed_script_mode && protection.needs_signature
	);
	const protectionBlocksConfirm = $derived(
		needsProtectionSignature &&
			(!allowSaveWithoutTenantExceptions || (protection?.unsignable_settings.length ?? 0) > 0)
	);
	const canConfirm = $derived(
		!stale && conflictMessage === null && !committing && !refreshing && !protectionBlocksConfirm
	);

	const selectedSampleDevice = $derived.by(() => {
		if (!tenantPreview || !inspectedKey.startsWith('device:')) return null;
		const id = inspectedKey.slice('device:'.length);
		return tenantPreview.sample_devices.find((d) => d.device_id === id) ?? null;
	});

	const selectedTargetPreview = $derived.by(() => {
		if (!tenantPreview || !inspectedKey.startsWith('target:')) return null;
		const idx = Number(inspectedKey.slice('target:'.length));
		return Number.isInteger(idx) ? (tenantPreview.target_previews[idx] ?? null) : null;
	});

	const inspectedDocument = $derived(
		selectedSampleDevice?.after_document ?? selectedTargetPreview?.after_document ?? null
	);
	const inspectedParsedDoc = $derived(parseCompiledDefenderDocument(inspectedDocument));
	const inspectedUpdatePolicy = $derived(parseCompiledUpdatePolicy(inspectedDocument));

	const inspectedTitle = $derived.by(() => {
		if (selectedSampleDevice) {
			const name =
				resolvers.deviceNames?.get(selectedSampleDevice.device_id) ??
				shortId(selectedSampleDevice.device_id);
			return `Predicted effective policy · ${name}`;
		}
		if (selectedTargetPreview) {
			return `Predicted baseline policy · ${formatApiTarget(selectedTargetPreview.target, resolvers)}`;
		}
		return 'Predicted effective policy';
	});
</script>

<section
	class="panel preview-panel"
	aria-labelledby={`${idPrefix}-title`}
	data-testid={`${idPrefix}-panel`}
>
	<div class="preview-header">
		<div>
			<h2 id={`${idPrefix}-title`}>Preview: {actionTitle}</h2>
			<p class="text-muted">
				Review the predicted impact and provenance before saving. Saving sends the preview’s
				snapshot versions so concurrent edits fail safely.
			</p>
		</div>
		<div class="preview-actions">
			<button type="button" class="button" disabled={committing || refreshing} onclick={onrefresh}>
				{refreshing ? 'Refreshing preview…' : 'Refresh preview'}
			</button>
			<button type="button" class="button" disabled={committing || refreshing} onclick={ondismiss}>
				Cancel
			</button>
			<button
				type="button"
				class="button {destructive ? 'button-danger' : 'button-primary'}"
				disabled={!canConfirm}
				onclick={onconfirm}
			>
				{committing ? 'Saving…' : confirmLabel}
			</button>
		</div>
	</div>

	{#if conflictMessage}
		<div class="notice notice-critical" role="alert" data-testid={`${idPrefix}-conflict`}>
			<strong>Preview is out of date:</strong>
			{conflictMessage} Refresh the preview to inspect the latest state before saving.
		</div>
	{:else if stale}
		<div class="notice notice-warn" role="status" data-testid={`${idPrefix}-stale`}>
			You edited the form after generating this preview. Refresh the preview before saving.
		</div>
	{/if}

	{#if commitError}
		<div class="notice notice-critical" role="alert">{commitError}</div>
	{/if}

	{#if requiresStepUp}
		<div class="notice notice-warn" role="status" data-testid={`${idPrefix}-step-up-notice`}>
			<strong>Step-up verification required (D-14, MT-63 / MT-96):</strong>
			{#if weakens}
				This change weakens Defender protection or alters enforcement/antivirus ownership.
			{/if}
			{#if changesPatching}
				<span data-testid={`${idPrefix}-changes-patching`}>
					This change turns patching by policy on or off for some PCs, or for PCs that join later
					(WU-58).
				</span>
			{/if}
			Saving will prompt for a fresh passkey or authenticator code if your last check is more than five
			minutes old.
		</div>
	{:else}
		<div class="notice notice-ok" role="status" data-testid={`${idPrefix}-no-weaken-notice`}>
			No Defender weakening detected, and patching by policy is turned on or off nowhere. Saving
			does not require a new step-up check.
		</div>
	{/if}

	<UpdateWarnings
		{warnings}
		title="What to know about Windows updates after this change:"
		testId={`${idPrefix}-warnings`}
	/>

	{#if tenantPreview}
		<ProtectionPreviewSection
			{tenantId}
			protection={tenantPreview.protection}
			{canSignExceptions}
			{idPrefix}
			bind:allowSaveWithoutTenantExceptions
			disabled={committing || refreshing}
			onsigned={onrefresh}
		/>

		{#if tenantPreview.ended_decision_count > 0}
			<div class="notice notice-warn" data-testid={`${idPrefix}-ended-decisions`}>
				{tenantPreview.ended_decision_count === 1
					? 'One decision about a Windows update is made for this tag, and ends with it.'
					: `${tenantPreview.ended_decision_count} decisions about Windows updates are made for this tag, and end with it.`}
				A hold among them holds nothing back any more.
			</div>
		{/if}
		{#if tenantPreview.empty_target_evaluated}
			<div
				class="notice {tenantPreview.empty_target_weakened ? 'notice-warn' : 'notice-info'}"
				role="status"
				data-testid={`${idPrefix}-empty-scope`}
			>
				<strong>Empty scope evaluated (MT-63):</strong>
				One or more affected targets currently match 0 active devices. OwnRMM compiled a baseline device
				for each empty target so future devices enrolling into that scope are still checked for weakening{tenantPreview.empty_target_weakened
					? ' — and this change weakens that empty scope.'
					: '.'}
			</div>
		{/if}

		<dl class="kv-grid">
			<div class="kv-item">
				<dt class="kv-label">Affected active devices</dt>
				<dd class="kv-value" data-testid={`${idPrefix}-affected-count`}>
					{tenantPreview.affected_device_count}
				</dd>
			</div>
			<div class="kv-item">
				<dt class="kv-label">Devices with policy change</dt>
				<dd class="kv-value" data-testid={`${idPrefix}-changed-count`}>
					{tenantPreview.changed_device_count}
				</dd>
			</div>
			<div class="kv-item">
				<dt class="kv-label">Devices weakened</dt>
				<dd class="kv-value" data-testid={`${idPrefix}-weakened-count`}>
					{tenantPreview.weakened_device_count}
				</dd>
			</div>
			{#if family === WINDOWS_UPDATE_FAMILY || tenantPreview.patching_device_count > 0}
				<div class="kv-item">
					<dt class="kv-label">Devices where patching is turned on or off</dt>
					<dd class="kv-value" data-testid={`${idPrefix}-patching-count`}>
						{tenantPreview.patching_device_count}
					</dd>
				</div>
			{/if}
			{#if tenantPreview.kept_device_count > 0}
				<div class="kv-item">
					<dt class="kv-label">Devices this change does not reach yet</dt>
					<dd class="kv-value" data-testid={`${idPrefix}-kept-count`}>
						{tenantPreview.kept_device_count}
						<span class="field-hint">
							They keep their present policy: more is set there than a policy holds, or part of it
							cannot be read.
						</span>
					</dd>
				</div>
			{/if}
			<div class="kv-item">
				<dt class="kv-label">Snapshot revisions</dt>
				<dd class="kv-value">
					<code>
						tenant r{tenantPreview.tenant_revision} · global v{tenantPreview.global_policy_version}
						· built-in v{tenantPreview.builtin_policy_version}{#if tenantPreview.policy_version !== null}
							· policy v{tenantPreview.policy_version}{/if}
					</code>
				</dd>
			</div>
		</dl>

		{#if tenantPreview.findings.length > 0}
			<div class="sub-block">
				<h3 id={`${idPrefix}-findings-heading`}>
					Weakening reasons ({tenantPreview.findings.length}{tenantPreview.findings_truncated
						? '+'
						: ''})
				</h3>
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div
					class="table-scroll"
					role="region"
					aria-labelledby={`${idPrefix}-findings-heading`}
					tabindex="0"
				>
					<table class="data-table">
						<thead>
							<tr>
								<th scope="col">Setting</th>
								<th scope="col">Reason</th>
								<th scope="col">Check pass</th>
								<th scope="col" class="numeric">Devices</th>
								<th scope="col">Target baseline</th>
							</tr>
						</thead>
						<tbody>
							{#each tenantPreview.findings as finding, idx (`${finding.setting}-${finding.pass}-${finding.kind}-${idx}`)}
								<tr>
									<th scope="row" class="wrap-cell">
										<div>{settingPathLabel(finding.setting)}</div>
										<div class="field-hint"><code>{finding.setting}</code></div>
									</th>
									<td class="wrap-cell">{weakeningKindLabel(finding.kind)}</td>
									<td><span class="badge badge-warn">{weakeningPassLabel(finding.pass)}</span></td>
									<td class="numeric">{finding.device_count}</td>
									<td>{finding.includes_target_baseline ? 'Yes' : 'No'}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			</div>
		{/if}

		{#if tenantPreview.sample_devices.length > 0 || tenantPreview.target_previews.length > 0}
			<div class="sub-block">
				<h3>Inspect predicted effective policy &amp; provenance</h3>
				<div class="inspect-selector">
					{#each tenantPreview.sample_devices as sample (sample.device_id)}
						{const key = $derived(`device:${sample.device_id}`)}
						{const label = $derived(
							resolvers.deviceNames?.get(sample.device_id) ?? shortId(sample.device_id)
						)}
						<button
							type="button"
							class="button {inspectedKey === key ? 'button-primary' : ''}"
							aria-pressed={inspectedKey === key}
							onclick={() => {
								inspectedKey = key;
							}}
						>
							Device: {label}
							{#if sample.weakens}
								(Weakens)
							{:else if sample.hash_changed}
								(Changed)
							{:else}
								(Unchanged)
							{/if}
						</button>
					{/each}

					{#each tenantPreview.target_previews as targetPrev, idx (`target-${idx}`)}
						{const key = $derived(`target:${idx}`)}
						<button
							type="button"
							class="button {inspectedKey === key ? 'button-primary' : ''}"
							aria-pressed={inspectedKey === key}
							onclick={() => {
								inspectedKey = key;
							}}
						>
							{formatApiTarget(targetPrev.target, resolvers)}
							{#if targetPrev.empty_scope}
								(Empty scope)
							{:else}
								(Target baseline)
							{/if}
						</button>
					{/each}
				</div>

				{#if selectedSampleDevice}
					<dl class="kv-grid hash-summary">
						<div class="kv-item">
							<dt class="kv-label">Before SHA-256</dt>
							<dd class="kv-value">
								<code>{selectedSampleDevice.before_sha256 ?? 'Overflow recovery'}</code>
							</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Predicted after SHA-256</dt>
							<dd class="kv-value" data-testid={`${idPrefix}-after-sha256`}>
								<code>{selectedSampleDevice.after_sha256}</code>
							</dd>
						</div>
					</dl>
				{:else if selectedTargetPreview}
					<dl class="kv-grid hash-summary">
						<div class="kv-item">
							<dt class="kv-label">Scope status</dt>
							<dd class="kv-value">
								{selectedTargetPreview.empty_scope
									? 'Empty scope (0 active devices)'
									: 'Target baseline evaluation'}
							</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Predicted baseline SHA-256</dt>
							<dd class="kv-value" data-testid={`${idPrefix}-after-sha256`}>
								<code>{selectedTargetPreview.after_sha256}</code>
							</dd>
						</div>
					</dl>
				{/if}

				{#if inspectedParsedDoc && (family === DEFENDER_FAMILY || showsBoth)}
					<EffectivePolicyView
						policy={inspectedParsedDoc}
						{resolvers}
						title={inspectedTitle}
						idPrefix={`${idPrefix}-effective`}
					/>
				{/if}
				{#if inspectedUpdatePolicy && (family === WINDOWS_UPDATE_FAMILY || showsBoth)}
					<UpdatePolicyView
						policy={inspectedUpdatePolicy}
						{resolvers}
						title={`${inspectedTitle} · Windows Update`}
						idPrefix={`${idPrefix}-effective-updates`}
					/>
				{:else if family === WINDOWS_UPDATE_FAMILY && !showsBoth && inspectedDocument}
					<p class="notice notice-info" data-testid={`${idPrefix}-no-update-policy`}>
						This PC’s agent takes no Windows Update policy yet, so nothing of this change is sent
						there.
					</p>
				{/if}
			</div>
		{/if}
	{/if}

	{#if globalPreview}
		<dl class="kv-grid">
			<div class="kv-item">
				<dt class="kv-label">Current global policy version</dt>
				<dd class="kv-value"><code>v{globalPreview.current_version}</code></dd>
			</div>
			<div class="kv-item">
				<dt class="kv-label">Global policy revision</dt>
				<dd class="kv-value"><code>v{globalPreview.global_policy_version}</code></dd>
			</div>
			<div class="kv-item">
				<dt class="kv-label">Built-in baseline version</dt>
				<dd class="kv-value"><code>v{globalPreview.builtin_policy_version}</code></dd>
			</div>
		</dl>

		{#if globalPreview.findings.length > 0}
			<div class="sub-block">
				<h3 id={`${idPrefix}-global-findings-heading`}>
					Global policy weakening findings ({globalPreview.findings.length})
				</h3>
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div
					class="table-scroll"
					role="region"
					aria-labelledby={`${idPrefix}-global-findings-heading`}
					tabindex="0"
				>
					<table class="data-table">
						<thead>
							<tr>
								<th scope="col">Setting</th>
								<th scope="col">Reason</th>
								<th scope="col">Check pass</th>
							</tr>
						</thead>
						<tbody>
							{#each globalPreview.findings as finding, idx (`${finding.setting}-${finding.kind}-${idx}`)}
								<tr>
									<th scope="row" class="wrap-cell">
										<div>{settingPathLabel(finding.setting)}</div>
										<div class="field-hint"><code>{finding.setting}</code></div>
									</th>
									<td class="wrap-cell">{weakeningKindLabel(finding.kind)}</td>
									<td><span class="badge badge-warn">{weakeningPassLabel(finding.pass)}</span></td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			</div>
		{/if}
	{/if}
</section>

<style>
	.preview-panel {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1.125rem;
		min-width: 0;
		max-width: 100%;
		border-color: var(--line-strong);
	}

	.preview-header {
		display: flex;
		flex-wrap: wrap;
		align-items: start;
		justify-content: space-between;
		gap: 1rem;
	}

	.preview-header h2 {
		font-size: 1.25rem;
		font-weight: 650;
		margin: 0;
	}

	.preview-actions {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
	}

	.sub-block {
		display: grid;
		gap: 0.75rem;
		min-width: 0;
	}

	.sub-block h3 {
		font-size: 1.0625rem;
		font-weight: 650;
		margin: 0;
	}

	.inspect-selector {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
	}

	.hash-summary {
		padding: 0.75rem 1rem;
		border: 1px solid var(--line);
		border-radius: var(--radius-control);
		background-color: var(--surface);
	}

	.wrap-cell {
		white-space: normal;
	}
</style>
