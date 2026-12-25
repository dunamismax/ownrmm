<script lang="ts">
	import { resolve } from '$app/paths';
	import type { DeviceAgentUpdateResponse } from '#lib/api/types.ts';
	import { ConsoleApiError, RequestCancelledError } from '../api.ts';
	import { badgeClass, formatDateTime, ringLabel } from '../format.ts';
	import { readDeviceAgentUpdate } from '../rollout-api.ts';
	import {
		barredReason,
		canRollOutAgent,
		MAX_OFFERS,
		outcomeLabel,
		reasonText,
		rolloutStateLabel,
		targetBadge
	} from '../rollouts.ts';
	import { consoleStore } from '../store.svelte.ts';

	// What the server knows of the agent's own updates on one PC (MT-194). Everybody who sees the PC sees why it stays on
	// its version, and that nobody can press "try again" (UP-27).
	let {
		tenantId,
		deviceId,
		isGone,
		refresh
	}: {
		tenantId: string;
		deviceId: string;
		/** It is revoked, or its agent was removed: no rollout has it (UP-32, item 2). */
		isGone: boolean;
		refresh: string | null;
	} = $props();

	let shown = $state.raw<{ deviceId: string; answer: DeviceAgentUpdateResponse } | null>(null);
	let failed = $state(false);
	let latest = 0;

	const answer = $derived(shown?.deviceId === deviceId ? shown.answer : null);

	$effect(() => {
		void refresh;
		void load(tenantId, deviceId);
	});

	async function load(tenant: string, device: string) {
		const mine = ++latest;
		try {
			const read = await readDeviceAgentUpdate(consoleStore.api, tenant, device);
			if (mine !== latest) return;
			shown = { deviceId: device, answer: read };
			failed = false;
		} catch (error) {
			if (mine !== latest || error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			failed = true;
		}
	}
</script>

<section
	class="panel stack"
	aria-labelledby="device-agent-update-heading"
	data-testid="device-agent-update"
>
	<h2 id="device-agent-update-heading">Updates of the agent</h2>
	{#if failed}
		<div class="notice notice-warn" role="note">
			Could not read what is known about the updates of this PC’s agent.
		</div>
	{/if}
	{#if answer}
		{#if answer.barred_version !== null}
			<div class="notice notice-critical" data-testid="device-agent-barred">
				<strong>
					This PC is never offered version {answer.barred_version} or a lower one again.
				</strong>
				{barredReason(answer)} The cure is a release with a higher number. Trying the same one again is
				not possible, because the PC would refuse it.
			</div>
		{/if}
		{#if isGone}
			<p>This PC is revoked or its agent was removed, so no rollout reaches it.</p>
		{:else if answer.needs_package === true}
			<div class="notice notice-warn" data-testid="device-agent-by-hand">
				This PC’s agent cannot update itself. Install the package of a new version there by hand.
			</div>
		{:else if answer.needs_package === null}
			<p>This PC has not said yet whether its agent can update itself.</p>
		{:else if answer.barred_version === null}
			<p>This PC’s agent can update itself when a new version is rolled out.</p>
		{/if}

		<dl class="kv-grid">
			<div class="kv-item">
				<dt class="kv-label">Version that runs</dt>
				<dd class="kv-value">{answer.agent_version ?? 'Unknown'}</dd>
			</div>
			<div class="kv-item">
				<dt class="kv-label">Last update</dt>
				<dd class="kv-value">
					{#if answer.outcome}
						{const result = $derived(outcomeLabel(answer.outcome))}
						{const why = $derived(reasonText(answer.outcome.state, answer.outcome.reason))}
						{answer.outcome.version}
						<span class={badgeClass(result.tone)}>{result.label}</span>
						<span class="field-hint block">
							{formatDateTime(answer.outcome.reported_ms)}{answer.outcome.reason !== null && why
								? `: ${why}`
								: ''}
						</span>
					{:else}
						None reported
					{/if}
				</dd>
			</div>
			<div class="kv-item">
				<dt class="kv-label">Last rollout</dt>
				<dd class="kv-value">
					{#if answer.rollout}
						{const place = $derived(targetBadge({ ...answer.rollout, has_passed: false }))}
						{const why = $derived(reasonText(answer.rollout.state, answer.rollout.reason))}
						{answer.rollout.version}, {rolloutStateLabel(
							answer.rollout.rollout_state
						).toLowerCase()}
						<span class={badgeClass(place.tone)}>
							{answer.rollout.state === 'installed' ? 'Installed' : place.label}
						</span>
						<span class="field-hint block">
							Ring {ringLabel(answer.rollout.ring)}, {answer.rollout.offers} of {MAX_OFFERS} offers{why
								? `: ${why}`
								: ''}
						</span>
					{:else}
						It was in none
					{/if}
				</dd>
			</div>
		</dl>
		{#if canRollOutAgent(consoleStore.session)}
			<p><a href={resolve('/rollouts')}>All agent rollouts</a></p>
		{/if}
	{/if}
</section>

<style>
	.stack {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.875rem;
		min-width: 0;
	}

	h2 {
		margin: 0;
		font-size: 1.25rem;
		font-weight: 650;
	}

	.block {
		display: block;
	}
</style>
