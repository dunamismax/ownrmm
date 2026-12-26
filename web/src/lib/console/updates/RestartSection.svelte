<script lang="ts">
	import { tick } from 'svelte';
	import { resolve } from '$app/paths';
	import type { DeviceUpdatesResponse, JobSummary } from '#lib/api/types.ts';
	import { formatDateTime } from '../format.ts';
	import { MAX_RESTARTS_A_DAY, restartReasonText } from '../restarts.ts';
	import RestartPanel from './RestartPanel.svelte';

	let {
		tenantId,
		deviceId,
		deviceName,
		answer,
		onreload
	}: {
		tenantId: string;
		deviceId: string;
		deviceName: string;
		answer: DeviceUpdatesResponse;
		onreload: () => void;
	} = $props();

	let isOpen = $state(false);
	let asked = $state.raw<JobSummary | null>(null);
	let askedEl = $state<HTMLDivElement | null>(null);
	let buttonEl = $state<HTMLButtonElement | null>(null);

	async function done(job: JobSummary) {
		isOpen = false;
		asked = job;
		onreload();
		await tick();
		askedEl?.focus();
	}

	async function close() {
		isOpen = false;
		await tick();
		buttonEl?.focus();
	}
</script>

<section class="stack" aria-label="Restart" data-testid="restart-section">
	<div class="row">
		<button
			type="button"
			class="button"
			disabled={isOpen || answer.restart_refusal !== null}
			aria-describedby="restart-state"
			bind:this={buttonEl}
			onclick={() => ([isOpen, asked] = [true, null])}
		>
			Restart this PC…
		</button>
		<p class="field-hint" id="restart-state">
			{#if answer.restart_refusal !== null}
				{restartReasonText(answer.restart_refusal)}.
			{/if}
			{#if answer.restarts_left !== null && answer.received_ms !== null}
				{answer.restarts_left} of {MAX_RESTARTS_A_DAY} requests in 24 hours are left, by the report of
				{formatDateTime(answer.received_ms)}.
			{/if}
		</p>
	</div>
	{#if asked}
		<div class="notice notice-ok" role="status" tabindex="-1" bind:this={askedEl}>
			The PC is asked to restart. What becomes of it is on the page of the job.
			<a href={resolve('/jobs/[tenantId]/[jobId]', { tenantId, jobId: asked.id })}>
				Open the job of the restart
			</a>
		</div>
	{/if}
	{#if isOpen}
		<RestartPanel
			{tenantId}
			{deviceId}
			{deviceName}
			restartsLeft={answer.restarts_left}
			ondone={(job) => void done(job)}
			onrefused={onreload}
			onclose={() => void close()}
		/>
	{/if}
</section>

<style>
	.stack {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1rem;
		min-width: 0;
	}

	.row {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.75rem;
	}

	.row p {
		margin: 0;
	}
</style>
