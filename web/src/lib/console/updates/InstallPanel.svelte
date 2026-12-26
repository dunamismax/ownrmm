<script lang="ts">
	import { onMount, tick } from 'svelte';
	import type { DeviceUpdateInfo, JobSummary } from '#lib/api/types.ts';
	import { ConsoleApiError, DuplicateSubmissionError, RequestCancelledError } from '../api.ts';
	import { generateRequestId } from '../format.ts';
	import { installRefusalText } from '../installs.ts';
	import { consoleStore } from '../store.svelte.ts';
	import { kbList, updateTitle } from '../updates.ts';

	let {
		tenantId,
		deviceId,
		deviceName,
		updates,
		onsending,
		ondone,
		onrefused,
		onclose
	}: {
		tenantId: string;
		deviceId: string;
		deviceName: string;
		/** What was chosen when this opened. */
		updates: ReadonlyArray<DeviceUpdateInfo>;
		/** Whether the request is on its way. Until its answer is there this must stay. */
		onsending: (isSending: boolean) => void;
		ondone: (job: JobSummary) => void;
		/** The list is old. */
		onrefused: () => void;
		onclose: () => void;
	} = $props();

	/** One for each time this opens, so that a repeat after a lost answer makes no second job (`PR-158`). */
	const requestId = generateRequestId();
	let headingEl = $state<HTMLHeadingElement | null>(null);
	let problemEl = $state<HTMLDivElement | null>(null);
	let sending = $state(false);
	let problem = $state<string | null>(null);

	onMount(() => headingEl?.focus());

	async function send() {
		if (sending) return;
		const [done, tell] = [ondone, onsending];
		sending = true;
		tell(true);
		problem = null;
		try {
			const names = updates.map(({ update }) => ({
				update_id: update.update_id,
				revision: update.revision
			}));
			const answer = await consoleStore.api.installUpdates(tenantId, deviceId, {
				request_id: requestId,
				updates: names
			});
			done(answer.job);
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			problem =
				error instanceof ConsoleApiError
					? installRefusalText(error)
					: 'Could not ask the PC. Try again: it is asked only once.';
			if (error instanceof ConsoleApiError && error.status === 409) onrefused();
		} finally {
			sending = false;
			tell(false);
			if (problem !== null) {
				await tick();
				problemEl?.focus();
			}
		}
	}
</script>

<section class="panel stack" aria-labelledby="install-title" data-testid="install-panel">
	<h2 id="install-title" tabindex="-1" bind:this={headingEl}>
		Install {updates.length === 1 ? 'this update' : `these ${updates.length} updates`} now
	</h2>
	<ul>
		{#each updates as { update } (`${update.update_id}:${update.revision}`)}
			<li>
				<span class="untrusted">{updateTitle(update)}</span>
				<span class="field-hint">{kbList(update)} · revision {update.revision}</span>
			</li>
		{/each}
	</ul>
	<p>
		<strong class="untrusted">{deviceName}</strong> begins as soon as it can, at any hour and outside
		its maintenance window too, and does not wait for its ring. What it cannot begin within 4 hours is
		not tried.
	</p>
	<p>
		This does not restart the PC. An update can need a restart to finish, and what the PC’s policy
		says about restarts holds for it too. The PC looks once more before each update, and refuses
		what is on hold or declined by then.
	</p>
	{#if problem}
		<div class="notice notice-critical" role="alert" tabindex="-1" bind:this={problemEl}>
			{problem}
		</div>
	{/if}
	<div class="actions">
		<button type="button" class="button button-primary" disabled={sending} onclick={send}>
			{sending ? 'Asking the PC…' : 'Install now'}
		</button>
		<button type="button" class="button" disabled={sending} onclick={onclose}>Close</button>
	</div>
</section>

<style>
	.stack {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1rem;
		min-width: 0;
	}

	h2 {
		margin: 0;
		font-size: 1.25rem;
		font-weight: 650;
	}

	ul {
		margin: 0;
		padding-left: 1.25rem;
		list-style: disc;
	}

	.untrusted {
		overflow-wrap: anywhere;
	}

	.actions {
		display: flex;
		flex-wrap: wrap;
		gap: 0.75rem;
	}
</style>
