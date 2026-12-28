<script lang="ts">
	import { onMount, tick } from 'svelte';
	import type { JobSummary } from '#lib/api/types.ts';
	import { ConsoleApiError, DuplicateSubmissionError, RequestCancelledError } from '../api.ts';
	import { generateRequestId } from '../format.ts';
	import { isServer, MAX_RESTARTS_A_DAY, restartRefusalText } from '../restarts.ts';
	import { consoleStore } from '../store.svelte.ts';

	let {
		tenantId,
		deviceId,
		deviceName,
		restartsLeft,
		ondone,
		onrefused,
		onclose
	}: {
		tenantId: string;
		deviceId: string;
		deviceName: string;
		/** By the last report of the PC, or `null` if it has said nothing of it. */
		restartsLeft: number | null;
		ondone: (job: JobSummary) => void;
		/** What is shown of the PC is old. */
		onrefused: () => void;
		onclose: () => void;
	} = $props();

	const ID = $props.id();
	const CHOICES = [
		{
			away: 'wait',
			label: 'Wait for them',
			hint: 'The PC does not restart while a session is locked or disconnected. The request can run out that way.'
		},
		{
			away: 'after_notice',
			label: 'Restart after the same time',
			hint: 'They may never see the notice, and lose what they have not saved. Choosing this asks for fresh verification.'
		}
	];

	/** One for each request, so that a repeat after a lost answer makes no second job (`PR-158`). */
	let requestId = generateRequestId();
	let away = $state('wait');
	/** `null` while nobody knows. */
	let server = $state<boolean | null>(null);
	/** Whether the inventory has been asked, with or without an answer. */
	let known = $state(false);
	let headingEl = $state<HTMLHeadingElement | null>(null);
	let problemEl = $state<HTMLDivElement | null>(null);
	let sending = $state(false);
	let problem = $state<string | null>(null);

	onMount(() => {
		headingEl?.focus();
		let isGone = false;
		consoleStore.api
			.getDeviceInventory(tenantId, deviceId)
			.then((inventory) => {
				if (!isGone) server = isServer(inventory);
			})
			.catch(() => {
				// It then says what holds for a server too.
			})
			.finally(() => {
				if (!isGone) known = true;
			});
		return () => (isGone = true);
	});

	function choose(next: string) {
		away = next;
		// Another decision is another request.
		requestId = generateRequestId();
	}

	async function send() {
		if (sending) return;
		const done = ondone;
		sending = true;
		problem = null;
		try {
			const answer = await consoleStore.api.restartDevice(tenantId, deviceId, {
				request_id: requestId,
				away_sessions: away
			});
			done(answer.job);
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			problem =
				error instanceof ConsoleApiError
					? restartRefusalText(error)
					: 'Could not ask the PC. Try again: it is asked only once.';
			if (error instanceof ConsoleApiError && error.status === 409) onrefused();
		} finally {
			sending = false;
			if (problem !== null) {
				await tick();
				problemEl?.focus();
			}
		}
	}
</script>

<section class="panel stack" aria-labelledby={`${ID}-title`} data-testid="restart-panel">
	<h3 id={`${ID}-title`} tabindex="-1" bind:this={headingEl}>
		Restart <span class="untrusted">{deviceName}</span>
	</h3>
	{#if server !== false && known}
		<div class="notice notice-warn" data-testid="restart-server">
			<strong>
				{server ? 'This is a server.' : 'Nobody knows yet whether this is a server.'}
			</strong>
			People who use it over the network, over SSH or in a remote PowerShell get no notice, and their
			work breaks off when it restarts. If nobody is signed in on it, it restarts at once.
		</div>
	{/if}
	<p>
		Everybody who is signed in on the PC, also by Remote Desktop, sees that their administrator has
		asked for a restart. They get the notice time set by the PC’s Windows Update policy, or the
		standard 30-minute notice if no Windows Update policy applies, and can ask for more as often as
		it allows. You cannot shorten that. The PC restarts sooner only if each of them agrees.
	</p>
	<p>
		With nobody signed in it restarts at once, at any hour and outside its maintenance window too.
		{#if server === false}
			People who use it over the network, over SSH or in a remote PowerShell get no notice.
		{/if}
	</p>
	<div class="choices" role="radiogroup" aria-label="Somebody who is signed in and away">
		<span class="legend" aria-hidden="true">Somebody who is signed in and away</span>
		{#each CHOICES as choice (choice.away)}
			<div>
				<label class="check" for={`${ID}-${choice.away}`}>
					<input
						id={`${ID}-${choice.away}`}
						type="radio"
						name={`${ID}-away`}
						checked={away === choice.away}
						disabled={sending}
						aria-describedby={`${ID}-${choice.away}-hint`}
						onchange={() => choose(choice.away)}
					/>
					{choice.label}
				</label>
				<p class="field-hint" id={`${ID}-${choice.away}-hint`}>{choice.hint}</p>
			</div>
		{/each}
	</div>
	<p>
		It waits for whatever runs on the PC: a script, a terminal, an install, a download or a search
		for updates. What has not happened within 4 hours does not happen; with a notice of more than 3
		hours it has an hour more than the notice. <strong>
			If the PC is off, it restarts soon after somebody has turned it on,
		</strong> if that is in time. You can ask to cancel it on the page of the job; that stops the restart
		only if the request reaches the PC before Windows begins.
	</p>
	<p data-testid="restart-count">
		A PC takes up at most {MAX_RESTARTS_A_DAY} requests in 24 hours, and one that you cancel can count
		too.
		{#if restartsLeft !== null}
			By its last report it takes up {restartsLeft} more.
		{/if}
	</p>
	{#if problem}
		<div class="notice notice-critical" role="alert" tabindex="-1" bind:this={problemEl}>
			{problem}
		</div>
	{/if}
	<div class="actions">
		<button type="button" class="button button-danger" disabled={sending || !known} onclick={send}>
			{sending ? 'Asking the PC…' : 'Ask for the restart'}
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

	h3 {
		margin: 0;
		font-size: 1.125rem;
		font-weight: 650;
	}

	.untrusted {
		overflow-wrap: anywhere;
	}

	.choices {
		display: grid;
		gap: 0.75rem;
	}

	.legend {
		font-weight: 600;
	}

	.actions {
		display: flex;
		flex-wrap: wrap;
		gap: 0.75rem;
	}
</style>
