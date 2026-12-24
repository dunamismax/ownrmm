<script lang="ts">
	import { onDestroy } from 'svelte';
	import type { CreatedSigningRequest, JobSummary, SigningRequestState } from '#lib/api/types.ts';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import { formatDateTime } from '#lib/console/format.ts';
	import { describeSigningState } from '#lib/console/signing.ts';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	// A run that waits for its signatures (MT-164). The code is typed into the tool: the page offers nothing to
	// copy, because what a page puts in the clipboard is the page's choice and not the operator's (SI-45).
	let {
		tenantId,
		request,
		heading = 'h4',
		onran,
		onclosed
	}: {
		tenantId: string;
		request: CreatedSigningRequest;
		/** What fits below the heading that this stands under. */
		heading?: 'h3' | 'h4';
		onran: (jobs: JobSummary[]) => void;
		onclosed: () => void;
	} = $props();

	const POLL_MS = 2_000;

	let phase = $state<SigningRequestState>('waiting');
	let running = $state(false);
	let cancelling = $state(false);
	/** From here on this page starts nothing by itself, whatever became of the cancel. */
	let askedToCancel = $state(false);
	let gone = $state(false);
	let problem = $state<string | null>(null);
	let timer: ReturnType<typeof setTimeout> | null = null;
	let closed = false;

	function explain(error: unknown, otherwise: string): string | null {
		if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError) {
			return null;
		}
		if (error instanceof ConsoleApiError) return error.status === 401 ? null : error.message;
		return otherwise;
	}

	function schedule() {
		if (!closed && !gone) timer = setTimeout(() => void look(), POLL_MS);
	}

	async function look() {
		try {
			const info = await consoleStore.api.getSigningRequest(tenantId, request.id);
			// A cancel that is on its way decides first. If it is refused, it looks again.
			if (closed || cancelling) return;
			phase = info.state;
			problem = null;
			if (info.state === 'ran' || (info.state === 'signed' && !askedToCancel)) {
				await run();
				return;
			}
		} catch (error) {
			if (closed || cancelling) return;
			if (error instanceof ConsoleApiError && error.status === 404) {
				gone = true;
				return;
			}
			problem = explain(error, 'The server did not answer. Trying again.');
		}
		schedule();
	}

	/** Starts the jobs with this session's own authority. A proof that is missing is asked for on the way. */
	async function run() {
		if (running) return;
		running = true;
		problem = null;
		try {
			const made = await consoleStore.api.runSigningRequest(tenantId, request.id);
			if (!closed) onran(made.jobs);
		} catch (error) {
			if (closed) return;
			if (error instanceof ConsoleApiError && error.status === 404) gone = true;
			else problem = explain(error, 'The script could not be started. Try again.');
		} finally {
			running = false;
		}
	}

	async function cancel() {
		if (timer !== null) clearTimeout(timer);
		cancelling = true;
		askedToCancel = true;
		problem = null;
		try {
			await consoleStore.api.cancelSigningRequest(tenantId, request.id);
		} catch (error) {
			if (closed) return;
			// The server does not know it any more, and that is what was asked for. Whatever else went wrong,
			// this page must not say or seem to say that nothing will run.
			if (!(error instanceof ConsoleApiError && error.status === 404)) {
				problem =
					error instanceof ConsoleApiError && error.status === 409
						? 'It was too late to cancel: the script is being started, or was.'
						: 'The request may not be cancelled. Try again.';
				cancelling = false;
				schedule();
				return;
			}
		}
		if (closed) return;
		closed = true;
		onclosed();
	}

	schedule();
	onDestroy(() => {
		closed = true;
		if (timer !== null) clearTimeout(timer);
	});
</script>

<section class="subpanel" aria-labelledby="sign-run-heading" data-testid="sign-run">
	<svelte:element this={heading} id="sign-run-heading">Sign this run on your own PC</svelte:element>
	{#if gone}
		<div class="notice notice-warn" role="alert">
			This request has ended, or the server was restarted. Nothing was started. Prepare it again.
		</div>
		<div class="row-actions">
			<button type="button" class="button" onclick={onclosed}>Close</button>
		</div>
	{:else}
		<ol class="sign-steps">
			<li>On your own PC, start the signing tool: <code>ownrmm-cli sign</code></li>
			<li>
				Type this code there:
				<strong class="sign-code" data-testid="signing-code">{request.code}</strong>
			</li>
			<li>
				Read everything the tool shows. <strong>Trust what it shows, not this page.</strong> Then type
				your passphrase.
			</li>
		</ol>
		<p class="field-hint">
			Type the code by hand. Never paste anything from this page into a command line. The code is
			good until {formatDateTime(request.ends_ms)}, for {request.devices}
			{request.devices === 1 ? 'device' : 'devices'}.
		</p>
		<p role="status" data-testid="signing-state">
			{phase === 'signed' && askedToCancel && !running
				? 'It is signed. You asked to cancel it, so it is not started from here.'
				: describeSigningState(phase)}
		</p>
		{#if problem}
			<div class="notice notice-critical" role="alert">{problem}</div>
		{/if}
		<div class="row-actions">
			{#if phase === 'signed' && !running}
				<button type="button" class="button button-primary" onclick={() => void run()}>
					Start the script
				</button>
			{/if}
			<button
				type="button"
				class="button"
				disabled={running || cancelling}
				onclick={() => void cancel()}
			>
				Cancel this request
			</button>
		</div>
	{/if}
</section>

<style>
	.sign-steps {
		display: grid;
		gap: 0.5rem;
		padding-inline-start: 1.25rem;
		list-style: decimal;
	}

	.sign-code {
		font-family: var(--font-mono);
		font-size: 1.5rem;
		letter-spacing: 0.1em;
	}
</style>
