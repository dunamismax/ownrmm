<script lang="ts">
	import { onDestroy } from 'svelte';
	import type { CreatedSigningRequest, SigningRequestState } from '#lib/api/types.ts';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import { formatDateTime } from '#lib/console/format.ts';
	import {
		describeSigningState,
		SIGNING_WORDS,
		signingCommand,
		type SigningSubject
	} from '#lib/console/signing.ts';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	// Something that waits for the signing tool (MT-164, MT-169, MT-210). The code is typed into the tool: the page offers
	// nothing to copy, because what a page puts in the clipboard is the page's choice and not the operator's (SI-45).
	let {
		tenantId,
		request,
		subject,
		heading = 'h4',
		use,
		onclosed
	}: {
		tenantId: string;
		request: CreatedSigningRequest;
		subject: SigningSubject;
		/** What fits below the heading that this stands under. */
		heading?: 'h3' | 'h4';
		/** Uses the signatures with this session's own authority, and tells the page. */
		use: () => Promise<() => void>;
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

	const words = $derived(SIGNING_WORDS[subject]);
	const command = $derived(signingCommand(subject));
	const isTenantWide = $derived(subject === 'protection_exceptions' || request.devices === 0);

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

	/** Uses the signatures with this session's own authority. A proof that is missing is asked for on the way. */
	async function run() {
		if (running) return;
		running = true;
		problem = null;
		try {
			const tell = await use();
			if (!closed) tell();
		} catch (error) {
			if (closed) return;
			if (error instanceof ConsoleApiError && error.status === 404) gone = true;
			else problem = explain(error, words.failed);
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
						? words.tooLate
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

<section class="subpanel" aria-labelledby="sign-{subject}-heading" data-testid="sign-{subject}">
	<svelte:element this={heading} id="sign-{subject}-heading">{words.heading}</svelte:element>
	{#if gone}
		<div class="notice notice-warn" role="alert">
			This request has ended, or the server was restarted. {words.nothing} Prepare it again.
		</div>
		<div class="row-actions">
			<button type="button" class="button" onclick={onclosed}>Close</button>
		</div>
	{:else}
		{#if subject === 'withdrawal'}
			<ol class="sign-steps">
				<li>
					On your own PC, start the signing tool: <code>{command}</code>. Choose there what you take
					back, and sign it.
				</li>
				<li>
					When it asks for a code, type this one:
					<strong class="sign-code" data-testid="signing-code">{request.code}</strong>
				</li>
			</ol>
		{:else}
			<ol class="sign-steps">
				<li>
					On your own PC, start the signing tool:
					<code data-testid="signing-command">{command}</code>
				</li>
				<li>
					Type this code there:
					<strong class="sign-code" data-testid="signing-code">{request.code}</strong>
				</li>
				<li>
					Read everything the tool shows. <strong>Trust what it shows, not this page.</strong> Then type
					your passphrase.
				</li>
			</ol>
		{/if}
		<p class="field-hint">
			Type the code by hand. Never paste anything from this page into a command line. The code is
			good until {formatDateTime(request.ends_ms)}{#if subject === 'withdrawal'}, once, and only
				while you stay signed in.{:else}, for {isTenantWide
					? 'every device of the tenant'
					: `${request.devices} ${request.devices === 1 ? 'device' : 'devices'}`}.{/if}
		</p>
		<p role="status" data-testid="signing-state">
			{phase === 'signed' && askedToCancel && !running
				? words.notUsed
				: describeSigningState(phase, subject)}
		</p>
		{#if problem}
			<div class="notice notice-critical" role="alert">{problem}</div>
		{/if}
		<div class="row-actions">
			{#if phase === 'signed' && !running}
				<button type="button" class="button button-primary" onclick={() => void run()}>
					{words.use}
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
	.subpanel {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.875rem;
	}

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
