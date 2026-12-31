<script lang="ts">
	import { onMount, tick, untrack } from 'svelte';
	import { beforeNavigate, goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import type {
		DeviceInfo,
		TenantInfo,
		TenantTerminalPolicy,
		TerminalShellName
	} from '#lib/api/types.ts';
	import { AddressedTenant } from '#lib/console/addressed-tenant.svelte.ts';
	import { ConsoleApiError, RequestCancelledError } from '#lib/console/api.ts';
	import ConsoleShell from '#lib/console/ConsoleShell.svelte';
	import { isAgentRemoved, shortId } from '#lib/console/format.ts';
	import { canOpenTerminal, effectiveTenantRole } from '#lib/console/permissions.ts';
	import SignInView from '#lib/console/SignInView.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';
	import {
		terminalOutcomeAction,
		terminalUrl,
		type LastInput,
		type TerminalOutcome,
		type TerminalPhase
	} from '#lib/console/terminal/session.ts';
	import TerminalView from '#lib/console/terminal/TerminalView.svelte';
	import { outcomeWords, type OutcomeWords } from '#lib/console/terminal/words.ts';

	// The page of one interactive terminal (docs/spec/terminal.md, RT-59 to RT-63). Nothing opens before the operator says so.

	let ready = $state(false);
	let device = $state<DeviceInfo | null>(null);
	let tenantInfo = $state<TenantInfo | null>(null);
	let policy = $state<TenantTerminalPolicy | null>(null);
	let loading = $state(false);
	let errorMessage = $state<string | null>(null);

	let shell = $state<TerminalShellName>('powershell');
	let asking = $state(false);
	/** The terminal of this page, and the PC for which it was opened. Each has a number, and with it a view of its own. */
	let terminal = $state.raw<{ number: number; tenantId: string; deviceId: string } | null>(null);
	let phase = $state<TerminalPhase | null>(null);
	let words = $state.raw<OutcomeWords | null>(null);
	/** The message of the end has the focus, which reads it out, so it is not announced as well. */
	let isWordsFocused = $state(false);

	let leaveDialog: HTMLDialogElement | undefined = $state();
	let wordsBox: HTMLDivElement | undefined = $state();
	let terminalBox: HTMLDivElement | undefined = $state();
	let leaveTo = $state<URL | null>(null);
	let mayLeave = false;
	let loadSeq = 0;
	/** The address and its visit. An answer that belongs to an earlier one opens nothing. */
	let visit = 0;
	let numbers = 0;
	const addressedTenant = new AddressedTenant();

	const tenantId = $derived(page.params.tenantId ?? '');
	const deviceId = $derived(page.params.deviceId ?? '');
	const session = $derived(consoleStore.session);
	const deviceName = $derived(device?.hostname ?? `Unnamed (${shortId(deviceId)})`);
	const devicePath = $derived(resolve('/devices/[tenantId]/[deviceId]', { tenantId, deviceId }));
	const isRunning = $derived(phase !== null && phase !== 'over');

	/** RT-59, item 1: why none can be opened here, in a sentence. */
	const barrier = $derived.by((): string | null => {
		if (!device || !policy) return null;
		const archived = tenantInfo?.archived ?? false;
		if (!policy.offered) return 'This server opens no terminals.';
		if (archived) return 'This tenant is archived.';
		if (!canOpenTerminal(session, tenantId, policy.technician_terminals, archived)) {
			return effectiveTenantRole(session, tenantId) === 'technician'
				? 'Technicians may not open terminals in this tenant. An administrator can allow it.'
				: 'Your role in this tenant does not open terminals.';
		}
		if (device.revoked_ms !== null) return 'This device was revoked.';
		if (isAgentRemoved(device)) return 'The agent was removed from this PC.';
		if (policy.signed_script_mode) {
			return 'This tenant runs signed scripts only, and a terminal would run whatever is typed.';
		}
		if (device.capabilities.conpty?.available === false) {
			return 'This Windows cannot run a terminal. It needs Windows 10 version 1809, Windows Server 2019 or later.';
		}
		return null;
	});

	onMount(() => {
		ready = true;
		void consoleStore.ensureLoaded({ forceCheck: true });
		return () => {
			visit += 1;
			if (asking) consoleStore.cancelStepUp();
		};
	});

	$effect(() => {
		if (consoleStore.status === 'signed_in' && addressedTenant.left(tenantId)) {
			void goto(resolve('/devices'));
		}
	});

	$effect(() => {
		const [tenant, id] = [tenantId, deviceId];
		loadSeq += 1;
		// Whoever signs in again, or comes to another PC, has opened nothing yet (RT-59, item 3).
		visit += 1;
		if (untrack(() => asking)) {
			asking = false;
			consoleStore.cancelStepUp();
		}
		terminal = null;
		phase = null;
		words = null;
		device = null;
		tenantInfo = null;
		policy = null;
		errorMessage = null;
		if (consoleStore.status !== 'signed_in' || tenant === '' || id === '') return;
		loading = true;
		void addressedTenant.open(tenant).then((load) => {
			if (load) void read(tenant, id);
		});
		return () => addressedTenant.forget();
	});

	async function read(tenant: string, id: string): Promise<void> {
		const seq = ++loadSeq;
		loading = true;
		try {
			const [found, info, terminals] = await Promise.all([
				consoleStore.api.getDevice(tenant, id),
				consoleStore.api.getTenant(tenant).catch(() => null),
				consoleStore.api.getTerminalPolicy(tenant)
			]);
			if (seq !== loadSeq) return;
			device = found;
			tenantInfo = info;
			policy = terminals;
			errorMessage = null;
		} catch (error) {
			if (seq !== loadSeq || error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError) {
				if (error.status === 401) return;
				errorMessage =
					error.status === 404 ? 'There is no such device in this tenant.' : error.message;
			} else {
				errorMessage = 'Could not reach the server.';
			}
		} finally {
			if (seq === loadSeq) loading = false;
		}
	}

	/** RT-59, item 3: asks whether it may, with the proof, and only then connects. */
	async function open(): Promise<void> {
		if (asking || isRunning) return;
		const asked = { visit, tenantId, deviceId };
		asking = true;
		errorMessage = null;
		try {
			await consoleStore.api.mayOpenTerminal(asked.tenantId, asked.deviceId);
			// The operator may be at another PC by now. The button was not pressed for that one.
			if (asked.visit !== visit) return;
			words = null;
			phase = 'connecting';
			numbers += 1;
			terminal = { number: numbers, tenantId: asked.tenantId, deviceId: asked.deviceId };
		} catch (error) {
			if (asked.visit !== visit) return;
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError) {
				if (error.status === 401) return;
				// What was read before is out of date. What is true now says why.
				await read(tenantId, deviceId);
				if (barrier === null && errorMessage === null) errorMessage = error.message;
			} else {
				errorMessage = 'Could not reach the server.';
			}
		} finally {
			if (asked.visit === visit) asking = false;
		}
	}

	async function handleOver(ended: TerminalOutcome, lastInput: LastInput): Promise<void> {
		const active = document.activeElement;
		// Closing the question leaves nothing to answer: what it speaks of has ended.
		const isAsked = leaveDialog?.open === true;
		if (isAsked) stay();
		const action = terminalOutcomeAction(ended);
		if (action === 'sign_out') {
			// RT-48, RT-63, TM-35: 4401 is reserved strictly for ended or changed sessions.
			// Evict the transcript and sign out immediately even if the server becomes unreachable.
			consoleStore.handleUnauthorized();
			return;
		}
		// RT-50, item 3: at once, and only if the focus was the terminal's.
		isWordsFocused =
			isAsked ||
			active === null ||
			active === document.body ||
			terminalBox?.contains(active) === true;
		phase = 'over';
		words = outcomeWords(ended, lastInput);
		await tick();
		if (isWordsFocused) wordsBox?.focus();
		// A role may have changed, and with it what is offered here.
		if (action === 'refresh_session') {
			await consoleStore.refreshSession().catch(() => undefined);
		}
		await read(tenantId, deviceId);
	}

	beforeNavigate((navigation) => {
		if (!isRunning || mayLeave) return;
		navigation.cancel();
		if (navigation.willUnload || !navigation.to) return;
		leaveTo = navigation.to.url;
		leaveDialog?.showModal();
	});

	function stay(): void {
		leaveTo = null;
		leaveDialog?.close();
		// Another tenant may have been chosen above. This page is still about the one of its PC.
		consoleStore.switchTenant(tenantId);
	}

	async function leave(): Promise<void> {
		const target = leaveTo;
		leaveDialog?.close();
		if (!target) return;
		mayLeave = true;
		// eslint-disable-next-line svelte/no-navigation-without-resolve -- the router gave this address itself
		await goto(target);
		mayLeave = false;
	}
</script>

<svelte:head>
	<title>{device ? `${deviceName} · ` : ''}Terminal · OwnRMM</title>
</svelte:head>

{#if consoleStore.status === 'signed_in' && session}
	<ConsoleShell current="/devices">
		<div class="breadcrumb">
			<!-- eslint-disable-next-line svelte/no-navigation-without-resolve -- resolved above -->
			<a href={devicePath}>&larr; Back to {device ? deviceName : 'the device'}</a>
		</div>

		<section class="panel section-grid" aria-labelledby="terminal-heading">
			<div>
				<h1 id="terminal-heading">Terminal{device ? ` on ${deviceName}` : ''}</h1>
				{#if tenantInfo}
					<p class="text-muted">Tenant <strong>{tenantInfo.name}</strong></p>
				{/if}
			</div>

			{#if errorMessage}
				<div class="notice notice-critical" role="alert">{errorMessage}</div>
			{/if}
			{#if loading && !device}
				<p class="text-muted" role="status">Loading…</p>
			{/if}

			<!-- It is always there, so that a screen reader knows it when the words come. -->
			<div
				bind:this={wordsBox}
				class="outcome"
				tabindex="-1"
				aria-live={isWordsFocused ? 'off' : 'assertive'}
				data-testid="terminal-outcome"
			>
				{#if words}
					<div class={['notice', `notice-${words.tone}`]}>
						<strong>{words.title}</strong>
						{words.detail}
					</div>
				{/if}
			</div>

			{#if device && policy && !isRunning}
				{#if barrier}
					<div class="notice notice-info" role="status" data-testid="terminal-barrier">
						{barrier}
						{#if policy.offered && policy.signed_script_mode}
							Use a signed script from the <a href={resolve('/scripts')}>Scripts page</a>, or
							RustDesk.
						{/if}
					</div>
				{:else}
					{#if !device.connected}
						<div class="notice notice-warn" role="status">
							This PC is not connected. A terminal opens only while it is.
						</div>
					{/if}
					<div class="before">
						<p>
							The shell runs as <code>SYSTEM</code>: nothing on <strong>{deviceName}</strong> stops it,
							and there is no undo.
						</p>
						<ul>
							<li>
								The audit log gets your name, this PC, the time and how long it was open. OwnRMM
								keeps nothing of what is typed or printed.
							</li>
							<li>
								The PC may record it itself, and whoever controls the PC can read what you type. Do
								not type a password that matters elsewhere.
							</li>
							<li>
								When the terminal ends, so does what runs in it. A service, a scheduled task or a
								process that Windows starts for you goes on.
							</li>
							<li>
								It ends after 15 minutes without a key, after 4 hours at most, and when you leave
								this page.
							</li>
						</ul>
					</div>
					<form
						class="row-actions"
						onsubmit={(event) => {
							event.preventDefault();
							void open();
						}}
					>
						<fieldset class="shells">
							<legend>Shell</legend>
							<label class="check">
								<input type="radio" bind:group={shell} value="powershell" />
								Windows PowerShell
							</label>
							<label class="check">
								<input type="radio" bind:group={shell} value="cmd" />
								Command Prompt
							</label>
						</fieldset>
						<button type="submit" class="button button-primary" aria-disabled={asking}>
							{asking ? 'Asking…' : terminal ? 'Open a new terminal' : 'Open terminal'}
						</button>
					</form>
				{/if}
			{/if}

			<div bind:this={terminalBox} class="terminal-box">
				{#if terminal}
					{#key terminal.number}
						<TerminalView
							url={terminalUrl(window.location.origin, terminal.tenantId, terminal.deviceId)}
							{shell}
							{deviceName}
							onphase={(next) => (phase = next)}
							onover={(ended, lastInput) => void handleOver(ended, lastInput)}
						/>
					{/key}
				{/if}
			</div>
		</section>
	</ConsoleShell>

	<dialog
		bind:this={leaveDialog}
		class="dialog"
		aria-labelledby="terminal-leave-title"
		oncancel={(event) => {
			event.preventDefault();
			stay();
		}}
	>
		<div class="section-grid">
			<h2 id="terminal-leave-title">Close the terminal and leave?</h2>
			<p>What runs in it on {deviceName} is ended.</p>
			<div class="row-actions">
				<button type="button" class="button" onclick={stay}>Stay</button>
				<button type="button" class="button button-danger" onclick={() => void leave()}>
					Close and leave
				</button>
			</div>
		</div>
	</dialog>
{:else if ready && consoleStore.status === 'signed_out'}
	<SignInView />
{/if}

<style>
	h1 {
		font-size: 1.5rem;
		font-weight: 650;
		letter-spacing: -0.02em;
		line-height: 1.25;
	}

	.terminal-box {
		min-width: 0;
	}

	.before ul {
		margin-block-start: 0.5rem;
		padding-inline-start: 1.25rem;
		list-style: disc;
	}

	.shells {
		display: flex;
		flex-wrap: wrap;
		gap: 0.25rem 1rem;
	}
</style>
