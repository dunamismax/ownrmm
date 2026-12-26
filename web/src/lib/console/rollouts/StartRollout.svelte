<script lang="ts">
	import { tick } from 'svelte';
	import type { AgentReleaseInfo, AgentRolloutPreviewResponse } from '#lib/api/types.ts';
	import { ConsoleApiError, DuplicateSubmissionError, RequestCancelledError } from '../api.ts';
	import { ringLabel } from '../format.ts';
	import { previewRollout, startRollout } from '../rollout-api.ts';
	import {
		beginsText,
		knowsBeginning,
		parseWaitingHours,
		passedOverText,
		reachOf,
		rolloutRefusal,
		startBlocked,
		startWarning,
		WAITING_HOURS_DEFAULT,
		WAITING_HOURS_MAX
	} from '../rollouts.ts';
	import { consoleStore } from '../store.svelte.ts';
	import { MAX_REASON_CHARS, pcs, reasonError } from '../updates.ts';

	let {
		releases,
		onstarted,
		onopen
	}: {
		/** The highest version first, and at least one. */
		releases: ReadonlyArray<AgentReleaseInfo>;
		onstarted: (rolloutId: string, notice: string) => void;
		/** Somebody else has started one meanwhile, and what the server says about it. */
		onopen: (words: string) => void;
	} = $props();

	const ID = 'start-rollout';

	let chosen = $state<string | null>(null);
	let preview = $state.raw<{ version: string; reach: AgentRolloutPreviewResponse } | null>(null);
	let hours = $state(String(WAITING_HOURS_DEFAULT));
	let hoursProblem = $state<string | null>(null);
	let reason = $state('');
	let reasonProblem = $state<string | null>(null);
	let previewing = $state(false);
	let saving = $state(false);
	let problem = $state<string | null>(null);
	let previewEl = $state<HTMLHeadingElement | null>(null);
	let problemEl = $state<HTMLDivElement | null>(null);

	const release = $derived(releases.find((one) => one.version === chosen) ?? releases[0]);
	const reach = $derived(preview && preview.version === release?.version ? preview.reach : null);
	const blocked = $derived(reach ? startBlocked(reach) : null);
	const warning = $derived(reach ? startWarning(reach) : null);
	const begins = $derived(reach ? beginsText(reach.begins) : null);

	/** The button that was pressed was disabled meanwhile, and a disabled button loses the focus. */
	async function focusResult() {
		await tick();
		(problemEl ?? previewEl)?.focus();
	}

	function isSilent(error: unknown): boolean {
		return (
			error instanceof RequestCancelledError ||
			(error instanceof ConsoleApiError && error.status === 401)
		);
	}

	function say(error: unknown, otherwise: string): string {
		if (error instanceof DuplicateSubmissionError) {
			return 'Another request is still under way. Try again in a moment.';
		}
		return error instanceof ConsoleApiError ? rolloutRefusal(error) : otherwise;
	}

	async function look(event: SubmitEvent) {
		event.preventDefault();
		if (!release || previewing || saving) return;
		const version = release.version;
		previewing = true;
		problem = null;
		try {
			preview = { version, reach: await previewRollout(consoleStore.api, version) };
		} catch (error) {
			if (isSilent(error)) return;
			preview = null;
			problem = say(error, 'Could not look at it.');
		} finally {
			previewing = false;
			void focusResult();
		}
	}

	async function start(event: SubmitEvent) {
		event.preventDefault();
		if (!release || !reach || blocked || saving || previewing) return;
		const waiting = parseWaitingHours(hours);
		hoursProblem = waiting === null ? `Enter a whole number from 0 to ${WAITING_HOURS_MAX}.` : null;
		reasonProblem = reasonError(reason);
		if (waiting === null || reasonProblem) {
			document.getElementById(waiting === null ? `${ID}-hours` : `${ID}-reason`)?.focus();
			return;
		}
		const done = onstarted;
		const pressed = document.activeElement;
		saving = true;
		problem = null;
		try {
			const { rollout } = await startRollout(consoleStore.api, {
				version: release.version,
				waiting_hours: waiting,
				reason: reason.trim()
			});
			done(rollout.id, `The rollout of version ${rollout.version} has started.`);
		} catch (error) {
			if (isSilent(error)) {
				saving = false;
				await tick();
				if (pressed instanceof HTMLElement) pressed.focus();
				return;
			}
			problem = say(error, 'Could not start it.');
			if (error instanceof ConsoleApiError && error.code === 'rollout_open') onopen(problem);
			else void focusResult();
		} finally {
			saving = false;
		}
	}
</script>

<section class="panel stack" aria-labelledby={`${ID}-title`} data-testid={`${ID}-panel`}>
	<div>
		<h2 id={`${ID}-title`}>Start a rollout</h2>
		<p class="field-hint">
			It brings one version of the agent to the PCs of every tenant: first to the ring Canary, then
			Standard, then Critical. Each PC keeps the ring that it has at the start, and a PC that is
			enrolled later is not in it.
		</p>
	</div>

	<form class="row" novalidate aria-label="Which version" onsubmit={look}>
		<div class="field version">
			<label for={`${ID}-version`}>Version</label>
			<select
				id={`${ID}-version`}
				disabled={previewing || saving}
				aria-describedby={`${ID}-version-hint`}
				value={release?.version}
				onchange={(event) => {
					chosen = event.currentTarget.value;
					problem = null;
				}}
			>
				{#each releases as one (one.version)}
					<option value={one.version}>{one.version}</option>
				{/each}
			</select>
			{#if release}
				<p id={`${ID}-version-hint`} class="field-hint">
					For {release.targets.join(', ')}. A PC needs version {release.min_version} or higher first.
				</p>
			{/if}
		</div>
		<div class="look">
			<button type="submit" class="button" disabled={previewing || saving}>
				{previewing ? 'Looking…' : reach ? 'Look again' : 'See which PCs it reaches'}
			</button>
		</div>
	</form>

	{#if problem}
		<div
			class="notice notice-critical"
			role="alert"
			tabindex="-1"
			bind:this={problemEl}
			data-testid={`${ID}-problem`}
		>
			{problem}
		</div>
	{/if}

	{#if reach && release}
		<div class="stack preview" data-testid={`${ID}-preview`}>
			<h3 tabindex="-1" bind:this={previewEl}>What version {release.version} would reach now</h3>
			<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
			<div class="table-scroll" role="region" aria-label="PCs by ring" tabindex="0">
				<table class="data-table">
					<thead>
						<tr>
							<th scope="col">Ring</th>
							<th scope="col" class="numeric">PCs</th>
							<th scope="col" class="numeric">Get it</th>
							<th scope="col" class="numeric">Have it already</th>
							<th scope="col" class="numeric">Would stop it</th>
						</tr>
					</thead>
					<tbody>
						{#each reach.rings as ring (ring.ring)}
							<tr>
								<th scope="row">{ringLabel(ring.ring)}</th>
								<td class="numeric">{reachOf(ring).toLocaleString()}</td>
								<td class="numeric">{ring.waiting.toLocaleString()}</td>
								<td class="numeric">{ring.installed.toLocaleString()}</td>
								<td class="numeric">{ring.rolled_back.toLocaleString()}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
			{#if reach.passed_over.length > 0}
				<div class="notice notice-info" data-testid={`${ID}-passed-over`}>
					<strong>Not in this rollout:</strong>
					<ul>
						{#each reach.passed_over as some (some.reason)}
							<li>{passedOverText(some)}</li>
						{/each}
					</ul>
				</div>
			{/if}
			{#if warning}
				<div class="notice notice-critical" data-testid={`${ID}-warning`}>{warning}</div>
			{/if}
			{#if begins}
				<div class="notice notice-warn" data-testid={`${ID}-begins`}>
					{#if knowsBeginning(reach?.begins ?? null)}
						<strong>Saved policies for Windows updates begin to count.</strong>
						The agents that these PCs run now do not act on them. If version {release.version} can install
						updates:
					{:else}
						<strong>Saved policies for Windows updates may begin to count.</strong>
						That happens on PCs whose agent does not act on them yet, if version {release.version} can
						install updates:
					{/if}
					<ul>
						{#each begins as line (line)}
							<li>{line}</li>
						{/each}
					</ul>
				</div>
			{/if}

			{#if blocked}
				<div class="notice notice-warn" data-testid={`${ID}-blocked`}>{blocked}</div>
			{:else}
				<form class="stack" novalidate aria-label="Start it" onsubmit={start}>
					<div class="field narrow">
						<label for={`${ID}-hours`}>Waiting time in hours</label>
						<input
							id={`${ID}-hours`}
							type="text"
							inputmode="numeric"
							autocomplete="off"
							maxlength="3"
							disabled={saving}
							aria-invalid={hoursProblem ? 'true' : undefined}
							aria-describedby={hoursProblem
								? `${ID}-hours-error ${ID}-hours-hint`
								: `${ID}-hours-hint`}
							bind:value={hours}
							oninput={() => {
								hoursProblem = null;
							}}
						/>
						{#if hoursProblem}
							<p id={`${ID}-hours-error`} class="field-error" role="alert">{hoursProblem}</p>
						{/if}
						<p id={`${ID}-hours-hint`} class="field-hint">
							A PC has passed when it is still seen on the new version this long after it was
							installed. Only then can the next ring open. 0 is for an urgent correction.
						</p>
					</div>
					<div class="field">
						<label for={`${ID}-reason`}>Reason</label>
						<input
							id={`${ID}-reason`}
							type="text"
							autocomplete="off"
							maxlength={MAX_REASON_CHARS}
							disabled={saving}
							aria-invalid={reasonProblem ? 'true' : undefined}
							aria-describedby={reasonProblem
								? `${ID}-reason-error ${ID}-reason-hint`
								: `${ID}-reason-hint`}
							bind:value={reason}
							oninput={() => {
								reasonProblem = null;
							}}
						/>
						{#if reasonProblem}
							<p id={`${ID}-reason-error`} class="field-error" role="alert">{reasonProblem}</p>
						{/if}
						<p id={`${ID}-reason-hint`} class="field-hint">
							Kept with the rollout and in the audit log.
						</p>
					</div>
					<div class="row">
						<button type="submit" class="button button-primary" disabled={saving || previewing}>
							{saving
								? 'Starting…'
								: `Roll out ${release.version} to ${pcs(
										reach.rings.reduce((sum, ring) => sum + ring.waiting, 0)
									)}`}
						</button>
					</div>
				</form>
			{/if}
		</div>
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
		align-items: start;
		gap: 1rem;
	}

	.row > * {
		min-width: 0;
	}

	.version {
		flex: 0 1 24rem;
	}

	/* Level with the list beside it, under a label of the same height. */
	.look {
		padding-top: 1.6875rem;
	}

	.narrow {
		max-width: 28rem;
	}

	.preview {
		padding-top: 1rem;
		border-top: 1px solid var(--line);
	}

	h2 {
		margin: 0;
		font-size: 1.25rem;
		font-weight: 650;
	}

	h3 {
		margin: 0;
		font-size: 1.0625rem;
		font-weight: 650;
	}

	ul {
		margin: 0.375rem 0 0;
		padding-left: 1.25rem;
		list-style: disc;
	}
</style>
