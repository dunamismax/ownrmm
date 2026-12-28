<script lang="ts">
	import { onMount, tick } from 'svelte';
	import type {
		ApiPolicyTarget,
		DeviceSummary,
		OfferedUpdateInfo,
		SiteInfo,
		TagInfo,
		UpdateDecisionInfo,
		UpdateDecisionKind
	} from '#lib/api/types.ts';
	import { ConsoleApiError, DuplicateSubmissionError, RequestCancelledError } from '../api.ts';
	import { badgeClass, ringLabel } from '../format.ts';
	import { formatApiTarget, policyLevelLabel, type PolicyNameResolvers } from '../policy.ts';
	import ProtectionPreviewSection from '../protection/ProtectionPreviewSection.svelte';
	import { consoleStore } from '../store.svelte.ts';
	import { RINGS } from '../update-policy.ts';
	import {
		blockedText,
		decisionKindLabel,
		globalPreview,
		HOLD_WARNING,
		kbKey,
		kbList,
		keyLabel,
		limitCaution,
		limitId,
		limitText,
		makeTarget,
		MAX_REASON_CHARS,
		notReached,
		outerEffectText,
		parseUpdateKey,
		patchDecisionLabel,
		patchDecisionTone,
		pcs,
		reasonError,
		refusalText,
		tenantPreview,
		updateKey,
		updateTitle,
		voidedText,
		type DecisionPreview,
		type ListNotes,
		type TargetLevel
	} from '../updates.ts';
	import TargetPicker from './TargetPicker.svelte';

	let {
		tenantId,
		update = null,
		withdraw = null,
		fixedTarget = null,
		canLock,
		sites = [],
		tags = [],
		devices = [],
		notes = {},
		resolvers = {},
		ondone,
		onclose
	}: {
		/** `null` decides for every tenant. */
		tenantId: string | null;
		/** The update that was chosen in a list. Without one its key is typed. */
		update?: OfferedUpdateInfo | null;
		/** A decision to withdraw. */
		withdraw?: UpdateDecisionInfo | null;
		/** The PC on whose page this is. */
		fixedTarget?: ApiPolicyTarget | null;
		canLock: boolean;
		sites?: ReadonlyArray<SiteInfo>;
		tags?: ReadonlyArray<TagInfo>;
		devices?: ReadonlyArray<DeviceSummary>;
		notes?: ListNotes;
		resolvers?: PolicyNameResolvers;
		/** After something was saved, with what to say about it. */
		ondone: (notice: string) => void;
		onclose: () => void;
	} = $props();

	const ID = 'update-decision';
	const KINDS: ReadonlyArray<{ kind: UpdateDecisionKind; label: string; hint: string }> = [
		{
			kind: 'approve',
			label: 'Approve',
			hint: 'It may install without waiting for its ring, also if its kind is excluded or it is optional. Only up to the limit you choose.'
		},
		{
			kind: 'hold',
			label: 'Hold',
			hint: 'It does not install until this ends. Every revision, present and future.'
		},
		{
			kind: 'decline',
			label: 'Decline',
			hint: 'It is not wanted here. Every revision, present and future.'
		}
	];

	let headingEl = $state<HTMLHeadingElement | null>(null);
	let previewEl = $state<HTMLHeadingElement | null>(null);
	let problemEl = $state<HTMLDivElement | null>(null);
	let typedKey = $state('');
	let keyError = $state<string | null>(null);
	let chosenKey = $state<string | null>(null);
	let kind = $state<UpdateDecisionKind>('approve');
	let isLocked = $state(false);
	let level = $state<TargetLevel>('tenant');
	let targetId = $state('');
	let targetError = $state<string | null>(null);
	/** The limit that was chosen in the list. Without one the server proposes. */
	let chosenLimit = $state<string | null>(null);
	let reason = $state('');
	let reasonProblem = $state<string | null>(null);

	let preview = $state.raw<DecisionPreview | null>(null);
	let allowSaveWithoutTenantExceptions = $state(false);
	let isStale = $state(false);
	let previewing = $state(false);
	let saving = $state(false);
	let problem = $state<string | null>(null);

	const offeredKeys = $derived(
		update
			? [
					{
						key: updateKey(update.update_id),
						label: 'Exactly this update',
						hint: 'Its identifier. The surest choice.'
					},
					...update.kbs.map((number) => ({
						key: kbKey(number),
						label: `Every update with the number KB${number}`,
						hint: 'Also those for other versions of Windows.'
					}))
				]
			: []
	);
	const key = $derived(
		withdraw?.key ?? (update ? (chosenKey ?? updateKey(update.update_id)) : null)
	);
	const mode = $derived(withdraw ? ('withdraw' as const) : kind);
	const blocked = $derived(preview ? blockedText(preview, mode) : null);
	const protection = $derived(preview?.protection ?? null);
	const needsProtectionSignature = $derived(
		protection !== null && protection.signed_script_mode && protection.needs_signature
	);
	const protectionBlocksSave = $derived(
		needsProtectionSignature &&
			(!allowSaveWithoutTenantExceptions || (protection?.unsignable_settings.length ?? 0) > 0)
	);
	const needsLimitChoice = $derived(mode === 'approve' && (preview?.effect.limits.length ?? 0) > 0);
	const title = $derived(
		withdraw
			? `Withdraw the decision about ${keyLabel(withdraw.key)}`
			: update
				? 'Decide about this update'
				: 'Decide about an update'
	);
	const confirmLabel = $derived(
		mode === 'withdraw'
			? 'Withdraw it'
			: mode === 'approve'
				? 'Approve it'
				: mode === 'hold'
					? 'Hold it'
					: 'Decline it'
	);

	onMount(() => headingEl?.focus());

	/** The button that was pressed was disabled meanwhile, and a disabled button loses the focus. */
	async function focusResult() {
		await tick();
		(problemEl ?? previewEl)?.focus();
	}

	/** What was seen no longer belongs to what is chosen. */
	function changed(keepsLimits = false) {
		problem = null;
		if (keepsLimits) {
			isStale = preview !== null;
			return;
		}
		preview = null;
		isStale = false;
		chosenLimit = null;
	}

	function limitOf(id: string | null) {
		const found = preview?.effect.limits.find((limit) => limitId(limit) === id);
		return {
			through_revision: found?.through_revision ?? null,
			released_through_ms: found?.released_through_ms ?? null
		};
	}

	/** Reads the form. `null` if something is missing, which it then says. */
	function readForm(): { key: string; target: ApiPolicyTarget | null } | null {
		const wanted = key ?? parseUpdateKey(typedKey);
		keyError =
			wanted === null ? 'Enter a number such as KB5031234, or an update’s whole identifier.' : null;
		const target = tenantId === null ? null : (fixedTarget ?? makeTarget(level, targetId));
		targetError = tenantId !== null && target === null ? 'Choose what it is for.' : null;
		return wanted === null || targetError !== null ? null : { key: wanted, target };
	}

	async function runPreview() {
		if (previewing || saving) return;
		const form = withdraw ? null : readForm();
		if (!withdraw && !form) return;
		previewing = true;
		problem = null;
		try {
			const decide = form && {
				kind: 'decide' as const,
				key: form.key,
				decision: kind,
				locked: isLocked,
				...(kind === 'approve' ? limitOf(chosenLimit) : limitOf(null))
			};
			const back = withdraw && { kind: 'withdraw' as const, decision_id: withdraw.id };
			let next: DecisionPreview | null = null;
			if (tenantId === null) {
				const body = back ?? decide;
				if (body) next = globalPreview(await consoleStore.api.previewGlobalUpdateDecision(body));
			} else {
				const body = back ?? (decide && form?.target ? { ...decide, target: form.target } : null);
				if (body)
					next = tenantPreview(await consoleStore.api.previewUpdateDecision(tenantId, body));
			}
			if (!next) return;
			preview = next;
			isStale = false;
			chosenLimit = limitId(next.limit);
		} catch (error) {
			if (error instanceof DuplicateSubmissionError) {
				problem = 'Another preview is still under way. Try again in a moment.';
				return;
			}
			if (isSilent(error)) return;
			// A limit that is gone must not be asked for again.
			if (error instanceof ConsoleApiError && error.code === 'update_not_reported') changed();
			problem = error instanceof ConsoleApiError ? refusalText(error) : 'Could not look at it.';
		} finally {
			previewing = false;
			void focusResult();
		}
	}

	async function save(event: SubmitEvent) {
		event.preventDefault();
		if (!preview || isStale || blocked || protectionBlocksSave || saving || previewing) return;
		reasonProblem = reasonError(reason);
		if (reasonProblem) {
			document.getElementById(`${ID}-reason`)?.focus();
			return;
		}
		const form = withdraw ? null : readForm();
		if (!withdraw && !form) return;
		// The page can close this panel, or open another one in its place, before the server has answered.
		const done = ondone;
		saving = true;
		problem = null;
		try {
			const notice = await send(preview, form, reason.trim());
			if (notice !== null) done(notice);
		} catch (error) {
			if (error instanceof DuplicateSubmissionError) {
				problem = 'Another decision is still being saved. Try again in a moment.';
				return;
			}
			if (isSilent(error)) return;
			if (error instanceof ConsoleApiError && error.status === 409) isStale = true;
			problem = error instanceof ConsoleApiError ? refusalText(error) : 'Could not save it.';
		} finally {
			saving = false;
			if (problem !== null) void focusResult();
		}
	}

	/** Sends the decision, or its end, and says what came of it. What it needs of the page is read before it waits. */
	async function send(
		seen: DecisionPreview,
		form: { key: string; target: ApiPolicyTarget | null } | null,
		words: string
	): Promise<string | null> {
		const api = consoleStore.api;
		const base = seen.base;
		const names = resolvers;
		const ending = withdraw && { id: withdraw.id, name: keyLabel(withdraw.key) };
		if (tenantId === null) {
			const globalBase = { reason: words, base_global_version: base.globalVersion };
			if (ending) {
				await api.withdrawGlobalUpdateDecision(ending.id, globalBase);
				return `Withdrawn for all tenants: ${ending.name}. PCs whose agent takes update policies are told.`;
			}
			if (!form) return null;
			const answer = await api.decideGlobalUpdate({
				...globalBase,
				key: form.key,
				decision: kind,
				locked: isLocked,
				...seenLimit(seen)
			});
			return `${decisionKindLabel(answer.decision.decision)} for all tenants: ${keyLabel(form.key)}. It goes to PCs whose agent takes update policies.`;
		}
		if (!('tenantRevision' in base)) return null;
		const tenantBase = {
			reason: words,
			base_tenant_revision: base.tenantRevision,
			base_global_version: base.globalVersion
		};
		if (ending) {
			const answer = await api.withdrawUpdateDecision(tenantId, ending.id, tenantBase);
			return `Withdrawn: ${ending.name}.${countsText(answer)}`;
		}
		if (!form?.target) return null;
		const answer = await api.decideUpdate(tenantId, {
			...tenantBase,
			key: form.key,
			target: form.target,
			decision: kind,
			locked: isLocked,
			...seenLimit(seen)
		});
		const lost = answer.refused_by ? ` ${voidedText(answer.refused_by)}` : '';
		return `${decisionKindLabel(answer.decision.decision)}: ${keyLabel(form.key)} for ${formatApiTarget(form.target, names)}.${countsText(answer)}${lost}`;
	}

	/** Exactly the limit that the preview judged. */
	function seenLimit(seen: DecisionPreview) {
		const isApproval = kind === 'approve';
		return {
			through_revision: isApproval ? seen.limit.through_revision : null,
			released_through_ms: isApproval ? seen.limit.released_through_ms : null
		};
	}

	function countsText(answer: { changed_devices: number; kept_devices: number }): string {
		const kept =
			answer.kept_devices > 0
				? ` ${pcs(answer.kept_devices)} could not be given a new policy yet.`
				: '';
		return ` ${pcs(answer.changed_devices)} got another policy.${kept}`;
	}

	function isSilent(error: unknown): boolean {
		return (
			error instanceof DuplicateSubmissionError ||
			error instanceof RequestCancelledError ||
			(error instanceof ConsoleApiError && error.status === 401)
		);
	}
</script>

<section class="panel stack" aria-labelledby={`${ID}-title`} data-testid={`${ID}-panel`}>
	<div class="row spread">
		<div>
			<h2 id={`${ID}-title`} tabindex="-1" bind:this={headingEl}>{title}</h2>
			{#if update}
				<p class="untrusted">{updateTitle(update)}</p>
				<p class="field-hint">{kbList(update)} · revision {update.revision}</p>
			{:else if withdraw}
				<p>
					<span class="badge">{decisionKindLabel(withdraw.decision)}</span>
					{withdraw.target ? formatApiTarget(withdraw.target, resolvers) : 'All tenants'}
				</p>
				<p class="field-hint untrusted">{withdraw.reason}</p>
			{/if}
		</div>
		<button type="button" class="button" disabled={saving} onclick={onclose}>Close</button>
	</div>

	{#if !withdraw}
		<form
			class="stack"
			novalidate
			aria-label="What to decide"
			onsubmit={(event) => {
				event.preventDefault();
				void runPreview();
			}}
		>
			{#if update}
				<div class="choices" role="radiogroup" aria-label="What it is about">
					{#each offeredKeys as offered (offered.key)}
						<div>
							<label class="check" for={`${ID}-key-${offered.key}`}>
								<input
									id={`${ID}-key-${offered.key}`}
									type="radio"
									name={`${ID}-key`}
									checked={key === offered.key}
									disabled={previewing || saving}
									aria-describedby={`${ID}-key-${offered.key}-hint`}
									onchange={() => {
										chosenKey = offered.key;
										changed();
									}}
								/>
								{offered.label}
							</label>
							<p id={`${ID}-key-${offered.key}-hint`} class="field-hint">{offered.hint}</p>
						</div>
					{/each}
				</div>
			{:else}
				<div class="field narrow">
					<label for={`${ID}-typed-key`}>KB number or update identifier</label>
					<input
						id={`${ID}-typed-key`}
						type="text"
						autocomplete="off"
						spellcheck="false"
						placeholder="KB5031234"
						maxlength="64"
						disabled={previewing || saving}
						aria-invalid={keyError ? 'true' : undefined}
						aria-describedby={keyError ? `${ID}-typed-key-error` : undefined}
						bind:value={typedKey}
						oninput={() => changed()}
					/>
					{#if keyError}
						<p id={`${ID}-typed-key-error`} class="field-error" role="alert">{keyError}</p>
					{/if}
				</div>
			{/if}

			<div class="choices" role="radiogroup" aria-label="Decision">
				{#each KINDS as choice (choice.kind)}
					<div>
						<label class="check" for={`${ID}-kind-${choice.kind}`}>
							<input
								id={`${ID}-kind-${choice.kind}`}
								type="radio"
								name={`${ID}-kind`}
								checked={kind === choice.kind}
								disabled={previewing || saving}
								aria-describedby={`${ID}-kind-${choice.kind}-hint`}
								onchange={() => {
									kind = choice.kind;
									changed();
								}}
							/>
							{choice.label}
						</label>
						<p id={`${ID}-kind-${choice.kind}-hint`} class="field-hint">{choice.hint}</p>
					</div>
				{/each}
			</div>

			{#if tenantId === null}
				<p>For <strong>every tenant</strong> on this server.</p>
			{:else if fixedTarget}
				<p>For <strong>{formatApiTarget(fixedTarget, resolvers)}</strong> alone.</p>
			{:else}
				<div class="form-grid">
					<TargetPicker
						bind:level
						bind:id={targetId}
						levels={['tenant', 'site', 'ring', 'tag', 'device']}
						{sites}
						{tags}
						{devices}
						{notes}
						error={targetError}
						disabled={previewing || saving}
						idPrefix={ID}
						onchange={() => changed()}
					/>
				</div>
			{/if}

			{#if canLock}
				<div>
					<label class="check" for={`${ID}-locked`}>
						<input
							id={`${ID}-locked`}
							type="checkbox"
							bind:checked={isLocked}
							disabled={previewing || saving}
							aria-describedby={`${ID}-locked-hint`}
							onchange={() => changed()}
						/>
						Lock it
					</label>
					<p id={`${ID}-locked-hint`} class="field-hint">
						Then no narrower level can decide otherwise. Only an administrator can end it.
					</p>
				</div>
			{/if}

			<div>
				<button type="submit" class="button" disabled={previewing || saving}>
					{previewing ? 'Looking…' : preview ? 'Preview again' : 'Preview'}
				</button>
			</div>
		</form>
	{:else if !preview}
		<div>
			<button type="button" class="button" disabled={previewing} onclick={() => void runPreview()}>
				{previewing ? 'Looking…' : 'Preview the withdrawal'}
			</button>
		</div>
	{/if}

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

	{#if preview}
		{const lines = $derived(notReached(preview.effect, preview.keptDevices))}
		<div class="stack preview" data-testid={`${ID}-preview`}>
			<h3 tabindex="-1" bind:this={previewEl}>What it would do</h3>
			<p role="status">
				It is for {pcs(preview.effect.device_count)}{preview.tenants
					? ` in ${preview.tenants.count.toLocaleString()} ${preview.tenants.count === 1 ? 'tenant' : 'tenants'}`
					: ''}. {pcs(preview.effect.offered_count)}
				{preview.effect.offered_count === 1 ? 'was' : 'were'} offered the update.
			</p>
			<p class="field-hint">
				{RINGS.map((ring) => `${ringLabel(ring)} ${preview?.effect.rings[ring] ?? 0}`).join(' · ')}
			</p>
			{#if preview.tenants?.hasMore}
				<div class="notice notice-warn">
					There are more tenants or PCs than were read here, so the real numbers are higher.
				</div>
			{/if}
			{#if preview.refusedBy}
				<div class="notice notice-critical" data-testid={`${ID}-refused`}>
					{voidedText(preview.refusedBy)}
				</div>
			{:else}
				{#each preview.effect.voided as voided (voided.level)}
					<div class="notice notice-warn">
						On {pcs(voided.device_count)} it would do nothing: a locked decision at the level “{policyLevelLabel(
							voided.level
						)}” is in force there.
					</div>
				{/each}
			{/if}
			{#if preview.current && !withdraw && !preview.isInForce}
				<div class="notice notice-info">
					It takes the place of a decision that is in force here: {decisionKindLabel(
						preview.current.decision
					)}{preview.current.locked ? ', locked' : ''}. That one moves to the history.
				</div>
			{/if}
			{#if mode === 'hold' || mode === 'decline'}
				<div class="notice notice-warn" data-testid={`${ID}-takes-over`}>{HOLD_WARNING}</div>
			{/if}
			{#if preview.outerEffect}
				<p>{outerEffectText(preview.outerEffect, mode === 'withdraw')}</p>
			{/if}

			{#if preview.protection}
				<ProtectionPreviewSection
					{tenantId}
					protection={preview.protection}
					canSignExceptions={canLock}
					idPrefix={ID}
					bind:allowSaveWithoutTenantExceptions
					disabled={saving || previewing}
					onsigned={() => void runPreview()}
				/>
			{/if}

			{#if lines.length > 0}
				<div class="notice notice-warn" data-testid={`${ID}-not-reached`}>
					<strong>What it does not reach, or not yet:</strong>
					<ul>
						{#each lines as line (line)}
							<li>{line}</li>
						{/each}
					</ul>
					{#if lines.length > 1}<p>One PC can be in several of these lines.</p>{/if}
				</div>
			{/if}

			{#if needsLimitChoice}
				<div role="radiogroup" aria-labelledby={`${ID}-limits`} class="choices">
					<h4 id={`${ID}-limits`}>How far the approval reaches</h4>
					<p class="field-hint">
						Reported by PCs. The one that most of them report is proposed: look at it before you
						choose another.
					</p>
					{#each preview.effect.limits as limit (limitId(limit))}
						{const id = $derived(limitId(limit))}
						{const caution = $derived(limitCaution(limit, preview?.effect.limits ?? []))}
						<div>
							<label class="check" for={`${ID}-limit-${id}`}>
								<input
									id={`${ID}-limit-${id}`}
									type="radio"
									name={`${ID}-limit`}
									checked={chosenLimit === id}
									disabled={previewing || saving}
									aria-describedby={caution ? `${ID}-limit-${id}-caution` : undefined}
									onchange={() => {
										chosenLimit = id;
										changed(true);
									}}
								/>
								{limitText(limit)} — reported by {pcs(limit.device_count)}
							</label>
							{#if caution}
								<p id={`${ID}-limit-${id}-caution`} class="field-hint">{caution}</p>
							{/if}
						</div>
					{/each}
					{#if preview.effect.limits_truncated}
						<p class="field-hint">There are more. These are the ones that most PCs report.</p>
					{/if}
				</div>
			{/if}

			{#if preview.effect.changes.length > 0}
				<h4 id={`${ID}-changes`}>What changes for which update</h4>
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div class="table-scroll" role="region" aria-labelledby={`${ID}-changes`} tabindex="0">
					<table class="data-table">
						<thead>
							<tr>
								<th scope="col">Update</th>
								<th scope="col">From</th>
								<th scope="col">To</th>
								<th scope="col" class="numeric">PCs</th>
							</tr>
						</thead>
						<tbody>
							{#each preview.effect.changes as change (`${change.update.update_id}:${change.update.revision}:${change.from}:${change.to}`)}
								<tr>
									<th scope="row" class="title-cell">
										<span class="untrusted">{updateTitle(change.update)}</span>
										<span class="field-hint">
											{kbList(change.update)} · revision {change.update.revision}
										</span>
									</th>
									<td>{patchDecisionLabel(change.from)}</td>
									<td>
										<span class={badgeClass(patchDecisionTone(change.to))}>
											{patchDecisionLabel(change.to)}
										</span>
									</td>
									<td class="numeric">{change.device_count.toLocaleString()}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
				{#if preview.effect.changes_truncated}
					<p class="field-hint">There are more changes. These are on the most PCs.</p>
				{/if}
			{:else}
				<p>For no update that a PC reported would anything change now.</p>
			{/if}

			{#if isStale}
				<div class="notice notice-warn" role="status" data-testid={`${ID}-stale`}>
					This preview no longer fits.
					<button
						type="button"
						class="button"
						disabled={previewing || saving}
						onclick={() => void runPreview()}
					>
						{previewing ? 'Looking…' : 'Look at a fresh preview'}
					</button>
				</div>
			{/if}

			{#if blocked}
				<div class="notice notice-info" data-testid={`${ID}-blocked`}>{blocked}</div>
			{:else}
				<form class="stack" novalidate aria-label="Confirm" onsubmit={save}>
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
							Kept with the decision and in the audit log.
						</p>
					</div>
					<div>
						<button
							type="submit"
							class="button {mode === 'approve' ? 'button-primary' : 'button-danger'}"
							disabled={isStale || saving || previewing || protectionBlocksSave}
						>
							{saving ? 'Saving…' : confirmLabel}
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
		gap: 0.75rem;
	}

	.row > * {
		min-width: 0;
	}

	.spread {
		justify-content: space-between;
	}

	.choices {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.5rem;
	}

	/* A long label stays beside its button on a phone. */
	.choices .check {
		flex-wrap: nowrap;
	}

	.form-grid {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 15rem), 1fr));
		align-items: start;
		gap: 1rem;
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

	h4 {
		margin: 0;
		font-size: 1rem;
		font-weight: 650;
	}

	ul {
		margin: 0.375rem 0 0;
		padding-left: 1.25rem;
		list-style: disc;
	}

	.untrusted {
		overflow-wrap: anywhere;
	}

	.title-cell {
		min-width: 14rem;
		white-space: normal;
	}

	.title-cell > span {
		display: block;
	}
</style>
