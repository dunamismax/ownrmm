<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import type { RuleInfo, RuleRunInfo, RuleSummary, TenantSigningInfo } from '#lib/api/types.ts';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import ConsoleShell from '#lib/console/ConsoleShell.svelte';
	import { badgeClass, formatDateTime } from '#lib/console/format.ts';
	import { canManageRules, canSeeRules } from '#lib/console/permissions.ts';
	import {
		describeRunResult,
		describeRunTrigger,
		describeStop,
		describeTarget,
		describeTrigger,
		formatDuration,
		formatInZone,
		ruleStatus,
		runState
	} from '#lib/console/rules.ts';
	import RuleEditor from '#lib/console/rules/RuleEditor.svelte';
	import { canSignRuns, ruleSignatureStatus } from '#lib/console/signing.ts';
	import SignRulePanel from '#lib/console/signing/SignRulePanel.svelte';
	import SignInView from '#lib/console/SignInView.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	let ready = $state(false);

	let rules = $state<RuleSummary[]>([]);
	let nextCursor = $state<string | null>(null);
	let loading = $state(false);
	let listError = $state<string | null>(null);

	let selected = $state<RuleInfo | null>(null);
	let runs = $state<RuleRunInfo[]>([]);
	let runsCursor = $state<string | null>(null);
	let loadingRuns = $state(false);
	let runsError = $state<string | null>(null);

	let editor = $state<{ rule: RuleInfo | null; key: number } | null>(null);
	let editorKey = 0;
	let changing = $state(false);
	let notice = $state<string | null>(null);
	let actionError = $state<string | null>(null);
	let deleteDialog: HTMLDialogElement | undefined = $state();
	let selectedHeading: HTMLHeadingElement | undefined = $state();
	let pageHeading: HTMLHeadingElement | undefined = $state();

	/** Whether this tenant runs signed scripts only, and whether anybody can sign now. `null` until it is known. */
	let signing = $state<TenantSigningInfo | null>(null);
	/** The rule that is being signed, as it was when somebody asked for it. */
	let signingRule = $state<RuleInfo | null>(null);

	let listSeq = 0;
	let ruleSeq = 0;
	let runsSeq = 0;
	let signingSeq = 0;
	/** The rule that a link named: opened once, in the tenant that is selected first. */
	let linkedRule: string | null = null;

	const session = $derived(consoleStore.session);
	const tenantId = $derived(consoleStore.selectedTenantId);
	const archived = $derived(consoleStore.selectedTenant?.archived ?? false);
	const canSee = $derived(canSeeRules(session, tenantId));
	const canManage = $derived(canManageRules(session, tenantId, archived));
	const signedOnly = $derived(signing?.signed_script_mode ?? false);
	const signable = $derived(canSignRuns(signing, Date.now()));
	const signatureStatus = $derived(ruleSignatureStatus(selected?.signature ?? null, Date.now()));
	/** Enabling it would be refused: the tenant wants a signature, and it has none that is good. */
	const mustSign = $derived(
		signedOnly &&
			(signatureStatus === 'none' ||
				signatureStatus === 'ended' ||
				selected?.signature?.signer === null ||
				selected?.stop?.reason === 'signature_refused')
	);
	const selectedZone = $derived(
		selected?.trigger.kind === 'schedule' ? selected.trigger.time_zone : 'UTC'
	);

	onMount(() => {
		ready = true;
		linkedRule = page.url.searchParams.get('rule');
		void consoleStore.ensureLoaded({ forceCheck: true });
	});

	$effect(() => {
		const tenant = tenantId;
		const allowed = consoleStore.status === 'signed_in' && canSee;
		listSeq += 1;
		ruleSeq += 1;
		runsSeq += 1;
		rules = [];
		nextCursor = null;
		loading = false;
		listError = null;
		editor = null;
		selected = null;
		runs = [];
		notice = null;
		actionError = null;
		signing = null;
		signingRule = null;
		signingSeq += 1;
		if (!allowed || tenant === null) return;
		void loadRules(tenant);
		void loadSigning(tenant);
		if (linkedRule !== null) {
			const linked = linkedRule;
			linkedRule = null;
			void openRule(tenant, linked);
		}
	});

	/** The words for a failure, or `null` for one that the page need not mention. */
	function explain(error: unknown, otherwise: string): string | null {
		if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError) {
			return null;
		}
		if (error instanceof ConsoleApiError) return error.status === 401 ? null : error.message;
		return otherwise;
	}

	async function loadSigning(tenant: string) {
		const seq = ++signingSeq;
		try {
			const found = await consoleStore.api.getTenantSigning(tenant);
			if (seq === signingSeq) signing = found;
		} catch (error) {
			if (seq === signingSeq) {
				actionError ??= explain(error, 'Could not load whether this tenant signs its rules.');
			}
		}
	}

	async function loadRules(tenant: string, after?: string) {
		const seq = ++listSeq;
		loading = true;
		listError = null;
		try {
			const found = await consoleStore.api.listRules(tenant, after);
			if (seq !== listSeq) return;
			const seen = new Set(after ? rules.map((rule) => rule.id) : []);
			rules = [...(after ? rules : []), ...found.items.filter((rule) => !seen.has(rule.id))];
			nextCursor = found.next_cursor;
		} catch (error) {
			if (seq === listSeq) listError = explain(error, 'Could not load the rules.');
		} finally {
			if (seq === listSeq) loading = false;
		}
	}

	async function openRule(tenant: string, ruleId: string, focus = true) {
		const seq = ++ruleSeq;
		actionError = null;
		signingRule = null;
		try {
			const rule = await consoleStore.api.getRule(tenant, ruleId);
			if (seq !== ruleSeq) return;
			show(rule);
			void loadRuns(tenant, ruleId);
			if (focus) {
				await tick();
				selectedHeading?.focus();
			}
		} catch (error) {
			if (seq !== ruleSeq) return;
			if (error instanceof ConsoleApiError && error.status === 404) {
				selected = null;
				actionError = 'This rule does not exist here, or has been deleted.';
			} else {
				actionError = explain(error, 'Could not load the rule.');
			}
		}
	}

	async function loadRuns(tenant: string, ruleId: string, after?: string) {
		const seq = ++runsSeq;
		loadingRuns = true;
		runsError = null;
		if (!after) {
			runs = [];
			runsCursor = null;
		}
		try {
			const found = await consoleStore.api.listRuleRuns(tenant, ruleId, after);
			if (seq !== runsSeq) return;
			const seen = new Set(runs.map((run) => run.id));
			runs = [...runs, ...found.items.filter((run) => !seen.has(run.id))];
			runsCursor = found.next_cursor;
		} catch (error) {
			if (seq === runsSeq) runsError = explain(error, 'Could not load the runs of this rule.');
		} finally {
			if (seq === runsSeq) loadingRuns = false;
		}
	}

	/** Shows a rule as the server has just answered it, in the list too. */
	function show(rule: RuleInfo) {
		selected = rule;
		rules = rules.map((item) => (item.id === rule.id ? rule : item));
	}

	function openEditor(rule: RuleInfo | null) {
		notice = null;
		signingRule = null;
		actionError = null;
		editorKey += 1;
		editor = { rule, key: editorKey };
	}

	async function closeEditor() {
		editor = null;
		await tick();
		(selectedHeading ?? pageHeading)?.focus();
	}

	async function handleSaved(rule: RuleInfo) {
		const tenant = tenantId;
		if (tenant === null) return;
		notice = editor?.rule ? `Saved “${rule.name}”.` : `Created “${rule.name}”.`;
		if (signedOnly && !rule.enabled && rule.signature === null) {
			notice += ' It is switched off until somebody signs it.';
		}
		actionError = null;
		ruleSeq += 1;
		show(rule);
		void loadRuns(tenant, rule.id);
		void loadRules(tenant);
		await closeEditor();
	}

	async function reloadIntoEditor() {
		const tenant = tenantId;
		const ruleId = editor?.rule?.id;
		if (tenant === null || !ruleId) return;
		editor = null;
		await openRule(tenant, ruleId);
		if (selected?.id === ruleId) openEditor(selected);
	}

	async function handleSigned(rule: RuleInfo) {
		const tenant = tenantId;
		signingRule = null;
		if (tenant === null || selected?.id !== rule.id) return;
		ruleSeq += 1;
		show(rule);
		notice = `Signed “${rule.name}”, and switched it on. It runs with your authority.`;
		actionError = null;
		void loadRuns(tenant, rule.id);
		await tick();
		selectedHeading?.focus();
	}

	async function closeSigning() {
		signingRule = null;
		await tick();
		selectedHeading?.focus();
	}

	/** What the list says beside the status, when somebody has to do something about a signature. */
	function signatureBadge(rule: RuleSummary): { label: string; tone: 'warn' | 'critical' } | null {
		switch (ruleSignatureStatus(rule.signature, Date.now())) {
			case 'none':
				return signedOnly && !rule.stop ? { label: 'Not signed', tone: 'warn' } : null;
			case 'ending':
				return { label: 'Signature ends soon', tone: 'warn' };
			case 'ended':
				return rule.stop ? null : { label: 'Signature ended', tone: 'critical' };
			case 'good':
				return null;
		}
	}

	async function toggleEnabled() {
		const tenant = tenantId;
		const rule = selected;
		if (tenant === null || !rule || changing) return;
		changing = true;
		notice = null;
		actionError = null;
		try {
			const changed = rule.enabled
				? await consoleStore.api.disableRule(tenant, rule.id)
				: await consoleStore.api.enableRule(tenant, rule.id, { revision: rule.revision });
			if (selected?.id !== rule.id) return;
			show(changed);
			notice = changed.enabled
				? `Enabled “${changed.name}”. It runs with your authority.`
				: `Disabled “${changed.name}”. Jobs it has made already are not cancelled.`;
			void loadRuns(tenant, rule.id);
		} catch (error) {
			const message = explain(error, 'Could not change the rule.');
			if (selected?.id !== rule.id || message === null) return;
			if (error instanceof ConsoleApiError && [404, 409].includes(error.status)) {
				await openRule(tenant, rule.id, false);
			}
			actionError ??= message;
		} finally {
			changing = false;
		}
	}

	async function confirmDelete() {
		const tenant = tenantId;
		const rule = selected;
		if (tenant === null || !rule || changing) return;
		changing = true;
		deleteDialog?.close();
		notice = null;
		actionError = null;
		try {
			await consoleStore.api.deleteRule(tenant, rule.id);
			if (selected?.id !== rule.id) return;
			ruleSeq += 1;
			runsSeq += 1;
			selected = null;
			runs = [];
			rules = rules.filter((item) => item.id !== rule.id);
			notice = `Deleted “${rule.name}”. Its jobs and the audit log keep what it did.`;
			await tick();
			pageHeading?.focus();
		} catch (error) {
			actionError = explain(error, 'Could not delete the rule.');
		} finally {
			changing = false;
		}
	}

	function nextRun(rule: RuleSummary): string {
		if (!rule.enabled) return 'None while it is off';
		if (rule.trigger.kind !== 'schedule') return 'When it is set off';
		if (rule.next_due_ms === null) return 'Not scheduled';
		return formatInZone(rule.next_due_ms, rule.trigger.time_zone);
	}
</script>

<svelte:head>
	<title>Rules · OwnRMM</title>
</svelte:head>

{#if consoleStore.status === 'signed_in' && session}
	<ConsoleShell current="/rules">
		<div class="heading-row">
			<div>
				<h1 tabindex="-1" bind:this={pageHeading}>Rules</h1>
				<p class="text-muted">
					A rule runs an approved script by itself: at set times, when a device enrolls, or when an
					alert opens.
				</p>
			</div>
			{#if canManage && editor === null}
				<button type="button" class="button button-primary" onclick={() => openEditor(null)}>
					New rule
				</button>
			{/if}
		</div>

		{#if archived}
			<div class="notice notice-warn" role="status">
				This tenant is archived. Its rules do not run and cannot be changed.
			</div>
		{/if}
		{#if notice}
			<div class="notice notice-ok" role="status">{notice}</div>
		{/if}
		{#if actionError}
			<div class="notice notice-critical" role="alert">{actionError}</div>
		{/if}

		{#if tenantId === null || !canSee}
			<section class="panel"><p class="text-muted">Select a tenant to see its rules.</p></section>
		{:else}
			{#if editor}
				{#key editor.key}
					<RuleEditor
						{tenantId}
						rule={editor.rule}
						signedOnly={signing?.signed_script_mode ?? null}
						onsaved={(saved) => void handleSaved(saved)}
						oncancel={() => void closeEditor()}
						onreload={() => void reloadIntoEditor()}
					/>
				{/key}
			{/if}

			<section class="section-grid" aria-labelledby="rules-heading">
				<div class="heading-row">
					<h2 id="rules-heading">Rules of this tenant</h2>
					<button
						type="button"
						class="button"
						disabled={loading}
						onclick={() => void loadRules(tenantId)}
					>
						Refresh rules
					</button>
				</div>
				{#if listError}
					<div class="notice notice-critical" role="alert">{listError}</div>
				{/if}
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div class="table-scroll" role="region" aria-labelledby="rules-heading" tabindex="0">
					<table class="data-table">
						<thead>
							<tr>
								<th scope="col">Name</th>
								<th scope="col">Status</th>
								<th scope="col">Set off</th>
								<th scope="col">Next run</th>
								<th scope="col">Devices</th>
								<th scope="col">Script</th>
								<th scope="col">Action</th>
							</tr>
						</thead>
						<tbody>
							{#each rules as rule (rule.id)}
								{const status = $derived(ruleStatus(rule))}
								{const signature = $derived(signatureBadge(rule))}
								<tr aria-selected={selected?.id === rule.id} data-rule-row={rule.id}>
									<th scope="row" class="wrap-cell">{rule.name}</th>
									<td>
										<div class="badges">
											<span class={badgeClass(status.tone)}>{status.label}</span>
											{#if signature}
												<span class={badgeClass(signature.tone)}>{signature.label}</span>
											{/if}
										</div>
									</td>
									<td class="wrap-cell">{describeTrigger(rule.trigger)}</td>
									<td class="wrap-cell">{nextRun(rule)}</td>
									<td class="wrap-cell">{describeTarget(rule.target, rule.target_name)}</td>
									<td class="wrap-cell">{rule.script_name} v{rule.script_version}</td>
									<td>
										<button
											type="button"
											class="button"
											disabled={editor !== null}
											aria-label="Open rule {rule.name}"
											onclick={() => void openRule(tenantId, rule.id)}
										>
											Open
										</button>
									</td>
								</tr>
							{:else}
								<tr>
									<td colspan="7" class="text-muted">
										{loading ? 'Loading rules…' : 'This tenant has no rules yet.'}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
				{#if nextCursor}
					<div class="row-actions">
						<button
							type="button"
							class="button"
							disabled={loading}
							onclick={() => void loadRules(tenantId, nextCursor ?? undefined)}
						>
							Load more rules
						</button>
					</div>
				{/if}
			</section>

			{#if selected && editor === null}
				{const status = $derived(ruleStatus(selected))}
				<section
					class="panel section-grid"
					aria-labelledby="rule-heading"
					data-testid="rule-detail"
					data-rule-id={selected.id}
				>
					<div class="heading-row">
						<div class="title-row">
							<h2 id="rule-heading" tabindex="-1" bind:this={selectedHeading}>{selected.name}</h2>
							<span class={badgeClass(status.tone)} data-testid="rule-status">{status.label}</span>
						</div>
						{#if canManage}
							<div class="row-actions">
								<button
									type="button"
									class="button"
									disabled={changing}
									onclick={() => openEditor(selected)}
								>
									Edit rule
								</button>
								{#if selected.enabled || !mustSign}
									<button
										type="button"
										class="button"
										disabled={changing}
										onclick={() => void toggleEnabled()}
									>
										{selected.enabled ? 'Disable rule' : 'Enable rule'}
									</button>
								{/if}
								{#if signable}
									<button
										type="button"
										class={['button', mustSign && 'button-primary']}
										disabled={changing || signingRule !== null}
										onclick={() => {
											notice = null;
											actionError = null;
											signingRule = selected;
										}}
									>
										{selected.signature ? 'Sign it again' : 'Sign rule'}
									</button>
								{/if}
								<button
									type="button"
									class="button button-danger"
									disabled={changing}
									onclick={() => deleteDialog?.showModal()}
								>
									Delete rule
								</button>
							</div>
						{/if}
					</div>

					{#if selected.stop}
						{const stop = $derived(describeStop(selected.stop.reason))}
						<div class="notice notice-critical stop" role="note" data-testid="rule-stop">
							<p>
								<strong>
									The server stopped this rule on {formatDateTime(selected.stop.stopped_ms)}.
								</strong>
								{stop.why}
							</p>
							<p><strong>What to do:</strong> {stop.what}</p>
						</div>
					{/if}

					{#if signatureStatus === 'ending' && selected.signature && !selected.stop}
						<div class="notice notice-warn" role="note" data-testid="rule-signature-warning">
							The signature ends on {formatDateTime(selected.signature.ends_ms)}. The rule then
							stops, and raises an alert, unless it is signed again before.
						</div>
					{/if}
					{#if selected.signature?.left_out}
						<div class="notice notice-warn" role="note" data-testid="rule-left-out">
							{selected.signature.left_out}
							{selected.signature.left_out === 1 ? 'device is' : 'devices are'} not covered by the signature:
							added later, or known by another name now. The rule does not run there until it is signed
							again.
						</div>
					{/if}
					{#if mustSign && !selected.stop && !selected.enabled}
						<div class="notice notice-info" role="note" data-testid="rule-must-sign">
							This tenant runs signed scripts only.
							{signable
								? 'Signing the rule switches it on.'
								: 'It has no list of signing keys that is good now, so the rule cannot be signed. See Signing keys on the Scripts page.'}
						</div>
					{/if}

					{#if signingRule && canManage}
						{#key signingRule.revision}
							<SignRulePanel
								{tenantId}
								rule={signingRule}
								onsigned={(rule) => void handleSigned(rule)}
								onclosed={() => void closeSigning()}
							/>
						{/key}
					{/if}

					<dl class="kv-grid">
						<div class="kv-item">
							<dt class="kv-label">Signature</dt>
							<dd class="kv-value" data-testid="rule-signature">
								{#if selected.signature}
									{selected.signature.signer ?? 'A key that is not on the list now'}
									(key <code>{selected.signature.key_id}</code>),
									{formatDateTime(selected.signature.signed_ms)} to {formatDateTime(
										selected.signature.ends_ms
									)}, for {selected.signature.every_device
										? 'every device of the tenant'
										: 'the devices it had then'}
								{:else}
									Not signed
								{/if}
							</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Set off</dt>
							<dd class="kv-value">{describeTrigger(selected.trigger)}</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Next run</dt>
							<dd class="kv-value" data-testid="rule-next-run">{nextRun(selected)}</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Devices</dt>
							<dd class="kv-value">{describeTarget(selected.target, selected.target_name)}</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Script</dt>
							<dd class="kv-value">
								{selected.script_name} v{selected.script_version}
								({selected.library === 'global' ? 'global library' : 'tenant library'})
							</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Parameters</dt>
							<dd class="kv-value" data-testid="rule-parameters">
								{#if selected.parameter_names.length === 0}
									None
								{:else if selected.parameters === null}
									{selected.parameter_names.join(', ')} (your role sees the names only)
								{:else}
									{#each Object.entries(selected.parameters) as [name, value] (name)}
										<div><code>{name}</code>: {value}</div>
									{/each}
								{/if}
							</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Cooldown</dt>
							<dd class="kv-value">{formatDuration(selected.cooldown_s)}</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Cutoff</dt>
							<dd class="kv-value">{selected.cutoff_runs} jobs for one device in 24 hours</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Lateness limit</dt>
							<dd class="kv-value">{formatDuration(selected.late_limit_s)}</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Wait for offline devices</dt>
							<dd class="kv-value">{formatDuration(selected.job_life_s)}</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Runs as operator</dt>
							<dd class="kv-value">
								{#if selected.author_operator_id === session.operator.id}
									You
								{:else}
									<code>{selected.author_operator_id}</code>
								{/if}
							</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Last changed</dt>
							<dd class="kv-value">
								{formatDateTime(selected.updated_ms)} (revision {selected.revision})
							</dd>
						</div>
					</dl>

					<div class="subpanel">
						<div class="heading-row">
							<h3 id="rule-runs-heading">Runs</h3>
							<button
								type="button"
								class="button"
								disabled={loadingRuns}
								onclick={() => selected && void openRule(tenantId, selected.id, false)}
							>
								Refresh runs
							</button>
						</div>
						{#if runsError}
							<div class="notice notice-critical" role="alert">{runsError}</div>
						{/if}
						<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
						<div
							class="table-scroll"
							role="region"
							aria-labelledby="rule-runs-heading"
							tabindex="0"
						>
							<table class="data-table" data-testid="rule-runs">
								<thead>
									<tr>
										<th scope="col">Recorded</th>
										<th scope="col">Set off by</th>
										<th scope="col">State</th>
										<th scope="col">Result</th>
									</tr>
								</thead>
								<tbody>
									{#each runs as run (run.id)}
										{const state = $derived(runState(run.state))}
										<tr data-rule-run={run.id}>
											<th scope="row">{formatDateTime(run.created_ms)}</th>
											<td class="wrap-cell">{describeRunTrigger(run.trigger, selectedZone)}</td>
											<td><span class={badgeClass(state.tone)}>{state.label}</span></td>
											<td class="wrap-cell">{describeRunResult(run)}</td>
										</tr>
									{:else}
										<tr>
											<td colspan="4" class="text-muted">
												{loadingRuns ? 'Loading runs…' : 'Nothing has set this rule off yet.'}
											</td>
										</tr>
									{/each}
								</tbody>
							</table>
						</div>
						<div class="row-actions">
							{#if runsCursor}
								<button
									type="button"
									class="button"
									disabled={loadingRuns}
									onclick={() =>
										selected && void loadRuns(tenantId, selected.id, runsCursor ?? undefined)}
								>
									Load older runs
								</button>
							{/if}
							<a href={resolve('/jobs')}>See the jobs of this tenant</a>
						</div>
					</div>
				</section>
			{/if}
		{/if}

		<dialog bind:this={deleteDialog} class="dialog" aria-labelledby="delete-rule-title">
			<div class="section-grid">
				<h2 id="delete-rule-title">Delete rule</h2>
				<p>
					<strong>{selected?.name ?? 'This rule'}</strong> will not run again. This cannot be undone.
					Jobs it has made already are not cancelled.
				</p>
				<div class="row-actions">
					<button type="button" class="button" onclick={() => deleteDialog?.close()}>
						Keep rule
					</button>
					<button
						type="button"
						class="button button-danger"
						disabled={changing}
						onclick={() => void confirmDelete()}
					>
						Confirm delete
					</button>
				</div>
			</div>
		</dialog>
	</ConsoleShell>
{:else if consoleStore.status === 'loading'}
	<main class="loading-page" data-ready={ready}>
		<p class="text-muted" role="status">Checking session…</p>
	</main>
{:else}
	<main data-ready={ready}>
		<SignInView />
	</main>
{/if}

<style>
	.loading-page {
		min-height: 100dvh;
		display: grid;
		place-items: center;
		padding: 2rem;
	}

	.section-grid {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1rem;
	}

	.heading-row {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-start;
		justify-content: space-between;
		gap: 1rem;
		min-width: 0;
	}

	.heading-row > div {
		min-width: 0;
		max-width: 100%;
		overflow-wrap: anywhere;
	}

	.title-row,
	.row-actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.75rem;
		min-width: 0;
		max-width: 100%;
	}

	.badges {
		display: flex;
		flex-wrap: wrap;
		gap: 0.375rem;
	}

	.stop {
		display: grid;
		gap: 0.375rem;
	}

	.subpanel {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.875rem;
		border-top: 1px solid var(--line);
		padding-top: 1rem;
	}

	.wrap-cell {
		white-space: normal;
		min-width: 9rem;
		max-width: 20rem;
		overflow-wrap: anywhere;
	}

	h1 {
		font-size: 2rem;
		font-weight: 650;
		letter-spacing: -0.03em;
		line-height: 1.2;
	}

	h2 {
		font-size: 1.25rem;
		font-weight: 650;
		line-height: 1.3;
		overflow-wrap: anywhere;
	}

	h3 {
		font-size: 1rem;
		font-weight: 650;
		line-height: 1.3;
	}
</style>
