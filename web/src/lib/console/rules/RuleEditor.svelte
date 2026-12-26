<script lang="ts">
	import { onMount, tick, untrack } from 'svelte';
	import type {
		DeviceRing,
		DeviceSummary,
		Page,
		RuleInfo,
		RuleWeekday,
		ScriptInfo,
		ScriptLibrary,
		ScriptParameter,
		ScriptVersionInfo,
		SiteInfo,
		TagInfo
	} from '#lib/api/types.ts';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import { interpreterLabel, isAgentRemoved, ringLabel, shortId } from '#lib/console/format.ts';
	import {
		browserTimeZone,
		buildRuleInput,
		draftFromRule,
		emptyRuleDraft,
		parameterDraft,
		refusedField,
		RULE_ALERT_KINDS,
		RULE_NAME_MAX_BYTES,
		RULE_TRIGGERS,
		RULE_WEEKDAYS,
		ruleLimitBounds,
		ruleTargetLevels,
		selectableScripts,
		timeZoneNames,
		versionProblem,
		withTrigger,
		type RuleField,
		type RuleFieldErrors,
		type RuleTargetLevel
	} from '#lib/console/rules.ts';
	import { consoleStore } from '#lib/console/store.svelte.ts';
	import DurationField from './DurationField.svelte';

	/** Pages read for one list of choices. A longer list says that it was cut. */
	const MAX_PAGES = 30;
	const RINGS: readonly DeviceRing[] = ['canary', 'standard', 'critical'];
	const FIELD_IDS: Record<RuleField, string> = {
		name: 'rule-name',
		weekdays: 'rule-weekday-monday',
		time: 'rule-time',
		time_zone: 'rule-time-zone',
		alert_kind: 'rule-alert-kind',
		target: 'rule-target',
		script: 'rule-script',
		version: 'rule-version',
		parameters: 'rule-parameters',
		cooldown: 'rule-cooldown',
		cutoff: 'rule-cutoff',
		late_limit: 'rule-late-limit',
		job_life: 'rule-job-life'
	};

	let {
		tenantId,
		rule,
		signedOnly = null,
		onsaved,
		oncancel,
		onreload
	}: {
		tenantId: string;
		/** The rule to edit as it was read, or `null` for a new one. */
		rule: RuleInfo | null;
		/**
		 * The tenant runs signed scripts only (MT-166): what is saved runs after it was signed. `null` while the page does not
		 * know, which can be longer than somebody needs to open this form.
		 */
		signedOnly?: boolean | null;
		onsaved: (saved: RuleInfo) => void;
		oncancel: () => void;
		onreload: () => void;
	} = $props();

	// The parent makes a new editor for another rule, so what it opens with is read once.
	const opened = untrack(() => rule);
	let draft = $state(opened ? draftFromRule(opened) : emptyRuleDraft(browserTimeZone()));
	const mustBeSigned = $derived(signedOnly === true && opened === null);
	// A new rule is saved switched off then (MT-170), also if the answer comes after the box was ticked. The words beside it
	// change with it. For another tenant, and for a rule that exists, the box is the operator's.
	$effect.pre(() => {
		if (mustBeSigned) draft.enabled = false;
	});
	const zones = timeZoneNames(opened?.trigger.kind === 'schedule' ? opened.trigger.time_zone : '');

	let scripts = $state<ScriptInfo[]>([]);
	let versions = $state<ScriptVersionInfo[]>([]);
	let sites = $state<SiteInfo[]>([]);
	let tags = $state<TagInfo[]>([]);
	let devices = $state<DeviceSummary[]>([]);
	let loadingChoices = $state(true);
	let loadingScripts = $state(true);
	let loadingVersions = $state(false);
	let choicesError = $state<string | null>(null);
	let cut = $state(false);

	let errors = $state<RuleFieldErrors>({});
	let formError = $state<string | null>(null);
	let changedMeanwhile = $state(false);
	let needsSignature = $state(false);
	let saving = $state(false);
	let headingEl: HTMLHeadingElement | undefined = $state();

	let scriptsSeq = 0;
	let versionsSeq = 0;

	const version = $derived(versions.find((item) => item.id === draft.versionId) ?? null);
	const scriptChoices = $derived(selectableScripts(scripts, opened?.script_id ?? ''));
	const activeDevices = $derived(
		devices.filter((device) => device.revoked_ms === null && !isAgentRemoved(device))
	);
	const levels = $derived(ruleTargetLevels(draft.kind));

	onMount(() => {
		headingEl?.focus();
		void loadTargets();
		void loadScripts(draft.library);
	});

	async function readAll<T>(read: (after?: string) => Promise<Page<T>>): Promise<T[]> {
		const items: T[] = [];
		let after: string | undefined;
		for (let page = 0; page < MAX_PAGES; page += 1) {
			const result = await read(after);
			items.push(...result.items);
			if (result.next_cursor === null) return items;
			after = result.next_cursor;
		}
		cut = true;
		return items;
	}

	function explainLoad(error: unknown) {
		if (error instanceof RequestCancelledError) return;
		if (error instanceof ConsoleApiError && error.status === 401) return;
		choicesError =
			error instanceof ConsoleApiError ? error.message : 'Could not load what a rule can use.';
	}

	async function loadTargets() {
		const api = consoleStore.api;
		try {
			[sites, tags, devices] = await Promise.all([
				readAll((after) => api.listSites(tenantId, after)),
				readAll((after) => api.listTags(tenantId, after === undefined ? undefined : Number(after))),
				readAll((after) => api.listTenantDevices(tenantId, { after }))
			]);
		} catch (error) {
			explainLoad(error);
		} finally {
			loadingChoices = false;
		}
	}

	async function loadScripts(library: ScriptLibrary) {
		const seq = ++scriptsSeq;
		const api = consoleStore.api;
		loadingScripts = true;
		scripts = [];
		versions = [];
		try {
			const found = await readAll((after) =>
				library === 'global' ? api.listGlobalScripts(after) : api.listTenantScripts(tenantId, after)
			);
			if (seq !== scriptsSeq) return;
			scripts = found;
			if (draft.scriptId !== '') void loadVersions(library, draft.scriptId);
		} catch (error) {
			if (seq === scriptsSeq) explainLoad(error);
		} finally {
			if (seq === scriptsSeq) loadingScripts = false;
		}
	}

	async function loadVersions(library: ScriptLibrary, scriptId: string) {
		const seq = ++versionsSeq;
		const api = consoleStore.api;
		loadingVersions = true;
		versions = [];
		try {
			const found = await readAll((after) => {
				const before = after === undefined ? undefined : Number(after);
				return library === 'global'
					? api.listGlobalScriptVersions(scriptId, before)
					: api.listTenantScriptVersions(tenantId, scriptId, before);
			});
			if (seq !== versionsSeq) return;
			versions = found;
			const kept = found.find((item) => item.id === draft.versionId);
			chooseVersion(kept ?? found.find((item) => versionProblem(item) === null) ?? null);
		} catch (error) {
			if (seq === versionsSeq) explainLoad(error);
		} finally {
			if (seq === versionsSeq) loadingVersions = false;
		}
	}

	function chooseVersion(next: ScriptVersionInfo | null) {
		draft.versionId = next?.id ?? '';
		draft.parameters = next ? parameterDraft(next, draft.parameters) : {};
	}

	function chooseLibrary(library: ScriptLibrary) {
		draft.library = library;
		draft.scriptId = '';
		draft.versionId = '';
		draft.parameters = {};
		versionsSeq += 1;
		loadingVersions = false;
		void loadScripts(library);
	}

	function chooseScript(scriptId: string) {
		draft.scriptId = scriptId;
		draft.versionId = '';
		draft.parameters = {};
		versions = [];
		versionsSeq += 1;
		loadingVersions = false;
		if (scriptId !== '') void loadVersions(draft.library, scriptId);
	}

	function toggleDay(day: RuleWeekday) {
		draft.weekdays = draft.weekdays.includes(day)
			? draft.weekdays.filter((item) => item !== day)
			: [...draft.weekdays, day];
	}

	function choicesOf(parameter: ScriptParameter): string[] {
		return parameter.type === 'boolean' ? ['true', 'false'] : (parameter.choices ?? []);
	}

	/** What ties a field to its error for a screen reader. */
	function described(field: RuleField, hint?: string) {
		const ids = [errors[field] ? `${FIELD_IDS[field]}-error` : null, hint ?? null];
		const describedBy = ids.filter((id) => id !== null).join(' ');
		return {
			'aria-invalid': errors[field] ? ('true' as const) : undefined,
			'aria-describedby': describedBy === '' ? undefined : describedBy
		};
	}

	async function showErrors(next: RuleFieldErrors) {
		errors = next;
		await tick();
		const first = (Object.keys(FIELD_IDS) as RuleField[]).find((field) => next[field]);
		if (first) document.getElementById(FIELD_IDS[first])?.focus();
	}

	/** What was changed is not signed yet, so it is saved without running (MT-170). */
	async function saveOff() {
		draft.enabled = false;
		await save();
	}

	async function submit(event: SubmitEvent) {
		event.preventDefault();
		await save();
	}

	async function save() {
		if (saving) return;
		errors = {};
		formError = null;
		changedMeanwhile = false;
		needsSignature = false;
		const built = buildRuleInput($state.snapshot(draft), version);
		if (!built.ok) {
			formError = 'The rule is not saved. Check the marked fields.';
			await showErrors(built.errors);
			return;
		}
		saving = true;
		try {
			const saved = opened
				? await consoleStore.api.saveRule(tenantId, opened.id, {
						revision: opened.revision,
						rule: built.rule
					})
				: await consoleStore.api.createRule(tenantId, built.rule);
			onsaved(saved);
		} catch (error) {
			if (error instanceof DuplicateSubmissionError) return;
			if (error instanceof RequestCancelledError) {
				if (error.reason === 'step_up_cancelled') formError = 'The rule is not saved.';
				return;
			}
			if (error instanceof ConsoleApiError) {
				if (error.status === 401) return;
				formError = error.message;
				changedMeanwhile = error.code === 'rule_changed';
				needsSignature = error.code === 'rule_needs_signature';
				const field = refusedField(error.code);
				saving = false;
				if (field) await showErrors({ [field]: error.message });
			} else {
				formError = 'Could not save the rule.';
			}
		} finally {
			saving = false;
		}
	}
</script>

{#snippet problem(field: RuleField)}
	{#if errors[field]}
		<p id="{FIELD_IDS[field]}-error" class="field-error">{errors[field]}</p>
	{/if}
{/snippet}

{#snippet parameterField(parameter: ScriptParameter)}
	{const id = $derived(`rule-parameter-${parameter.name}`)}
	<div class="field">
		<label for={id}>
			{parameter.name}
			{#if parameter.required}<span class="text-muted">(required)</span>{/if}
		</label>
		{#if parameter.type === 'boolean' || (parameter.type === 'choice' && parameter.choices)}
			<select
				{id}
				disabled={saving}
				aria-describedby={parameter.description ? `${id}-hint` : undefined}
				bind:value={draft.parameters[parameter.name]}
			>
				{#each choicesOf(parameter) as choice (choice)}
					<option value={choice}>{choice}</option>
				{/each}
			</select>
		{:else}
			<input
				{id}
				type="text"
				inputmode={parameter.type === 'integer' ? 'numeric' : undefined}
				autocomplete="off"
				disabled={saving}
				aria-describedby={parameter.description ? `${id}-hint` : undefined}
				bind:value={draft.parameters[parameter.name]}
			/>
		{/if}
		{#if parameter.description}
			<p id="{id}-hint" class="field-hint">{parameter.description}</p>
		{/if}
	</div>
{/snippet}

<section class="panel editor" aria-labelledby="rule-editor-heading" data-testid="rule-editor">
	<h2 id="rule-editor-heading" tabindex="-1" bind:this={headingEl}>
		{opened ? `Edit rule: ${opened.name}` : 'New rule'}
	</h2>

	{#if opened?.stop}
		<div class="notice notice-info" role="note">
			The server stopped this rule. Saving it clears that and makes you its author; tick “Enabled”
			below to start it again.
		</div>
	{/if}
	{#if choicesError}
		<div class="notice notice-critical" role="alert">{choicesError}</div>
	{/if}
	{#if cut}
		<div class="notice notice-warn" role="status">
			A list was too long to show whole, so some choices are missing below.
		</div>
	{/if}

	<form class="editor" onsubmit={submit} novalidate>
		<div class="field">
			<label for="rule-name">Name</label>
			<input
				id="rule-name"
				type="text"
				autocomplete="off"
				maxlength={RULE_NAME_MAX_BYTES}
				disabled={saving}
				{...described('name')}
				bind:value={draft.name}
			/>
			{@render problem('name')}
		</div>

		<fieldset class="group">
			<legend>What sets it off</legend>
			{#each RULE_TRIGGERS as entry (entry.kind)}
				<div>
					<label class="check">
						<input
							type="radio"
							name="rule-trigger"
							value={entry.kind}
							checked={draft.kind === entry.kind}
							disabled={saving}
							aria-describedby="rule-trigger-{entry.kind}-hint"
							onchange={() => {
								draft = withTrigger(draft, entry.kind);
								errors = {};
							}}
						/>
						{entry.label}
					</label>
					<p id="rule-trigger-{entry.kind}-hint" class="field-hint">{entry.hint}</p>
				</div>
			{/each}
		</fieldset>

		{#if draft.kind === 'schedule'}
			<fieldset class="group" {...described('weekdays')}>
				<legend>Days</legend>
				<div class="row">
					{#each RULE_WEEKDAYS as entry (entry.day)}
						<label class="check">
							<input
								id="rule-weekday-{entry.day}"
								type="checkbox"
								checked={draft.weekdays.includes(entry.day)}
								disabled={saving}
								onchange={() => toggleDay(entry.day)}
							/>
							{entry.label}
						</label>
					{/each}
				</div>
				{@render problem('weekdays')}
			</fieldset>
			<div class="form-grid">
				<div class="field">
					<label for="rule-time">Time of day</label>
					<input
						id="rule-time"
						type="time"
						disabled={saving}
						{...described('time')}
						bind:value={draft.time}
					/>
					{@render problem('time')}
				</div>
				<div class="field">
					<label for="rule-time-zone">Time zone</label>
					<select
						id="rule-time-zone"
						disabled={saving}
						{...described('time_zone', 'rule-time-zone-hint')}
						bind:value={draft.timeZone}
					>
						{#each zones as zone (zone)}
							<option value={zone}>{zone}</option>
						{/each}
					</select>
					{@render problem('time_zone')}
					<p id="rule-time-zone-hint" class="field-hint">
						The rule keeps this clock through summer time. A time that a clock change skips runs
						later that day, and one that comes twice runs once.
					</p>
				</div>
			</div>
		{:else if draft.kind === 'alert'}
			<div class="field">
				<label for="rule-alert-kind">Alert</label>
				<select
					id="rule-alert-kind"
					disabled={saving}
					{...described('alert_kind')}
					bind:value={draft.alertKind}
				>
					{#each RULE_ALERT_KINDS as entry (entry.kind)}
						<option value={entry.kind}>{entry.label}</option>
					{/each}
				</select>
				{@render problem('alert_kind')}
			</div>
		{/if}

		<div class="form-grid">
			<div class="field">
				<label for="rule-target-level">Devices</label>
				<select
					id="rule-target-level"
					disabled={saving}
					value={draft.level}
					onchange={(event) => {
						draft.level = event.currentTarget.value as RuleTargetLevel;
						delete errors.target;
					}}
				>
					{#each levels as entry (entry.level)}
						<option value={entry.level}>{entry.label}</option>
					{/each}
				</select>
			</div>
			{#if draft.level !== 'tenant'}
				<div class="field">
					{#if draft.level === 'site'}
						<label for="rule-target">Site</label>
						<select
							id="rule-target"
							disabled={saving}
							{...described('target')}
							bind:value={draft.siteId}
						>
							<option value="">{loadingChoices ? 'Loading sites…' : 'Choose a site'}</option>
							{#each sites as site (site.id)}
								<option value={site.id}>{site.name}</option>
							{/each}
						</select>
					{:else if draft.level === 'ring'}
						<label for="rule-target">Ring</label>
						<select
							id="rule-target"
							disabled={saving}
							{...described('target')}
							bind:value={draft.ring}
						>
							{#each RINGS as ring (ring)}
								<option value={ring}>{ringLabel(ring)}</option>
							{/each}
						</select>
					{:else if draft.level === 'tag'}
						<label for="rule-target">Tag</label>
						<select
							id="rule-target"
							disabled={saving}
							{...described('target')}
							bind:value={draft.tagId}
						>
							<option value="">{loadingChoices ? 'Loading tags…' : 'Choose a tag'}</option>
							{#each tags as tag (tag.id)}
								<option value={tag.id}>{tag.name}</option>
							{/each}
						</select>
					{:else}
						<label for="rule-target">Device</label>
						<select
							id="rule-target"
							disabled={saving}
							{...described('target')}
							bind:value={draft.deviceId}
						>
							<option value="">{loadingChoices ? 'Loading devices…' : 'Choose a device'}</option>
							{#each activeDevices as device (device.id)}
								<option value={device.id}>
									{device.hostname ?? 'Unnamed'} ({shortId(device.id)})
								</option>
							{/each}
						</select>
					{/if}
					{@render problem('target')}
				</div>
			{/if}
		</div>

		<div class="form-grid">
			<div class="field">
				<label for="rule-library">Script library</label>
				<select
					id="rule-library"
					disabled={saving}
					value={draft.library}
					onchange={(event) => chooseLibrary(event.currentTarget.value as ScriptLibrary)}
				>
					<option value="tenant">This tenant’s</option>
					<option value="global">Global</option>
				</select>
			</div>
			<div class="field">
				<label for="rule-script">Script</label>
				<select
					id="rule-script"
					disabled={saving}
					value={loadingScripts ? '' : draft.scriptId}
					onchange={(event) => chooseScript(event.currentTarget.value)}
					{...described('script')}
				>
					<option value="">{loadingScripts ? 'Loading scripts…' : 'Choose a script'}</option>
					{#each scriptChoices as script (script.id)}
						<option value={script.id}>
							{script.name}{script.archived_ms === null ? '' : ' (archived)'}
						</option>
					{/each}
				</select>
				{@render problem('script')}
			</div>
			<div class="field">
				<label for="rule-version">Version</label>
				<select
					id="rule-version"
					disabled={saving || draft.scriptId === ''}
					value={version?.id ?? ''}
					onchange={(event) =>
						chooseVersion(versions.find((item) => item.id === event.currentTarget.value) ?? null)}
					{...described('version', 'rule-version-hint')}
				>
					<option value="">{loadingVersions ? 'Loading versions…' : 'Choose a version'}</option>
					{#each versions as item (item.id)}
						{const reason = $derived(versionProblem(item))}
						<option value={item.id} disabled={reason !== null}>
							v{item.version} · {interpreterLabel(item.interpreter)}{reason ? ` · ${reason}` : ''}
						</option>
					{/each}
				</select>
				{@render problem('version')}
				<p id="rule-version-hint" class="field-hint">
					The rule keeps this version. It must be approved for technicians and take no secret.
				</p>
			</div>
		</div>

		{#if version && version.parameters.length > 0}
			<fieldset
				id="rule-parameters"
				class="group"
				tabindex="-1"
				{...described('parameters', 'rule-parameters-hint')}
			>
				<legend>Parameters</legend>
				<p id="rule-parameters-hint" class="field-hint">
					Enter no secret here. These values are kept with the rule, in the audit log and in each
					job.
				</p>
				{@render problem('parameters')}
				<div class="form-grid">
					{#each version.parameters.filter((item) => !item.secret) as parameter (parameter.name)}
						{@render parameterField(parameter)}
					{/each}
				</div>
			</fieldset>
		{/if}

		<div class="form-grid">
			<DurationField
				id="rule-cooldown"
				label="Cooldown"
				hint="How long this rule leaves a device alone after a job."
				bounds={ruleLimitBounds('cooldown', draft.kind)}
				error={errors.cooldown}
				disabled={saving}
				bind:value={draft.cooldown}
			/>
			<div class="field">
				<label for="rule-cutoff">Cutoff (jobs for one device in 24 hours)</label>
				<input
					id="rule-cutoff"
					type="number"
					min="2"
					max="100"
					disabled={saving}
					{...described('cutoff', 'rule-cutoff-hint')}
					bind:value={draft.cutoffRuns}
				/>
				{@render problem('cutoff')}
				<p id="rule-cutoff-hint" class="field-hint">
					When a device has had this many and is due once more, the server stops the rule and raises
					an alert. From 2 to 100.
				</p>
			</div>
			<DurationField
				id="rule-late-limit"
				label="Lateness limit"
				hint="How late a run may still start, for example after the server was down."
				bounds={ruleLimitBounds('late_limit', draft.kind)}
				error={errors.late_limit}
				disabled={saving}
				bind:value={draft.lateLimit}
			/>
			<DurationField
				id="rule-job-life"
				label="Wait for offline devices"
				hint="How long a job waits for a device that is offline. A schedule’s jobs end at its next run at the latest."
				bounds={ruleLimitBounds('job_life', draft.kind)}
				error={errors.job_life}
				disabled={saving}
				bind:value={draft.jobLife}
			/>
		</div>

		<label class="check">
			<input type="checkbox" disabled={saving || mustBeSigned} bind:checked={draft.enabled} />
			Enabled
		</label>
		<div aria-live="polite" data-testid="rule-editor-enabled-hint">
			{#if mustBeSigned}
				<p class="field-hint">
					This tenant runs signed scripts only. The rule is saved switched off. Sign it next, and
					that switches it on.
				</p>
			{:else}
				<p class="field-hint">
					The rule runs with your authority from the moment you save it. It stops if you are
					disabled or may no longer run scripts here.
					{#if signedOnly === null}
						If this tenant runs signed scripts only, it has to be signed first.
					{/if}
				</p>
			{/if}
		</div>
		{#if opened?.signature}
			<p class="field-hint" data-testid="rule-editor-signed">
				This rule is signed as it is now. If you change anything but its name, that signature is
				dropped and the rule has to be signed again.
			</p>
		{/if}

		{#if formError}
			<div class="notice notice-critical" role="alert" data-testid="rule-editor-error">
				<p>{formError}</p>
				{#if changedMeanwhile}
					<p>
						Reload it to see what it is now. What you entered here is then lost.
						<button type="button" class="button" onclick={onreload}>Reload rule</button>
					</p>
				{/if}
				{#if needsSignature}
					<p>
						<button type="button" class="button" disabled={saving} onclick={() => void saveOff()}>
							Save it switched off
						</button>
					</p>
				{/if}
			</div>
		{/if}

		<div class="row">
			<button type="submit" class="button button-primary" disabled={saving}>
				{saving ? 'Saving…' : opened ? 'Save rule' : 'Create rule'}
			</button>
			<button type="button" class="button" disabled={saving} onclick={oncancel}>Cancel</button>
		</div>
	</form>
</section>

<style>
	.editor {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1rem;
	}

	h2 {
		font-size: 1.25rem;
		font-weight: 650;
		line-height: 1.3;
		overflow-wrap: anywhere;
	}

	.group {
		display: grid;
		min-width: 0;
		margin: 0;
		padding: 0.75rem 1rem;
		gap: 0.625rem;
		border: 1px solid var(--line);
		border-radius: var(--radius-control);
	}

	.group legend {
		padding: 0 0.375rem;
		font-size: 0.875rem;
		font-weight: 600;
	}

	.row {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.75rem;
		min-width: 0;
	}

	.form-grid {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 15rem), 1fr));
		align-items: start;
		gap: 1rem;
	}
</style>
