<script lang="ts">
	import {
		ASR_MODE_OPTIONS_ALL,
		ASR_MODE_OPTIONS_NO_WARN,
		ASR_RULES,
		EXCLUSION_SETS,
		SCALAR_SETTINGS,
		type AsrRuleModeValue,
		type DefenderPolicyDraft,
		type ExclusionSetKey,
		type ScalarSettingKey
	} from '../policy.ts';

	let {
		draft = $bindable(),
		errors = {},
		disabled = false,
		idPrefix = 'policy-form',
		onchange = () => {}
	}: {
		draft: DefenderPolicyDraft;
		errors?: Record<string, string>;
		disabled?: boolean;
		idPrefix?: string;
		onchange?: () => void;
	} = $props();

	let asrFilter = $state('');
	let showAsrRuleExclusions = $state(false);

	const coreSettings = SCALAR_SETTINGS.filter((s) => s.section === 'core');
	const cloudSettings = SCALAR_SETTINGS.filter((s) => s.section === 'cloud');
	const operationalSettings = SCALAR_SETTINGS.filter((s) => s.section === 'operations');

	const filteredAsrRules = $derived.by(() => {
		const q = asrFilter.trim().toLowerCase();
		if (q === '') return ASR_RULES;
		return ASR_RULES.filter(
			(rule) =>
				rule.name.toLowerCase().includes(q) || rule.guid.includes(q) || String(rule.number) === q
		);
	});

	const overriddenAsrCount = $derived(
		ASR_RULES.filter((rule) => (draft.asrRules[rule.guid]?.value ?? '') !== '').length
	);
	const configuredAsrRuleExclCount = $derived(
		ASR_RULES.filter((rule) => {
			const entry = draft.asrRuleExclusions[rule.guid];
			return entry !== undefined && (entry.text.trim() !== '' || entry.locked);
		}).length
	);

	function updateScalarValue(key: ScalarSettingKey, nextValue: string) {
		const current = draft.scalars[key];
		const isEmpty = nextValue.trim() === '';
		draft.scalars[key] = {
			value: nextValue,
			locked: isEmpty ? false : (current?.locked ?? false)
		};
		onchange();
	}

	function updateScalarLock(key: ScalarSettingKey, nextLocked: boolean) {
		const current = draft.scalars[key];
		if (!current) return;
		draft.scalars[key] = { ...current, locked: nextLocked };
		onchange();
	}

	function updateAsrValue(guid: string, nextValue: '' | AsrRuleModeValue) {
		const current = draft.asrRules[guid];
		draft.asrRules[guid] = {
			value: nextValue,
			locked: nextValue === '' ? false : (current?.locked ?? false)
		};
		onchange();
	}

	function updateAsrLock(guid: string, nextLocked: boolean) {
		const current = draft.asrRules[guid];
		if (!current) return;
		draft.asrRules[guid] = { ...current, locked: nextLocked };
		onchange();
	}

	function updateSetText(key: ExclusionSetKey, nextText: string) {
		const current = draft.sets[key];
		draft.sets[key] = { text: nextText, locked: current?.locked ?? false };
		onchange();
	}

	function updateSetLock(key: ExclusionSetKey, nextLocked: boolean) {
		const current = draft.sets[key];
		draft.sets[key] = { text: current?.text ?? '', locked: nextLocked };
		onchange();
	}

	function updateAsrRuleExclText(guid: string, nextText: string) {
		const current = draft.asrRuleExclusions[guid];
		draft.asrRuleExclusions[guid] = { text: nextText, locked: current?.locked ?? false };
		onchange();
	}

	function updateAsrRuleExclLock(guid: string, nextLocked: boolean) {
		const current = draft.asrRuleExclusions[guid];
		draft.asrRuleExclusions[guid] = { text: current?.text ?? '', locked: nextLocked };
		onchange();
	}

	function isScalarSet(key: ScalarSettingKey): boolean {
		const raw = draft.scalars[key]?.value;
		if (raw === null || raw === undefined) return false;
		if (typeof raw === 'number') return true;
		return raw.trim() !== '';
	}
</script>

<div class="policy-form-stack">
	<section class="group-box" aria-labelledby={`${idPrefix}-core-heading`}>
		<h3 id={`${idPrefix}-core-heading`} class="group-heading">Core protection &amp; enforcement</h3>
		<div class="group-body">
			<p class="field-hint">
				Leave any setting on “Inherit (unset)” to defer to wider cascade levels and built-in floors
				(DF-61). Locking a graded setting establishes a floor; locking a choice setting prevents
				narrower overrides (MT-56).
			</p>
			<div class="settings-grid">
				{#each coreSettings as spec (spec.key)}
					{const entry = $derived(draft.scalars[spec.key])}
					{const errorText = $derived(errors[spec.key] ?? null)}
					{const inputId = $derived(`${idPrefix}-${spec.key}`)}
					{const lockId = $derived(`${idPrefix}-${spec.key}-lock`)}
					{const errorId = $derived(`${idPrefix}-${spec.key}-error`)}
					{const hintId = $derived(`${idPrefix}-${spec.key}-hint`)}
					<div class="setting-card">
						<div class="field">
							<label for={inputId}>{spec.label}</label>
							<select
								id={inputId}
								{disabled}
								value={typeof entry?.value === 'string' ? entry.value : ''}
								aria-invalid={errorText ? 'true' : undefined}
								aria-describedby={errorText ? `${errorId} ${hintId}` : hintId}
								onchange={(event) =>
									updateScalarValue(spec.key, (event.currentTarget as HTMLSelectElement).value)}
							>
								<option value="">Inherit (unset · built-in: {spec.builtinValue})</option>
								{#each spec.options ?? [] as opt (opt.value)}
									<option value={opt.value}>{opt.label}</option>
								{/each}
							</select>
							{#if errorText}
								<p id={errorId} class="field-error" role="alert">{errorText}</p>
							{/if}
							<p id={hintId} class="field-hint">{spec.description}</p>
						</div>
						<label class="check" for={lockId}>
							<input
								id={lockId}
								type="checkbox"
								checked={entry?.locked === true}
								disabled={disabled || !isScalarSet(spec.key)}
								onchange={(event) =>
									updateScalarLock(spec.key, (event.currentTarget as HTMLInputElement).checked)}
							/>
							Lock for narrower levels
						</label>
					</div>
				{/each}
			</div>
		</div>
	</section>

	<section class="group-box" aria-labelledby={`${idPrefix}-cloud-heading`}>
		<h3 id={`${idPrefix}-cloud-heading`} class="group-heading">
			Cloud protection &amp; operational controls
		</h3>
		<div class="group-body">
			<div class="settings-grid">
				{#each [...cloudSettings, ...operationalSettings] as spec (spec.key)}
					{const entry = $derived(draft.scalars[spec.key])}
					{const errorText = $derived(errors[spec.key] ?? null)}
					{const inputId = $derived(`${idPrefix}-${spec.key}`)}
					{const lockId = $derived(`${idPrefix}-${spec.key}-lock`)}
					{const errorId = $derived(`${idPrefix}-${spec.key}-error`)}
					{const hintId = $derived(`${idPrefix}-${spec.key}-hint`)}
					<div class="setting-card">
						<div class="field">
							<label for={inputId}>{spec.label}</label>
							{#if spec.kind === 'integer'}
								<input
									id={inputId}
									type="number"
									inputmode="numeric"
									{disabled}
									min={spec.min}
									max={spec.max}
									step="1"
									placeholder={`Inherit (built-in: ${spec.builtinValue})`}
									value={entry?.value ?? ''}
									aria-invalid={errorText ? 'true' : undefined}
									aria-describedby={errorText ? `${errorId} ${hintId}` : hintId}
									oninput={(event) =>
										updateScalarValue(spec.key, (event.currentTarget as HTMLInputElement).value)}
								/>
							{:else}
								<select
									id={inputId}
									{disabled}
									value={typeof entry?.value === 'string' ? entry.value : ''}
									aria-invalid={errorText ? 'true' : undefined}
									aria-describedby={errorText ? `${errorId} ${hintId}` : hintId}
									onchange={(event) =>
										updateScalarValue(spec.key, (event.currentTarget as HTMLSelectElement).value)}
								>
									<option value="">Inherit (unset · built-in: {spec.builtinValue})</option>
									{#each spec.options ?? [] as opt (opt.value)}
										<option value={opt.value}>{opt.label}</option>
									{/each}
								</select>
							{/if}
							{#if errorText}
								<p id={errorId} class="field-error" role="alert">{errorText}</p>
							{/if}
							<p id={hintId} class="field-hint">{spec.description}</p>
						</div>
						<label class="check" for={lockId}>
							<input
								id={lockId}
								type="checkbox"
								checked={entry?.locked === true}
								disabled={disabled || !isScalarSet(spec.key)}
								onchange={(event) =>
									updateScalarLock(spec.key, (event.currentTarget as HTMLInputElement).checked)}
							/>
							Lock for narrower levels
						</label>
					</div>
				{/each}
			</div>
		</div>
	</section>

	<section class="group-box" aria-labelledby={`${idPrefix}-asr-heading`}>
		<h3 id={`${idPrefix}-asr-heading`} class="group-heading">
			Attack surface reduction rules ({overriddenAsrCount} of 19 overridden)
		</h3>
		<div class="group-body">
			<div class="asr-toolbar">
				<div class="field asr-filter">
					<label for={`${idPrefix}-asr-filter`}>Filter ASR rules</label>
					<input
						id={`${idPrefix}-asr-filter`}
						type="search"
						placeholder="Filter by rule number, name, or GUID"
						bind:value={asrFilter}
					/>
				</div>
				<p class="field-hint">
					Rules #2 and #11 do not support warn mode (DF-23). Mode order: off &lt; unmanaged &lt;
					audit &lt; warn &lt; block (DF-21).
				</p>
			</div>

			<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
			<div
				class="table-scroll"
				role="region"
				aria-label="Attack surface reduction rules"
				tabindex="0"
			>
				<table class="data-table">
					<thead>
						<tr>
							<th scope="col" class="numeric">#</th>
							<th scope="col">Rule</th>
							<th scope="col">Built-in</th>
							<th scope="col">Override mode</th>
							<th scope="col">Lock</th>
						</tr>
					</thead>
					<tbody>
						{#each filteredAsrRules as rule (rule.guid)}
							{const entry = $derived(draft.asrRules[rule.guid])}
							{const errorText = $derived(errors[`asr_rules.${rule.guid}`] ?? null)}
							{const selectId = $derived(`${idPrefix}-asr-${rule.number}`)}
							{const lockId = $derived(`${idPrefix}-asr-${rule.number}-lock`)}
							{const options = $derived(
								rule.supportsWarn ? ASR_MODE_OPTIONS_ALL : ASR_MODE_OPTIONS_NO_WARN
							)}
							<tr>
								<td class="numeric">{rule.number}</td>
								<th scope="row" class="wrap-cell">
									<div>{rule.name}</div>
									<div class="field-hint">
										<code>{rule.guid}</code>
										{#if rule.requiresCloud}
											· Requires cloud protection
										{/if}
										{#if !rule.supportsWarn}
											· No warn mode
										{/if}
									</div>
									{#if errorText}
										<p class="field-error" role="alert">{errorText}</p>
									{/if}
								</th>
								<td><span class="badge">{rule.builtinMode}</span></td>
								<td>
									<select
										id={selectId}
										class="table-select"
										{disabled}
										aria-label={`Mode for ASR rule #${rule.number}: ${rule.name}`}
										value={entry?.value ?? ''}
										aria-invalid={errorText ? 'true' : undefined}
										onchange={(event) =>
											updateAsrValue(
												rule.guid,
												(event.currentTarget as HTMLSelectElement).value as '' | AsrRuleModeValue
											)}
									>
										<option value="">Inherit</option>
										{#each options as opt (opt.value)}
											<option value={opt.value}>{opt.label}</option>
										{/each}
									</select>
								</td>
								<td>
									<label class="check compact-check" for={lockId}>
										<input
											id={lockId}
											type="checkbox"
											aria-label={`Lock ASR rule #${rule.number}: ${rule.name}`}
											checked={entry?.locked === true}
											disabled={disabled || (entry?.value ?? '') === ''}
											onchange={(event) =>
												updateAsrLock(rule.guid, (event.currentTarget as HTMLInputElement).checked)}
										/>
									</label>
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		</div>
	</section>

	<section class="group-box" aria-labelledby={`${idPrefix}-exclusions-heading`}>
		<h3 id={`${idPrefix}-exclusions-heading`} class="group-heading">Exclusions (allowlists)</h3>
		<div class="group-body">
			<p class="field-hint">
				Exclusions are additive across cascade levels (MT-55). Enter one entry per line. Adding any
				exclusion weakens Defender and requires step-up (MT-63). You may lock an empty set to forbid
				narrower levels from adding entries (MT-85).
			</p>
			<div class="sets-grid">
				{#each EXCLUSION_SETS as spec (spec.key)}
					{const entry = $derived(draft.sets[spec.key])}
					{const errorText = $derived(errors[spec.key] ?? null)}
					{const textareaId = $derived(`${idPrefix}-${spec.key}`)}
					{const lockId = $derived(`${idPrefix}-${spec.key}-lock`)}
					{const errorId = $derived(`${idPrefix}-${spec.key}-error`)}
					{const hintId = $derived(`${idPrefix}-${spec.key}-hint`)}
					<div class="setting-card">
						{#if spec.warning}
							<div class="notice notice-warn">{spec.warning}</div>
						{/if}
						<div class="field">
							<label for={textareaId}>{spec.label}</label>
							<textarea
								id={textareaId}
								class="code-input"
								rows="3"
								{disabled}
								placeholder={spec.placeholder}
								value={entry?.text ?? ''}
								aria-invalid={errorText ? 'true' : undefined}
								aria-describedby={errorText ? `${errorId} ${hintId}` : hintId}
								oninput={(event) =>
									updateSetText(spec.key, (event.currentTarget as HTMLTextAreaElement).value)}
							></textarea>
							{#if errorText}
								<p id={errorId} class="field-error" role="alert">{errorText}</p>
							{/if}
							<p id={hintId} class="field-hint">{spec.description}</p>
						</div>
						<label class="check" for={lockId}>
							<input
								id={lockId}
								type="checkbox"
								checked={entry?.locked === true}
								{disabled}
								onchange={(event) =>
									updateSetLock(spec.key, (event.currentTarget as HTMLInputElement).checked)}
							/>
							Lock set (block narrower additions)
						</label>
					</div>
				{/each}
			</div>

			<div class="per-rule-toggle">
				<button
					type="button"
					class="button"
					aria-expanded={showAsrRuleExclusions}
					onclick={() => {
						showAsrRuleExclusions = !showAsrRuleExclusions;
					}}
				>
					{showAsrRuleExclusions ? 'Hide' : 'Show'} per-rule ASR exclusions ({configuredAsrRuleExclCount}
					configured)
				</button>
				<span class="field-hint">
					Stored per DF-29; global ASR exclusions above apply to every rule immediately.
				</span>
			</div>

			{#if showAsrRuleExclusions}
				<div class="sets-grid">
					{#each ASR_RULES as rule (rule.guid)}
						{const entry = $derived(draft.asrRuleExclusions[rule.guid])}
						{const errorText = $derived(errors[`asr_rule_exclusions.${rule.guid}`] ?? null)}
						{const textareaId = $derived(`${idPrefix}-asrexcl-${rule.number}`)}
						{const lockId = $derived(`${idPrefix}-asrexcl-${rule.number}-lock`)}
						<div class="setting-card">
							<div class="field">
								<label for={textareaId}>ASR #{rule.number}: {rule.name}</label>
								<textarea
									id={textareaId}
									class="code-input"
									rows="2"
									{disabled}
									placeholder="One path per line"
									value={entry?.text ?? ''}
									aria-invalid={errorText ? 'true' : undefined}
									oninput={(event) =>
										updateAsrRuleExclText(
											rule.guid,
											(event.currentTarget as HTMLTextAreaElement).value
										)}></textarea>
								{#if errorText}
									<p class="field-error" role="alert">{errorText}</p>
								{/if}
							</div>
							<label class="check" for={lockId}>
								<input
									id={lockId}
									type="checkbox"
									checked={entry?.locked === true}
									{disabled}
									onchange={(event) =>
										updateAsrRuleExclLock(
											rule.guid,
											(event.currentTarget as HTMLInputElement).checked
										)}
								/>
								Lock per-rule exclusions
							</label>
						</div>
					{/each}
				</div>
			{/if}
		</div>
	</section>
</div>

<style>
	.policy-form-stack {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1.25rem;
		min-width: 0;
		max-width: 100%;
	}

	.group-box {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1rem;
		min-width: 0;
		width: 100%;
		max-width: 100%;
		margin: 0;
		padding: 1.125rem;
		border: 1px solid var(--line);
		border-radius: var(--radius-panel);
		background-color: var(--surface);
	}

	.group-body {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1rem;
		min-width: 0;
		max-width: 100%;
	}

	.group-heading {
		margin: 0;
		font-size: 1rem;
		font-weight: 650;
		color: var(--ink);
		overflow-wrap: anywhere;
	}

	.settings-grid {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 19rem), 1fr));
		gap: 1rem;
		min-width: 0;
	}

	.sets-grid {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 22rem), 1fr));
		gap: 1rem;
		min-width: 0;
	}

	.setting-card {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.5rem;
		align-content: start;
		min-width: 0;
		max-width: 100%;
		padding: 0.875rem;
		border: 1px solid var(--line);
		border-radius: var(--radius-control);
		background-color: var(--surface-raised);
	}

	.asr-toolbar {
		display: grid;
		gap: 0.5rem;
		min-width: 0;
	}

	.asr-filter {
		max-width: 24rem;
	}

	.wrap-cell {
		white-space: normal;
		min-width: 14rem;
	}

	.table-select {
		min-height: 2.5rem;
		padding: 0 0.625rem;
		border: 1px solid var(--line-strong);
		border-radius: var(--radius-control);
		background-color: var(--surface-sunken);
		color: var(--ink);
		font-size: 0.875rem;
	}

	.compact-check {
		justify-content: center;
	}

	.per-rule-toggle {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.75rem;
	}
</style>
