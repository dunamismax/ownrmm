<script lang="ts">
	import {
		MAX_NOTICE_BYTES,
		MAX_WINDOWS,
		newWindow,
		UPDATE_SETTINGS,
		WEEKDAYS,
		weekdayLabel,
		type UpdatePolicyDraft,
		type UpdateSettingSection,
		type UpdateSettingSpec,
		type Weekday
	} from '../update-policy.ts';

	let {
		draft = $bindable(),
		errors = {},
		disabled = false,
		idPrefix = 'update-policy-form',
		onchange = () => {}
	}: {
		draft: UpdatePolicyDraft;
		errors?: Record<string, string>;
		disabled?: boolean;
		idPrefix?: string;
		onchange?: () => void;
	} = $props();

	const SECTIONS: ReadonlyArray<{ id: UpdateSettingSection; title: string; hint: string }> = [
		{
			id: 'mode',
			title: 'Observe or patch',
			hint: 'Leave a setting on “Inherit” to take it from a wider level or the built-in value.'
		},
		{
			id: 'rings',
			title: 'Rings',
			hint: 'How long an update waits after its release on the PCs of each ring. A PC’s ring is set on its own page.'
		},
		{
			id: 'kinds',
			title: 'Kinds of update',
			hint: 'An excluded kind installs only if somebody approves the single update.'
		},
		{
			id: 'restart',
			title: 'Restarts and notices',
			hint: 'What somebody at a PC sees before a restart, and how long it can wait.'
		},
		{
			id: 'download',
			title: 'Downloads and licence terms',
			hint: 'What holds an update back on a single PC.'
		}
	];

	const byId = (path: string) => `${idPrefix}-${path.replaceAll(/[._]/g, '-')}`;

	function builtinText(spec: UpdateSettingSpec): string {
		return (
			spec.options?.find((option) => option.value === spec.builtin)?.label ??
			spec.builtin.toLocaleString()
		);
	}

	function isSet(path: string): boolean {
		const value = draft.scalars[path]?.value;
		return typeof value === 'number' || (typeof value === 'string' && value.trim() !== '');
	}

	function setValue(path: string, value: string) {
		draft.scalars[path] = {
			value,
			locked: value.trim() !== '' && draft.scalars[path]?.locked === true
		};
		onchange();
	}

	function setLock(path: string, locked: boolean) {
		draft.scalars[path] = { value: draft.scalars[path]?.value ?? '', locked };
		onchange();
	}

	function setWindows(isSetNow: boolean) {
		draft.windows = {
			isSet: isSetNow,
			locked: isSetNow && draft.windows.locked,
			list: isSetNow && draft.windows.list.length === 0 ? [newWindow([])] : draft.windows.list
		};
		onchange();
	}

	function addWindow() {
		draft.windows.list = [...draft.windows.list, newWindow(draft.windows.list)];
		onchange();
	}

	function removeWindow(id: number) {
		draft.windows.list = draft.windows.list.filter((window) => window.id !== id);
		onchange();
		// The button that had the focus is gone.
		document.getElementById(`${idPrefix}-windows-add`)?.focus();
	}

	function setDay(id: number, day: Weekday, isChosen: boolean) {
		draft.windows.list = draft.windows.list.map((window) =>
			window.id === id ? { ...window, days: { ...window.days, [day]: isChosen } } : window
		);
		onchange();
	}
</script>

<div class="policy-form-stack">
	{#each SECTIONS as section (section.id)}
		<section class="group-box" aria-labelledby={`${idPrefix}-${section.id}-heading`}>
			<div>
				<h3 id={`${idPrefix}-${section.id}-heading`}>{section.title}</h3>
				<p class="field-hint">{section.hint}</p>
			</div>
			<div class="settings-grid">
				{#each UPDATE_SETTINGS.filter((spec) => spec.section === section.id) as spec (spec.path)}
					{const inputId = $derived(byId(spec.path))}
					{const errorText = $derived(errors[spec.path] ?? null)}
					{const describedBy = $derived(
						[errorText ? `${inputId}-error` : '', spec.description ? `${inputId}-hint` : '']
							.filter((id) => id !== '')
							.join(' ') || undefined
					)}
					<div class="setting-card">
						<div class="field">
							<label for={inputId}>{spec.label}</label>
							{#if spec.options}
								<select
									id={inputId}
									{disabled}
									value={typeof draft.scalars[spec.path]?.value === 'string'
										? draft.scalars[spec.path]?.value
										: ''}
									aria-invalid={errorText ? 'true' : undefined}
									aria-describedby={describedBy}
									onchange={(event) => setValue(spec.path, event.currentTarget.value)}
								>
									<option value="">Inherit (built-in: {builtinText(spec)})</option>
									{#each spec.options as option (option.value)}
										<option value={option.value}>{option.label}</option>
									{/each}
								</select>
							{:else}
								<input
									id={inputId}
									type="number"
									inputmode="numeric"
									{disabled}
									min={spec.min}
									max={spec.max}
									step="1"
									placeholder={`Inherit (built-in: ${builtinText(spec)})`}
									value={draft.scalars[spec.path]?.value ?? ''}
									aria-invalid={errorText ? 'true' : undefined}
									aria-describedby={describedBy}
									oninput={(event) => setValue(spec.path, event.currentTarget.value)}
								/>
							{/if}
							{#if errorText}
								<p id={`${inputId}-error`} class="field-error" role="alert">{errorText}</p>
							{/if}
							{#if spec.description}
								<p id={`${inputId}-hint`} class="field-hint">{spec.description}</p>
							{/if}
						</div>
						<label class="check" for={`${inputId}-lock`}>
							<input
								id={`${inputId}-lock`}
								type="checkbox"
								checked={draft.scalars[spec.path]?.locked === true}
								disabled={disabled || !isSet(spec.path)}
								onchange={(event) => setLock(spec.path, event.currentTarget.checked)}
							/>
							Lock for narrower levels
						</label>
					</div>
				{/each}
			</div>

			{#if section.id === 'rings'}
				<div class="setting-card" role="group" aria-labelledby={`${idPrefix}-windows-heading`}>
					<h4 id={`${idPrefix}-windows-heading`}>Maintenance windows</h4>
					<p class="field-hint">
						Updates install by policy only in a window, in the PC’s own time. The list counts as a
						whole: a narrower level replaces all of it.
					</p>
					<label class="check" for={`${idPrefix}-windows-set`}>
						<input
							id={`${idPrefix}-windows-set`}
							type="checkbox"
							checked={draft.windows.isSet}
							{disabled}
							onchange={(event) => setWindows(event.currentTarget.checked)}
						/>
						Set the windows in this policy
					</label>
					{#if draft.windows.isSet}
						{#if draft.windows.list.length === 0}
							<p class="field-hint">
								An empty list: nothing installs by policy where this policy decides.
							</p>
						{/if}
						{#if errors.maintenance_windows}
							<p class="field-error" role="alert">{errors.maintenance_windows}</p>
						{/if}
						{#each draft.windows.list as window, index (window.id)}
							{const rowId = $derived(`${idPrefix}-window-${window.id}`)}
							{const key = $derived(`maintenance_windows.${window.id}`)}
							{const daysError = $derived(errors[`${key}.days`] ?? null)}
							{const startError = $derived(errors[`${key}.start`] ?? null)}
							{const lengthError = $derived(errors[`${key}.length`] ?? null)}
							<div class="window-row" role="group" aria-label={`Window ${index + 1}`}>
								<div
									class="days"
									role="group"
									aria-label="Days"
									aria-describedby={daysError ? `${rowId}-days-error` : undefined}
								>
									{#each WEEKDAYS as day (day)}
										<label class="check" for={`${rowId}-${day}`}>
											<input
												id={`${rowId}-${day}`}
												type="checkbox"
												checked={window.days[day]}
												aria-label={weekdayLabel(day)}
												{disabled}
												onchange={(event) => setDay(window.id, day, event.currentTarget.checked)}
											/>
											{weekdayLabel(day, true)}
										</label>
									{/each}
								</div>
								{#if daysError}
									<p id={`${rowId}-days-error`} class="field-error" role="alert">{daysError}</p>
								{/if}
								<div class="window-times">
									<div class="field">
										<label for={`${rowId}-start`}>Starts at</label>
										<input
											id={`${rowId}-start`}
											type="time"
											{disabled}
											aria-invalid={startError ? 'true' : undefined}
											aria-describedby={startError ? `${rowId}-start-error` : undefined}
											bind:value={window.start}
											oninput={onchange}
										/>
										{#if startError}
											<p id={`${rowId}-start-error`} class="field-error" role="alert">
												{startError}
											</p>
										{/if}
									</div>
									<div class="field">
										<label for={`${rowId}-length`}>Length (minutes)</label>
										<input
											id={`${rowId}-length`}
											type="number"
											inputmode="numeric"
											min="60"
											max="1440"
											step="1"
											{disabled}
											aria-invalid={lengthError ? 'true' : undefined}
											aria-describedby={lengthError ? `${rowId}-length-error` : undefined}
											bind:value={window.length}
											oninput={onchange}
										/>
										{#if lengthError}
											<p id={`${rowId}-length-error`} class="field-error" role="alert">
												{lengthError}
											</p>
										{/if}
									</div>
									<button
										type="button"
										class="button"
										{disabled}
										onclick={() => removeWindow(window.id)}
									>
										Remove window {index + 1}
									</button>
								</div>
								{#if errors[key]}
									<p class="field-error" role="alert">{errors[key]}</p>
								{/if}
							</div>
						{/each}
						<div class="row-actions">
							<button
								id={`${idPrefix}-windows-add`}
								type="button"
								class="button"
								disabled={disabled || draft.windows.list.length >= MAX_WINDOWS}
								onclick={addWindow}
							>
								Add a window
							</button>
							<label class="check" for={`${idPrefix}-windows-lock`}>
								<input
									id={`${idPrefix}-windows-lock`}
									type="checkbox"
									bind:checked={draft.windows.locked}
									{disabled}
									{onchange}
								/>
								Lock the windows for narrower levels
							</label>
						</div>
					{/if}
				</div>
			{/if}

			{#if section.id === 'restart'}
				<div class="setting-card">
					<label class="check" for={`${idPrefix}-notice-set`}>
						<input
							id={`${idPrefix}-notice-set`}
							type="checkbox"
							bind:checked={draft.notice.isSet}
							{disabled}
							{onchange}
						/>
						Set your own words for the notice
					</label>
					{#if draft.notice.isSet}
						<div class="field">
							<label for={`${idPrefix}-notice`}>Message of the notice</label>
							<textarea
								id={`${idPrefix}-notice`}
								rows="3"
								{disabled}
								aria-invalid={errors.notice_message ? 'true' : undefined}
								aria-describedby={errors.notice_message
									? `${idPrefix}-notice-error ${idPrefix}-notice-hint`
									: `${idPrefix}-notice-hint`}
								bind:value={draft.notice.text}
								oninput={onchange}></textarea>
							{#if errors.notice_message}
								<p id={`${idPrefix}-notice-error`} class="field-error" role="alert">
									{errors.notice_message}
								</p>
							{/if}
							<p id={`${idPrefix}-notice-hint`} class="field-hint">
								Plain text, at most {MAX_NOTICE_BYTES} bytes. The standard text stays beside it.
							</p>
						</div>
						<label class="check" for={`${idPrefix}-notice-lock`}>
							<input
								id={`${idPrefix}-notice-lock`}
								type="checkbox"
								bind:checked={draft.notice.locked}
								{disabled}
								{onchange}
							/>
							Lock for narrower levels
						</label>
					{/if}
				</div>
			{/if}
		</section>
	{/each}
</div>

<style>
	.policy-form-stack,
	.group-box,
	.setting-card,
	.window-row {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		min-width: 0;
		max-width: 100%;
	}

	.policy-form-stack {
		gap: 1.25rem;
	}

	.group-box {
		gap: 1rem;
		padding: 1.125rem;
		border: 1px solid var(--line);
		border-radius: var(--radius-panel);
		background-color: var(--surface);
	}

	h3,
	h4 {
		margin: 0;
		font-size: 1rem;
		font-weight: 650;
	}

	.settings-grid {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 17rem), 1fr));
		gap: 1rem;
		min-width: 0;
	}

	.setting-card {
		gap: 0.625rem;
		align-content: start;
		padding: 0.875rem;
		border: 1px solid var(--line);
		border-radius: var(--radius-control);
		background-color: var(--surface-raised);
	}

	.window-row {
		gap: 0.625rem;
		padding-top: 0.75rem;
		border-top: 1px solid var(--line);
	}

	.days,
	.window-times,
	.row-actions {
		display: flex;
		flex-wrap: wrap;
		gap: 0.375rem 1rem;
	}

	.window-times {
		align-items: end;
	}

	.row-actions {
		align-items: center;
	}
</style>
