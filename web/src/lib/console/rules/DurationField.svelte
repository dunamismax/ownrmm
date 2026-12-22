<script lang="ts">
	import {
		DURATION_UNITS,
		formatDuration,
		type DurationDraft,
		type DurationUnit
	} from '#lib/console/rules.ts';

	let {
		id,
		label,
		hint,
		bounds,
		error,
		disabled = false,
		value = $bindable()
	}: {
		id: string;
		label: string;
		hint: string;
		bounds: { min: number; max: number };
		error?: string;
		disabled?: boolean;
		value: DurationDraft;
	} = $props();
</script>

<fieldset class="duration" aria-describedby="{id}-hint">
	<legend>{label}</legend>
	<div class="duration-row">
		<div class="field">
			<label for={id} class="sr-only">{label}: amount</label>
			<input
				{id}
				type="number"
				min="0"
				{disabled}
				aria-invalid={error ? 'true' : undefined}
				aria-describedby={error ? `${id}-error` : undefined}
				bind:value={value.amount}
			/>
		</div>
		<div class="field">
			<label for="{id}-unit" class="sr-only">{label}: unit</label>
			<select
				id="{id}-unit"
				{disabled}
				value={value.unit}
				onchange={(event) => {
					value.unit = event.currentTarget.value as DurationUnit;
				}}
			>
				{#each DURATION_UNITS as entry (entry.unit)}
					<option value={entry.unit}>{entry.unit}</option>
				{/each}
			</select>
		</div>
	</div>
	{#if error}<p id="{id}-error" class="field-error">{error}</p>{/if}
	<p id="{id}-hint" class="field-hint">
		{hint} From {bounds.min === 0 ? '0' : formatDuration(bounds.min)} to {formatDuration(
			bounds.max
		)}.
	</p>
</fieldset>

<style>
	.duration {
		display: grid;
		align-content: start;
		min-width: 0;
		margin: 0;
		padding: 0;
		gap: 0.375rem;
		border: 0;
	}

	.duration legend {
		padding: 0 0 0.375rem;
		font-size: 0.875rem;
		font-weight: 600;
	}

	.duration-row {
		display: grid;
		grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
		gap: 0.5rem;
	}

	.sr-only {
		position: absolute;
		width: 1px;
		height: 1px;
		padding: 0;
		margin: -1px;
		overflow: hidden;
		clip: rect(0, 0, 0, 0);
		white-space: nowrap;
		border: 0;
	}
</style>
