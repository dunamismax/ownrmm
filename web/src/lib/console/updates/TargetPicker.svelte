<script lang="ts">
	import type { DeviceSummary, SiteInfo, TagInfo } from '#lib/api/types.ts';
	import { ringLabel, shortId } from '../format.ts';
	import { RINGS } from '../update-policy.ts';
	import type { ListNotes, TargetLevel } from '../updates.ts';

	let {
		level = $bindable(),
		id = $bindable(),
		levels,
		sites,
		tags = [],
		devices,
		includesRevoked = false,
		notes = {},
		error = null,
		disabled = false,
		idPrefix,
		onchange = () => {}
	}: {
		level: TargetLevel;
		id: string;
		levels: ReadonlyArray<TargetLevel>;
		sites: ReadonlyArray<SiteInfo>;
		tags?: ReadonlyArray<TagInfo>;
		devices: ReadonlyArray<DeviceSummary>;
		/** An exception can be about a PC that was revoked, and a decision cannot. */
		includesRevoked?: boolean;
		notes?: ListNotes;
		error?: string | null;
		disabled?: boolean;
		idPrefix: string;
		onchange?: () => void;
	} = $props();

	const LEVEL_NAMES: Record<TargetLevel, string> = {
		tenant: 'All PCs of the tenant',
		site: 'One site',
		ring: 'One ring',
		tag: 'One tag',
		device: 'One PC'
	};

	const listNote = $derived(notes[level] ?? null);
	const choices = $derived.by((): Array<{ id: string; name: string }> => {
		switch (level) {
			case 'tenant':
				return [];
			case 'site':
				return sites.map((site) => ({ id: site.id, name: site.name }));
			case 'ring':
				return RINGS.map((ring) => ({ id: ring, name: ringLabel(ring) }));
			case 'tag':
				return tags.map((tag) => ({ id: tag.id, name: tag.name }));
			case 'device':
				return devices
					.filter((device) => includesRevoked || device.revoked_ms === null)
					.map((device) => ({
						id: device.id,
						name: `${device.hostname ?? `Unnamed (${shortId(device.id)})`}${device.revoked_ms === null ? '' : ' (revoked)'}`
					}));
		}
	});
</script>

<div class="field">
	<label for={`${idPrefix}-level`}>For</label>
	<select
		id={`${idPrefix}-level`}
		{disabled}
		value={level}
		onchange={(event) => {
			const chosen = levels.find((known) => known === event.currentTarget.value);
			if (!chosen) return;
			level = chosen;
			id = '';
			onchange();
		}}
	>
		{#each levels as known (known)}
			<option value={known}>{LEVEL_NAMES[known]}</option>
		{/each}
	</select>
</div>
{#if level !== 'tenant'}
	<div class="field">
		<label for={`${idPrefix}-target`}>Which</label>
		<select
			id={`${idPrefix}-target`}
			{disabled}
			value={id}
			aria-invalid={error ? 'true' : undefined}
			aria-describedby={[
				error ? `${idPrefix}-target-error` : '',
				listNote ? `${idPrefix}-target-note` : ''
			]
				.filter((one) => one !== '')
				.join(' ') || undefined}
			onchange={(event) => {
				id = event.currentTarget.value;
				onchange();
			}}
		>
			<option value="">
				{choices.length > 0 ? 'Choose one' : listNote ? 'None is listed' : 'There is none'}
			</option>
			{#each choices as choice (choice.id)}
				<option value={choice.id}>{choice.name}</option>
			{/each}
		</select>
		{#if error}
			<p id={`${idPrefix}-target-error`} class="field-error" role="alert">{error}</p>
		{/if}
		{#if listNote}
			<p id={`${idPrefix}-target-note`} class="field-hint">{listNote}</p>
		{/if}
	</div>
{/if}
