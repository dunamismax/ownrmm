<script lang="ts">
	import { onMount } from 'svelte';
	import {
		applyChoice,
		browserStorage,
		readChoice,
		THEME_CHOICES,
		type ThemeChoice
	} from './theme.ts';

	// Until the page's script has run, the choice shown is the one every page starts from.
	let choice = $state<ThemeChoice>('system');

	onMount(() => {
		choice = readChoice(browserStorage());
	});

	function choose(next: ThemeChoice) {
		choice = next;
		applyChoice(next, document.documentElement, browserStorage());
	}
</script>

<fieldset class="theme-switch">
	<legend>Theme</legend>
	{#each THEME_CHOICES as option (option.value)}
		<label>
			<input
				type="radio"
				name="theme"
				value={option.value}
				checked={choice === option.value}
				onchange={() => choose(option.value)}
			/>
			{option.label}
		</label>
	{/each}
</fieldset>
