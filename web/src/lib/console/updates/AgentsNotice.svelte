<script lang="ts">
	import type { Snippet } from 'svelte';
	import { consoleStore } from '../store.svelte.ts';
	import { agentsText, DEPENDS_ON_AGENT } from '../updates.ts';

	let {
		tenantId,
		more
	}: {
		/** `null` where it is about every tenant. */
		tenantId: string | null;
		/** What else belongs into it. */
		more?: Snippet;
	} = $props();

	/** `null` where there is nothing to say. Until the numbers are there, and if they cannot be read, what holds for any PC. */
	let text = $state<string | null>(DEPENDS_ON_AGENT);
	let turn = 0;

	$effect(() => {
		const mine = ++turn;
		text = DEPENDS_ON_AGENT;
		if (!tenantId) return;
		consoleStore.api
			.getUpdateAgents(tenantId)
			.then((counted) => {
				if (mine === turn) text = agentsText(counted);
			})
			.catch(() => {
				// The sentence that holds for any PC stays.
			});
	});
</script>

{#if text !== null || more}
	<div class="notice notice-warn" data-testid="updates-not-yet">
		{text}
		{@render more?.()}
	</div>
{/if}
