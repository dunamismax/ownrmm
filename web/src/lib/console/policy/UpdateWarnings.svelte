<script lang="ts">
	import type { WindowsUpdateWarning } from '#lib/api/types.ts';
	import { updateWarningText } from '../update-policy.ts';

	let {
		warnings,
		title,
		testId
	}: { warnings: ReadonlyArray<WindowsUpdateWarning>; title: string; testId?: string } = $props();
</script>

{#if warnings.length > 0}
	<div class="notice notice-warn" role="status" data-testid={testId}>
		<strong>{title}</strong>
		<ul>
			{#each warnings as warning (warning)}
				<li>{updateWarningText(warning)}</li>
			{/each}
		</ul>
	</div>
{/if}

<style>
	ul {
		margin: 0.375rem 0 0;
		padding-left: 1.25rem;
		list-style: disc;
	}
</style>
