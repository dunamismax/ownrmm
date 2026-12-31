<script lang="ts">
	import type { Part } from '../../../lib/server/guide';
	import { repository } from '../../../lib/guides.js';
	import type { PageProps } from './$types';
	let { data }: PageProps = $props();
</script>

<svelte:head>
	<title>OwnRMM: {data.title}</title>
	<meta name="description" content={data.description} />
</svelte:head>

{#snippet render(parts: Part[])}
	{#each parts as part, index (index)}
		{#if typeof part === 'string'}
			{part}
		{:else if part.tag === 'a'}
			<!-- Parsed Markdown covers validated fragments, local guides and external references. -->
			<!-- eslint-disable-next-line svelte/no-navigation-without-resolve -->
			<a href={part.href}>{@render render(part.children)}</a>
		{:else if part.tag === 'table'}
			<p class="table-hint">Scroll sideways for more columns →</p>
			<!-- Keyboard readers need to pan wide tables without a pointer. -->
			<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
			<div class="table-scroll" tabindex="0" role="region" aria-label="Scrollable table">
				<table>{@render render(part.children)}</table>
			</div>
		{:else if part.tag === 'ol'}
			<ol start={part.start}>{@render render(part.children)}</ol>
		{:else}
			<svelte:element this={part.tag} id={part.id}>{@render render(part.children)}</svelte:element>
		{/if}
	{/each}
{/snippet}

<div class="guide-meta">
	<p class="eyebrow">Lab guide · Pre-1.0</p>
	<a rel="external" href="{repository}/blob/main/docs/{data.slug}.md">View source</a>
</div>
<article>
	{@render render(data.body.slice(0, 1))}
	<!-- The security reference already includes a linked contents list. -->
	{#if data.slug !== 'security'}
		<details>
			<summary>On this page</summary>
			<ul>
				{#each data.sections as section (section.id)}
					<li><a href="#{section.id}">{section.label}</a></li>
				{/each}
			</ul>
		</details>
	{/if}
	{@render render(data.body.slice(1))}
</article>
