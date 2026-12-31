<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import { guides, repository } from '../../lib/guides.js';
	import type { LayoutProps } from './$types';
	import './docs.css';
	let { children }: LayoutProps = $props();
</script>

<svelte:head>
	<link rel="canonical" href="https://ownrmm.com{page.url.pathname}" />
	<meta property="og:image" content="https://ownrmm.com/social-card.png" />
</svelte:head>

<a href="#content" class="skip">Skip to content</a>
<header class="docs-header">
	<div class="wrap bar docs-bar">
		<a class="brand" href={resolve('/')}>
			<picture>
				<source srcset="/wordmark-dark.svg" media="(prefers-color-scheme: dark)" />
				<img src="/wordmark-light.svg" alt="OwnRMM" width="264" height="48" />
			</picture>
		</a>
		<a href={resolve('/docs')} class="button small docs-home">Documentation</a>
		<a href="#guide-navigation" class="button small docs-menu">Guide menu ↓</a>
	</div>
</header>
<div id="top" class="wrap docs">
	<aside id="guide-navigation">
		<nav aria-label="Guides">
			<p class="eyebrow">Guides</p>
			<a class="docs-menu" href={resolve('/docs')}>Documentation index</a>
			{#each guides as guide (guide.slug)}
				<a
					href={resolve('/docs/[guide]', { guide: guide.slug })}
					aria-current={guide.slug === page.params.guide ? 'page' : undefined}
				>
					{guide.label}
				</a>
			{/each}
		</nav>
		<nav aria-label="Project">
			<p class="eyebrow">Project</p>
			<a href="{resolve('/docs/[guide]', { guide: 'deploying' })}#windows-platforms-and-builds">
				Releases and platforms
			</a>
			<a href="{resolve('/docs/[guide]', { guide: 'deploying' })}#verify-a-signed-release">
				Verify a signed release
			</a>
			<a rel="external" href="{repository}/security/advisories">Public advisories</a>
			<a rel="external" href="{repository}/security/advisories/new">Report privately</a>
			<a rel="external" href="{repository}/blob/main/CONTRIBUTING.md#feedback-from-operators">
				Contribute a redacted lab reproduction
			</a>
		</nav>
	</aside>
	<main id="content">{@render children()}</main>
</div>
<footer class="wrap">
	<a href="#top">Back to top ↑</a>
	<a rel="external" href="{repository}/blob/main/SECURITY.md">Security reporting policy</a>
	<a href={resolve('/')}>OwnRMM home</a>
</footer>
