<script lang="ts">
	import { resolve } from '$app/paths';
	import { guides, repository } from '../../lib/guides.js';
</script>

<svelte:head>
	<title>OwnRMM: Documentation</title>
	<meta
		name="description"
		content="Self-host OwnRMM, verify and install the Windows agent, sign scripts and review the security model."
	/>
</svelte:head>

<p class="eyebrow">Windows · Pre-1.0</p>
<h1>Documentation</h1>
<p>
	Use disposable machines and synthetic data. The local server examples are for testing sign-in and
	recovery. Installing a release agent requires a separate, trusted setup.
</p>

<ul class="guide-list">
	{#each guides as guide (guide.slug)}
		<li>
			<a href={resolve('/docs/[guide]', { guide: guide.slug })}>{guide.label}</a>
			<p>{guide.description}</p>
		</li>
	{/each}
</ul>

<h2 id="support">Releases and platforms</h2>
<p>
	<strong>There is no supported public release yet.</strong> See the
	<a href="{resolve('/docs/[guide]', { guide: 'deploying' })}#windows-platforms-and-builds">
		Windows platforms and builds table
	</a> for x64 targets, unverified versions, unsigned CI builds and owner-signed lab versions. ARM64 remains
	unsupported.
</p>
<h2 id="review">Security review</h2>
<p>
	OwnRMM has had an <a rel="external" href="{repository}/blob/main/docs/security-review.md">
		internal security audit
	</a>. No independent third-party security review has been performed. The self-hosting kit and
	documentation still need review before 1.0, along with a repeat of the hostile-server tests on the
	release candidate.
</p>
