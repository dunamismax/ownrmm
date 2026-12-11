<script lang="ts">
	import { onMount } from 'svelte';

	// Set in the browser once the page's own script has run, so the browser tests can tell a
	// working console from a prerendered page whose script the Content-Security-Policy refused.
	let ready = $state(false);

	onMount(() => {
		ready = true;
	});
</script>

<svelte:head>
	<title>OwnRMM</title>
</svelte:head>

<main data-ready={ready}>
	<div class="intro">
		<p class="stage">In development</p>
		<h1>
			<picture>
				<source srcset="/wordmark-dark.svg" media="(prefers-color-scheme: dark)" />
				<img src="/wordmark-light.svg" alt="OwnRMM" width="264" height="48" />
			</picture>
			<span>Operator console</span>
		</h1>
		<p>This preview has no connection to a server. You can’t sign in or manage devices here yet.</p>
	</div>
</main>
