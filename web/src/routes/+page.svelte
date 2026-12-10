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

<main
	class="mx-auto flex min-h-dvh max-w-2xl flex-col justify-center gap-6 px-6 py-16"
	data-ready={ready}
>
	<p class="font-mono text-sm tracking-widest text-muted uppercase">Operator console</p>
	<h1 class="text-4xl font-semibold tracking-tight">OwnRMM</h1>
	<p class="text-lg">
		The console is not built yet. This page is the skeleton it will grow from: a static build under
		a strict Content-Security-Policy that loads nothing from any other origin.
	</p>
	<p class="border-t border-line pt-6 text-sm text-muted">
		Nothing here is connected to a server, and no device is managed from this page.
	</p>
</main>
