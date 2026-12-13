<script lang="ts">
	import { onMount } from 'svelte';
	import { resolve } from '$app/paths';
	import Wordmark from '#lib/design/Wordmark.svelte';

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
			<Wordmark />
			<span>Operator console</span>
		</h1>
		<p>
			This preview has no sign-in page yet. You can’t manage devices here. Its colours and
			components are on the <a href={resolve('/style')}>design kit</a> page.
		</p>
	</div>
</main>

<style>
	main {
		display: grid;
		min-height: 100dvh;
		place-items: center;
		padding: 3rem 1.5rem;
	}

	.intro {
		width: min(100%, 29rem);
		text-align: center;
	}

	.stage {
		display: flex;
		align-items: center;
		justify-content: center;
		gap: 0.75rem;
		color: var(--accent);
		font: 600 0.78rem/1.5 var(--font-mono);
		letter-spacing: 0.105em;
		text-transform: uppercase;
	}

	.stage::before {
		content: '';
		width: 0.52rem;
		aspect-ratio: 1;
		border-radius: 50%;
		background: currentColor;
		box-shadow: 0 0 0 5px var(--accent-soft);
	}

	h1 {
		margin-block: 2rem 1.25rem;
		font-size: clamp(1.5rem, 6vw, 2rem);
		font-weight: 650;
		letter-spacing: -0.04em;
	}

	h1 :global(img) {
		width: min(100%, 15rem);
		margin: 0 auto 0.75rem;
	}

	.intro > p:last-child {
		border-top: 1px solid var(--line);
		padding-top: 1.25rem;
		color: var(--muted);
		line-height: 1.7;
		text-wrap: pretty;
	}
</style>
