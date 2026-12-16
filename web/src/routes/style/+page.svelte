<script lang="ts">
	import { onMount } from 'svelte';
	import { resolve } from '$app/paths';
	import { BACKGROUND, FOREGROUND } from '#lib/design/classes.ts';
	import {
		contrast,
		formatRatio,
		PAIRS,
		parseHex,
		readTokens,
		TEXT_MINIMUM,
		TOKENS,
		type Theme,
		type TokenName
	} from '#lib/design/contrast.ts';
	import ThemeSwitch from '#lib/design/ThemeSwitch.svelte';
	import tokensCss from '#lib/design/tokens.css?raw';

	// The values are read from tokens.css itself when the page is built, so this page cannot
	// show a colour the console does not use.
	const values = readTokens(tokensCss);

	function value(name: TokenName, theme: Theme): string {
		return values.get(name)?.[theme] ?? '';
	}

	function ratio(foreground: TokenName, background: TokenName, theme: Theme): string {
		const front = parseHex(value(foreground, theme));
		const back = parseHex(value(background, theme));
		return front && back ? formatRatio(contrast(front, back)) : '';
	}

	// Synthetic rows: no device, site or person here exists.
	const devices = [
		{
			name: 'FRONT-DESK-01',
			site: 'Harbour Street',
			status: 'ok',
			label: 'Online',
			free: '212.4',
			seen: '09:41:07'
		},
		{
			name: 'FRONT-DESK-02',
			site: 'Harbour Street',
			status: 'warn',
			label: 'Reboot pending',
			free: '48.0',
			seen: '09:40:52'
		},
		{
			name: 'LAB-WS-11',
			site: 'Mill Lane',
			status: 'critical',
			label: 'Protection off',
			free: '7.3',
			seen: '09:41:02'
		},
		{
			name: 'LAPTOP-0042',
			site: 'Mill Lane',
			status: 'offline',
			label: 'Offline',
			free: '120.9',
			seen: 'Yesterday'
		}
	] as const;

	const BADGE = {
		ok: 'badge badge-ok',
		warn: 'badge badge-warn',
		critical: 'badge badge-critical',
		offline: 'badge'
	} as const;

	// Set once the page's own script has run under the Content-Security-Policy.
	let ready = $state(false);
	let demoDialog: HTMLDialogElement | undefined = $state();

	onMount(() => {
		ready = true;
	});
</script>

<svelte:head>
	<title>Design kit · OwnRMM</title>
</svelte:head>

<a href="#style-main" class="skip-link">Skip to main content</a>
<main id="style-main" class="kit" tabindex="-1" data-ready={ready}>
	<header>
		<div>
			<p class="eyebrow"><a href={resolve('/')}>OwnRMM</a></p>
			<h1>Design kit</h1>
			<p class="lede">
				Every colour and component the console is built from, in the theme chosen here. The values
				come from <code>tokens.css</code>, and <code>docs/design.md</code> says how to use them.
			</p>
		</div>
		<ThemeSwitch />
	</header>

	<section aria-labelledby="colours">
		<h2 id="colours">Colour tokens</h2>
		<p>One name, two values. A component names a token and never a colour.</p>
		<!-- A region that scrolls must be reachable by keyboard (WCAG 2.2, 2.1.1). -->
		<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
		<div class="table-scroll" role="region" aria-labelledby="colours" tabindex="0">
			<table class="data-table">
				<thead>
					<tr>
						<th scope="col">Token</th>
						<th scope="col">Now</th>
						<th scope="col">Light</th>
						<th scope="col">Dark</th>
						<th scope="col">Used for</th>
					</tr>
				</thead>
				<tbody>
					{#each TOKENS as token (token.name)}
						<tr>
							<th scope="row"><code>--{token.name}</code></th>
							<td><span class="swatch {BACKGROUND[token.name]}" data-token={token.name}></span></td>
							<td><code>{value(token.name, 'light')}</code></td>
							<td><code>{value(token.name, 'dark')}</code></td>
							<td class="wrap">{token.use}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>

	<section aria-labelledby="contrast">
		<h2 id="contrast">Contrast</h2>
		<p>
			Every pairing a component may make, measured as WCAG 2.2 defines it. Text needs
			{TEXT_MINIMUM}:1; the edge of a control needs 3:1.
		</p>
		<!-- A region that scrolls must be reachable by keyboard (WCAG 2.2, 2.1.1). -->
		<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
		<div class="table-scroll" role="region" aria-labelledby="contrast" tabindex="0">
			<table class="data-table">
				<thead>
					<tr>
						<th scope="col">Pairing</th>
						<th scope="col">Now</th>
						<th scope="col" class="numeric">Light</th>
						<th scope="col" class="numeric">Dark</th>
						<th scope="col" class="numeric">Needs</th>
					</tr>
				</thead>
				<tbody>
					{#each PAIRS as pair (`${pair.foreground}/${pair.background}`)}
						<tr>
							<th scope="row">
								<code>{pair.foreground}</code> on <code>{pair.background}</code>
							</th>
							<td>
								<span
									class="sample {FOREGROUND[pair.foreground]} {BACKGROUND[pair.background]}"
									data-pair="{pair.foreground}/{pair.background}"
									data-minimum={pair.minimum}
								>
									{pair.minimum === TEXT_MINIMUM ? 'Sample 123' : '■ ■ ■'}
								</span>
							</td>
							<td class="numeric">{ratio(pair.foreground, pair.background, 'light')}</td>
							<td class="numeric">{ratio(pair.foreground, pair.background, 'dark')}</td>
							<td class="numeric">{pair.minimum.toFixed(1)}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>

	<section aria-labelledby="type">
		<h2 id="type">Type</h2>
		<p>
			The system's own fonts: nothing is downloaded. Secondary text is
			<span class="text-muted">muted</span>, a <a href={resolve('/style')}>link is underlined</a>,
			and an identifier is set in <code>monospace</code>.
		</p>
		<div class="panel specimens">
			<p class="specimen-1">Page title</p>
			<p class="specimen-2">Section heading</p>
			<p>Body text, at the reader's own size.</p>
			<p class="text-muted">Secondary text and hints.</p>
			<p><code>7f3c9a52-0b1e-4c6d-9a41-5d2e8c1f0b77</code></p>
		</div>
	</section>

	<section aria-labelledby="buttons">
		<h2 id="buttons">Buttons</h2>
		<p>One primary action on a view. A destructive action says what it destroys.</p>
		<div class="row">
			<button type="button" class="button button-primary">Run script</button>
			<button type="button" class="button">Cancel</button>
			<button type="button" class="button button-danger">Revoke device</button>
			<button type="button" class="button" disabled>Not available</button>
		</div>
	</section>

	<section aria-labelledby="fields">
		<h2 id="fields">Fields</h2>
		<p>A label above, a hint below, and an error in words beside the colour.</p>
		<form class="fields" onsubmit={(event) => event.preventDefault()}>
			<div class="field">
				<label for="kit-name">Site name</label>
				<input id="kit-name" type="text" autocomplete="off" aria-describedby="kit-name-hint" />
				<p class="field-hint" id="kit-name-hint">Shown to every operator of the tenant.</p>
			</div>
			<div class="field">
				<label for="kit-code">Code from your authenticator</label>
				<input
					id="kit-code"
					type="text"
					inputmode="numeric"
					autocomplete="off"
					value="12345"
					aria-invalid="true"
					aria-describedby="kit-code-error"
				/>
				<p class="field-error" id="kit-code-error">Enter the six digits shown now.</p>
			</div>
			<div class="field">
				<label for="kit-ring">Update ring</label>
				<select id="kit-ring">
					<option>Pilot</option>
					<option>Broad</option>
				</select>
			</div>
			<div class="field">
				<label for="kit-script">Diagnostic script</label>
				<textarea id="kit-script" class="code-input" rows="3" readonly
					>Get-Service WinDefend | Select-Object Name, Status</textarea
				>
			</div>
		</form>
	</section>

	<section aria-labelledby="status">
		<h2 id="status">Status</h2>
		<p>A status is its word. The colour and the dot repeat it.</p>
		<div class="row">
			<span class="badge badge-ok">Online</span>
			<span class="badge badge-warn">Reboot pending</span>
			<span class="badge badge-critical">Protection off</span>
			<span class="badge">Offline</span>
			<span class="badge badge-info">Update ready</span>
		</div>
	</section>

	<section aria-labelledby="table">
		<h2 id="table">Table</h2>
		<p>Numbers are right-aligned in digits of one width. The second row is selected.</p>
		<!-- A region that scrolls must be reachable by keyboard (WCAG 2.2, 2.1.1). -->
		<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
		<div class="table-scroll" role="region" aria-labelledby="table" tabindex="0">
			<table class="data-table">
				<thead>
					<tr>
						<th scope="col">Device</th>
						<th scope="col">Site</th>
						<th scope="col">Status</th>
						<th scope="col" class="numeric">Free disk (GB)</th>
						<th scope="col" class="numeric">Last seen</th>
					</tr>
				</thead>
				<tbody>
					{#each devices as device, index (device.name)}
						<tr aria-selected={index === 1}>
							<th scope="row">{device.name}</th>
							<td>{device.site}</td>
							<td><span class={BADGE[device.status]}>{device.label}</span></td>
							<td class="numeric">{device.free}</td>
							<td class="numeric">{device.seen}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>

	<section aria-labelledby="notices">
		<h2 id="notices">Notices and one-time secrets</h2>
		<p>Feedback is written in words beside its colour, and one-time secrets stay in monospace.</p>
		<div class="specimens">
			<div class="notice notice-ok" role="status">Passkey confirmed and added to your account.</div>
			<div class="notice notice-warn">
				A one-time code is accepted once. Wait for the next six digits if you just signed in.
			</div>
			<div class="notice notice-critical">
				This setup token is invalid, expired, or already used.
			</div>
			<div class="notice notice-info">
				Session step-up expires five minutes after your last verification.
			</div>
			<div class="secret-box">
				<span class="field-hint">Shown once (synthetic example)</span>
				<code class="secret-value">EXAMPLE-SETUP-TOKEN-NOT-A-REAL-SECRET-00000</code>
			</div>
		</div>
	</section>

	<section aria-labelledby="controls">
		<h2 id="controls">Navigation, skip link, checkboxes and dialog</h2>
		<p>
			The skip link appears on keyboard focus to bypass the top bar; navigation marks the current
			page; checkboxes keep a 2.5rem target; dialogs use native modal semantics.
		</p>
		<div class="row">
			<a href={resolve('/style')} class="nav-link" aria-current="page">Current page</a>
			<a href={resolve('/')} class="nav-link">Overview</a>
			<label class="check">
				<input type="checkbox" checked />
				Super administrator
			</label>
			<button type="button" class="button" onclick={() => demoDialog?.showModal()}>
				Preview dialog
			</button>
		</div>
		<dialog bind:this={demoDialog} class="dialog" aria-labelledby="kit-dialog-title">
			<div class="specimens">
				<h3 id="kit-dialog-title">Confirm your identity</h3>
				<p class="text-muted">Modal dialogs trap keyboard focus and close on Escape.</p>
				<div class="row">
					<button type="button" class="button button-primary" onclick={() => demoDialog?.close()}>
						Close preview
					</button>
				</div>
			</div>
		</dialog>
	</section>

	<section aria-labelledby="tabs-and-kv">
		<h2 id="tabs-and-kv">Tabs and key-value metadata</h2>
		<p>Section tabs mark the active panel, and key-value grids show structured device details.</p>
		<div class="specimens">
			<div class="tabs" role="tablist" aria-label="Sample device sections">
				<button type="button" class="tab" role="tab" aria-selected="true">Hardware</button>
				<button type="button" class="tab" role="tab" aria-selected="false">Services</button>
				<button type="button" class="tab" role="tab" aria-selected="false">Software</button>
			</div>
			<dl class="panel kv-grid">
				<div class="kv-item">
					<dt class="kv-label">Model</dt>
					<dd class="kv-value">ThinkCentre M70q (synthetic)</dd>
				</div>
				<div class="kv-item">
					<dt class="kv-label">Memory</dt>
					<dd class="kv-value">16.0 GiB</dd>
				</div>
				<div class="kv-item">
					<dt class="kv-label">TPM</dt>
					<dd class="kv-value">2.0</dd>
				</div>
			</dl>
		</div>
	</section>

	<section aria-labelledby="code-and-output">
		<h2 id="code-and-output">Script text and job output</h2>
		<p>
			Endpoint output and script text render strictly as plain text inside keyboard-focusable
			monospace regions; stderr is marked in words as well as colour.
		</p>
		<div class="specimens">
			<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
			<pre class="code-block" tabindex="0">Write-Output "Synthetic diagnostic check"</pre>
			<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
			<div class="output-log" role="region" aria-label="Sample job output" tabindex="0">
				<span class="output-stdout">Service WinDefend: Running </span><span class="output-stderr">
					[stderr] Warning: synthetic sample warning line
				</span>
			</div>
		</div>
	</section>
</main>

<style>
	.kit {
		width: min(100%, 64rem);
		margin-inline: auto;
		padding: 2.5rem 1.25rem 5rem;
	}

	header {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-end;
		justify-content: space-between;
		gap: 1.5rem;
		border-bottom: 1px solid var(--line);
		padding-bottom: 1.5rem;
	}

	.eyebrow {
		font: 600 0.78rem/1.5 var(--font-mono);
		letter-spacing: 0.105em;
		text-transform: uppercase;
	}

	h1,
	.specimen-1 {
		font-size: 2rem;
		font-weight: 650;
		letter-spacing: -0.03em;
		line-height: 1.2;
	}

	h2,
	.specimen-2 {
		font-size: 1.25rem;
		font-weight: 650;
		letter-spacing: -0.01em;
		line-height: 1.3;
	}

	.lede {
		max-width: 38rem;
		margin-top: 0.5rem;
		color: var(--muted);
		text-wrap: pretty;
	}

	section {
		margin-top: 2.75rem;
	}

	section > p {
		max-width: 44rem;
		margin-block: 0.375rem 1rem;
		color: var(--muted);
	}

	.row {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.75rem;
	}

	.fields {
		display: grid;
		gap: 1.25rem;
		max-width: 24rem;
	}

	.specimens {
		display: grid;
		gap: 0.75rem;
	}

	.swatch {
		display: block;
		width: 3rem;
		height: 1.5rem;
		border: 1px solid var(--line-strong);
		border-radius: var(--radius-control);
	}

	.sample {
		display: inline-block;
		padding: 0.125rem 0.625rem;
		border-radius: var(--radius-control);
		font-weight: 600;
	}

	.wrap {
		min-width: 16rem;
		white-space: normal;
	}
</style>
