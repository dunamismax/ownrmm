<script lang="ts">
	const github = 'https://github.com/dunamismax/ownrmm';
	const codeberg = 'https://codeberg.org/dunamismax/ownrmm';
	// A literal, so the linter can see that every link built from it leaves the site.
	const tracker = 'https://github.com/dunamismax/ownrmm/blob/main/BUILD.md';
	const origin = 'https://ownrmm.com';
	const title = 'OwnRMM: self-hosted RMM for Windows';
	const description =
		'Open-source remote monitoring and management for small IT teams. See what OwnRMM does on Windows today and what is left before version 1.0.';

	const icons = {
		external: 'M5 19 19 5M6 5h13v13',
		down: 'M12 3v18m-7-7 7 7 7-7',
		branch:
			'M6 3v12m12-6c0 6-8 3-10 7M9 18a3 3 0 1 1-6 0 3 3 0 1 1 6 0ZM21 6a3 3 0 1 1-6 0 3 3 0 1 1 6 0Z',
		code: 'm7 6-6 6 6 6m10-12 6 6-6 6M14 3l-4 18',
		cube: 'm12 2 9 5v10l-9 5-9-5V7Zm0 10 9-5m-9 5L3 7m9 5v10',
		people:
			'M2 21v-2a5 5 0 0 1 5-5h4a5 5 0 0 1 5 5v2m-3-14a4 4 0 1 1-8 0 4 4 0 1 1 8 0Zm4-3a4 4 0 0 1 0 7m1 4q4 1 4 6',
		shield: 'M12 2Q7 5 3 5v6q0 7 9 11 9-4 9-11V5q-4 0-9-3Zm-4 10 3 3 5-6',
		server: 'M3 3h18v7H3zM3 14h18v7H3zM6 6.5h2m-2 11h2',
		agent: 'M2 4h20v13H2zM12 17v4m-5 0h10M5 11h4l2-4 3 7 2-3h3',
		console: 'M2 4h20v16H2zM6 9l3 3-3 3m6 0h5',
		database: 'M21 6a9 4 0 1 1-18 0 9 4 0 1 1 18 0Zm0 0v12a9 4 0 0 1-18 0V6m0 6a9 4 0 0 0 18 0'
	};
	const principles = [
		{ icon: 'code', name: 'Open source', text: 'MIT licensed' },
		{ icon: 'cube', name: 'Built in Rust', text: 'Server and agent' },
		{ icon: 'people', name: 'Multi-tenant', text: 'Isolated by design' },
		{ icon: 'shield', name: 'No telemetry', text: 'Your data stays yours' }
	] as const;
	const working = [
		{
			name: 'Inventory',
			text: 'Hardware, disks, software, services, local administrators, pending reboots and Windows 11 readiness for every machine.'
		},
		{
			name: 'Defender policy',
			text: 'The agent applies the Microsoft Defender settings you choose. It checks for drift every 15 to 60 minutes and repairs it, even when the server is offline.'
		},
		{
			name: 'Compliance',
			text: 'One screen shows which machines are compliant, drifting or failing, and the settings behind each result.'
		},
		{
			name: 'Scripts',
			text: 'Run PowerShell or CMD from a versioned library with typed parameters and a timeout, and watch the output arrive live.'
		},
		{
			name: 'Rules',
			text: 'Run an approved script at set times, when a machine enrolls or when an alert opens. A cooldown and a cutoff keep a repair from looping.'
		},
		{
			name: 'Alerts',
			text: 'Hear about low disk space, stopped services, new local administrators, unapproved remote-access tools or an unapproved Defender exclusion through Discord, Slack, ntfy, Pushover or your own webhook.'
		},
		{
			name: 'Audit log',
			text: 'Each tenant has an append-only record of who did what. Its entries are hash-chained, so a check finds an altered one.'
		}
	];
	const parts = [
		{
			icon: 'server',
			name: 'Rust server',
			text: 'Separate listeners handle agent and operator traffic. Every operator change is written to the audit log.'
		},
		{
			icon: 'agent',
			name: 'Device agent',
			text: 'A Windows service that connects out over TLS 1.3 and never listens. It keeps applying its last verified policy when the server is unreachable.'
		},
		{
			icon: 'console',
			name: 'Web console',
			text: 'Static files that load nothing from other sites. Operators sign in with a passkey, or a password and a one-time code.'
		},
		{
			icon: 'database',
			name: 'PostgreSQL 18',
			text: 'One database holds the job queue and audit trail. It enforces tenant boundaries on every tenant-owned row.'
		}
	] as const;
	const protections = [
		{
			name: 'A key for each device',
			text: 'Every machine generates its own Ed25519 key. A stolen enrollment token cannot impersonate an enrolled device.'
		},
		{
			name: 'A second check for sensitive actions',
			text: 'High-risk actions, such as running an unreviewed script, need an identity check from the last five minutes. The server enforces it.'
		},
		{
			name: 'Keys the server never has',
			text: 'Before 1.0, agents will update themselves only from releases signed offline, and by default run only scripts signed on your own PC. Someone who takes over the server will not be able to sign either.'
		}
	];
	const after = [
		'BitLocker, local administrator passwords, the firewall and USB storage as policy, with a CIS baseline and evidence for insurers.',
		'Applications patched in the same staged rings as Windows updates, installed software matched to known vulnerabilities, and Windows 11 upgrades.',
		'Files, services, event logs and the registry in the background, and a way to cut off a compromised machine.',
		'Windows Server roles and more backup tools.',
		'A PowerShell module and API, a security event stream, single sign-on, and an MCP server for the AI tool you choose. OwnRMM hosts no model of its own.',
		'Commands that each machine checks against your own passkey.'
	];
</script>

<svelte:head>
	<title>{title}</title>
	<meta name="description" content={description} />
	<link rel="canonical" href="{origin}/" />
	<meta property="og:type" content="website" />
	<meta property="og:site_name" content="OwnRMM" />
	<meta property="og:title" content={title} />
	<meta property="og:description" content={description} />
	<meta property="og:url" content="{origin}/" />
	<meta property="og:image" content="{origin}/social-card.png" />
	<meta property="og:image:type" content="image/png" />
	<meta property="og:image:width" content="1200" />
	<meta property="og:image:height" content="630" />
	<meta
		property="og:image:alt"
		content="OwnRMM. Self-hosted RMM for Windows. Four managed computers connect to one server."
	/>
	<meta name="twitter:card" content="summary_large_image" />
</svelte:head>

{#snippet icon(name: keyof typeof icons)}
	<svg
		viewBox="0 0 24 24"
		width="24"
		height="24"
		fill="none"
		stroke="currentColor"
		stroke-width="1.7"
		stroke-linecap="round"
		stroke-linejoin="round"
		aria-hidden="true"
	>
		<path d={icons[name]} />
	</svg>
{/snippet}

<a class="skip" href="#overview">Skip to content</a>
<header id="top">
	<div class="wrap bar">
		<a class="brand" href="#top">
			<picture>
				<source srcset="/wordmark-dark.svg" media="(prefers-color-scheme: dark)" />
				<img src="/wordmark-light.svg" alt="OwnRMM" width="264" height="48" />
			</picture>
		</a>
		<nav aria-label="Main">
			<a href="#architecture">Architecture</a>
			<a href="#security">Security</a>
			<a href="#roadmap">Roadmap</a>
			<a href="#source">Source</a>
		</nav>
		<a class="button small" href={tracker}>Build tracker {@render icon('external')}</a>
	</div>
</header>

<main id="overview">
	<div class="wrap hero">
		<div>
			<a class="eyebrow stage" href="#status">In development</a>
			<h1>
				<span class="sr-only">OwnRMM — </span>Self-hosted RMM<br />for
				<span class="accent">Windows.</span>
			</h1>
			<p>
				Open-source remote monitoring and management for small IT teams that want to host their own
				server and pay no per-device fees.
			</p>
			<div class="actions">
				<a class="button primary" href={github}>{@render icon('branch')} View on GitHub</a>
				<a class="button" href="#roadmap">See roadmap {@render icon('down')}</a>
			</div>
		</div>
		<picture>
			<source srcset="/hero-dark.svg" media="(prefers-color-scheme: dark)" />
			<img
				src="/hero-light.svg"
				width="720"
				height="550"
				alt="Two small machines, a laptop and a workstation, each connected to one OwnRMM server."
			/>
		</picture>
	</div>
	<div class="band">
		<ul class="wrap principles">
			{#each principles as item (item.name)}
				<li>
					{@render icon(item.icon)}
					<div><strong>{item.name}</strong>{item.text}</div>
				</li>
			{/each}
		</ul>
	</div>

	<section class="wrap block" id="today" aria-labelledby="today-heading">
		<p class="eyebrow">Working today</p>
		<h2 id="today-heading">From inventory to alerts.</h2>
		<p class="lead">
			The server, Windows agent and console run together on lab machines with Windows 10, Windows 11
			and Windows Server 2019. None of it is released yet.
		</p>
		<figure>
			<picture>
				<source srcset="/console-dark.png" media="(prefers-color-scheme: dark)" />
				<img
					src="/console-light.png"
					width="1920"
					height="1425"
					alt="The console’s device list: eight Windows machines at two sites, with their status, Windows version, agent version, update ring and last contact. Seven are online."
				/>
			</picture>
			<figcaption>The console’s device list, shown with made-up machines.</figcaption>
		</figure>
		<dl class="parts features">
			{#each working as item (item.name)}
				<div>
					<dt>{item.name}</dt>
					<dd>{item.text}</dd>
				</div>
			{/each}
		</dl>
	</section>

	<section class="wrap block" id="architecture" aria-labelledby="arch-heading">
		<p class="eyebrow">Architecture</p>
		<h2 id="arch-heading">
			<span class="sr-only">Architecture — </span>Two programs. One database.
		</h2>
		<p class="lead">
			One Rust server, a small agent on each device, and PostgreSQL for storage and job scheduling.
			There is no message broker or cache to run.
		</p>
		<dl class="parts">
			{#each parts as part (part.name)}
				<div>
					<dt>{@render icon(part.icon)}{part.name}</dt>
					<dd>{part.text}</dd>
				</div>
			{/each}
		</dl>
	</section>

	<section class="security" id="security" aria-labelledby="security-heading">
		<div class="wrap split block">
			<div>
				<p class="eyebrow">Security model</p>
				<h2 id="security-heading"><span id="contained">What if someone gets in?</span></h2>
				<p class="lead">
					An RMM runs commands with system privileges. The design limits what a stolen credential,
					device or server can do.
				</p>
				<a class="text-link" href="{github}/blob/main/docs/spec/threat-model.md">
					Read the threat model {@render icon('external')}
				</a>
			</div>
			<dl class="rows">
				{#each protections as item (item.name)}
					<div>
						<dt>{item.name}</dt>
						<dd>{item.text}</dd>
					</div>
				{/each}
			</dl>
		</div>
	</section>

	<section class="wrap split block" id="roadmap" aria-labelledby="roadmap-heading">
		<div>
			<p class="eyebrow">Roadmap</p>
			<h2 id="roadmap-heading">Built for Windows.</h2>
			<p class="lead">
				Version 1.0 must hold up against a server made deliberately hostile. It also needs a load
				test, a security audit and at least 30 days alongside the tools it will replace.
			</p>
			<a class="text-link" href={tracker}>Follow the build {@render icon('external')}</a>
		</div>
		<div class="timeline">
			<section id="status">
				<h2>Project status</h2>
				<p>
					<strong>There is nothing to install yet.</strong> Inventory, scripts, alerts and Defender
					enforcement <a href="#today">work in the lab</a>. Windows Update comes next.
				</p>
			</section>
			<section id="does">
				<h2>Still to build for 1.0</h2>
				<ul>
					<li>
						Windows updates in staged rings, with approvals, maintenance windows, reboot notices and
						patch timing reports.
					</li>
					<li>Signed scripts, on by default, and a signed Windows installer and agent updates.</li>
					<li>Machines that refuse weaker security policy unless a person signed it.</li>
					<li>An interactive shell, RustDesk launch and backup job monitoring.</li>
					<li>A Docker Compose kit and documentation for self-hosters.</li>
				</ul>
			</section>
			<section id="after">
				<h2>After version 1.0</h2>
				<p>
					More Windows hardening comes next, followed by application patching. No macOS or Linux
					agent is planned.
				</p>
				<details>
					<summary>Explore the road to 2.0</summary>
					<ul>
						{#each after as item (item)}
							<li>{item}</li>
						{/each}
					</ul>
				</details>
				<a class="text-link" href="{tracker}#road-to-20">
					Full release plan {@render icon('external')}
				</a>
			</section>
		</div>
	</section>

	<section class="band" id="source" aria-labelledby="source-heading">
		<div class="wrap split block">
			<div>
				<h2 id="source-heading">Source code</h2>
				<p class="lead">
					One edition, written from scratch and released under the <a
						href="{github}/blob/main/LICENSE"
					>
						MIT License
					</a>. Both repositories carry the same code.
				</p>
			</div>
			<div class="repositories">
				<a href={github}>github.com/dunamismax/ownrmm {@render icon('external')}</a>
				<a href={codeberg}>codeberg.org/dunamismax/ownrmm {@render icon('external')}</a>
			</div>
		</div>
	</section>
</main>
<footer class="wrap">
	<a href="#top">OwnRMM ↑</a>
	<p>This site uses no JavaScript, cookies or analytics. All assets load from this origin.</p>
</footer>
