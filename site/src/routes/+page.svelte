<script lang="ts">
	const github = 'https://github.com/dunamismax/ownrmm';
	const codeberg = 'https://codeberg.org/dunamismax/ownrmm';
	// A literal, so the linter can see that every link built from it leaves the site.
	const tracker = 'https://github.com/dunamismax/ownrmm/blob/main/BUILD.md';
	const origin = 'https://ownrmm.com';
	const title = 'OwnRMM: self-hosted RMM for Windows';
	const description =
		'Open-source remote monitoring and management for Windows that you host yourself. Hacked server, safe fleet: each PC checks scripts, updates and weaker security policy against keys the server never holds.';

	const icons = {
		external: 'M5 19 19 5M6 5h13v13',
		down: 'M12 3v18m-7-7 7 7 7-7',
		branch:
			'M6 3v12m12-6c0 6-8 3-10 7M9 18a3 3 0 1 1-6 0 3 3 0 1 1 6 0ZM21 6a3 3 0 1 1-6 0 3 3 0 1 1 6 0Z',
		code: 'm7 6-6 6 6 6m10-12 6 6-6 6M14 3l-4 18',
		cube: 'm12 2 9 5v10l-9 5-9-5V7Zm0 10 9-5m-9 5L3 7m9 5v10',
		shield: 'M12 2Q7 5 3 5v6q0 7 9 11 9-4 9-11V5q-4 0-9-3Zm-4 10 3 3 5-6',
		server: 'M3 3h18v7H3zM3 14h18v7H3zM6 6.5h2m-2 11h2',
		agent: 'M2 4h20v13H2zM12 17v4m-5 0h10M5 11h4l2-4 3 7 2-3h3',
		console: 'M2 4h20v16H2zM6 9l3 3-3 3m6 0h5',
		database: 'M21 6a9 4 0 1 1-18 0 9 4 0 1 1 18 0Zm0 0v12a9 4 0 0 1-18 0V6m0 6a9 4 0 0 0 18 0'
	};
	const principles = [
		{ icon: 'agent', name: 'Windows only', text: '10, 11 and Server' },
		{ icon: 'code', name: 'MIT licensed', text: 'No paid tier' },
		{ icon: 'cube', name: 'Built in Rust', text: 'Server and agent' },
		{ icon: 'shield', name: 'No telemetry', text: 'It reports to you alone' }
	] as const;
	const working = [
		{
			name: 'Inventory',
			text: 'Hardware, disks, disk encryption, software, services, local administrators and pending reboots. Each Windows 10 machine shows whether it can take Windows 11, and why not.'
		},
		{
			name: 'Scripts',
			text: 'Run PowerShell or CMD from a versioned library with typed parameters and a timeout, and watch the output arrive live. Where scripts need no signature, open a shell in the browser.'
		},
		{
			name: 'Rules',
			text: 'Run an approved script at set times, when a machine enrolls or when an alert opens. A cooldown and a cutoff keep a repair from looping.'
		},
		{
			name: 'Alerts',
			text: 'Low disk space, stopped services, new local administrators, lost contact and remote-access tools you have not approved. Sent by email, Discord, Slack, ntfy, Pushover or your own webhook.'
		},
		{
			name: 'Tenants and roles',
			text: 'Keep several organizations apart on one server. Four roles decide who may see and do what in each, and the database itself refuses links between tenants.'
		},
		{
			name: 'Audit log',
			text: 'Each tenant has an append-only record of who did what. Its entries are hash-chained, so a check finds an altered one.'
		}
	];
	const defender = [
		'The agent checks for drift every 15 to 60 minutes and repairs it, even when the server cannot be reached.',
		'A setting that Group Policy or another tool controls is reported, not fought over.',
		'An exclusion your policy does not allow raises a high-severity alert.'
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
	const attacks = [
		{
			name: 'An enrollment token',
			text: 'The chance to add machines to one site, until the token expires or runs out of uses. It cannot impersonate a machine that is already enrolled.'
		},
		{
			name: 'One managed PC',
			text: 'That machine’s identity. Every agent makes its own Ed25519 key, no secret is shared between machines, and you can revoke one at once.'
		},
		{
			name: 'An operator’s password',
			text: 'Not enough to sign in. That takes a passkey, or the password with a one-time code. High-risk actions also need a proof from the last five minutes.'
		},
		{
			name: 'The server itself',
			text: 'In signed-script mode (on by default for new tenants), it cannot run its own code, open a shell, replace the agent, weaken Defender, add exclusions, decline updates or remove the agent. It can still read inventory, stop answering, hold back alerts and updates, raise protection, and request restarts (up to 4 per 24 hours).',
			open: true
		}
	];
	const signing = [
		{
			name: 'You sign',
			text: 'A small tool on your own PC shows you the whole script, its verified targets, or any protection exception, then signs them with a key the server never sees.'
		},
		{
			name: 'The server delivers',
			text: 'It can hold signed work back, but cannot write a script, alter parameters, swap a target PC, or push weaker security policy without a signature.'
		},
		{
			name: 'Each PC checks',
			text: 'The agent verifies the signature, target, expiry, and protection floor before acting, refuses the rest, and logs policy refusals to the Windows event log.'
		}
	];
	const questions = [
		{
			name: 'Can I use it now?',
			text: 'Not on machines you care about. There is no release, and the development builds are meant for disposable lab machines. Windows builds carry no code signature, now or in version 1.0, so Windows names no publisher and can warn or block.'
		},
		{
			name: 'Which Windows versions?',
			text: 'The plan is x64 Windows 10 from version 1809, Windows 11, and Windows Server 2019 and later. So far the lab has covered Windows 10 21H2 and 22H2, Windows 11 and Server 2019. The server itself runs on Linux.'
		},
		{
			name: 'What will it cost?',
			text: 'Nothing. There is one edition with every feature in it, and no fee for each device. You supply the server.'
		},
		{
			name: 'Has anyone outside reviewed its security?',
			text: 'No. No independent third-party security review has been performed. The project has completed its own written internal security audit (docs/security-review.md) with every finding fixed and retested, which is not the same thing, and this site will keep saying so until an independent outside review takes place.'
		},
		{
			name: 'Does it include remote desktop?',
			text: 'No. Version 1.0 will open RustDesk with one click and check that each machine points at your own relay.'
		},
		{
			name: 'What else is it not?',
			text: 'It is not an antivirus, a backup tool, a ticketing system or a way to manage phones, and no macOS or Linux agent is planned.'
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
			<a href="#today">Today</a>
			<a href="#security">Security</a>
			<a href="#roadmap">Roadmap</a>
			<a href="#questions">Questions</a>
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
				<span class="sr-only">OwnRMM — </span>A Windows RMM built for the day its
				<span class="accent">server is hacked.</span>
			</h1>
			<p>
				Open-source remote monitoring and management that you host yourself. An RMM server can run
				anything on every PC it manages. With OwnRMM, a hacked server does not mean a hacked fleet:
				each PC checks scripts, agent updates, and weaker security policy against keys the server
				never holds.
			</p>
			<p class="note">
				Proven against a live hostile server on Windows 10, Windows 11, and Windows Server 2019
				(64/64 attacks refused on each), with clear limits. Pre-1.0 builds are for lab machines.
			</p>
			<div class="actions">
				<a class="button primary" href={github}>{@render icon('branch')} View on GitHub</a>
				<a class="button" href="#today">See what works {@render icon('down')}</a>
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
			and Windows Server 2019. Nothing is released yet.
		</p>
		<figure>
			<picture>
				<source srcset="/console-dark.png" media="(prefers-color-scheme: dark)" />
				<img
					src="/console-light.png"
					width="1920"
					height="1535"
					alt="The Devices page lists eight Windows machines at two sites. Seven are online. Each row shows the Windows and agent versions, update ring and last contact. The menu includes Updates and Agent rollouts."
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

	<section class="wrap block" id="defender" aria-labelledby="defender-heading">
		<div class="split">
			<div>
				<p class="eyebrow">Also working today</p>
				<h2 id="defender-heading">Defender settings that stay set.</h2>
				<p class="lead">
					Choose the Microsoft Defender protection and attack surface reduction rules once, as
					policy. Every machine is then held to them, setting by setting.
				</p>
			</div>
			<ul class="points">
				{#each defender as item (item)}
					<li>{item}</li>
				{/each}
			</ul>
		</div>
		<figure>
			<picture>
				<source srcset="/compliance-dark.png" media="(prefers-color-scheme: dark)" />
				<img
					src="/compliance-light.png"
					width="1668"
					height="1002"
					alt="The Defender compliance table shows three compliant machines, one drifting and one failing. The expanded row shows that Group Policy controls the failing machine’s cloud block level. The policy calls for high and the machine reports default."
				/>
			</picture>
			<figcaption>The console’s compliance table, shown with made-up machines.</figcaption>
		</figure>
	</section>

	<section class="security" id="security" aria-labelledby="security-heading">
		<div class="wrap block">
			<div class="split">
				<div>
					<p class="eyebrow">Security model</p>
					<h2 id="security-heading"><span id="contained">What if someone gets in?</span></h2>
					<p class="lead">
						An RMM runs commands with full system rights. So the design starts from one question: if
						an attacker takes one part, what do they have?
					</p>
					<a class="text-link" href="{github}/blob/main/docs/spec/threat-model.md">
						Read the threat model {@render icon('external')}
					</a>
				</div>
				<dl class="rows">
					{#each attacks as item (item.name)}
						<div class={{ open: 'open' in item }}>
							<dt>{item.name}</dt>
							<dd>{item.text}</dd>
						</div>
					{/each}
				</dl>
			</div>
			<div class="plan">
				<p class="eyebrow">Built and proven in the lab (D-29)</p>
				<h3>How a hacked server is stopped</h3>
				<ol>
					{#each signing as step (step.name)}
						<li>
							<strong>{step.name}</strong>
							{step.text}
						</li>
					{/each}
				</ol>
				<p class="lead">
					Agent updates need an offline release key, and weakening Defender, adding exclusions,
					declining updates, or removing the agent remotely needs an operator signature too. Limits
					apply: this holds in signed-script mode while signing keys, the signing tool, and the PC
					stay intact; a compromised server can still read inventory, stop answering, withhold
					alerts and updates, raise protection, and request restarts (bounded to 4 per 24 hours).
				</p>
				<a class="text-link" href="{github}/blob/main/docs/hostile-server-proof.md">
					Read the dated hostile-server proof {@render icon('external')}
				</a>
			</div>
		</div>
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

	<section class="wrap split block" id="roadmap" aria-labelledby="roadmap-heading">
		<div>
			<p class="eyebrow">Roadmap</p>
			<h2 id="roadmap-heading">Built for Windows.</h2>
			<p class="lead">
				Version 1.0 does not ship until a server made deliberately hostile fails to harm a PC. It
				also needs a load test, a security audit and at least 30 days beside the tools it will
				replace.
			</p>
			<a class="text-link" href={tracker}>Follow the build {@render icon('external')}</a>
		</div>
		<div class="timeline">
			<section id="status">
				<h2>Project status</h2>
				<p>
					<strong>There is nothing to install yet.</strong> Inventory, scripts, alerts, Defender
					enforcement, signed-script mode, and the protection floor
					<a href="#today">work in the lab</a>
					and passed the
					<a href="{github}/blob/main/docs/hostile-server-proof.md">hostile-server proof</a>
					on Windows 10, Windows 11, and Windows Server 2019.
				</p>
			</section>
			<section id="does">
				<h2>Still to build for 1.0</h2>
				<ul>
					<li>
						Windows updates in staged rings, with approvals, maintenance windows, reboot notices and
						patch timing reports.
					</li>
					<li>Signed agent self-update rollout proofs and remaining Windows lab verifications.</li>
					<li>RustDesk launch and backup job monitoring UI.</li>
					<li>
						A Docker Compose kit, self-hosting documentation, and a 30-to-60-day shadow run (the
						500-agent load test and written internal security audit are complete).
					</li>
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

	<section class="wrap block" id="questions" aria-labelledby="questions-heading">
		<p class="eyebrow">Questions</p>
		<h2 id="questions-heading">What a sysadmin would ask.</h2>
		<dl class="parts answers">
			{#each questions as item (item.name)}
				<div>
					<dt>{item.name}</dt>
					<dd>{item.text}</dd>
				</div>
			{/each}
		</dl>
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
				<a class="text-link" href="{github}/blob/main/SECURITY.md">
					Report a vulnerability {@render icon('external')}
				</a>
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
	<!-- A file that the build writes, and not a page. -->
	<!-- eslint-disable-next-line svelte/no-navigation-without-resolve -->
	<p><a href="/third-party-notices.txt" rel="external">Licenses of the software in this site</a></p>
</footer>
