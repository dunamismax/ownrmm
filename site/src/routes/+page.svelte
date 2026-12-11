<script lang="ts">
	const github = 'https://github.com/dunamismax/ownrmm';
	const codeberg = 'https://codeberg.org/dunamismax/ownrmm';

	// The site's one origin. A link preview needs absolute addresses, so the canonical address and
	// the social card name it. The page itself loads only paths, from whichever origin serves it.
	const origin = 'https://ownrmm.com';
	const title = 'OwnRMM: a self-hosted RMM you can audit';
	const description =
		'OwnRMM is a self-hosted remote monitoring and management platform, MIT licensed and written from scratch in Rust. It is being built in the open and is not ready to install yet.';

	const parts = [
		{
			name: 'ownrmm-server',
			text: 'One Rust program. It serves the operator console and the agents on two separate origins, schedules work, and keeps an append-only, hash-chained audit log.'
		},
		{
			name: 'ownrmm-agent',
			text: 'One small Rust program on every managed computer. It connects outward over TLS 1.3 with its own root certificates, never listens, and holds the machine to its policy whether or not it can reach the server.'
		},
		{
			name: 'The console',
			text: 'Static files under a strict Content-Security-Policy. No CDN, no third-party font, no analytics: it talks to its own origin and nothing else.'
		},
		{
			name: 'PostgreSQL 18',
			text: 'The only thing that holds state. Every tenant-owned row carries its tenant, and the database itself refuses to link one tenant’s device to another’s policy.'
		}
	];

	const contained = [
		{
			name: 'A stolen enrollment token',
			text: 'cannot impersonate a machine that is already enrolled. Every device has its own Ed25519 key, made on the device, and agents share no secret.'
		},
		{
			name: 'A stolen machine',
			text: 'is only itself. It can be revoked at once, and it never learns anything about another device.'
		},
		{
			name: 'A server that has been taken over',
			text: 'still cannot change what the agent is. Updates are signed by a key that is kept offline and never touches a server.'
		}
	];

	const after = [
		'Deploy, update and remove applications in the same staged rings as Windows updates, and match installed software to published vulnerabilities.',
		'Agents for macOS and Linux.',
		'BitLocker and local administrator passwords managed as policy, with every key and password kept behind a second proof of identity.',
		'Network discovery and SNMP, Windows Server roles, and more backup tools.',
		'A public API, ticket connectors, and an MCP server for the AI tool you choose. OwnRMM hosts no model of its own.',
		'Client reports, compliance evidence, an end-user tray app, and iOS and Android apps.',
		'Several server instances, and 25,000 agents by measurement.'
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
		content="OwnRMM: remote monitoring and management you host yourself. Managed computers connect out to one server."
	/>
	<meta name="twitter:card" content="summary_large_image" />
</svelte:head>

<div class="mx-auto flex min-h-dvh max-w-3xl flex-col gap-14 px-6 py-16">
	<header class="flex flex-col gap-5">
		<p class="font-mono text-sm tracking-widest text-muted uppercase">Self-hosted · MIT licensed</p>
		<h1>
			<picture>
				<source srcset="/wordmark-dark.svg" media="(prefers-color-scheme: dark)" />
				<img
					src="/wordmark-light.svg"
					alt="OwnRMM"
					width="266"
					height="56"
					class="h-11 w-auto sm:h-14"
				/>
			</picture>
		</h1>
		<p class="text-xl">
			A remote monitoring and management platform that a small IT team hosts itself: one server, one
			small agent on every managed computer, a static web console, and PostgreSQL.
		</p>
		<p class="text-muted">
			It is written from scratch, with no code from any other RMM, and there is one edition:
			multi-tenancy, roles and the audit log are not behind a paid tier.
		</p>
		<picture>
			<source srcset="/hero-dark.svg" media="(prefers-color-scheme: dark)" />
			<img
				src="/hero-light.svg"
				alt="Managed computers around one OwnRMM server, each connecting out to it, with the web console above the server and PostgreSQL below."
				width="960"
				height="440"
				class="mt-4 h-auto w-full"
			/>
		</picture>
	</header>

	<main class="flex flex-col gap-14">
		<section aria-labelledby="status" class="flex flex-col gap-3 border-l-4 border-line pl-5">
			<h2 id="status" class="text-2xl font-semibold tracking-tight">Status</h2>
			<p>
				<strong>There is nothing to install yet.</strong> OwnRMM is being built in the open. The repository
				holds the plan, the specifications the code is built from, and the first parts of the server:
				tenant isolation enforced by the database, a hash-chained audit log, and operator sign-in with
				a password and a one-time code. The agent and the console are not built yet.
			</p>
			<p>
				<a href="{github}/blob/main/BUILD.md">The build tracker</a> records what has actually been built
				and what comes next. Version 1.0 will be declared by proof, not by a feature count: a load test,
				a written security audit, and a run of at least 30 days beside the tools it replaces.
			</p>
		</section>

		<section aria-labelledby="does" class="flex flex-col gap-3">
			<h2 id="does" class="text-2xl font-semibold tracking-tight">What it is being built to do</h2>
			<ul class="flex list-disc flex-col gap-2 pl-5">
				<li>
					Manage Windows 10, 11 and Server for many tenants at once, and show which Windows 10
					machines can take Windows 11.
				</li>
				<li>
					Show every device with what matters about it: inventory, disks, pending reboots, patches
					and antivirus.
				</li>
				<li>
					Hold Microsoft Defender to a policy, repair drift, and raise an alert on an exclusion
					nobody allowed.
				</li>
				<li>
					Install Windows updates in staged rings, inside maintenance windows, with reboots that
					surprise nobody, and report how many days each update took.
				</li>
				<li>
					Run a script or open a shell only after a second proof of identity, and record every such
					action.
				</li>
				<li>Work with RustDesk and existing backups, and rebuild neither.</li>
			</ul>
		</section>

		<section aria-labelledby="after" class="flex flex-col gap-3">
			<h2 id="after" class="text-2xl font-semibold tracking-tight">After version 1.0</h2>
			<p>
				Version 1.0 is for Windows. After it, each of these ships as a 1.x release on the way to
				2.0:
			</p>
			<ul class="flex list-disc flex-col gap-2 pl-5">
				{#each after as item (item)}
					<li>{item}</li>
				{/each}
			</ul>
			<p>
				<a href="{github}/blob/main/BUILD.md#road-to-20">The road to 2.0</a> lists every step and what
				it must prove.
			</p>
		</section>

		<section aria-labelledby="architecture" class="flex flex-col gap-4">
			<h2 id="architecture" class="text-2xl font-semibold tracking-tight">Architecture</h2>
			<p>
				Two programs and one database. No message broker, no cache server, and nothing running on
				Node in production.
			</p>
			<dl class="flex flex-col gap-4">
				{#each parts as part (part.name)}
					<div class="border-t border-line pt-4">
						<dt class="font-mono text-sm font-semibold">{part.name}</dt>
						<dd class="mt-1 text-muted">{part.text}</dd>
					</div>
				{/each}
			</dl>
		</section>

		<section aria-labelledby="contained" class="flex flex-col gap-4">
			<h2 id="contained" class="text-2xl font-semibold tracking-tight">
				Built so that a compromise is contained
			</h2>
			<p>
				An RMM runs commands as the system account on other people’s computers, so the design starts
				from what each kind of break-in is worth.
			</p>
			<dl class="flex flex-col gap-4">
				{#each contained as item (item.name)}
					<div class="border-t border-line pt-4">
						<dt class="font-semibold">{item.name}</dt>
						<dd class="mt-1 text-muted">{item.text}</dd>
					</div>
				{/each}
			</dl>
			<p>
				<a href="{github}/blob/main/docs/spec/threat-model.md">The threat model</a> says what remains,
				plainly.
			</p>
		</section>

		<section aria-labelledby="source" class="flex flex-col gap-3">
			<h2 id="source" class="text-2xl font-semibold tracking-tight">Source</h2>
			<p>The same repository is published in two places:</p>
			<ul class="flex list-disc flex-col gap-2 pl-5">
				<li><a href={github}>github.com/dunamismax/ownrmm</a></li>
				<li><a href={codeberg}>codeberg.org/dunamismax/ownrmm</a></li>
			</ul>
		</section>
	</main>

	<footer class="border-t border-line pt-6 text-sm text-muted">
		<p>
			OwnRMM is released under the <a href="{github}/blob/main/LICENSE">MIT License</a>. This site
			is static files with no JavaScript, no cookies and no analytics, and it loads nothing from any
			other origin.
		</p>
	</footer>
</div>
