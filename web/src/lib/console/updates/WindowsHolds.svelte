<script lang="ts">
	import { resolve } from '$app/paths';
	import type { WindowsHoldResponse, WindowsHoldState } from '#lib/api/types.ts';
	import { shortId } from '../format.ts';
	import { holdLine, pcs } from '../updates.ts';

	/** The PCs of a tenant that go back to Windows' own updating, or have (`WU-169`, item 2). */
	let {
		tenantId,
		holds,
		problem
	}: { tenantId: string; holds: WindowsHoldResponse | null; problem: string | null } = $props();

	/** Windows may restart them now: they said so, or their day is over. */
	const isNow = (state: WindowsHoldState) => state === 'gone' || state === 'overdue';
	const gone = $derived(holds?.devices.filter((device) => isNow(device.hold.state)) ?? []);
	const soon = $derived(holds?.devices.filter((device) => !isNow(device.hold.state)) ?? []);
	const hidden = $derived((holds?.total ?? 0) - (holds?.devices.length ?? 0));
</script>

{#if problem}
	<div class="notice notice-critical" role="alert" data-testid="windows-holds-problem">
		Could not read which PCs go back to Windows’ own updating: {problem}
	</div>
{/if}
{#if holds && holds.total > 0}
	<section
		class={gone.length > 0 ? 'notice notice-critical' : 'notice notice-warn'}
		aria-labelledby="windows-holds-title"
		data-testid="windows-holds"
	>
		<h2 id="windows-holds-title">
			{gone.length > 0
				? `Windows may restart ${pcs(gone.length)} by itself`
				: `${pcs(soon.length)} may go back to Windows’ own updating`}
		</h2>
		<p>
			OwnRMM holds Windows’ own updating while it patches a PC, and lets go of it after 45 days in
			which it installed nothing. Windows then installs updates by itself, also held and declined
			ones, and may restart the PC. An update that OwnRMM installs successfully brings the hold
			back.
		</p>
		<ul>
			{#each [...gone, ...soon] as device (device.device_id)}
				<li data-state={device.hold.state}>
					<a
						href={resolve('/devices/[tenantId]/[deviceId]', {
							tenantId,
							deviceId: device.device_id
						})}
					>
						<span class="untrusted">{device.hostname ?? shortId(device.device_id)}</span>
					</a>
					{holdLine(device.hold)}
				</li>
			{/each}
		</ul>
		{#if hidden > 0}
			<p>And {pcs(hidden)} more.</p>
		{/if}
	</section>
{/if}
