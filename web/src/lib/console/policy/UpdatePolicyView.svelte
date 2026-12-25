<script lang="ts">
	import { badgeClass, ringLabel } from '../format.ts';
	import {
		formatProvenance,
		policyLevelLabel,
		policyLevelTone,
		type PolicyNameResolvers
	} from '../policy.ts';
	import type { ParsedUpdatePolicy } from '../update-policy.ts';

	let {
		policy,
		resolvers = {},
		title = 'Effective Windows Update policy',
		idPrefix = 'effective-update-policy'
	}: {
		policy: ParsedUpdatePolicy;
		resolvers?: PolicyNameResolvers;
		title?: string;
		idPrefix?: string;
	} = $props();

	let setOnly = $state(false);

	const setCount = $derived(policy.rows.filter((row) => row.isOverridden).length);
	const visibleRows = $derived(
		setOnly ? policy.rows.filter((row) => row.isOverridden) : policy.rows
	);
</script>

<div class="view-stack">
	<div>
		<h3 id={`${idPrefix}-heading`}>{title}</h3>
		<p class="field-hint">
			{#if policy.ring}Ring {ringLabel(policy.ring)} ·{/if}
			{setCount} of {policy.rows.length} settings set or locked by a policy · {policy.decisionCount}
			{policy.decisionCount === 1 ? 'decision' : 'decisions'} about single updates
		</p>
	</div>
	<label class="check" for={`${idPrefix}-set-only`}>
		<input id={`${idPrefix}-set-only`} type="checkbox" bind:checked={setOnly} />
		Show only what a policy sets or locks
	</label>
	<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
	<div
		class="table-scroll"
		role="region"
		aria-labelledby={`${idPrefix}-heading`}
		tabindex="0"
		data-testid={`${idPrefix}-table`}
	>
		<table class="data-table">
			<thead>
				<tr>
					<th scope="col">Setting</th>
					<th scope="col">Effective value</th>
					<th scope="col">Comes from</th>
					<th scope="col">Lock &amp; refused values</th>
				</tr>
			</thead>
			<tbody>
				{#each visibleRows as row (row.path)}
					<tr data-setting={row.path}>
						<th scope="row" class="wrap-cell">{row.label}</th>
						<td class="wrap-cell"><strong class="plain-text">{row.valueText}</strong></td>
						<td class="wrap-cell">
							<span class={badgeClass(policyLevelTone(row.source.level))}>
								{policyLevelLabel(row.source.level)}
							</span>
							{formatProvenance(row.source, resolvers)}
						</td>
						<td class="wrap-cell">
							{#if row.lock}
								<span class="badge badge-warn">Locked</span>
								{row.lock.valueText} ({formatProvenance(row.lock.source, resolvers)})
							{:else}
								<span class="field-hint">Not locked</span>
							{/if}
							{#each row.refused as refused, index (index)}
								<div>
									<span class="badge badge-critical">Refused by lock</span>
									{refused.valueText} from {formatProvenance(refused.source, resolvers)}
								</div>
							{/each}
						</td>
					</tr>
				{:else}
					<tr>
						<td colspan="4" class="text-muted">
							No policy sets anything here. The values are the built-in ones.
						</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
</div>

<style>
	.view-stack {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.875rem;
		min-width: 0;
		max-width: 100%;
	}

	h3 {
		margin: 0;
		font-size: 1.0625rem;
		font-weight: 650;
	}

	.wrap-cell {
		white-space: normal;
		vertical-align: top;
	}

	.plain-text {
		white-space: pre-line;
		overflow-wrap: anywhere;
	}
</style>
