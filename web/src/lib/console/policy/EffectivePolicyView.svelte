<script lang="ts">
	import { badgeClass } from '../format.ts';
	import {
		DEFENDER_FAMILY,
		flattenCompiledDefenderSettings,
		formatProvenance,
		policyLevelLabel,
		policyLevelTone,
		type ParsedCompiledDefenderPolicy,
		type PolicyNameResolvers
	} from '../policy.ts';

	let {
		policy,
		resolvers = {},
		title = 'Effective Defender policy',
		idPrefix = 'effective-policy',
		defaultOverriddenOnly = false
	}: {
		policy: ParsedCompiledDefenderPolicy;
		resolvers?: PolicyNameResolvers;
		title?: string;
		idPrefix?: string;
		defaultOverriddenOnly?: boolean;
	} = $props();

	let filterText = $state('');
	let overriddenOnly = $derived(defaultOverriddenOnly);

	// A document can carry the levels of other families too.
	const sources = $derived(policy.sources.filter((source) => source.family === DEFENDER_FAMILY));
	const allRows = $derived(flattenCompiledDefenderSettings(policy));
	const overriddenCount = $derived(allRows.filter((row) => row.isOverridden).length);

	const visibleRows = $derived.by(() => {
		const q = filterText.trim().toLowerCase();
		return allRows.filter((row) => {
			if (overriddenOnly && !row.isOverridden) return false;
			if (q === '') return true;
			return (
				row.label.toLowerCase().includes(q) ||
				row.settingKey.toLowerCase().includes(q) ||
				row.valueText.toLowerCase().includes(q) ||
				(row.source ? formatProvenance(row.source, resolvers).toLowerCase().includes(q) : false)
			);
		});
	});
</script>

<div class="effective-stack">
	<div class="effective-header">
		<div>
			<h3 id={`${idPrefix}-heading`}>{title}</h3>
			<p class="field-hint">
				Schema <code>{policy.schemaVersion}</code> · {overriddenCount} of {allRows.length} settings explicitly
				overridden, locked, or carrying exclusions.
			</p>
		</div>
	</div>

	<div class="sources-block">
		<p class="kv-label">Cascade layers applied (widest to narrowest)</p>
		<ol class="source-list">
			{#each sources as source, idx (`${source.family}-${source.level}-${source.target ?? ''}-${idx}`)}
				<li class="source-item">
					<span class={badgeClass(policyLevelTone(source.level))}>
						{policyLevelLabel(source.level)}
					</span>
					<span>{formatProvenance(source, resolvers)}</span>
				</li>
			{/each}
		</ol>
	</div>

	<div class="filter-controls">
		<div class="field filter-input">
			<label for={`${idPrefix}-filter`}>Filter settings</label>
			<input
				id={`${idPrefix}-filter`}
				type="search"
				placeholder="Search setting name, value, or provenance"
				bind:value={filterText}
			/>
		</div>
		<label class="check" for={`${idPrefix}-overridden-only`}>
			<input id={`${idPrefix}-overridden-only`} type="checkbox" bind:checked={overriddenOnly} />
			Show overridden / locked settings only
		</label>
	</div>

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
					<th scope="col">Provenance</th>
					<th scope="col">Lock &amp; refused overrides</th>
				</tr>
			</thead>
			<tbody>
				{#if visibleRows.length === 0}
					<tr>
						<td colspan="4" class="text-muted">No settings match the current filter.</td>
					</tr>
				{:else}
					{#each visibleRows as row (row.settingKey)}
						<tr data-setting={row.settingKey}>
							<th scope="row" class="wrap-cell">
								<div>{row.label}</div>
								<div class="field-hint"><code>{row.settingKey}</code></div>
							</th>
							<td class="wrap-cell">
								<strong>{row.valueText}</strong>
								{#if row.setMembers && row.setMembers.length > 0}
									<ul class="member-list">
										{#each row.setMembers as member (member.value)}
											<li>
												<code>{member.value}</code>
												<span class="field-hint">
													({member.sources.map((s) => formatProvenance(s, resolvers)).join(', ')})
												</span>
											</li>
										{/each}
									</ul>
								{/if}
							</td>
							<td class="wrap-cell">
								{#if row.source}
									<div class="prov-cell">
										<span class={badgeClass(policyLevelTone(row.source.level))}>
											{policyLevelLabel(row.source.level)}
										</span>
										<span>{formatProvenance(row.source, resolvers)}</span>
									</div>
								{:else if row.setMembers && row.setMembers.length > 0}
									<span class="field-hint">Additive union (see entry sources)</span>
								{:else}
									<span class="badge">Built-in empty</span>
								{/if}
							</td>
							<td class="wrap-cell">
								{#if row.lockText && row.lockSource}
									<div class="lock-cell">
										<span class="badge badge-warn">Locked</span>
										<span>
											{row.lockText} ({formatProvenance(row.lockSource, resolvers)})
										</span>
									</div>
								{:else}
									<span class="field-hint">Unlocked</span>
								{/if}
								{#if row.refused.length > 0}
									<ul class="refused-list">
										{#each row.refused as ref, idx (`${ref.valueText}-${idx}`)}
											<li>
												<span class="badge badge-critical">Refused by lock</span>
												<span>
													<code>{ref.valueText}</code> from {formatProvenance(
														ref.source,
														resolvers
													)}
												</span>
											</li>
										{/each}
									</ul>
								{/if}
							</td>
						</tr>
					{/each}
				{/if}
			</tbody>
		</table>
	</div>
</div>

<style>
	.effective-stack {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1rem;
		min-width: 0;
		max-width: 100%;
	}

	.effective-header h3 {
		font-size: 1.0625rem;
		font-weight: 650;
		margin: 0;
	}

	.sources-block {
		display: grid;
		gap: 0.5rem;
		padding: 0.875rem 1rem;
		border: 1px solid var(--line);
		border-radius: var(--radius-control);
		background-color: var(--surface);
	}

	.source-list {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem 1rem;
		margin: 0;
		padding: 0;
		list-style: none;
	}

	.source-item {
		display: inline-flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.375rem;
		font-size: 0.875rem;
	}

	.filter-controls {
		display: flex;
		flex-wrap: wrap;
		align-items: end;
		gap: 1rem;
		min-width: 0;
	}

	.filter-input {
		flex: 1 1 16rem;
		max-width: 26rem;
	}

	.wrap-cell {
		white-space: normal;
		vertical-align: top;
	}

	.prov-cell,
	.lock-cell {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.375rem;
	}

	.member-list,
	.refused-list {
		display: grid;
		gap: 0.25rem;
		margin: 0.375rem 0 0;
		padding-left: 1.125rem;
		font-size: 0.8125rem;
	}

	.refused-list {
		list-style: none;
		padding-left: 0;
	}

	.refused-list li {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.375rem;
	}
</style>
