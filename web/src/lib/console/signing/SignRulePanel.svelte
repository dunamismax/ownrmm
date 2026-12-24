<script lang="ts">
	import { tick } from 'svelte';
	import type { CreatedSigningRequest, RuleInfo } from '#lib/api/types.ts';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import { parseBoundedIntegerInput, type NumericInputValue } from '#lib/console/format.ts';
	import { coversEveryDevice } from '#lib/console/rules.ts';
	import {
		RULE_SIGNATURE_DAYS,
		RULE_SIGNATURE_DAYS_DEFAULT,
		SIGNED_ALERT_JOB_LIFE_S
	} from '#lib/console/signing.ts';
	import SignPanel from '#lib/console/signing/SignPanel.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	// A rule is signed once, for many runs (MT-169, SI-87 to SI-89).
	let {
		tenantId,
		rule,
		onsigned,
		onclosed
	}: {
		tenantId: string;
		rule: RuleInfo;
		onsigned: (rule: RuleInfo) => void;
		onclosed: () => void;
	} = $props();

	let days = $state<NumericInputValue>(String(RULE_SIGNATURE_DAYS_DEFAULT));
	let request = $state<CreatedSigningRequest | null>(null);
	let preparing = $state(false);
	let daysProblem = $state<string | null>(null);
	let problem = $state<string | null>(null);

	const tooShort = $derived(
		rule.trigger.kind === 'alert' && rule.job_life_s < SIGNED_ALERT_JOB_LIFE_S
	);

	async function prepare(event: SubmitEvent) {
		event.preventDefault();
		if (preparing) return;
		daysProblem = null;
		problem = null;
		const parsed = parseBoundedIntegerInput(days, RULE_SIGNATURE_DAYS);
		if (parsed.status !== 'ok') {
			daysProblem = `Enter from ${RULE_SIGNATURE_DAYS.min} to ${RULE_SIGNATURE_DAYS.max} days.`;
			await tick();
			document.getElementById('sign-rule-days')?.focus();
			return;
		}
		preparing = true;
		try {
			request = await consoleStore.api.createRuleSigningRequest(tenantId, rule.id, {
				revision: rule.revision,
				days: parsed.value
			});
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError) {
				if (error.status !== 401) problem = error.message;
			} else {
				problem = 'Could not prepare the rule for signing.';
			}
		} finally {
			preparing = false;
		}
	}

	async function use() {
		const signed = await consoleStore.api.signRule(tenantId, rule.id, {
			request_id: request?.id ?? ''
		});
		return () => onsigned(signed);
	}
</script>

{#if request}
	{#key request.id}
		<SignPanel {tenantId} {request} subject="rule" heading="h3" {use} {onclosed} />
	{/key}
{:else}
	<form
		class="subpanel"
		aria-labelledby="prepare-rule-heading"
		data-testid="prepare-rule"
		novalidate
		onsubmit={prepare}
	>
		<h3 id="prepare-rule-heading">Sign this rule</h3>
		<p>
			One signature covers every run of this rule, as it is now, until the signature ends.
			{#if coversEveryDevice(rule)}
				It is for <strong>every device of the tenant</strong>, also one that enrolls later.
			{:else}
				It is for the devices that the rule has now. One that comes later is left out until somebody
				signs again.
			{/if}
		</p>
		{#if tooShort}
			<div class="notice notice-warn" role="note">
				A rule for an alert can be signed only if its jobs wait 10 minutes or more for a device.
				Edit “Wait for offline devices” first.
			</div>
		{/if}
		<div class="field">
			<label for="sign-rule-days">Days until the signature ends</label>
			<input
				id="sign-rule-days"
				type="number"
				min={RULE_SIGNATURE_DAYS.min}
				max={RULE_SIGNATURE_DAYS.max}
				disabled={preparing}
				aria-invalid={daysProblem ? 'true' : undefined}
				aria-describedby="sign-rule-days-hint{daysProblem ? ' sign-rule-days-error' : ''}"
				bind:value={days}
			/>
			<p id="sign-rule-days-hint" class="field-hint">
				The rule stops on that day, and raises an alert, unless it is signed again before. A shorter
				time limits what somebody who takes over this server could still do with the signature.
			</p>
			{#if daysProblem}
				<p id="sign-rule-days-error" class="field-error">{daysProblem}</p>
			{/if}
		</div>
		{#if problem}
			<div class="notice notice-critical" role="alert">{problem}</div>
		{/if}
		<div class="row-actions">
			<button type="submit" class="button button-primary" disabled={preparing || tooShort}>
				{preparing ? 'Preparing…' : 'Get a code for the signing tool'}
			</button>
			<button type="button" class="button" disabled={preparing} onclick={onclosed}>
				Do not sign now
			</button>
		</div>
	</form>
{/if}

<style>
	.subpanel {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.875rem;
	}
</style>
