<script lang="ts">
	import type { FamilyDraft, PolicyFamily } from '../policy-family.ts';
	import { WINDOWS_UPDATE_FAMILY } from '../update-policy.ts';
	import DefenderPolicyForm from './DefenderPolicyForm.svelte';
	import WindowsUpdatePolicyForm from './WindowsUpdatePolicyForm.svelte';

	let {
		family,
		draft = $bindable(),
		errors = {},
		disabled = false,
		idPrefix,
		onchange = () => {}
	}: {
		family: PolicyFamily;
		draft: FamilyDraft;
		errors?: Record<string, string>;
		disabled?: boolean;
		idPrefix: string;
		onchange?: () => void;
	} = $props();
</script>

{#if family === WINDOWS_UPDATE_FAMILY}
	<WindowsUpdatePolicyForm bind:draft={draft.update} {errors} {disabled} {idPrefix} {onchange} />
{:else}
	<DefenderPolicyForm bind:draft={draft.defender} {errors} {disabled} {idPrefix} {onchange} />
{/if}
