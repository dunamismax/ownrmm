<script lang="ts">
	import type { CreatedSigningRequest, JobSummary } from '#lib/api/types.ts';
	import SignPanel from '#lib/console/signing/SignPanel.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	// A run that waits for its signatures (MT-164).
	let {
		tenantId,
		request,
		heading = 'h4',
		onran,
		onclosed
	}: {
		tenantId: string;
		request: CreatedSigningRequest;
		heading?: 'h3' | 'h4';
		onran: (jobs: JobSummary[]) => void;
		onclosed: () => void;
	} = $props();

	async function use() {
		const made = await consoleStore.api.runSigningRequest(tenantId, request.id);
		return () => onran(made.jobs);
	}
</script>

<SignPanel {tenantId} {request} subject="run" {heading} {use} {onclosed} />
