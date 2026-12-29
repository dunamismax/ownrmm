<script lang="ts">
	import { ConsoleApiError, RequestCancelledError } from './api.ts';
	import { triggerBlobDownload, type ExportDownload, type ExportFormat } from './exports.ts';

	let {
		scopeTag,
		disabled = false,
		onExport,
		onError,
		onSuccess
	}: {
		scopeTag: string;
		disabled?: boolean;
		onExport: (format: ExportFormat) => Promise<ExportDownload>;
		onError: (message: string | null) => void;
		onSuccess: (message: string | null) => void;
	} = $props();

	let activeFormat = $state<ExportFormat | null>(null);

	async function runExport(format: ExportFormat) {
		if (activeFormat !== null || disabled) return;
		activeFormat = format;
		onError(null);
		onSuccess(null);
		try {
			const downloaded = await onExport(format);
			triggerBlobDownload(downloaded.blob, downloaded.filename);
			onSuccess(`Exported ${downloaded.filename}.`);
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			onError(
				error instanceof ConsoleApiError
					? error.message
					: `Could not export ${format.toUpperCase()} report.`
			);
		} finally {
			activeFormat = null;
		}
	}
</script>

<div class="export-buttons" role="group" aria-label="Export reports">
	<button
		type="button"
		class="button"
		data-export-csv={scopeTag}
		aria-busy={activeFormat === 'csv'}
		disabled={disabled || activeFormat !== null}
		onclick={() => void runExport('csv')}
	>
		{activeFormat === 'csv' ? 'Exporting CSV…' : 'Export CSV'}
	</button>
	<button
		type="button"
		class="button"
		data-export-pdf={scopeTag}
		aria-busy={activeFormat === 'pdf'}
		disabled={disabled || activeFormat !== null}
		onclick={() => void runExport('pdf')}
	>
		{activeFormat === 'pdf' ? 'Exporting PDF…' : 'Export PDF'}
	</button>
</div>

<style>
	.export-buttons {
		display: inline-flex;
		flex-wrap: wrap;
		gap: 0.5rem;
	}
</style>
