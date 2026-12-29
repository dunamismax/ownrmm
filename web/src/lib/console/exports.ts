/**
 * Strict-CSP download helpers for frozen-scope CSV and PDF 1.4 exports (`MT-298` to `MT-302`,
 * `WU-109`, `D-8`). Never uses inline styles, `data:` URLs, `javascript:` URLs, or third-party
 * origins; sanitizes server `Content-Disposition` filenames strictly to `[A-Za-z0-9._-]+`.
 */

export type ExportFormat = 'csv' | 'pdf';

export type ExportDownload = {
	blob: Blob;
	filename: string;
	contentType: string;
};

const SAFE_EXPORT_FILENAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

/**
 * Extracts a safe ASCII filename from a `Content-Disposition` header (`MT-298` item 6).
 * Rejects path separators, control characters, leading dots, or non-ASCII text and falls back
 * to the caller's fixed ASCII default.
 */
export function parseExportFilename(contentDisposition: string | null, fallback: string): string {
	if (contentDisposition !== null) {
		const quoted = /filename="([^"]+)"/i.exec(contentDisposition)?.[1];
		const bare = quoted ?? /filename=([^;\s]+)/i.exec(contentDisposition)?.[1];
		if (bare !== undefined) {
			const candidate = bare.trim();
			if (SAFE_EXPORT_FILENAME.test(candidate) && !candidate.includes('..')) {
				return candidate;
			}
		}
	}
	return fallback;
}

/**
 * Triggers a same-origin browser file download from an already-fetched `Blob` (`D-8` CSP safe).
 * Revokes the object URL asynchronously so WebKit and Firefox reliably begin the download before
 * the blob URL is released.
 */
export function triggerBlobDownload(blob: Blob, filename: string): void {
	const url = URL.createObjectURL(blob);
	const link = document.createElement('a');
	link.href = url;
	link.download = filename;
	document.body.appendChild(link);
	link.click();
	link.remove();
	window.setTimeout(() => {
		URL.revokeObjectURL(url);
	}, 1_000);
}
