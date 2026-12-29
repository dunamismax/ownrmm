import { describe, expect, it } from 'vitest';
import { parseExportFilename } from './exports.ts';

describe('export download helpers (MT-298, D-8)', () => {
	it('accepts strict fixed-ASCII attachment filenames from Content-Disposition', () => {
		expect(
			parseExportFilename(
				'attachment; filename="ownrmm-patch-compliance-20261229T120000Z.csv"',
				'fallback.csv'
			)
		).toBe('ownrmm-patch-compliance-20261229T120000Z.csv');
		expect(
			parseExportFilename(
				'attachment; filename=ownrmm-inventory-20261229T120000Z.pdf',
				'fallback.pdf'
			)
		).toBe('ownrmm-inventory-20261229T120000Z.pdf');
	});

	it('falls back safely when Content-Disposition is missing or contains unsafe characters', () => {
		expect(parseExportFilename(null, 'fallback.csv')).toBe('fallback.csv');
		expect(parseExportFilename('attachment; filename="../secret.csv"', 'fallback.csv')).toBe(
			'fallback.csv'
		);
		expect(parseExportFilename('attachment; filename="dir/file.csv"', 'fallback.csv')).toBe(
			'fallback.csv'
		);
		expect(parseExportFilename('attachment; filename=".hidden.csv"', 'fallback.csv')).toBe(
			'fallback.csv'
		);
		expect(parseExportFilename('attachment; filename="bad name.csv"', 'fallback.csv')).toBe(
			'fallback.csv'
		);
		expect(parseExportFilename('attachment; filename="a..b.csv"', 'fallback.csv')).toBe(
			'fallback.csv'
		);
	});
});
