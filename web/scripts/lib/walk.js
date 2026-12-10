import { readdirSync } from 'node:fs';
import { join } from 'node:path';

/**
 * Every file under a directory whose name ends with the extension, in a stable order.
 *
 * @param {string} directory
 * @param {string} extension
 * @returns {string[]}
 */
export function walk(directory, extension) {
	const found = [];
	for (const entry of readdirSync(directory, { withFileTypes: true })) {
		const full = join(directory, entry.name);
		if (entry.isDirectory()) {
			found.push(...walk(full, extension));
		} else if (entry.name.endsWith(extension)) {
			found.push(full);
		}
	}
	return found.sort();
}
