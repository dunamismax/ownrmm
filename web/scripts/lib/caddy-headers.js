/**
 * Parses and verifies the `(ownrmm-server-headers)` snippet in `deploy/ownrmm-server.caddy.template`
 * against `SECURITY_HEADERS` (TM-26, D-8, SR-035).
 */

/**
 * @typedef {{
 *   headers: Map<string, string>,
 *   removed: Set<string>,
 *   hasDefer: boolean,
 *   errors: string[]
 * }} ParsedCaddyHeaders
 */

/**
 * Strips `#` line comments outside double-quoted Caddy tokens.
 *
 * @param {string} line
 * @returns {string}
 */
function stripCaddyComment(line) {
	let inQuotes = false;
	for (let i = 0; i < line.length; i += 1) {
		const ch = line[i];
		if (ch === '\\' && inQuotes) {
			i += 1;
			continue;
		}
		if (ch === '"') {
			inQuotes = !inQuotes;
			continue;
		}
		if (ch === '#' && !inQuotes) {
			return line.slice(0, i);
		}
	}
	return line;
}

/**
 * Splits a single Caddy directive line into tokens, unquoting `"..."` values.
 * Returns `null` if a quote is unclosed.
 *
 * @param {string} line
 * @returns {string[] | null}
 */
function tokenizeCaddyLine(line) {
	/** @type {string[]} */
	const tokens = [];
	let i = 0;
	while (i < line.length) {
		while (i < line.length && /\s/.test(line[i] ?? '')) i += 1;
		if (i >= line.length) break;
		if (line[i] === '"') {
			i += 1;
			let value = '';
			let closed = false;
			while (i < line.length) {
				const ch = line[i];
				if (ch === '\\' && i + 1 < line.length) {
					value += line[i + 1];
					i += 2;
					continue;
				}
				if (ch === '"') {
					closed = true;
					i += 1;
					break;
				}
				value += ch;
				i += 1;
			}
			if (!closed) return null;
			tokens.push(value);
		} else {
			let start = i;
			while (i < line.length && !/\s/.test(line[i] ?? '')) i += 1;
			tokens.push(line.slice(start, i));
		}
	}
	return tokens;
}

/**
 * Extracts the body lines inside a top-level `(snippetName) { ... }` block.
 *
 * @param {string} caddySource
 * @param {string} snippetName
 * @returns {{ lines: string[] | null, errors: string[] }}
 */
function extractSnippetBody(caddySource, snippetName) {
	const lines = caddySource.split(/\r?\n/);
	const headerPattern = new RegExp(
		`^\\(${snippetName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\)\\s*\\{\\s*$`
	);
	/** @type {string[] | null} */
	let found = null;
	/** @type {string[]} */
	const errors = [];

	for (let i = 0; i < lines.length; i += 1) {
		const cleaned = stripCaddyComment(lines[i] ?? '').trim();
		if (!headerPattern.test(cleaned)) continue;
		if (found !== null) {
			errors.push(`duplicate snippet (${snippetName})`);
			continue;
		}
		let depth = 1;
		/** @type {string[]} */
		const body = [];
		for (i += 1; i < lines.length && depth > 0; i += 1) {
			const raw = stripCaddyComment(lines[i] ?? '');
			const tokens = tokenizeCaddyLine(raw);
			if (tokens === null) {
				errors.push(`unclosed quote in (${snippetName}) on line ${i + 1}`);
				continue;
			}
			for (const token of tokens) {
				if (token === '{') depth += 1;
				else if (token === '}') depth -= 1;
			}
			if (depth > 0) body.push(raw);
		}
		if (depth !== 0) {
			errors.push(`unclosed block for (${snippetName})`);
		}
		found = body;
	}

	if (found === null) {
		errors.push(`missing snippet (${snippetName})`);
	}
	return { lines: found, errors };
}

/**
 * Parses the `header { ... }` block inside `(ownrmm-server-headers)`.
 *
 * @param {string} caddySource
 * @param {string} [snippetName]
 * @returns {ParsedCaddyHeaders}
 */
export function parseCaddyHeaderSnippet(caddySource, snippetName = 'ownrmm-server-headers') {
	/** @type {Map<string, string>} */
	const headers = new Map();
	/** @type {Set<string>} */
	const removed = new Set();
	let hasDefer = false;
	const { lines, errors } = extractSnippetBody(caddySource, snippetName);
	if (lines === null) {
		return { headers, removed, hasDefer, errors };
	}

	let inHeaderBlock = false;
	let sawHeaderBlock = false;

	for (const raw of lines) {
		const trimmed = raw.trim();
		if (trimmed === '') continue;
		const tokens = tokenizeCaddyLine(trimmed);
		if (tokens === null) {
			errors.push(`unclosed quote in header line: ${trimmed}`);
			continue;
		}
		if (!inHeaderBlock) {
			if (tokens.length === 2 && tokens[0] === 'header' && tokens[1] === '{') {
				if (sawHeaderBlock) {
					errors.push(`duplicate header block in (${snippetName})`);
				}
				inHeaderBlock = true;
				sawHeaderBlock = true;
				continue;
			}
			errors.push(`unexpected directive outside header block: ${trimmed}`);
			continue;
		}

		if (tokens.length === 1 && tokens[0] === '}') {
			inHeaderBlock = false;
			continue;
		}

		if (tokens.length === 1 && tokens[0] === 'defer') {
			if (hasDefer) errors.push('duplicate defer directive');
			hasDefer = true;
			continue;
		}

		if (tokens.length === 1 && (tokens[0] ?? '').startsWith('-')) {
			const name = (tokens[0] ?? '').slice(1).toLowerCase();
			if (name === '') {
				errors.push(`empty header deletion: ${trimmed}`);
			} else if (removed.has(name)) {
				errors.push(`duplicate header deletion: -${name}`);
			} else {
				removed.add(name);
			}
			continue;
		}

		if (tokens.length === 2) {
			const rawName = tokens[0] ?? '';
			const value = tokens[1] ?? '';
			if (rawName.startsWith('+') || rawName.startsWith('?') || rawName.startsWith('-')) {
				errors.push(`header '${rawName}' must replace rather than append/default`);
				continue;
			}
			const name = rawName.toLowerCase();
			if (headers.has(name)) {
				errors.push(`duplicate header '${name}'`);
			} else {
				headers.set(name, value);
			}
			continue;
		}

		errors.push(`unrecognized line in header block: ${trimmed}`);
	}

	if (!sawHeaderBlock) {
		errors.push(`missing header { ... } block in (${snippetName})`);
	}
	if (inHeaderBlock) {
		errors.push(`unclosed header { ... } block in (${snippetName})`);
	}

	return { headers, removed, hasDefer, errors };
}

/**
 * Compares Caddy's `(ownrmm-server-headers)` snippet against `SECURITY_HEADERS`.
 * Returns an empty list only when every header matches byte-for-byte with `-Server` and `defer`.
 *
 * @param {string} caddySource
 * @param {Readonly<Record<string, string>>} expectedHeaders
 * @param {string} [snippetName]
 * @returns {string[]}
 */
export function findCaddyHeaderDrift(
	caddySource,
	expectedHeaders,
	snippetName = 'ownrmm-server-headers'
) {
	const parsed = parseCaddyHeaderSnippet(caddySource, snippetName);
	const problems = [...parsed.errors];

	if (!parsed.hasDefer) {
		problems.push(`missing 'defer' in (${snippetName})`);
	}
	if (!parsed.removed.has('server')) {
		problems.push(`missing '-Server' in (${snippetName})`);
	}
	for (const name of parsed.removed) {
		if (name !== 'server') {
			problems.push(`unexpected header deletion '-${name}' in (${snippetName})`);
		}
	}

	const expectedEntries = Object.entries(expectedHeaders);
	for (const [name, expectedValue] of expectedEntries) {
		const actualValue = parsed.headers.get(name);
		if (actualValue === undefined) {
			problems.push(`missing header '${name}' in (${snippetName})`);
		} else if (actualValue !== expectedValue) {
			problems.push(
				`header '${name}' differs in (${snippetName}): expected ${JSON.stringify(expectedValue)}, got ${JSON.stringify(actualValue)}`
			);
		}
	}

	for (const name of parsed.headers.keys()) {
		if (!Object.hasOwn(expectedHeaders, name)) {
			problems.push(`unexpected header '${name}' in (${snippetName})`);
		}
	}

	return problems;
}
