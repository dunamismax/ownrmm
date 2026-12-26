import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { LastInput, TerminalOutcome } from './session.ts';
import { endingSoonWords, outcomeWords } from './words.ts';

const SPEC = readFileSync(new URL('../../../../../docs/spec/terminal.md', import.meta.url), 'utf8');

/** The names in the RT-48 table that a browser can hear in `ended`. */
function namesOfRt48(): string[] {
	const from = SPEC.indexOf('- **RT-48.**');
	const table = SPEC.slice(from, SPEC.indexOf('With `4401`', from));
	const names = new Set<string>();
	for (const row of table.split('\n')) {
		const cells = row.split('|').map((cell) => cell.trim());
		if (!cells[3]?.includes('`ended`')) continue;
		const text = cells[2] === 'the same name' ? cells[1]! : cells[2]!;
		for (const [, name] of text.matchAll(/`([a-z_]+)`/g)) names.add(name!);
	}
	return [...names];
}

describe('RT-63 words for the end', () => {
	it('has them for every reason of RT-48 that a browser hears', () => {
		const names = namesOfRt48();
		expect(names).toEqual(
			expect.arrayContaining(['operator_closed', 'exited', 'idle', 'suspended'])
		);
		const unknown = outcomeWords({ kind: 'closed', code: 1006, asked: true }).title;
		for (const reason of names) {
			const words = outcomeWords({ kind: 'ended', reason, exitCode: null, outputDropped: false });
			expect(words.title, reason).not.toBe(unknown);
		}
	});

	it('has them for every refusal', () => {
		const from = SPEC.indexOf('*Refused before anything was recorded.*');
		const own = [
			...SPEC.slice(from, SPEC.indexOf('A fact of RT-9', from)).matchAll(/`([a-z_]+)`/g)
		].map(([, name]) => name!);
		const agents = ['signed_mode', 'stopping', 'machine_busy', 'expired', 'failed_to_start'];
		const names = [...own.filter((name) => !['refused', 'conpty'].includes(name)), ...agents];
		expect(names).toEqual(expect.arrayContaining(['proof_needed', 'busy', 'device_offline']));
		const titles = new Set(
			[...names, 'invalid', 'no_answer'].map(
				(reason) => outcomeWords({ kind: 'refused', reason }).title
			)
		);
		expect(titles.size).toBe(new Set([...names, 'invalid', 'no_answer']).size);
	});

	it('says the exit code and that output was lost, and shows no word that it does not know', () => {
		expect(
			outcomeWords({ kind: 'ended', reason: 'exited', exitCode: 3, outputDropped: true })
		).toEqual({
			tone: 'ok',
			title: 'The shell ended with code 3.',
			detail: 'Its last output did not all arrive.'
		});
		for (const reason of ['<b>x</b>', 'constructor', '']) {
			expect(outcomeWords({ kind: 'refused', reason }).title).not.toContain(reason || '\u0000');
			expect(
				outcomeWords({ kind: 'ended', reason, exitCode: null, outputDropped: false }).title
			).toBe('The connection to the server was lost.');
		}
	});

	it('RT-14: says of a request that came too late that the connection has to be a new one', () => {
		const { detail } = outcomeWords({ kind: 'refused', reason: 'expired' });
		expect(detail).toContain('until its connection is a new one');
	});

	it('claims no shell where none was asked for, and what is known of one that was', () => {
		const lost = (asked: boolean, code = 1006) => outcomeWords({ kind: 'closed', code, asked });
		expect(lost(false).detail).toContain('Nothing was started');
		expect(lost(true).detail).toContain('within 30 seconds');
		expect(lost(false, 4401).title).toContain('Your session ended');
		expect(lost(false, 4403).title).toContain('You may not use a terminal');
	});

	it('says what became of the last input, but not of the word that ended the shell', () => {
		const said = (outcome: TerminalOutcome, last: LastInput) => outcomeWords(outcome, last).detail;
		const ended = (reason: string): TerminalOutcome => ({
			kind: 'ended',
			reason,
			exitCode: 0,
			outputDropped: false
		});
		expect(said(ended('server_stopping'), 'not_sent')).toContain('never reached the shell');
		expect(said(ended('server_stopping'), 'unknown')).toContain('is not known');
		expect(said(ended('server_stopping'), 'confirmed')).not.toContain('reached');
		for (const reason of ['exited', 'operator_closed']) {
			expect(said(ended(reason), 'unknown')).toBe('');
			expect(said(ended(reason), 'not_sent')).toContain('never reached the shell');
		}
		expect(said({ kind: 'closed', code: 1006, asked: true }, 'unknown')).toContain('is not known');
	});

	it('RT-27: says which limit is near and when', () => {
		expect(endingSoonWords('idle', '14:32')).toMatch(/at 14:32, unless you type/);
		expect(endingSoonWords('life_over', '14:32')).toMatch(/at 14:32, whatever happens/);
		expect(endingSoonWords('session_expired', '14:32')).toMatch(/^Your session ends at 14:32/);
	});
});
