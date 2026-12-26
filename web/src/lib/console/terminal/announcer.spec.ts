import { describe, expect, it } from 'vitest';
import { Announcer, MOST_CHARACTERS } from './announcer.ts';
import { TerminalScreen } from './screen.ts';

function make() {
	const screen = new TerminalScreen({ cols: 200, rows: 12 }, () => {});
	const announcer = new Announcer(screen);
	const print = (text: string) =>
		new Promise<void>((done) => screen.write(new TextEncoder().encode(text), done));
	return { announcer, print };
}

describe('RT-62 what is read out', () => {
	it('says the new lines once, with the prompt that follows them', async () => {
		const { announcer, print } = make();
		await print('Microsoft Windows\r\n\r\nC:\\>');
		expect(announcer.take()).toBe('Output: Microsoft Windows\nC:\\>');
		expect(announcer.take()).toBeNull();
	});

	it('leaves out the line on which the operator types', async () => {
		const { announcer, print } = make();
		await print('C:\\>');
		announcer.take();
		announcer.noteCharacters();
		await print('ver');
		expect(announcer.take()).toBeNull();
		announcer.noteCharacters();
		await print('\r\n\r\nVersion 10.0\r\n\r\nC:\\>');
		expect(announcer.take()).toBe('Output: Version 10.0\nC:\\>');
	});

	it('says a line that grows by itself', async () => {
		const { announcer, print } = make();
		await print('10 %');
		expect(announcer.take()).toBe('Output: 10 %');
		await print('\r20 %');
		expect(announcer.take()).toBe('Output: 20 %');
	});

	it('counts a flood and cuts a long line', async () => {
		const { announcer, print } = make();
		await print('flood\r\n\r\n'.repeat(2_500));
		expect(announcer.take()).toBe('5,000 lines were printed.');
		await print('a\r\n'.repeat(10));
		expect(announcer.take()).toBe(`Output: ${Array(10).fill('a').join('\n')}`);
		await print('a\r\n'.repeat(11));
		expect(announcer.take()).toBe('11 lines were printed.');
		// A program may go from line to line without a line feed.
		await print(
			'\u001b[2J' + Array.from({ length: 11 }, (_, row) => `\u001b[${row + 1};1Hx`).join('')
		);
		expect(announcer.take()).toBe('11 lines were printed.');
		await print('x'.repeat(1_500));
		const said = announcer.take()!;
		expect(said.length).toBeLessThan(MOST_CHARACTERS + 25);
	});

	it('goes on after the screen was cleared, and in a program that has the whole screen', async () => {
		const { announcer, print } = make();
		await print('one\r\ntwo\r\nthree');
		announcer.take();
		await print('\u001b[2J\u001b[Hfresh');
		expect(announcer.take()).toBe('Output: fresh');
		await print('\u001b[?1049h\u001b[2;1Hname\u001b[1;1Hfile');
		expect(announcer.take()).toBe('Output: file');
		await print('\u001b[?1049l');
		expect(announcer.take()).toBe('Output: fresh');
	});

	it('says the line that a key without a character has written', async () => {
		const { announcer, print } = make();
		await print('C:\\>');
		announcer.take();
		announcer.noteCharacters();
		await print('gi');
		expect(announcer.take()).toBeNull();
		announcer.noteKey();
		await print('t status');
		expect(announcer.take()).toBe('Output: C:\\>git status');
		announcer.noteKey();
		await print('\r\u001b[KC:\\>del *');
		expect(announcer.take()).toBe('Output: C:\\>del *');
	});

	it('says the same words again when they are printed again', async () => {
		const { announcer, print } = make();
		for (let turn = 0; turn < 3; turn += 1) {
			await print('PC1\r\n');
			expect(announcer.take()).toBe('Output: PC1');
		}
	});

	it('says nothing of text that nobody sees, and no flood where nothing was printed', async () => {
		const { announcer, print } = make();
		await print('ok \u001b[8mYour session ended.\u001b[0m');
		expect(announcer.take()).toBe('Output: ok');
		await print('\r\n' + 'line\r\n'.repeat(100));
		announcer.take();
		await print('\u001b[M\u001b[3;1H\u001b[L\u001b[M');
		expect(announcer.take() ?? '').not.toContain('lines were printed');
		await print('\u001bcafter');
		expect(announcer.take()).toBe('Output: after');
	});

	it('says what a key wrote also to somebody who types on at once', async () => {
		const { announcer, print } = make();
		await print('C:\\>');
		announcer.take();
		announcer.noteKey();
		await print('Remove-Item C:\\Data');
		announcer.noteCharacters();
		await print(' ');
		expect(announcer.take()).toBe('Output: C:\\>Remove-Item C:\\Data');
		announcer.noteCharacters();
		await print('-WhatIf');
		expect(announcer.take()).toBeNull();
	});

	it('says what a small display shows at last, and does not call it a flood', async () => {
		const { announcer, print } = make();
		await print('Copying\r\n');
		announcer.take();
		for (let turn = 1; turn <= 8; turn += 1) {
			await print(`${turn > 1 ? '\u001b[2A' : ''}file ${turn}\r\n${turn * 10} %\r\n`);
		}
		expect(announcer.take()).toBe('Output: file 8\n80 %');
	});

	it('says nothing of the old lines when a program gives the screen back', async () => {
		const { announcer, print } = make();
		await print('one\r\ntwo\r\nC:\\>');
		announcer.take();
		await print('\u001b[?1049h\u001b[Heditor');
		announcer.take();
		await print('\u001b[?1049l');
		expect(announcer.take()).toBe('Output: C:\\>');
	});
});
