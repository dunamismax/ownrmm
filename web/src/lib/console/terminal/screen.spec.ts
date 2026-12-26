import { afterEach, describe, expect, it, vi } from 'vitest';
import { TerminalRows } from './rows.ts';
import {
	HISTORY_LINES,
	HISTORY_PIECES,
	kindOfPalette,
	kindOfRgb,
	LINE_PIECES,
	TerminalScreen,
	type Run
} from './screen.ts';

const encoder = new TextEncoder();

/** A screen, everything that it replied by itself, and a way to print and wait. */
function make(cols = 40, rows = 6) {
	const answers: string[] = [];
	const screen = new TerminalScreen({ cols, rows }, (data) => answers.push(data));
	const print = (text: string) =>
		new Promise<void>((done) => screen.write(encoder.encode(text), done));
	const shown = () => {
		const { first, end } = screen.lines;
		return Array.from({ length: end - first }, (_, index) => screen.text(first + index));
	};
	return { screen, answers, print, shown };
}

const look = (run: Run) => [run.text, run.kind, run.ground];

describe('RT-60 the screen of a terminal', () => {
	it('turns output into rows of text and keeps the cursor apart', async () => {
		const { screen, print } = make();
		await print('Windows PowerShell\r\n\r\nPS C:\\> ');
		const { first, cursor } = screen.lines;
		expect(screen.text(first)).toBe('Windows PowerShell');
		expect(cursor - first).toBe(2);
		expect(screen.runs(cursor).map((run) => [run.text, run.cursor])).toEqual([
			['PS C:\\> ', false],
			[' ', true]
		]);
	});

	it('brings every colour to one of a few kinds', async () => {
		const { screen, print } = make(80);
		await print(
			'\u001b[31mred \u001b[93myellow \u001b[38;5;46mgreen \u001b[38;2;10;20;250mblue \u001b[90mgray \u001b[97mwhite\u001b[0m plain'
		);
		expect(screen.runs(screen.lines.first).slice(0, -1).map(look)).toEqual([
			['red ', 'red', null],
			['yellow ', 'yellow', null],
			['green ', 'green', null],
			['blue ', 'blue', null],
			['gray ', 'muted', null],
			['white plain', null, null]
		]);
		for (let index = 0; index < 256; index += 1) {
			expect([null, 'muted', 'red', 'green', 'yellow', 'blue']).toContain(kindOfPalette(index));
		}
		// The edges of each kind, by its hue.
		for (const [red, green, blue, kind] of [
			[1, 1, 1, 'muted'],
			[159, 159, 159, 'muted'],
			[160, 160, 160, null],
			[200, 153, 200, null],
			[60, 13, 60, 'muted'],
			[200, 0, 0, 'red'],
			[200, 60, 0, 'red'],
			[200, 80, 0, 'yellow'],
			[200, 0, 100, 'red'],
			[200, 0, 140, 'blue'],
			[200, 200, 0, 'yellow'],
			[150, 200, 0, 'green'],
			[0, 200, 0, 'green'],
			[0, 200, 120, 'green'],
			[0, 200, 160, 'blue'],
			[0, 0, 200, 'blue'],
			[120, 0, 200, 'blue']
		] as const) {
			expect(kindOfRgb(red, green, blue), `${red} ${green} ${blue}`).toBe(kind);
		}
		const named = [0, 7, 8, 15, 16, 21, 46, 196, 226, 232, 245, 246, 255].map(kindOfPalette);
		expect(named).toEqual([
			'muted',
			null,
			'muted',
			null,
			'muted',
			'blue',
			'green',
			'red',
			'yellow',
			'muted',
			'muted',
			null,
			null
		]);
	});

	it('puts plain text on a ground, and swaps both for reversed video', async () => {
		const { screen, print } = make(80);
		await print(
			'\u001b[31;44mon blue\u001b[0m \u001b[7mreversed\u001b[0m \u001b[30;47mblack on white\u001b[0m \u001b[40mblack\u001b[0m.'
		);
		const runs = screen.runs(screen.lines.first).filter((run) => run.text.trim() !== '');
		expect(runs.map(look)).toEqual([
			['on blue', null, 'blue'],
			['reversed', null, 'reverse'],
			['black on white', null, 'reverse'],
			[' black.', null, null]
		]);
	});

	it('holds the place of wide characters and of signs that a font may lack', async () => {
		const { screen, print } = make();
		await print('a漢b─c');
		expect(
			screen
				.runs(screen.lines.first)
				.filter((run) => !run.cursor)
				.map((run) => [run.text, run.cells])
		).toEqual([
			['a', 0],
			['漢', 2],
			['b', 0],
			['─', 1],
			['c', 0]
		]);
	});

	it('shows hidden text as nothing, and text that turns the direction round as it was sent', async () => {
		const { screen, print } = make();
		await print('a\u001b[8msecret\u001b[0mb\r\nabc\u202egpj.exe');
		expect(
			screen
				.runs(screen.lines.first)
				.map((run) => run.text)
				.join('')
		).toBe('a      b');
		expect(screen.text(screen.lines.first + 1)).toBe('abcgpj.exe');
	});

	it('numbers its lines the same while old ones fall out, also many at once', async () => {
		const { screen, print } = make(20, 5);
		await print('line 0');
		for (let from = 1; from <= HISTORY_LINES + 50; from += 100) {
			await print(Array.from({ length: 100 }, (_, index) => `\r\nline ${from + index}`).join(''));
			const { cursor } = screen.lines;
			expect(screen.text(cursor)).toBe(`line ${cursor}`);
		}
		const { first, end } = screen.lines;
		expect(end - first).toBe(HISTORY_LINES + 5);
		expect(screen.text(first)).toBe(`line ${first}`);

		// More than the whole history in one piece: every number is new, and none is used twice.
		await print('\r\nflood'.repeat(HISTORY_LINES * 2));
		expect(screen.lines.first).toBeGreaterThan(end);
		expect(screen.text(screen.lines.first)).toBe('flood');
	});

	it('gives a program with a screen of its own new numbers, and the old lines new ones after it', async () => {
		const { screen, print, shown } = make();
		await print('before');
		const { end } = screen.lines;
		await print('\u001b[?1049h\u001b[Heditor');
		expect(screen.isAlternate).toBe(true);
		expect(screen.lines.first).toBeGreaterThanOrEqual(end);
		expect(shown()[0]).toBe('editor');
		const editor = screen.lines;
		await print('\u001b[?1049l');
		expect(screen.isAlternate).toBe(false);
		expect(screen.lines.first).toBeGreaterThanOrEqual(editor.end);
		expect(shown()[0]).toBe('before');
	});

	it('RT-60: has no history above a program with a screen of its own, also after a new size', async () => {
		const { screen, print } = make(40, 40);
		screen.resize({ cols: 40, rows: 30 });
		await print('\u001b[?1049h');
		await print(Array.from({ length: 60 }, (_, line) => `row ${line}\r\n`).join(''));
		expect(screen.lines.first).toBe(screen.lines.screen);
	});

	it('reads characters that arrive in two pieces', async () => {
		const { screen } = make();
		const bytes = encoder.encode('a漢é');
		for (const byte of bytes) {
			await new Promise<void>((done) => screen.write(Uint8Array.of(byte), done));
		}
		expect(screen.text(screen.lines.first)).toBe('a漢é');
	});

	it('shows bold, dim, underlined and struck text as that and as nothing else', async () => {
		const { screen, print } = make(80);
		await print(
			'plain\u001b[1mbold\u001b[0;2mdim\u001b[0;4munder\u001b[0;9mstruck\u001b[0;2;31mdim red\u001b[0;48;2;0;0;0mblack\u001b[0;48;2;200;0;0mred'
		);
		const style = (run: Run) =>
			[run.text, run.kind, run.ground, run.bold, run.underline, run.strike].map(String).join(' ');
		expect(screen.runs(screen.lines.first).slice(0, -1).map(style)).toEqual([
			'plain null null false false false',
			'bold null null true false false',
			'dim muted null false false false',
			'under null null false true false',
			'struck null null false false true',
			'dim red red null false false false',
			'black null null false false false',
			'red null red false false false'
		]);
	});

	it('survives a new size without wrapping lines again', async () => {
		const { screen, print, shown } = make(40, 6);
		await print('0123456789012345678901234567890123456789end');
		screen.resize({ cols: 20, rows: 5 });
		screen.resize({ cols: 40, rows: 6 });
		expect(shown().slice(0, 2)).toEqual(['0123456789012345678901234567890123456789', 'end']);
	});
});

describe('RT-44 what output can do', () => {
	// Each one is followed by a mark, which has to be all that is left of it.
	const HOSTILE: Record<string, string> = {
		title: '\u001b]0;title\u0007',
		'title with ST': '\u001b]2;title\u001b\\',
		'icon name': '\u001b]1;icon\u0007',
		link: '\u001b]8;;https://attacker.example/\u001b\\',
		'clipboard write': '\u001b]52;c;Y2FsYw==\u0007',
		'clipboard read': '\u001b]52;c;?\u0007',
		notification: '\u001b]9;hello\u0007\u001b]777;notify;a;b\u0007\u001b]99;;x\u001b\\',
		'working directory': '\u001b]7;file://host/c:/\u0007\u001b]9;9;c:\\\u0007',
		'palette question': '\u001b]4;1;?\u0007',
		'palette change': '\u001b]4;1;rgb:ff/ff/ff\u0007',
		'colour questions': '\u001b]10;?\u0007\u001b]11;?\u0007\u001b]12;?\u0007',
		'file transfer': '\u001b]1337;File=name=eA==;inline=1:AAAA\u0007',
		'window size question': '\u001b[18t\u001b[14t\u001b[19t\u001b[21t',
		'window move and size': '\u001b[3;0;0t\u001b[8;200;500t\u001b[2t\u001b[9;1t',
		'132 columns': '\u001b[?40h\u001b[?3h',
		'mouse reports': '\u001b[?1000h\u001b[?1002h\u001b[?1003h\u001b[?1006h',
		'focus reports': '\u001b[?1004h',
		'settings question': '\u001bP$qm\u001b\\\u001bP$q"p\u001b\\\u001bP+q544e\u001b\\',
		'mode question': '\u001b[?2026$p\u001b[4$p',
		'extended cursor question': '\u001b[?6n',
		'printer and keys': '\u001b[5i\u001b[4i\u001bP1;1|17/63\u001b\\',
		'strings without a meaning': '\u001b_apc\u001b\\\u001b^pm\u001b\\\u001bXsos\u001b\\',
		'answer back': '\u0005'
	};
	for (const [what, sequence] of Object.entries(HOSTILE)) {
		it(`ignores: ${what}`, async () => {
			const { screen, answers, print, shown } = make(40, 6);
			await print(`${sequence}after`);
			expect(answers).toEqual([]);
			expect(shown().filter((line) => line !== '')).toEqual(['after']);
			expect(shown()).toHaveLength(6);
			expect(screen.runs(screen.lines.first)[0]!.text).toBe('after');
		});
	}

	it('goes on ignoring them after a full reset', async () => {
		const { answers, print, shown } = make();
		await print('\u001bc\u001b[21t\u001bP$qm\u001b\\\u001b]10;?\u0007after');
		expect(answers).toEqual([]);
		expect(shown()[0]).toBe('after');
	});

	it('answers where the cursor is, what it is and that it is well, and nothing that was printed', async () => {
		const { answers, print } = make();
		await print('abc\u001b[6n\u001b[c\u001b[>c\u001b[5n');
		expect(answers).toEqual(['\u001b[1;4R', '\u001b[?1;2c', '\u001b[>0;276;0c', '\u001b[0n']);
	});

	it('RT-60: keeps no more than sixteen characters for one cell, however they come', async () => {
		// A character that a font may lack is a piece of its own, with everything that the emulator put into its cell.
		const longest = (screen: TerminalScreen, line = screen.lines.first) =>
			Math.max(...screen.runs(line).map((run) => (run.cells > 0 ? [...run.text].length : 0)));
		// Every character below U+20000, and the tags far above.
		const codes: number[] = [];
		for (let code = 0xa0; code < 0x20000; code += 1) {
			if (code < 0xd800 || code > 0xdfff) codes.push(code);
		}
		for (let code = 0xe0000; code < 0xe0200; code += 1) codes.push(code);
		const wide: string[] = [];
		const { screen: all, print: prints } = make(100, 200);
		for (let from = 0; from < codes.length; from += 199) {
			const some = codes.slice(from, from + 199);
			const lines = some.map((code) => `a${String.fromCodePoint(code).repeat(40)}\r\n`);
			await prints(`\u001b[2J\u001b[H${lines.join('')}`);
			some.forEach((code, at) => {
				if (longest(all, all.lines.screen + at) > 16) wide.push(code.toString(16));
			});
		}
		expect(wide).toEqual([]);

		for (const mark of ['\u0301', '\u200d', '\u1160', '\u06de', '\u{e0100}']) {
			// In pieces, and with every control character between them.
			const { screen, print } = make();
			await print('a');
			for (let piece = 0; piece < 50; piece += 1) await print(mark.repeat(1 + (piece % 7)));
			expect(longest(screen)).toBeLessThanOrEqual(16);
			for (let code = 0; code < 0xa0; code += 1) {
				if (code === 0x20) code = 0x7f;
				const { screen, print } = make();
				await print('a' + (mark.repeat(15) + String.fromCharCode(code)).repeat(10));
				expect(longest(screen), code.toString(16)).toBeLessThanOrEqual(16);
			}
			// What was cut before does not count for the next cell.
			await print('be\u0301');
			expect(screen.text(screen.lines.first)).toMatch(/be\u0301$/);
		}
	}, 60_000);

	it('RT-60: is not held up by the largest number, whatever asks for it', async () => {
		const most = 2_147_483_647;
		const { screen, print } = make(120, 40);
		await print('line\r\n'.repeat(HISTORY_LINES + 100));
		const began = performance.now();
		for (let code = 0x40; code <= 0x7e; code += 1) {
			for (const [before, between] of [
				['', ''],
				['?', ''],
				['>', ''],
				['', ' '],
				['', "'"],
				['', '$']
			]) {
				const final = String.fromCharCode(code);
				await print(`\u001b[10;10Ha\u001b[${before}${most}${between}${final}`);
				await print(`\u001b[10;10Ha\u001b[${before}${most};${most}${between}${final}`);
			}
		}
		// Many that are allowed, in one piece.
		await print('\u001b[40S'.repeat(3_000));
		await print('─\u001b[120b'.repeat(2_500));
		expect(performance.now() - began).toBeLessThan(10_000);
		await print('\u001bcafter');
		expect(screen.text(screen.lines.first)).toBe('after');
	}, 30_000);

	it('RT-60: still moves lines and tabs by an honest number', async () => {
		const { print, shown } = make(40, 6);
		await print('one\r\ntwo\r\nthree\u001b[1;1H\u001b[2L');
		expect(shown().slice(0, 4)).toEqual(['', '', 'one', 'two']);
		await print('\u001b[1M\u001b[1;1Hx\u001b[4b\u001b[2Iy');
		expect(shown()[0]).toBe('xxxxx           y');
		await print('\u001b[6T');
		expect(shown().every((line) => line === '')).toBe(true);
	});

	it('RT-60: makes a bounded number of pieces of a line, and loses no character', async () => {
		const { screen, print } = make(500, 6);
		const colours = Array.from({ length: 400 }, (_, at) => `\u001b[3${1 + (at % 2)}m${at % 10}`);
		await print(colours.join('') + '\u001b[1;3H');
		const line = screen.lines.first;
		const all = Array.from({ length: 400 }, (_, at) => at % 10).join('');
		for (const [most, holds] of [
			[LINE_PIECES, true],
			[HISTORY_PIECES, false]
		] as const) {
			const runs = screen.runs(line, most, holds);
			expect(runs.length).toBeLessThanOrEqual(most + 3);
			expect(runs.map((run) => run.text).join('')).toBe(all);
			expect(runs.filter((run) => run.cursor)).toHaveLength(1);
		}
	});
});

/** Enough of a page to draw into. */
class FakeElement {
	children: FakeElement[] = [];
	textContent = '';
	className = '';
	parent: FakeElement | null = null;
	classList = { add: () => {} };
	get firstElementChild(): FakeElement | null {
		return this.children[0] ?? null;
	}
	append(...added: FakeElement[]) {
		for (const element of added) {
			const all = element.className === 'fragment' ? element.children : [element];
			for (const one of all) one.parent = this;
			this.children.push(...all);
		}
	}
	replaceChildren(...added: FakeElement[]) {
		this.children = [];
		this.append(...added);
	}
	remove() {
		const all = this.parent!.children;
		all.splice(all.indexOf(this), 1);
	}
	get text(): string {
		return this.textContent + this.children.map((child) => child.text).join('');
	}
}

describe('RT-60 what is drawn is what the emulator has', () => {
	afterEach(() => void vi.unstubAllGlobals());

	function draw(screen: TerminalScreen) {
		const [history, live] = [new FakeElement(), new FakeElement()];
		const rows = new TerminalRows(
			screen,
			history as unknown as HTMLElement,
			live as unknown as HTMLElement
		);
		return () => {
			rows.draw(true);
			return [...history.children, ...live.children].map((line) => line.text.trimEnd());
		};
	}

	it('after any mixture of sequences that move lines', async () => {
		vi.stubGlobal('document', {
			createElement: () => new FakeElement(),
			createDocumentFragment: () => Object.assign(new FakeElement(), { className: 'fragment' })
		});
		let seed = 7;
		const random = (below: number) => {
			seed = (seed * 48_271) % 2_147_483_647;
			return seed % below;
		};
		const { screen, print, shown } = make(30, 8);
		const drawn = draw(screen);
		let count = 0;
		const line = () => `line ${(count += 1)}`;
		const pieces: Array<() => string> = [
			() => `${line()}\r\n`,
			() => `${line()}\r\n`.repeat(1 + random(12)),
			() => Array.from({ length: 300 }, () => `${line()}\r\n`).join(''),
			() => `\u001b[${1 + random(8)};1H`,
			() => `\u001b[${1 + random(8)}L`,
			() => `\u001b[${1 + random(8)}M`,
			() => `\u001b[${1 + random(8)}S`,
			() => `\u001b[${1 + random(8)}T`,
			() => `\u001b[${1 + random(3)};${4 + random(5)}r`,
			() => '\u001b[r',
			() => '\u001bM',
			() => '\u001b[2J',
			() => (random(6) === 0 ? '\u001b[3J' : ''),
			() => (random(6) === 0 ? `\u001bc${line()}\r\n` : ''),
			() => (random(6) === 0 ? '\u001b[?1049h' : '\u001b[?1049l')
		];
		for (let turn = 0; turn < 600; turn += 1) {
			let output = '';
			for (let many = random(5); many >= 0; many -= 1) output += pieces[random(pieces.length)]!();
			await print(output);
			if (random(40) === 0) screen.resize({ cols: 30, rows: 5 + random(6) });
			if (random(3) === 0) continue;
			expect(drawn(), `turn ${turn}`).toEqual(shown().map((text) => text.trimEnd()));
		}
		// The history filled and lines fell out, or this proves little.
		expect(count).toBeGreaterThan(HISTORY_LINES * 3);
	}, 30_000);
});
