import { Terminal, type IBufferCell, type IBufferLine, type IMarker } from '@xterm/headless';
import { isTerminalAnswer, type TerminalSizeInCells } from './session.ts';

/**
 * What is on the screen of an interactive terminal (`docs/spec/terminal.md`, RT-44, RT-60). The emulator of xterm.js reads the
 * output. This makes rows of plain text out of it, each piece with classes of a closed list, and lets nothing else out: no
 * title, no address, no clipboard, no colour of the endpoint's own, and no reply but the answers of RT-28.
 */

/** RT-60, item 4. */
export const HISTORY_LINES = 2_000;
/** RT-60, item 5. What one cell may hold: a hostile endpoint can pile up combining marks without an end. */
const CELL_CHARACTERS = 16;
/** What the emulator reads without a pause. */
const SLICE_CHARACTERS = 1_024;
/** The most pieces of a line on the screen, and of one that has scrolled away. The rest of the line is one plain piece. */
export const LINE_PIECES = 200;
export const HISTORY_PIECES = 40;

/** A character without a width of its own: a mark, a format character, a vowel or final of old Hangul. A soft hyphen has one. */
const MARK = /(?!\u00ad)[\p{M}\p{Cf}\u06de\u1160-\u11ff]/u;
/** Marks with the control characters between them: several of those leave the emulator's cell open for more marks. */
const MARKS = new RegExp(
	// eslint-disable-next-line no-control-regex -- it is about them
	/(?:(?!\u00ad)[\p{M}\p{Cf}\u06de\u1160-\u11ff\u0000-\u001f\u007f-\u009f])+/gu
);

export type TextKind = 'muted' | 'red' | 'green' | 'yellow' | 'blue';
export type GroundKind = 'gray' | 'red' | 'green' | 'yellow' | 'blue' | 'reverse';

/** A piece of a row that looks the same. `cells` is 1 or 2 for a character that needs its place held, and 0 for a run. */
export type Run = {
	text: string;
	kind: TextKind | null;
	ground: GroundKind | null;
	bold: boolean;
	underline: boolean;
	strike: boolean;
	cursor: boolean;
	cells: 0 | 1 | 2;
	/** All that was left of a line with too many pieces. */
	isRest?: true;
};

const PLAIN: Run = {
	text: '',
	kind: null,
	ground: null,
	bold: false,
	underline: false,
	strike: false,
	cursor: false,
	cells: 0
};

const PALETTE: ReadonlyArray<TextKind | null> = [
	'muted',
	'red',
	'green',
	'yellow',
	'blue',
	'blue',
	'blue',
	null
];

/** Brings a colour to one of the kinds. `null` is the plain text of the console. */
export function kindOfRgb(red: number, green: number, blue: number): TextKind | null {
	const high = Math.max(red, green, blue);
	const spread = high - Math.min(red, green, blue);
	if (spread < 48 || spread * 4 < high) return high < 160 ? 'muted' : null;
	let hue: number;
	if (high === red) hue = ((green - blue) / spread + 6) % 6;
	else if (high === green) hue = (blue - red) / spread + 2;
	else hue = (red - green) / spread + 4;
	if (hue < 0.35 || hue >= 5.4) return 'red';
	if (hue < 1.2) return 'yellow';
	if (hue < 2.7) return 'green';
	return 'blue';
}

export function kindOfPalette(index: number): TextKind | null {
	if (index < 16) return PALETTE[index % 8] ?? null;
	if (index >= 232) return index < 246 ? 'muted' : null;
	const level = (step: number) => (step === 0 ? 0 : 55 + step * 40);
	const cube = index - 16;
	return kindOfRgb(level(Math.floor(cube / 36)), level(Math.floor(cube / 6) % 6), level(cube % 6));
}

function kindOf(isRgb: boolean, isPalette: boolean, color: number): TextKind | null {
	if (isRgb) return kindOfRgb((color >> 16) & 0xff, (color >> 8) & 0xff, color & 0xff);
	return isPalette ? kindOfPalette(color) : null;
}

function groundOf(cell: IBufferCell): GroundKind | null {
	if (cell.isBgDefault()) return null;
	const color = cell.getBgColor();
	// Black is what a Windows console has behind everything.
	if (cell.isBgPalette() && (color === 0 || color === 16)) return null;
	if (cell.isBgRGB() && color === 0) return null;
	const kind = kindOf(cell.isBgRGB(), cell.isBgPalette(), color);
	if (kind === null) return 'reverse';
	return kind === 'muted' ? 'gray' : kind;
}

/** Characters that change the order in which others are shown. */
const DIRECTION = /[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;

const PRINTABLE_ASCII = /^[\u0020-\u007e]$/;

export class TerminalScreen {
	readonly #terminal: Terminal;
	readonly #cell: IBufferCell;
	readonly #decoder = new TextDecoder('utf-8', { ignoreBOM: true });
	/** The number that the buffer's first line has, counted from the first line ever printed. */
	#firstId = 0;
	/** It stands in the history, where only lines that fall out at the top can move it. */
	#mark: { marker: IMarker; line: number } | null = null;
	#isAlternate = false;
	/** A sequence has thrown the buffer or its history away. */
	#isCleared = false;
	/** How often the numbers began anew, and whether that was a change between the two buffers. */
	#renewals = { count: 0, isSwitch: false };
	#lineFeeds = 0;
	#clears = 0;
	/** How many characters without a width the output ends with. */
	#marks = 0;

	constructor(size: TerminalSizeInCells, onAnswer: (data: string) => void) {
		const terminal = new Terminal({
			...size,
			scrollback: HISTORY_LINES,
			allowProposedApi: true,
			logLevel: 'off',
			// The pseudoconsole wraps lines itself, so the emulator must not do it again after a new size.
			windowsPty: { backend: 'conpty', buildNumber: 17_763 }
		});
		this.#terminal = terminal;
		this.#cell = terminal.buffer.active.getNullCell();
		// RT-44: these go nowhere, also where the emulator would only keep them. A handler that says `true` is the last one.
		const nothing = () => true;
		for (const number of [
			0, 1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 22, 50, 51, 52, 104, 105,
			110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 133, 633, 777, 1337
		]) {
			terminal.parser.registerOscHandler(number, nothing);
		}
		terminal.parser.registerDcsHandler({ intermediates: '$', final: 'q' }, nothing);
		terminal.parser.registerDcsHandler({ intermediates: '+', final: 'q' }, nothing);
		terminal.parser.registerDcsHandler({ intermediates: '+', final: 'p' }, nothing);
		terminal.parser.registerCsiHandler({ final: 't' }, nothing);
		terminal.parser.registerCsiHandler({ intermediates: '$', final: 'p' }, nothing);
		terminal.parser.registerCsiHandler({ prefix: '?', intermediates: '$', final: 'p' }, nothing);
		// The emulator repeats these as often as they say, and nothing can stop it on the way: 2,147,483,647 tabs or lines take
		// minutes. A number above what can have an effect comes from no honest program.
		const isTooMany = (most: () => number) => (params: (number | number[])[]) =>
			Number(params[0]) > most();
		for (const final of ['L', 'M', 'S', 'T']) {
			const most = isTooMany(() => terminal.rows);
			terminal.parser.registerCsiHandler({ final }, most);
		}
		for (const final of ['I', 'Z', 'b']) {
			const most = isTooMany(() => terminal.cols);
			terminal.parser.registerCsiHandler({ final }, most);
		}
		// A full reset, and the history erased. The emulator does it, and the numbers begin anew.
		terminal.parser.registerEscHandler({ final: 'c' }, () => {
			this.#isCleared = true;
			return false;
		});
		terminal.parser.registerCsiHandler({ final: 'J' }, (params) => {
			if (params[0] === 3) this.#isCleared = true;
			const { cursorX, cursorY } = terminal.buffer.active;
			if (params[0] === 2 || (!params[0] && cursorX === 0 && cursorY === 0)) this.#clears += 1;
			return false;
		});
		terminal.onLineFeed(() => (this.#lineFeeds += 1));
		terminal.onData((data) => {
			if (isTerminalAnswer(data)) onAnswer(data);
		});
		terminal.onWriteParsed(() => this.#follow());
		this.#follow();
	}

	/** Takes output in. `processed` is called when the screen shows it. */
	write(data: Uint8Array, processed: () => void): void {
		const text = this.#limitMarks(this.#decoder.decode(data, { stream: true }));
		// The emulator pauses between two pieces, so that keys and the page have their turn.
		let from = 0;
		for (; from + SLICE_CHARACTERS < text.length; from += SLICE_CHARACTERS) {
			this.#terminal.write(text.slice(from, from + SLICE_CHARACTERS));
		}
		this.#terminal.write(text.slice(from), processed);
	}

	resize({ cols, rows }: TerminalSizeInCells): void {
		if (cols === this.#terminal.cols && rows === this.#terminal.rows) return;
		this.#terminal.resize(cols, rows);
		this.#follow();
	}

	get applicationCursor(): boolean {
		return this.#terminal.modes.applicationCursorKeysMode;
	}

	/** A program has taken the whole screen, such as an editor. It has no history. */
	get isAlternate(): boolean {
		return this.#terminal.buffer.active.type === 'alternate';
	}

	/** How often the numbers of the lines began anew, and whether the last time was a change between the two buffers. */
	get renewals(): { count: number; isSwitch: boolean } {
		return this.#renewals;
	}

	/** How often the screen was cleared. What is on it now is new. */
	get clears(): number {
		return this.#clears;
	}

	/** How many lines were printed, those included that are gone. */
	get printed(): number {
		return this.#lineFeeds;
	}

	/** The numbers of the first line that is kept, the first one on the screen, the cursor's, and the one after the last. */
	get lines(): { first: number; screen: number; cursor: number; end: number } {
		const buffer = this.#terminal.buffer.active;
		return {
			// A program with a screen of its own has no history. The emulator can have lines there after a new size.
			first: this.#firstId + (this.#isAlternate ? buffer.baseY : 0),
			screen: this.#firstId + buffer.baseY,
			cursor: this.#firstId + buffer.baseY + buffer.cursorY,
			end: this.#firstId + buffer.length
		};
	}

	/** A line as somebody sees it: hidden text is blank here too. */
	text(id: number): string {
		return this.runs(id, 1, false)
			.map((run) => run.text)
			.join('')
			.trimEnd();
	}

	/**
	 * The pieces of a line, `most` of them, the last with all that is left. The cursor is a piece of its own. With
	 * `holdsPlaces` each character that a font may lack is one too, so that the columns stay where they are.
	 */
	runs(id: number, most = LINE_PIECES, holdsPlaces = true): Run[] {
		const buffer = this.#terminal.buffer.active;
		const line = buffer.getLine(id - this.#firstId);
		if (!line) return [];
		const cursorColumn =
			id === this.lines.cursor ? Math.min(buffer.cursorX, this.#terminal.cols - 1) : -1;
		const end = Math.max(lastColumn(line, this.#cell) + 1, cursorColumn + 1);
		const runs: Run[] = [];
		for (let column = 0; column < end; column += 1) {
			const cell = line.getCell(column, this.#cell);
			if (!cell) break;
			const width = cell.getWidth();
			// The second half of a wide character.
			if (width === 0) continue;
			const shown = cell.getChars().replace(DIRECTION, '');
			const text = shown === '' || cell.isInvisible() ? ' '.repeat(width) : shown;
			const isPlain = PRINTABLE_ASCII.test(text);
			let ground = groundOf(cell);
			let kind = kindOf(cell.isFgRGB(), cell.isFgPalette(), cell.getFgColor());
			if (kind === null && cell.isDim()) kind = 'muted';
			if (cell.isInverse()) {
				ground = ground === null ? 'reverse' : null;
			}
			const run: Run = {
				text,
				// Only plain text is measured against a ground (D-8).
				kind: ground === null ? kind : null,
				ground,
				bold: cell.isBold() !== 0,
				underline: cell.isUnderline() !== 0,
				strike: cell.isStrikethrough() !== 0,
				cursor: column === cursorColumn,
				cells: isPlain || !holdsPlaces ? 0 : width === 2 ? 2 : 1
			};
			const last = runs.at(-1);
			if (last && joins(last, run)) last.text += run.text;
			else if (runs.length < most || run.cursor) runs.push(run);
			else if (last && last.cells === 0 && !last.cursor && last.isRest) last.text += run.text;
			else runs.push({ ...PLAIN, text: run.text, isRest: true });
		}
		return runs;
	}

	dispose(): void {
		this.#terminal.dispose();
	}

	#limitMarks(text: string): string {
		if (text === '') return text;
		const before = this.#marks;
		this.#marks = 0;
		return text.replace(MARKS, (run: string, at: number) => {
			let marks = at === 0 ? before : 0;
			let kept = '';
			for (const character of run) {
				if (MARK.test(character)) marks += 1;
				else {
					kept += character;
					continue;
				}
				if (marks < CELL_CHARACTERS) kept += character;
			}
			if (at + run.length === text.length) this.#marks = marks;
			return kept;
		});
	}

	/**
	 * Keeps count of the lines that fell out of the history. Where that cannot be known, every number is a new one, and whoever
	 * drew the old lines begins again. A number is never used for two lines.
	 */
	#follow(): void {
		const buffer = this.#terminal.buffer.active;
		const isAlternate = buffer.type === 'alternate';
		const isSwitch = isAlternate !== this.#isAlternate;
		const isFull = buffer.length >= this.#terminal.rows + HISTORY_LINES;
		const mark = this.#mark;
		const isGone = mark ? mark.marker.isDisposed || mark.marker.line < 0 : isFull;
		if (isSwitch || this.#isCleared || isGone) {
			this.#firstId += HISTORY_LINES + 1_000;
			this.#renewals = { count: this.#renewals.count + 1, isSwitch };
		} else if (mark) {
			this.#firstId += Math.max(0, mark.line - mark.marker.line);
		}
		this.#isCleared = false;
		this.#isAlternate = isAlternate;
		mark?.marker.dispose();
		const marker =
			buffer.baseY > 0 ? this.#terminal.registerMarker(-(buffer.cursorY + 1)) : undefined;
		this.#mark = marker ? { marker, line: marker.line } : null;
	}
}

function joins(last: Run, next: Run): boolean {
	return (
		last.cells === 0 &&
		next.cells === 0 &&
		last.kind === next.kind &&
		last.ground === next.ground &&
		last.bold === next.bold &&
		last.underline === next.underline &&
		last.strike === next.strike &&
		!last.cursor &&
		!next.cursor
	);
}

/** The last column that shows anything. */
function lastColumn(line: IBufferLine, scratch: IBufferCell): number {
	for (let column = line.length - 1; column >= 0; column -= 1) {
		const cell = line.getCell(column, scratch);
		if (cell && (cell.getChars().trim() !== '' || !cell.isBgDefault() || cell.isInverse())) {
			return column;
		}
	}
	return -1;
}
