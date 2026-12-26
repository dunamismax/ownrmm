import type { TerminalScreen } from './screen.ts';

/**
 * What a screen reader is told of the output (`docs/spec/terminal.md`, RT-62): the new lines, together, when the shell has
 * paused, and never a flood. The caller keeps the time.
 */

/** RT-62, item 1. */
export const QUIET_MS = 300;
export const LONGEST_MS = 3_000;
export const MOST_LINES = 10;
export const MOST_CHARACTERS = 500;

type Lines = Pick<
	TerminalScreen,
	'lines' | 'text' | 'isAlternate' | 'renewals' | 'clears' | 'printed'
>;

export class Announcer {
	readonly #screen: Lines;
	/** The first line that nobody has been told of. */
	#next = 0;
	/** What was said of the line that `#next` names, while the cursor is still on it. */
	#said = '';
	/** The operator has typed characters on this line, and their own screen reader has said them. */
	#typed: number | null = null;
	/** A key without a character was pressed, and what the shell made of it has not been said. */
	#isOwed = false;
	#renewals = 0;
	#clears = 0;
	#printed = 0;

	constructor(screen: Lines) {
		this.#screen = screen;
	}

	/** The operator typed characters, which their screen reader says. */
	noteCharacters(): void {
		if (!this.#isOwed) this.#typed = this.#screen.lines.cursor;
	}

	/** The operator pressed a key for which their screen reader has nothing to say. What the shell makes of it is announced. */
	noteKey(): void {
		this.#typed = null;
		this.#isOwed = true;
	}

	/** What to say now, or `null`. */
	take(): string | null {
		const { first, screen, cursor } = this.#screen.lines;
		const { count, isSwitch } = this.#screen.renewals;
		const printed = this.#screen.printed - this.#printed;
		this.#printed = this.#screen.printed;
		const { clears } = this.#screen;
		let isLost = false;
		if (count !== this.#renewals || clears !== this.#clears) {
			// Other lines altogether. Those of a buffer that comes back are old.
			isLost = count !== this.#renewals && !isSwitch;
			this.#renewals = count;
			this.#next = isSwitch && clears === this.#clears ? cursor : screen;
			this.#clears = clears;
			this.#said = '';
			this.#typed = null;
		} else if (this.#next < first || this.#next > cursor) {
			// Everything older is gone, or the program has cleared the screen or gone up on it.
			isLost = this.#next < first;
			this.#next = isLost ? first : cursor;
			this.#said = '';
		}
		// A program that draws the whole screen has no new lines. The one with the cursor is what matters there.
		if (this.#screen.isAlternate) this.#next = cursor;
		const from = this.#next;
		this.#next = cursor;
		const said = this.#said;
		this.#said = this.#screen.text(cursor).trim();
		// Every line counts in a flood, those without text and those that are gone too. A few lines that are drawn again and again
		// are none.
		const isFlood = cursor - from > MOST_LINES || isLost;
		if (isFlood && printed > MOST_LINES && !this.#screen.isAlternate) return this.#flood(printed);
		const texts: string[] = [];
		for (let line = from; line <= cursor; line += 1) {
			if (line === this.#typed) continue;
			const text = line === cursor ? this.#said : this.#screen.text(line).trim();
			if (text === '' || (line === from && text === said)) continue;
			texts.push(text);
		}
		if (texts.length === 0) return null;
		if (texts.length > MOST_LINES) return this.#flood(texts.length);
		this.#isOwed = false;
		const all = texts.join('\n');
		// Nobody can take what the PC prints for a word of the console's own.
		const isLong = all.length > MOST_CHARACTERS;
		return `Output: ${isLong ? `${all.slice(0, MOST_CHARACTERS)} … (cut)` : all}`;
	}

	#flood(lines: number): string {
		this.#isOwed = false;
		return `${lines.toLocaleString('en-US')} lines were printed.`;
	}
}
