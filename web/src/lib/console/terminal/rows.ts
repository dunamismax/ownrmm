import { HISTORY_PIECES, type Run, type TerminalScreen } from './screen.ts';

/**
 * Draws a terminal's lines into the page (`docs/spec/terminal.md`, RT-60). Text is set as text, and a class comes from the
 * closed lists of `screen.ts`: nothing that an endpoint printed can become an element, an attribute or a class.
 */

type Line = { element: HTMLDivElement; look: string };

function drawRun(run: Run, showsCursor: boolean): HTMLSpanElement {
	const span = document.createElement('span');
	span.textContent = run.text;
	if (run.kind) span.classList.add(`text-${run.kind}`);
	if (run.ground) span.classList.add(`ground-${run.ground}`);
	if (run.bold) span.classList.add('is-bold');
	if (run.underline) span.classList.add('is-underlined');
	if (run.strike) span.classList.add('is-struck');
	if (run.cells > 0) span.classList.add(run.cells === 2 ? 'cell-wide' : 'cell');
	if (run.cursor && showsCursor) span.classList.add('cursor');
	return span;
}

export class TerminalRows {
	readonly #screen: TerminalScreen;
	readonly #history: HTMLElement;
	readonly #live: HTMLElement;
	#from = 0;
	#to = 0;
	#lines: Line[] = [];

	constructor(screen: TerminalScreen, history: HTMLElement, live: HTMLElement) {
		this.#screen = screen;
		this.#history = history;
		this.#live = live;
		history.replaceChildren();
		live.replaceChildren();
	}

	draw(showsCursor: boolean): void {
		const { first, screen, end } = this.#screen.lines;
		this.#drawHistory(first, screen);
		const count = end - screen;
		while (this.#lines.length > count) this.#lines.pop()!.element.remove();
		while (this.#lines.length < count) {
			const element = this.#element();
			this.#live.append(element);
			this.#lines.push({ element, look: '' });
		}
		this.#lines.forEach((line, index) => {
			const runs = this.#screen.runs(screen + index);
			const look = JSON.stringify([runs, showsCursor]);
			if (look === line.look) return;
			line.look = look;
			line.element.replaceChildren(...runs.map((run) => drawRun(run, showsCursor)));
		});
	}

	/** Lines that have scrolled away do not change any more: new ones are added, and those that fell out are taken away. */
	#drawHistory(from: number, to: number): void {
		if (from > this.#to || to < this.#to || from < this.#from) {
			this.#history.replaceChildren();
			this.#from = this.#to = from;
		}
		for (; this.#from < from; this.#from += 1) this.#history.firstElementChild?.remove();
		const added = document.createDocumentFragment();
		for (; this.#to < to; this.#to += 1) {
			const element = this.#element();
			element.append(
				...this.#screen.runs(this.#to, HISTORY_PIECES, false).map((run) => drawRun(run, false))
			);
			added.append(element);
		}
		this.#history.append(added);
	}

	#element(): HTMLDivElement {
		const element = document.createElement('div');
		element.className = 'line';
		return element;
	}
}
