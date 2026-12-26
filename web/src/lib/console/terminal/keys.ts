/**
 * What a key sends to the shell (`docs/spec/terminal.md`, RT-61): the sequences of xterm's "PC-Style Function Keys"
 * (https://invisible-island.net/xterm/ctlseqs/ctlseqs.html), which the pseudoconsole of Windows reads.
 */

export type KeyPress = Pick<
	KeyboardEvent,
	'key' | 'code' | 'keyCode' | 'ctrlKey' | 'altKey' | 'shiftKey' | 'metaKey' | 'isComposing'
> & { altGraph?: boolean };

export type KeyContext = {
	/** The program asked for the application's cursor keys (DECCKM). */
	applicationCursor: boolean;
	/** Text is selected, so copying is the browser's (RT-61, item 2). */
	hasSelection: boolean;
	/** On a Mac the option key writes characters. */
	isMac: boolean;
};

export type KeyAction =
	/** These characters go to the shell. */
	| { kind: 'send'; text: string }
	/** The operator leaves the terminal (RT-50). */
	| { kind: 'leave' }
	/** The browser does what it does with the key: it writes text into the field, copies, pastes, or goes its own way. */
	| { kind: 'browser' };

const BROWSER: KeyAction = { kind: 'browser' };
const send = (text: string): KeyAction => ({ kind: 'send', text });
const ESC = '\u001b';

/** `CSI 1 ; modifiers <letter>`, or without modifiers `SS3 <letter>` or `CSI <letter>`. */
const LETTERS: Readonly<Record<string, { letter: string; plain: 'cursor' | 'ss3' }>> = {
	ArrowUp: { letter: 'A', plain: 'cursor' },
	ArrowDown: { letter: 'B', plain: 'cursor' },
	ArrowRight: { letter: 'C', plain: 'cursor' },
	ArrowLeft: { letter: 'D', plain: 'cursor' },
	End: { letter: 'F', plain: 'cursor' },
	Home: { letter: 'H', plain: 'cursor' },
	F1: { letter: 'P', plain: 'ss3' },
	F2: { letter: 'Q', plain: 'ss3' },
	F3: { letter: 'R', plain: 'ss3' },
	F4: { letter: 'S', plain: 'ss3' }
};

/** `CSI <number> ~`, or `CSI <number> ; modifiers ~`. */
const NUMBERS: Readonly<Record<string, number>> = {
	Insert: 2,
	Delete: 3,
	PageUp: 5,
	PageDown: 6,
	F5: 15,
	F6: 17,
	F7: 18,
	F8: 19,
	F9: 20,
	F10: 21,
	F11: 23,
	F12: 24
};

/** Control and a digit or a sign, as xterm has it. */
const CONTROLS: Readonly<Record<string, string>> = {
	' ': '\u0000',
	'@': '\u0000',
	'2': '\u0000',
	'[': ESC,
	'3': ESC,
	'\\': '\u001c',
	'4': '\u001c',
	']': '\u001d',
	'5': '\u001d',
	'^': '\u001e',
	'6': '\u001e',
	_: '\u001f',
	'7': '\u001f',
	'/': '\u001f',
	'8': '\u007f',
	'?': '\u007f'
};

export function keyAction(press: KeyPress, context: KeyContext): KeyAction {
	const { key, ctrlKey, altKey, shiftKey, metaKey } = press;
	// 229 is a key that an input method has taken. Safari says it, and nothing else, of the Enter that accepts its text.
	if (press.isComposing || press.keyCode === 229) return BROWSER;
	if (key === 'Process' || key === 'Dead' || key === 'Unidentified') return BROWSER;
	if (key === 'Enter' && ctrlKey && shiftKey) return { kind: 'leave' };
	// The command key of a Mac and the Windows key belong to the browser and the system.
	if (metaKey) return BROWSER;

	// The other way to paste and to copy, outside a Mac.
	if (key === 'Insert' && shiftKey !== ctrlKey && !altKey && !context.isMac) return BROWSER;
	// Windows makes a character of Alt and the digits of the number pad.
	if (altKey && !ctrlKey && /^Numpad\d$/.test(press.code)) return BROWSER;

	const modifiers = 1 + (shiftKey ? 1 : 0) + (altKey ? 2 : 0) + (ctrlKey ? 4 : 0);
	const letter = Object.hasOwn(LETTERS, key) ? LETTERS[key] : undefined;
	if (letter) {
		if (modifiers > 1) return send(`${ESC}[1;${modifiers}${letter.letter}`);
		const isSs3 = letter.plain === 'ss3' || context.applicationCursor;
		return send(`${ESC}${isSs3 ? 'O' : '['}${letter.letter}`);
	}
	const number = Object.hasOwn(NUMBERS, key) ? NUMBERS[key] : undefined;
	if (number !== undefined) {
		return send(modifiers > 1 ? `${ESC}[${number};${modifiers}~` : `${ESC}[${number}~`);
	}
	const alt = altKey ? ESC : '';
	switch (key) {
		case 'Enter':
			return send(`${alt}\r`);
		case 'Backspace':
			return send(alt + (ctrlKey ? '\b' : '\u007f'));
		case 'Tab':
			return send(shiftKey ? `${ESC}[Z` : '\t');
		case 'Escape':
			return send(alt + ESC);
	}
	// AltGr and the option key of a Mac write characters, which the text field receives.
	if ([...key].length !== 1 || press.altGraph || (altKey && context.isMac && !ctrlKey)) {
		return BROWSER;
	}
	if (ctrlKey) {
		const lower = key.toLowerCase();
		if (lower === 'v') return BROWSER;
		// On a Mac the command key copies, so this one always interrupts.
		if (lower === 'c' && !context.isMac && (shiftKey || context.hasSelection)) return BROWSER;
		if (lower >= 'a' && lower <= 'z') {
			return send(alt + String.fromCharCode(lower.charCodeAt(0) & 0x1f));
		}
		const control = Object.hasOwn(CONTROLS, key) ? CONTROLS[key] : undefined;
		return control === undefined ? BROWSER : send(alt + control);
	}
	// A plain character comes through the text field, with dead keys and input methods done.
	return altKey ? send(ESC + key) : BROWSER;
}

/** RT-61, item 3: a line break is `Enter`, and of the other control characters only the tab stays. */
export function cleanPaste(text: string): string {
	return (
		text
			.replace(/\r\n|\n/g, '\r')
			// eslint-disable-next-line no-control-regex -- it takes them out
			.replace(/[\u0000-\u0008\u000a-\u000c\u000e-\u001f\u007f-\u009f]/g, '')
	);
}

/** How many times a paste presses `Enter`. */
export function linesIn(cleaned: string): number {
	return cleaned.split('\r').length - 1;
}
