import { describe, expect, it } from 'vitest';
import { cleanPaste, keyAction, linesIn, type KeyContext, type KeyPress } from './keys.ts';

const CONTEXT: KeyContext = { applicationCursor: false, hasSelection: false, isMac: false };

function press(key: string, held = '', more: Partial<KeyPress> = {}): KeyPress {
	return {
		key,
		code: '',
		keyCode: 0,
		ctrlKey: held.includes('c'),
		altKey: held.includes('a'),
		shiftKey: held.includes('s'),
		metaKey: held.includes('m'),
		isComposing: false,
		...more
	};
}
const sent = (key: string, held = '', context: Partial<KeyContext> = {}) => {
	const action = keyAction(press(key, held), { ...CONTEXT, ...context });
	return action.kind === 'send' ? action.text : action.kind;
};

describe('RT-61 keys', () => {
	it('sends the keys that write nothing as xterm does', () => {
		const cases: Array<[string, string, string]> = [
			['Enter', '', '\r'],
			['Enter', 's', '\r'],
			['Backspace', '', '\u007f'],
			['Backspace', 'c', '\b'],
			['Tab', '', '\t'],
			['Tab', 's', '\u001b[Z'],
			['Escape', '', '\u001b'],
			['ArrowUp', '', '\u001b[A'],
			['ArrowLeft', 'c', '\u001b[1;5D'],
			['ArrowRight', 'sc', '\u001b[1;6C'],
			['Home', '', '\u001b[H'],
			['End', 's', '\u001b[1;2F'],
			['Delete', '', '\u001b[3~'],
			['PageUp', 'a', '\u001b[5;3~'],
			['F1', '', '\u001bOP'],
			['F4', 'a', '\u001b[1;3S'],
			['F5', '', '\u001b[15~'],
			['F12', 's', '\u001b[24;2~'],
			['c', 'c', '\u0003'],
			['Z', 'cs', '\u001a'],
			['[', 'c', '\u001b'],
			[' ', 'c', '\u0000'],
			['b', 'a', '\u001bb'],
			['a', 'c', '\u0001'],
			['z', 'ca', '\u001b\u001a']
		];
		for (const [key, held, text] of cases) expect(sent(key, held), `${held} ${key}`).toBe(text);
	});

	it('sends the cursor keys as the program has set them', () => {
		expect(sent('ArrowUp', '', { applicationCursor: true })).toBe('\u001bOA');
		expect(sent('ArrowUp', 'c', { applicationCursor: true })).toBe('\u001b[1;5A');
	});

	it('leaves by one combination, which it never sends', () => {
		expect(sent('Enter', 'cs')).toBe('leave');
	});

	it('leaves to the browser what writes text, copies, pastes, or is the system’s', () => {
		for (const [key, held] of [
			['a', ''],
			['Ä', 's'],
			['v', 'c'],
			['V', 'cs'],
			['C', 'cs'],
			['c', 'm'],
			['r', 'm'],
			['Shift', 's'],
			['Dead', ''],
			['Dead', 'a'],
			['Process', 'c'],
			['Unidentified', ''],
			['constructor', ''],
			['ü', 'c']
		] as const) {
			expect(sent(key, held), `${held} ${key}`).toBe('browser');
		}
		expect(sent('c', 'c', { hasSelection: true })).toBe('browser');
		expect(sent('c', 'c', { hasSelection: true, isMac: true })).toBe('\u0003');
		// The Enter with which Safari accepts what an input method wrote.
		expect(keyAction(press('Enter', '', { keyCode: 229 }), CONTEXT).kind).toBe('browser');
		for (const held of ['s', 'c']) expect(sent('Insert', held)).toBe('browser');
		expect(sent('Insert')).toBe('\u001b[2~');
		expect(sent('Insert', 's', { isMac: true })).toBe('\u001b[2;2~');
		expect(keyAction(press('2', 'a', { code: 'Numpad2' }), CONTEXT).kind).toBe('browser');
		expect(keyAction(press('2', 'a', { code: 'Digit2' }), CONTEXT)).toEqual({
			kind: 'send',
			text: '\u001b2'
		});
		expect(sent('å', 'a', { isMac: true })).toBe('browser');
		expect(keyAction(press('@', 'ca', { altGraph: true }), CONTEXT).kind).toBe('browser');
		expect(keyAction(press('Enter', '', { isComposing: true }), CONTEXT).kind).toBe('browser');
	});
});

describe('RT-61 pasted text', () => {
	it('presses Enter for each line break and takes every other control character out', () => {
		expect(cleanPaste('dir\r\ncd ..\ncls\r')).toBe('dir\rcd ..\rcls\r');
		expect(linesIn(cleanPaste('dir\r\ncd ..\n'))).toBe(2);
		expect(linesIn('dir')).toBe(0);
		expect(cleanPaste('a\u001b[201~b\u0003\u0000\u007f\u009bc\td')).toBe('a[201~bc\td');
	});
});
