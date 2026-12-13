import type { TokenName } from './contrast.ts';

/**
 * The utility class that paints each token as a background and as text. Written out in full
 * because Tailwind finds a class only where its whole name appears in the source.
 */
export const BACKGROUND: Readonly<Record<TokenName, string>> = {
	surface: 'bg-surface',
	'surface-raised': 'bg-surface-raised',
	'surface-sunken': 'bg-surface-sunken',
	ink: 'bg-ink',
	muted: 'bg-muted',
	line: 'bg-line',
	'line-strong': 'bg-line-strong',
	accent: 'bg-accent',
	'accent-strong': 'bg-accent-strong',
	'on-accent': 'bg-on-accent',
	'accent-soft': 'bg-accent-soft',
	ok: 'bg-ok',
	'ok-soft': 'bg-ok-soft',
	warn: 'bg-warn',
	'warn-soft': 'bg-warn-soft',
	critical: 'bg-critical',
	'critical-soft': 'bg-critical-soft',
	'on-critical': 'bg-on-critical'
};

export const FOREGROUND: Readonly<Record<TokenName, string>> = {
	surface: 'text-surface',
	'surface-raised': 'text-surface-raised',
	'surface-sunken': 'text-surface-sunken',
	ink: 'text-ink',
	muted: 'text-muted',
	line: 'text-line',
	'line-strong': 'text-line-strong',
	accent: 'text-accent',
	'accent-strong': 'text-accent-strong',
	'on-accent': 'text-on-accent',
	'accent-soft': 'text-accent-soft',
	ok: 'text-ok',
	'ok-soft': 'text-ok-soft',
	warn: 'text-warn',
	'warn-soft': 'text-warn-soft',
	critical: 'text-critical',
	'critical-soft': 'text-critical-soft',
	'on-critical': 'text-on-critical'
};
