<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import type { TerminalShellName } from '#lib/api/types.ts';
	import { consoleStore } from '#lib/console/store.svelte.ts';
	import { formatTime } from '../format.ts';
	import { Announcer, LONGEST_MS, QUIET_MS } from './announcer.ts';
	import { cleanPaste, keyAction, linesIn } from './keys.ts';
	import { TerminalRows } from './rows.ts';
	import { TerminalScreen } from './screen.ts';
	import {
		clampSize,
		PASTE_BYTES,
		SILENT_MS,
		TerminalSession,
		type LastInput,
		type TerminalOutcome,
		type TerminalPhase
	} from './session.ts';
	import { endingSoonWords } from './words.ts';

	// One open terminal, from the connection to its end (docs/spec/terminal.md, sections 8 and RT-59 to RT-63). It is made for
	// one terminal: a new one is a new component.
	let {
		url,
		shell,
		deviceName,
		onphase,
		onover
	}: {
		url: string;
		shell: TerminalShellName;
		deviceName: string;
		onphase: (phase: TerminalPhase) => void;
		onover: (outcome: TerminalOutcome, lastInput: LastInput) => void;
	} = $props();

	const DRAW_EVERY_MS = 33;
	/** How many announcements stay in the page, for a screen reader that is still at an earlier one. */
	const ANNOUNCEMENTS = 4;
	/** Keys that read and scroll the output while the focus is on it. */
	const READING =
		/^(Tab|Escape|Arrow.*|Page.*|Home|End|Shift|Control|Alt|AltGraph|Meta|CapsLock|F\d+)$/;
	const encoder = new TextEncoder();

	let viewport: HTMLDivElement;
	let history: HTMLDivElement;
	let live: HTMLDivElement;
	let probe: HTMLDivElement;
	let field: HTMLTextAreaElement;
	let leaveButton: HTMLButtonElement;
	let pasteDialog: HTMLDialogElement;

	let phase = $state<TerminalPhase>('connecting');
	/** When each limit is reached that the server has warned of. It says so once for each. */
	let ending = $state<Record<string, number>>({});
	let problem = $state<string | null>(null);
	let isSilent = $state(false);
	let isComposing = $state(false);
	let announcements = $state.raw<ReadonlyArray<{ id: number; text: string }>>([]);
	let pasted = $state<string | null>(null);

	let session: TerminalSession | undefined;
	let screen: TerminalScreen | undefined;
	let rows: TerminalRows | undefined;
	let announcer: Announcer | undefined;

	let drawTimer: ReturnType<typeof setTimeout> | null = null;
	let nextDraw = 0;
	/** The view is gone. The emulator may still be reading what came before. */
	let isGone = false;
	let announced = 0;
	let quietTimer: ReturnType<typeof setTimeout> | null = null;
	let longestTimer: ReturnType<typeof setTimeout> | null = null;

	const isOpen = $derived(phase === 'open');

	/** The size of the view in characters. The probe holds a hundred of them. */
	function measure() {
		const cell = probe.getBoundingClientRect();
		if (cell.width === 0 || cell.height === 0) return { cols: 80, rows: 25 };
		const style = getComputedStyle(viewport);
		const within = (size: number, ...paddings: string[]) =>
			paddings.reduce((left, padding) => left - (parseFloat(padding) || 0), size);
		return clampSize({
			cols:
				within(viewport.clientWidth, style.paddingLeft, style.paddingRight) / (cell.width / 100),
			rows: within(viewport.clientHeight, style.paddingTop, style.paddingBottom) / cell.height
		});
	}

	function draw(): void {
		// It is also called at once, at the end. A timer that waits then has nothing left to do, and might outlive the view.
		if (drawTimer !== null) clearTimeout(drawTimer);
		drawTimer = null;
		const began = performance.now();
		const isAtEnd = viewport.scrollHeight - viewport.scrollTop - viewport.clientHeight < 4;
		rows?.draw(phase === 'open');
		if (isAtEnd) viewport.scrollTop = viewport.scrollHeight;
		// Drawing never takes more than a third of the time, whatever a PC prints: keys and the rest of the page need theirs.
		const ended = performance.now();
		nextDraw = began + Math.max(DRAW_EVERY_MS, 3 * (ended - began));
	}

	function drawSoon(): void {
		drawTimer ??= setTimeout(draw, Math.max(0, nextDraw - performance.now()));
	}

	/** An element of its own for each, so that the same words are read out again. */
	function say(text: string): void {
		announced += 1;
		announcements = [...announcements, { id: announced, text }].slice(-ANNOUNCEMENTS);
	}

	function announce(): void {
		for (const timer of [quietTimer, longestTimer]) if (timer !== null) clearTimeout(timer);
		quietTimer = longestTimer = null;
		const text = announcer?.take();
		if (text) say(text);
	}

	function announceSoon(): void {
		if (quietTimer !== null) clearTimeout(quietTimer);
		quietTimer = setTimeout(announce, QUIET_MS);
		longestTimer ??= setTimeout(announce, LONGEST_MS);
	}

	function type(text: string): boolean {
		if (phase !== 'open' || text === '') return true;
		// Text can come without a key, from dictation or a paste, and it is an act of the operator all the same (RT-11).
		consoleStore.recordUserGesture();
		delete ending.idle;
		const isTaken = session?.type(encoder.encode(text)) ?? false;
		if (isTaken) viewport.scrollTop = viewport.scrollHeight;
		return isTaken;
	}

	const NOT_TAKEN = 'The shell is not taking what is typed.';

	/** Text that was entered, by whatever means. Where it holds several lines the operator is asked first (RT-61, item 3). */
	function enter(text: string, isCharacters: boolean): void {
		if (phase !== 'open' || text === '') return;
		if (encoder.encode(text).length > PASTE_BYTES) {
			problem = 'That is more than 64 KiB, which is too much at once. Nothing of it was sent.';
			return;
		}
		if (text !== '\r' && linesIn(text) > 0) {
			pasted = text;
			pasteDialog.showModal();
			return;
		}
		if (isCharacters) announcer?.noteCharacters();
		else announcer?.noteKey();
		problem = type(text) ? null : `${NOT_TAKEN} The last that you entered was not sent.`;
	}

	function hasSelection(): boolean {
		const selection = document.getSelection();
		return (
			selection !== null &&
			!selection.isCollapsed &&
			selection.anchorNode !== null &&
			viewport.contains(selection.anchorNode)
		);
	}

	/** A key in the frame: in the text field, or on the output after something was selected there. */
	function handleKey(event: KeyboardEvent): void {
		// After the end every key is the page's again.
		if (phase === 'over') return;
		const isOnOutput = event.target !== field;
		const action = keyAction(
			{
				key: event.key,
				code: event.code,
				keyCode: event.keyCode,
				ctrlKey: event.ctrlKey,
				altKey: event.altKey,
				shiftKey: event.shiftKey,
				metaKey: event.metaKey,
				isComposing: event.isComposing,
				altGraph: event.getModifierState('AltGraph')
			},
			{
				applicationCursor: screen?.applicationCursor ?? false,
				hasSelection: hasSelection(),
				isMac: /Mac|iPhone|iPad/.test(navigator.platform)
			}
		);
		if (action.kind === 'leave') {
			event.preventDefault();
			leaveButton.focus();
			return;
		}
		if (isOnOutput) {
			if (READING.test(event.key)) return;
			// What is typed or pasted goes on in the field, and the browser writes it where the focus is then. Any other key leaves
			// the selection alone, or there would be nothing left to copy.
			const isHeld = event.ctrlKey || event.metaKey;
			const isPaste = isHeld
				? event.key.toLowerCase() === 'v'
				: event.shiftKey && event.key === 'Insert';
			const writes =
				!isHeld && ([...event.key].length === 1 || /^(Dead|Process|Unidentified)$/.test(event.key));
			if (action.kind !== 'send' && !writes && !isPaste) return;
			field.focus({ preventScroll: true });
		}
		if (action.kind === 'browser') return;
		event.preventDefault();
		// The shell's own line after such a key is news. After Enter and an interrupt it is the one that was typed.
		if (action.text !== '\r' && action.text !== '\u0003') announcer?.noteKey();
		problem = type(action.text) ? null : `${NOT_TAKEN} That key was not sent.`;
	}

	/** Whatever wrote into the field: a key, a dead key, an input method, dictation, a screen keyboard. */
	function handleInput(event: Event): void {
		if (event instanceof InputEvent && event.isComposing) return;
		takeField();
	}

	function takeField(): void {
		isComposing = false;
		const text = cleanPaste(field.value);
		field.value = '';
		enter(text, true);
	}

	function handlePaste(event: ClipboardEvent): void {
		event.preventDefault();
		if (phase === 'over') return;
		field.focus({ preventScroll: true });
		enter(cleanPaste(event.clipboardData?.getData('text/plain') ?? ''), false);
	}

	function finishPaste(isWanted: boolean): void {
		const text = pasted;
		pasted = null;
		pasteDialog.close();
		if (isWanted && text !== null) {
			announcer?.noteKey();
			problem = type(text) ? null : `${NOT_TAKEN} Nothing of the paste was sent.`;
		}
		// Closing the dialog gives the focus back to the field, but while the page behind it still counts as inert: Chromium then
		// takes no text into it. So the page is laid out, and the field gets the focus once more.
		field.getBoundingClientRect();
		field.blur();
		field.focus({ preventScroll: true });
	}

	/** A click that selects nothing goes on typing. */
	function handlePointerUp(): void {
		if (phase !== 'over' && !hasSelection()) field.focus({ preventScroll: true });
	}

	onMount(() => {
		const size = measure();
		screen = new TerminalScreen(size, (data) => session?.answer(data));
		rows = new TerminalRows(screen, history, live);
		announcer = new Announcer(screen);
		session = new TerminalSession(
			untrack(() => url),
			untrack(() => shell),
			size,
			{
				onPhase: (next) => {
					phase = next;
					onphase(next);
					if (next === 'open') say(`The shell on ${deviceName} is open.`);
					drawSoon();
				},
				onOutput: (data, processed) => {
					screen?.write(data, () => {
						if (isGone) return;
						processed();
						drawSoon();
						announceSoon();
					});
				},
				onEndingSoon: (reason, atMs) => {
					ending[reason] = atMs;
				},
				onSilent: (next) => {
					isSilent = next;
				},
				onOver: (outcome, lastInput) => {
					pasted = null;
					if (pasteDialog.open) pasteDialog.close();
					ending = {};
					problem = null;
					isSilent = false;
					draw();
					announce();
					onover(outcome, lastInput);
				}
			}
		);
		draw();
		field.focus();
		const observer = new ResizeObserver(() => {
			// After the end nothing is wrapped or thrown away any more.
			if (phase === 'over') return;
			const next = measure();
			screen?.resize(next);
			session?.resize(next);
			drawSoon();
		});
		observer.observe(viewport);
		return () => {
			isGone = true;
			observer.disconnect();
			session?.abandon();
			for (const timer of [drawTimer, quietTimer, longestTimer]) {
				if (timer !== null) clearTimeout(timer);
			}
			screen?.dispose();
		};
	});
</script>

<div class="terminal" data-testid="terminal" data-phase={phase}>
	{#if phase !== 'over'}
		<p class="field-hint" id="terminal-keys">
			Keys go to the shell, <kbd>Tab</kbd> and <kbd>Esc</kbd> too. The browser keeps a few, such as
			<kbd>Ctrl</kbd> + <kbd>W</kbd>, which closes this page.
			<strong><kbd>Ctrl</kbd> + <kbd>Shift</kbd> + <kbd>Enter</kbd> leaves the terminal.</strong>
		</p>
	{/if}

	<!-- The text field has the keyboard; the lines are for reading, selecting and scrolling. -->
	<!-- svelte-ignore a11y_no_static_element_interactions -->
	<div class="frame" onkeydown={handleKey} onpaste={handlePaste}>
		<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
		<div
			bind:this={viewport}
			class="viewport"
			role="region"
			aria-label="Output of the terminal on {deviceName}"
			tabindex="0"
			data-testid="terminal-output"
			onpointerup={handlePointerUp}
		>
			<div bind:this={history}></div>
			<div bind:this={live}></div>
		</div>
		<div class="probe" aria-hidden="true"><div bind:this={probe}>{'0'.repeat(100)}</div></div>
		<!-- After the end it is not disabled: the browser would drop the focus before the page can move it to the reason, and a screen
		     reader would begin again at the top of the page (tried with Narrator on Windows 11). -->
		<textarea
			bind:this={field}
			class={['field-of-keys', { composing: isComposing }]}
			aria-label="Type into the terminal on {deviceName}"
			aria-describedby="terminal-keys"
			autocapitalize="off"
			autocomplete="off"
			autocorrect="off"
			spellcheck="false"
			rows="1"
			readonly={phase === 'over'}
			tabindex={phase === 'over' ? -1 : 0}
			oninput={handleInput}
			oncompositionstart={() => (isComposing = true)}
			oncompositionend={takeField}></textarea>
	</div>

	<div class="row-actions">
		<button
			bind:this={leaveButton}
			type="button"
			class="button"
			disabled={phase === 'over'}
			onclick={() => session?.close()}
		>
			{phase === 'closing' ? 'Closing…' : 'Close terminal'}
		</button>
		{#if ending.idle !== undefined}
			<button
				type="button"
				class="button button-primary"
				onclick={() => {
					session?.keepOpen();
					delete ending.idle;
					field.focus();
				}}
			>
				Keep open
			</button>
		{/if}
		<span class="text-muted" role="status" data-testid="terminal-phase">
			{#if phase === 'connecting'}Connecting…
			{:else if phase === 'starting'}The shell is starting. Keys are not sent yet.
			{:else if isOpen}Open
			{:else if phase === 'closing'}Closing…
			{:else}Ended{/if}
		</span>
	</div>

	{#each Object.entries(ending) as [reason, atMs] (reason)}
		<div class="notice notice-warn" role="alert">
			{endingSoonWords(reason, formatTime(atMs))}
		</div>
	{/each}
	{#if isSilent}
		<div class="notice notice-warn" role="alert">
			Nothing has been heard of what you typed for {SILENT_MS / 1_000} seconds. The connection may be
			lost.
		</div>
	{/if}
	{#if problem}
		<div class="notice notice-warn" role="alert">{problem}</div>
	{/if}

	<div class="visually-hidden" aria-live="polite" data-testid="terminal-spoken">
		{#each announcements as announcement (announcement.id)}
			<div>{announcement.text}</div>
		{/each}
	</div>
</div>

<dialog
	bind:this={pasteDialog}
	class="dialog"
	aria-labelledby="terminal-paste-title"
	oncancel={(event) => {
		event.preventDefault();
		finishPaste(false);
	}}
>
	<div class="section-grid">
		<h2 id="terminal-paste-title">Paste {linesIn(pasted ?? '') + 1} lines?</h2>
		<p>
			The text has {linesIn(pasted ?? '')}
			{linesIn(pasted ?? '') === 1 ? 'line break' : 'line breaks'}. Each one is
			<kbd>Enter</kbd>, so the shell on {deviceName} runs what is before it at once, as
			<code>SYSTEM</code>.
		</p>
		<div class="row-actions">
			<button type="button" class="button" onclick={() => finishPaste(false)}>Cancel</button>
			<button type="button" class="button button-primary" onclick={() => finishPaste(true)}>
				Paste
			</button>
		</div>
	</div>
</dialog>

<style>
	/* As wide as its place, and never as wide as its lines: it has to become narrower with the page. */
	.terminal {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.75rem;
	}

	.visually-hidden {
		position: absolute;
		inline-size: 1px;
		block-size: 1px;
		overflow: hidden;
		clip-path: inset(50%);
		white-space: pre-line;
	}

	.frame {
		position: relative;
		border: 1px solid var(--line-strong);
		border-radius: 0.5rem;
		background: var(--surface-sunken);
	}

	.frame:has(textarea:focus) {
		outline: 3px solid var(--accent);
		outline-offset: 2px;
	}

	.viewport {
		block-size: clamp(16rem, 65vh, 48rem);
		overflow: auto;
		scrollbar-gutter: stable;
		padding: 0.5rem;
		color: var(--ink);
		cursor: text;
	}

	.viewport,
	.probe {
		font-family: var(--font-mono);
		font-size: 0.875rem;
		line-height: 1.25;
		font-variant-ligatures: none;
	}

	/* Only the lines keep their blanks: the one between two elements would be a line of its own. */
	.viewport :global(.line),
	.probe > div {
		white-space: pre;
	}

	.viewport :global(.line) {
		min-block-size: 1.25em;
		/* What is printed is shown in the order in which it was sent. */
		direction: ltr;
		unicode-bidi: bidi-override;
	}

	/* A hundred characters, to know how wide one is. The box has no size, so the page does not grow by them. */
	.probe {
		position: absolute;
		inset: 0 auto auto 0;
		inline-size: 0;
		block-size: 0;
		overflow: hidden;
		visibility: hidden;
		user-select: none;
	}

	.probe > div {
		inline-size: max-content;
		min-block-size: 1.25em;
	}

	/* It holds the keyboard and shows nothing: the shell draws what is typed. */
	.field-of-keys {
		position: absolute;
		inset: auto auto 0.5rem 0.5rem;
		inline-size: 1px;
		block-size: 1.25em;
		padding: 0;
		border: 0;
		outline: 0;
		overflow: hidden;
		resize: none;
		opacity: 0;
		/* A phone enlarges the page for a smaller one. */
		font-size: 1rem;
		pointer-events: none;
	}

	/* What an input method has not finished yet is only here, so here it is seen. */
	.field-of-keys.composing {
		inline-size: min(100% - 1rem, 24rem);
		block-size: 1.75em;
		background: var(--surface);
		color: var(--ink);
		font-family: var(--font-mono);
		opacity: 1;
	}

	.viewport :global(.cell) {
		display: inline-block;
		inline-size: 1ch;
		overflow: hidden;
		vertical-align: bottom;
	}

	.viewport :global(.cell-wide) {
		display: inline-block;
		inline-size: 2ch;
		overflow: hidden;
		vertical-align: bottom;
	}

	.viewport :global(.text-muted) {
		color: var(--muted);
	}
	.viewport :global(.text-red) {
		color: var(--critical);
	}
	.viewport :global(.text-green) {
		color: var(--ok);
	}
	.viewport :global(.text-yellow) {
		color: var(--warn);
	}
	.viewport :global(.text-blue) {
		color: var(--accent);
	}

	.viewport :global(.ground-gray) {
		background: var(--surface-raised);
		outline: 1px solid var(--line);
		outline-offset: -1px;
	}
	.viewport :global(.ground-red) {
		background: var(--critical-soft);
	}
	.viewport :global(.ground-green) {
		background: var(--ok-soft);
	}
	.viewport :global(.ground-yellow) {
		background: var(--warn-soft);
	}
	.viewport :global(.ground-blue) {
		background: var(--accent-soft);
	}
	.viewport :global(.ground-reverse) {
		background: var(--ink);
		color: var(--surface);
	}

	.viewport :global(.is-bold) {
		font-weight: 700;
	}
	.viewport :global(.is-underlined) {
		text-decoration-line: underline;
	}
	.viewport :global(.is-struck) {
		text-decoration-line: line-through;
	}
	.viewport :global(.is-underlined.is-struck) {
		text-decoration-line: underline line-through;
	}

	.viewport :global(.cursor) {
		outline: 1px solid var(--accent);
		outline-offset: -1px;
	}
	.frame:has(textarea:focus) .viewport :global(.cursor) {
		background: var(--accent);
		color: var(--on-accent);
	}

	/* The system's own colours leave no ground but these. */
	@media (forced-colors: active) {
		.viewport :global(.ground-reverse) {
			forced-color-adjust: none;
			background: Highlight;
			color: HighlightText;
		}
		.viewport :global(.ground-red),
		.viewport :global(.ground-green),
		.viewport :global(.ground-yellow),
		.viewport :global(.ground-blue) {
			outline: 1px solid;
			outline-offset: -1px;
		}
	}
</style>
