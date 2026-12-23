import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * The real signing tool, `ownrmm-cli`, in a real terminal (docs/signing.md). It was built with the server
 * by scripts/serve-stack.js. `home` stands for the account's own folder, so nothing of the developer's is
 * touched.
 */
export class SigningTool {
	readonly #home: string;

	constructor(home: string) {
		this.#home = home;
	}

	/**
	 * Runs a command, and types each answer once its question has been printed. It must not block: this
	 * process also serves the console's origin, which the tool asks.
	 */
	async run(
		args: string[],
		answers: ReadonlyArray<readonly [until: string, type: string]>
	): Promise<{ shown: string; code: number; steps: number }> {
		const lib = fileURLToPath(new URL('.', import.meta.url));
		const target = resolve(lib, '../../..', process.env.CARGO_TARGET_DIR ?? 'target');
		const child = spawn('python3', [join(lib, 'terminal.py')], {
			env: { ...process.env, XDG_CONFIG_HOME: this.#home, TERM: 'xterm-256color' },
			stdio: ['pipe', 'pipe', 'inherit']
		});
		let printed = '';
		child.stdout.setEncoding('utf8');
		child.stdout.on('data', (piece: string) => (printed += piece));
		child.stdin.end(
			JSON.stringify({
				argv: [join(target, 'debug', 'ownrmm-cli'), ...args],
				steps: answers.map(([until, type]) => ({ until, type: `${type}\r` })),
				seconds: 60
			})
		);
		const [status] = (await once(child, 'close')) as [number | null];
		if (status !== 0) throw new Error('the terminal could not be made');
		return JSON.parse(printed) as { shown: string; code: number; steps: number };
	}
}
