import { describe, expect, it } from 'vitest';
import { findScriptInHtml, isScriptFile } from './no-script.js';

describe('isScriptFile', () => {
	it('finds script and what exists only for script', () => {
		for (const path of [
			'_app/immutable/entry/start.abc.js',
			'a.mjs',
			'docs/deploying/__data.json',
			'b.CJS',
			'c.js.map',
			'd.wasm'
		]) {
			expect(isScriptFile(path), path).toBe(true);
		}
	});

	it('leaves pages, styles and images alone', () => {
		for (const path of [
			'index.html',
			'_app/immutable/assets/0.css',
			'favicon.svg',
			'robots.txt',
			'js.html'
		]) {
			expect(isScriptFile(path), path).toBe(false);
		}
	});
});

describe('findScriptInHtml', () => {
	it('passes a page of text, links and an image', () => {
		const page =
			'<!doctype html><html lang="en"><head><link rel="stylesheet" href="/a.css"><link rel="icon" href="/favicon.svg"></head>' +
			'<body><main><h1>OwnRMM</h1><a href="https://github.com/dunamismax/ownrmm">source</a><img src="/x.svg" alt=""></main></body></html>';
		expect(findScriptInHtml(page)).toEqual([]);
	});

	it('finds each way a page can carry script', () => {
		const cases: [string, string][] = [
			['<script src="/a.js"></script>', 'a <script> element'],
			['<SCRIPT>1</SCRIPT>', 'a <script> element'],
			['<link rel="modulepreload" href="/a.js">', 'a <link> that preloads something'],
			['<link href="/a.js" rel=preload as=script>', 'a <link> that preloads something'],
			['<button onclick="x()">go</button>', 'an inline event handler'],
			['<a href="javascript:void(0)">go</a>', 'a javascript: URL'],
			[
				'<iframe src="/x"></iframe>',
				'an <iframe>, <object>, <embed> or <form>, which the policy refuses'
			],
			[
				'<form action="/x"></form>',
				'an <iframe>, <object>, <embed> or <form>, which the policy refuses'
			]
		];
		for (const [html, expected] of cases) {
			expect(findScriptInHtml(html), html).toContain(expected);
		}
	});

	it('does not mistake prose for markup', () => {
		expect(findScriptInHtml('<p>The site ships no script, and no one can add one.</p>')).toEqual(
			[]
		);
		expect(findScriptInHtml('<p>Sign-in is on another origin.</p>')).toEqual([]);
	});
});
