import type { ParserOptions } from 'prettier';
import { parsers } from 'prettier/plugins/markdown';
import { posix } from 'node:path';
import { guides, repository } from '../guides.js';

// Use the Markdown parser already pinned for this build. Keep only the fields we render.
// The source never supplies a tag name, an attribute name or HTML to the page.
interface Markdown {
	type: string;
	children?: Markdown[];
	value?: string;
	start?: number;
	ordered?: boolean;
	depth?: number;
	url?: string;
	position: { start: { offset: number }; end: { offset: number } };
}

type Tag =
	| 'p'
	| 'strong'
	| 'em'
	| 'code'
	| 'pre'
	| 'ul'
	| 'ol'
	| 'li'
	| 'blockquote'
	| 'h1'
	| 'h2'
	| 'h3'
	| 'a'
	| 'table'
	| 'thead'
	| 'tbody'
	| 'tr'
	| 'th'
	| 'td';
export type Part =
	string | { tag: Tag; children: Part[]; id?: string; href?: string; start?: number };

export function guideLink(url: string): string {
	if (/^https:\/\/[^/\s\\]/.test(url) && URL.canParse(url)) return url;
	if (/^#[\w-]+$/.test(url)) return url;
	const match = /^([\w./-]+)(#[\w-]+)?$/.exec(url);
	if (!match?.[1] || url.startsWith('/'))
		throw new Error('Expected a guide, repository or HTTPS link');
	const path = posix.join('docs', match[1]);
	if (path === '..' || path.startsWith('../')) throw new Error('Link leaves repository');
	const fragment = match[2] ?? '';
	const guide = guides.find(({ slug }) => path === `docs/${slug}.md`);
	if (guide) return `/docs/${guide.slug}${fragment}`;
	return `${repository}/${path.endsWith('/') ? 'tree' : 'blob'}/main/${path}${fragment}`;
}

function text(node: Markdown): string {
	return node.value ?? node.children?.map(text).join('') ?? '';
}

export async function parseGuide(source: string) {
	const root: Markdown = await parsers.markdown.parse(source, {
		originalText: source
	} as ParserOptions);
	if (root.children?.[0]?.type !== 'heading' || root.children[0].depth !== 1)
		throw new Error('Missing guide title');
	const title = text(root.children[0]);
	const sections: { id: string; label: string }[] = [];
	const ids = new Set(['top', 'content', 'guide-navigation']);
	function render(node: Markdown): Part {
		const children = () => (node.children ?? []).map(render);
		switch (node.type) {
			case 'text':
				return text(node);
			case 'paragraph':
				return { tag: 'p', children: children() };
			case 'inlineCode':
				return { tag: 'code', children: [text(node)] };
			case 'code': {
				const raw = source.slice(node.position.start.offset, node.position.end.offset);
				const fence = /^(`{3,}|~{3,})/.exec(raw)?.[1];
				if (fence && !raw.split('\n').slice(1).at(-1)?.trim().startsWith(fence))
					throw new Error('Unclosed code fence');
				return { tag: 'pre', children: [{ tag: 'code', children: [text(node)] }] };
			}
			case 'emphasis':
				return { tag: 'em', children: children() };
			case 'strong':
				return { tag: 'strong', children: children() };
			case 'blockquote':
				return { tag: 'blockquote', children: children() };
			case 'link':
				return { tag: 'a', href: guideLink(node.url ?? ''), children: children() };
			case 'list':
				return node.ordered
					? { tag: 'ol', start: node.start, children: children() }
					: { tag: 'ul', children: children() };
			case 'listItem':
				return { tag: 'li', children: children() };
			case 'heading': {
				const { depth } = node;
				if (
					(depth !== 1 && depth !== 2 && depth !== 3) ||
					(depth === 1 && node !== root.children?.[0])
				)
					throw new Error('Unexpected heading level');
				const label = text(node);
				const id = label
					.toLowerCase()
					.replace(/[^\p{L}\p{N}_ -]/gu, '')
					.replaceAll(' ', '-');
				if (!id || ids.has(id)) throw new Error('Empty or duplicate guide heading: ' + label);
				ids.add(id);
				if (depth === 2) sections.push({ id, label });
				return { tag: `h${depth}`, id, children: children() };
			}
			case 'table': {
				const [header, ...rows] = node.children ?? [];
				if (!header?.children?.length) throw new Error('Missing table headers');
				const row = (item: Markdown, tag: 'th' | 'td'): Part => {
					if (!item.children || item.children.length !== header.children?.length)
						throw new Error('Uneven guide table');
					return {
						tag: 'tr',
						children: item.children.map((cell) => ({
							tag,
							children: (cell.children ?? []).map(render)
						}))
					};
				};
				return {
					tag: 'table',
					children: [
						{ tag: 'thead', children: [row(header, 'th')] },
						{ tag: 'tbody', children: rows.map((item) => row(item, 'td')) }
					]
				};
			}
			default:
				throw new Error('Unsupported Markdown in guide: ' + node.type);
		}
	}
	const body = root.children.map(render);
	return { title, sections, body };
}
