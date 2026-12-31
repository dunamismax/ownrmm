import { expect, it } from 'vitest';
import { parseGuide, guideLink } from './guide';

it('TM-26 renders only the public guides locally and keeps repository paths and fragments', () => {
	expect(guideLink('security.md#1-two-listeners')).toBe('/docs/security#1-two-listeners');
	expect(guideLink('../SECURITY.md')).toMatch(/\/blob\/main\/SECURITY.md$/);
	expect(guideLink('spec/')).toMatch(/\/tree\/main\/docs\/spec\/$/);
	expect(guideLink('../installer/windows/msi/README.md#build')).toMatch(
		/\/blob\/main\/installer\/windows\/msi\/README.md#build$/
	);
	expect(guideLink('#a')).toBe('#a');
	expect(guideLink('https://example.invalid/path')).toBe('https://example.invalid/path');
});

it('preserves list numbering, nested code, punctuation in text and GitHub heading IDs', async () => {
	const result = await parseGuide(
		"# Guide\n\n## 2. The operator's `PC`\n\n4. First\n\n   ```sh\n   echo '<img>'\n     next\n   ```"
	);
	expect(result.title).toBe('Guide');
	expect(result.sections).toEqual([{ id: '2-the-operators-pc', label: "2. The operator's PC" }]);
	expect(result.body[2]).toMatchObject({ tag: 'ol', start: 4 });
	expect(JSON.stringify(result.body)).toContain(JSON.stringify("echo '<img>'\n  next"));
});

it.each([
	'<script>alert(1)</script>',
	'<span style="color:red">html</span>',
	'![tracker](https://example.invalid/image)',
	'[bad](javascript&#58;alert)',
	'[bad](data:text/html,test)',
	'[bad](//example.invalid)',
	'[bad](../../file)',
	'```sh\nunterminated',
	'# Another title',
	'## Same\n\n## Same'
])('TM-26 rejects unsupported guide content %s', async (input) => {
	await expect(parseGuide('# Guide\n\n' + input)).rejects.toThrow();
});
