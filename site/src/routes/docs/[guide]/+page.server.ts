import { readFile } from 'node:fs/promises';
import { error } from '@sveltejs/kit';
import { guides } from '../../../lib/guides.js';
import { parseGuide } from '../../../lib/server/guide';
import type { EntryGenerator, PageServerLoad } from './$types';

export const entries: EntryGenerator = () => guides.map(({ slug }) => ({ guide: slug }));

export const load: PageServerLoad = async ({ params }) => {
	const guide = guides.find(({ slug }) => slug === params.guide);
	if (!guide) error(404, 'Unknown guide');
	const source = await readFile(`../docs/${guide.slug}.md`, 'utf8');
	return { ...guide, ...(await parseGuide(source)) };
};
