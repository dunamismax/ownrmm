import { expect, test, type Page } from '@playwright/test';
import type { SessionInfo, SiteInfo, TenantInfo } from '../src/lib/api/types.ts';
import { watch } from './lib/watch.ts';

// P1.8c, MT-100/102/103. Hold each response until the competing change is visible.
const tenant: TenantInfo = {
	id: '11111111-1111-4111-8111-111111111111',
	name: 'Harbour Clinic',
	role: 'super_admin',
	archived: false,
	signed_script_mode: false
};
const site: SiteInfo = {
	id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1',
	name: 'Monitoring Wing',
	created_ms: Date.UTC(2026, 11, 20)
};

const root = `**/api/v1/tenants/${tenant.id}`;
const sites = `${root}/sites`;
const other: SiteInfo = { ...site, id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2', name: 'West Wing' };
const list = (items: SiteInfo[], next_cursor: string | null = null) => ({ items, next_cursor });

const first = Array.from({ length: 100 }, (_, i) => ({
	...site,
	id: `bbbbbbbb-bbbb-4bbb-8bbb-${String(i + 1).padStart(12, '0')}`,
	name: `Branch ${String(i + 1).padStart(3, '0')}`
}));
const cursor = Buffer.from('Branch 100').toString('base64url');

async function setup(page: Page, tenants = [tenant]) {
	const seen = watch(page);
	const session: SessionInfo = {
		operator: {
			id: '00000000-0000-4000-8000-000000000001',
			email: 'admin@example.test',
			display_name: 'Synthetic admin',
			is_super_admin: true
		},
		tenants: [],
		expires_ms: Date.now() + 12 * 60 * 60 * 1000,
		step_up_until_ms: null
	};

	const empty = { items: [], next_cursor: null };
	await page.route('**/api/v1/**', (route) => route.abort());
	await page.route('**/api/v1/session', (route) => route.fulfill({ json: session }));
	await page.route('**/api/v1/tenants', (route) =>
		route.fulfill({
			json: {
				items: tenants.map(({ id, name }) => ({ id, name, archived: false, sites: 0, devices: 0 })),
				next_cursor: null
			}
		})
	);
	for (const current of tenants) {
		const path = `**/api/v1/tenants/${current.id}`;
		await page.route(path, (route) => route.fulfill({ json: current }));
		await page.route(`${path}/enrollment-tokens`, (route) =>
			route.request().method() === 'GET' ? route.fulfill({ json: empty }) : route.abort()
		);
	}
	return seen;
}

function hold() {
	const started = Promise.withResolvers<void>();
	const release = Promise.withResolvers<void>();
	return {
		async wait() {
			started.resolve();
			await release.promise;
		},
		started: started.promise,
		release: release.resolve
	};
}

async function submit(page: Page) {
	await page.getByLabel('New site name').fill(site.name);
	await page.getByRole('button', { name: 'Create site' }).click();
}

for (const order of ['before', 'after']) {
	test(`the first site stays available when the initial list arrives ${order} creation`, async ({
		page,
		baseURL
	}) => {
		const seen = await setup(page);
		const pending = hold();
		let creates = 0;
		await page.route(sites, async (route) => {
			const request = route.request();
			if (request.method() === 'POST') {
				expect(request.postDataJSON()).toEqual({ name: site.name });
				creates++;
				return route.fulfill({ status: 201, json: site });
			}
			expect(request.method()).toBe('GET');
			const items = creates ? [site] : [];
			await pending.wait();
			await route.fulfill({ json: { items, next_cursor: null } });
		});

		const refresh = page.getByRole('button', { name: 'Refresh sites' });
		const select = page.getByLabel('Site', { exact: true });
		const maxUses = page.getByLabel('Max uses');
		const success = page.getByText(`Site "${site.name}" created.`);
		try {
			await page.goto('/sites');
			await pending.started;
			if (order === 'before') {
				pending.release();
				await expect(page.getByText('No sites in this tenant yet.')).toBeVisible();
			}
			await submit(page);
			await expect(success).toBeVisible();
			if (order === 'after') {
				await expect(refresh).toBeDisabled();
				await expect(select).toHaveValue(site.id);
				await expect(maxUses).toBeEditable();
			}
		} finally {
			pending.release();
		}

		// Refresh becomes available only after the page has handled the list.
		await expect(refresh).toBeEnabled();
		await expect(success).toBeVisible();
		expect(creates).toBe(1);
		await expect.soft(select.getByRole('option', { name: site.name })).toHaveCount(1);
		await expect.soft(maxUses).toBeEditable();
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});
}

for (const action of ['keep', 'rename', 'delete']) {
	test(`a site visible before creation returns respects a later choice to ${action} it`, async ({
		page,
		baseURL
	}) => {
		const seen = await setup(page);
		const pending = hold();
		let created = false;
		const renamed = { ...site, name: 'East Wing' };
		await page.route(`${sites}/${site.id}`, (route) =>
			route.request().method() === 'PUT'
				? route.fulfill({ json: renamed })
				: route.fulfill({ status: 204 })
		);
		await page.route(sites, async (route) => {
			if (route.request().method() === 'POST') {
				created = true;
				await pending.wait();
				return route.fulfill({ status: 201, json: site });
			}
			return route.fulfill({ json: list(created ? [site] : []) });
		});
		const select = page.getByLabel('Site', { exact: true });
		await page.goto('/sites');
		await expect(page.getByText('No sites in this tenant yet.')).toBeVisible();
		try {
			await submit(page);
			await pending.started;
			await page.getByRole('button', { name: 'Refresh sites' }).click();
			await expect(select).toHaveValue(site.id);
			if (action === 'rename') {
				await page.getByRole('button', { name: 'Rename' }).click();
				await page.getByLabel('New name').fill(renamed.name);
				await page.getByRole('button', { name: 'Save', exact: true }).click();
				await expect(page.getByRole('rowheader', { name: renamed.name })).toBeVisible();
			} else if (action === 'delete') {
				await page.getByRole('button', { name: 'Delete' }).click();
				await expect(page.getByText(`Site "${site.name}" deleted.`)).toBeVisible();
			}
		} finally {
			pending.release();
		}
		await expect(page.getByRole('button', { name: 'Create site' })).toBeEnabled();
		if (action === 'keep')
			await expect(page.getByText(`Site "${site.name}" created.`)).toBeVisible();
		const names = action === 'delete' ? [] : [action === 'rename' ? renamed.name : site.name];
		await expect(select.getByRole('option')).toHaveText(names);
		await expect(page.getByRole('rowheader')).toHaveText(names);
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});
}

test('a rename that finishes after the old row leaves the first page remains visible', async ({
	page,
	baseURL
}) => {
	const seen = await setup(page);
	const pending = hold();
	const renamed = { ...site, name: 'East Wing' };
	let reads = 0;
	await page.route(sites, (route) =>
		route.fulfill({ json: ++reads === 1 ? list([site]) : list(first, cursor) })
	);
	await page.route(`${sites}/${site.id}`, async (route) => {
		await pending.wait();
		return route.fulfill({ json: renamed });
	});
	await page.goto('/sites');
	try {
		await page.getByRole('button', { name: 'Rename' }).click();
		await page.getByLabel('New name').fill(renamed.name);
		await page.getByRole('button', { name: 'Save', exact: true }).click();
		await pending.started;
		await page.getByRole('button', { name: 'Refresh sites' }).click();
		await expect(page.getByRole('button', { name: 'Load more sites' })).toBeVisible();
	} finally {
		pending.release();
	}
	await expect(page.getByText(`Site renamed to "${renamed.name}".`)).toBeVisible();
	await expect(page.getByLabel('Site', { exact: true }).getByRole('option')).toHaveText([
		...first.map((item) => item.name),
		renamed.name
	]);
	expect(seen.errors).toEqual([]);
	expect(seen.foreign(baseURL)).toEqual([]);
});

test('refresh keeps later renames and deletions, includes unseen sites and accepts a fresh snapshot', async ({
	page,
	baseURL
}) => {
	const seen = await setup(page);
	const pending = hold();
	const sibling = { ...site, id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3', name: 'South Wing' };
	const renamed = { ...site, name: 'East Wing' };
	let reads = 0;
	await page.route(sites, async (route) => {
		reads++;
		if (reads === 1) return route.fulfill({ json: list([site, other]) });
		if (reads === 2) {
			await pending.wait();
			return route.fulfill({ json: list([site, sibling, other]) });
		}
		return route.fulfill({ json: list([sibling]) });
	});
	await page.route(`${sites}/${site.id}`, (route) => route.fulfill({ json: renamed }));
	await page.route(`${sites}/${other.id}`, (route) => route.fulfill({ status: 204 }));
	await page.goto('/sites');
	const refresh = page.getByRole('button', { name: 'Refresh sites' });
	const select = page.getByLabel('Site', { exact: true });
	await expect(select).toHaveValue(site.id);
	try {
		await refresh.click();
		await pending.started;
		await page
			.getByRole('row')
			.filter({ hasText: site.name })
			.getByRole('button', { name: 'Rename' })
			.click();
		await page.getByLabel('New name').fill(renamed.name);
		await page.getByRole('button', { name: 'Save', exact: true }).click();
		await expect(page.getByRole('rowheader', { name: renamed.name })).toBeVisible();
		await page
			.getByRole('row')
			.filter({ hasText: other.name })
			.getByRole('button', { name: 'Delete' })
			.click();
		await expect(page.getByText(`Site "${other.name}" deleted.`)).toBeVisible();
	} finally {
		pending.release();
	}
	await expect(refresh).toBeEnabled();
	await expect(select).toHaveValue(site.id);
	await expect.soft(select.getByRole('option')).toHaveText([renamed.name, sibling.name]);
	await refresh.click();
	await expect(select.getByRole('option')).toHaveText([sibling.name]);
	await expect(select).toHaveValue(sibling.id);
	expect(seen.errors).toEqual([]);
	expect(seen.foreign(baseURL)).toEqual([]);
});

// MT-103. A site created after the first page can also occur on the next page.
for (const order of ['before', 'after']) {
	test(`load more cannot bring a deleted site back when the first page arrives ${order} creation`, async ({
		page,
		baseURL
	}) => {
		const seen = await setup(page);
		const pending = hold();
		await page.route(sites, async (route) => {
			if (route.request().method() === 'POST') return route.fulfill({ status: 201, json: site });
			await pending.wait();
			return route.fulfill({ json: list(first, cursor) });
		});
		const more = hold();
		await page.route(`${sites}?after=${cursor}`, async (route) => {
			await more.wait();
			return route.fulfill({ json: list([site, other]) });
		});
		await page.route(`${sites}/${site.id}`, (route) => route.fulfill({ status: 204 }));
		const select = page.getByLabel('Site', { exact: true });
		const refresh = page.getByRole('button', { name: 'Refresh sites' });
		await page.goto('/sites');
		try {
			await pending.started;
			if (order === 'before') {
				pending.release();
				await expect(refresh).toBeEnabled();
			}
			await submit(page);
			await expect(page.getByText(`Site "${site.name}" created.`)).toBeVisible();
			await select.selectOption(site.id);
			await expect(select).toHaveValue(site.id);
		} finally {
			pending.release();
		}
		await expect(refresh).toBeEnabled();
		await expect(select).toHaveValue(site.id);
		const next = page.getByRole('button', { name: 'Load more sites' });
		try {
			await next.click();
			await more.started;
			await page
				.getByRole('row')
				.filter({ hasText: site.name })
				.getByRole('button', { name: 'Delete' })
				.click();
			await expect(page.getByText(`Site "${site.name}" deleted.`)).toBeVisible();
		} finally {
			more.release();
		}
		await expect(refresh).toBeEnabled();
		await expect(next).toHaveCount(0);
		await expect(select.getByRole('option', { name: other.name })).toHaveCount(1);
		await expect(select.getByRole('option', { name: site.name })).toHaveCount(0);
		await expect(select.getByRole('option')).toHaveCount(101);
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});
}

test('switching away and back discards pending list changes and a failed refresh can recover', async ({
	page,
	baseURL
}) => {
	const second = { ...tenant, id: '22222222-2222-4222-8222-222222222222', name: 'Quay Clinic' };
	const seen = await setup(page, [tenant, second]);
	const pending = hold();
	let reads = 0;
	await page.route(sites, async (route) => {
		if (route.request().method() === 'POST') return route.fulfill({ status: 201, json: site });
		reads++;
		if (reads === 1) await pending.wait();
		if (reads === 3)
			return route.fulfill({ status: 200, contentType: 'application/json', body: '' });
		return route.fulfill({ json: list(reads >= 4 ? [site] : []) });
	});
	await page.route(`**/api/v1/tenants/${second.id}/sites`, (route) =>
		route.fulfill({ json: list([other]) })
	);
	const active = page.getByLabel('Active tenant');
	const select = page.getByLabel('Site', { exact: true });
	await page.goto('/sites');
	try {
		await pending.started;
		await submit(page);
		await expect(select).toHaveValue(site.id);
		await active.selectOption(second.id);
		await expect(select.getByRole('option')).toHaveText([other.name]);
	} finally {
		pending.release();
	}
	await active.selectOption(tenant.id);
	await expect(page.getByText('No sites in this tenant yet.')).toBeVisible();
	const refresh = page.getByRole('button', { name: 'Refresh sites' });
	await refresh.click();
	await expect(page.getByText('Could not load tenant sites.')).toBeVisible();
	await refresh.click();
	await expect(select).toHaveValue(site.id);
	await expect(page.getByText('Could not load tenant sites.')).toHaveCount(0);
	expect(seen.errors).toEqual([]);
	expect(seen.foreign(baseURL)).toEqual([]);
});

for (const removed of [false, true]) {
	test(`a late rename of a ${removed ? 'deleted' : 'retained'} row respects a different editor`, async ({
		page,
		baseURL
	}) => {
		const seen = await setup(page);
		const pending = hold();
		const renamed = { ...site, name: 'East Wing' };
		await page.route(sites, (route) => route.fulfill({ json: list([site, other]) }));
		await page.route(`${sites}/${site.id}`, async (route) => {
			if (route.request().method() === 'DELETE') return route.fulfill({ status: 204 });
			await pending.wait();
			return route.fulfill({ json: renamed });
		});
		const row = (name: string) => page.getByRole('row').filter({ hasText: name });
		const editor = page.getByLabel('New name');
		const deleted = page.getByText(`Site "${site.name}" deleted.`);
		const saving = page.getByRole('button', { name: 'Save', exact: true, disabled: true });
		await page.goto('/sites');
		try {
			await row(site.name).getByRole('button', { name: 'Rename' }).click();
			await editor.fill(renamed.name);
			await page.getByRole('button', { name: 'Save', exact: true }).click();
			await pending.started;
			await row(other.name).getByRole('button', { name: 'Rename' }).click();
			await expect(editor).toHaveValue(other.name);
			await expect(saving).toBeVisible();
			if (removed) {
				await row(site.name).getByRole('button', { name: 'Delete' }).click();
				await expect(deleted).toBeVisible();
			}
		} finally {
			pending.release();
		}
		await expect(saving).toHaveCount(0);
		await expect
			.soft(page.getByLabel('Site', { exact: true }).getByRole('option'))
			.toHaveText(removed ? [other.name] : [renamed.name, other.name]);
		if (removed) await expect.soft(deleted).toBeVisible();
		await expect(editor).toHaveValue(other.name);
		await expect(editor).toBeEditable();
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});
}
