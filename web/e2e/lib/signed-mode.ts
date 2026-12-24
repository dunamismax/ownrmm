import type { Page } from '@playwright/test';
import type {
	DeviceSignedModeInfo,
	TenantSignedModeInfo,
	TenantSigningInfo
} from '../../src/lib/api/types.ts';

/** What a PC that has never spoken of signed-script mode is shown as (MT-165). */
export const NEVER_SAID: DeviceSignedModeInfo = {
	state: 'unknown',
	reported_ms: null,
	list_serial: null,
	list_expires_ms: null,
	newest_list: null,
	mark_ms: null
};

export const NO_PCS: TenantSignedModeInfo = {
	unknown: 0,
	not_in_mode: 0,
	needs_repair: 0,
	other_anchor: 0,
	not_enforcing: 0,
	no_key_list: 0,
	contained: 0,
	older_list: 0
};

/** Answers how a tenant signs (MT-163, MT-165) on pages that are about something else. A later route wins over it. */
export async function seedSignedMode(page: Page) {
	const answer = (body: unknown) => ({
		status: 200,
		contentType: 'application/json',
		body: JSON.stringify(body)
	});
	await page.route('**/api/v1/tenants/*/signing', (route) =>
		route.fulfill(answer({ signed_script_mode: false, key_list: null } satisfies TenantSigningInfo))
	);
	await page.route('**/api/v1/tenants/*/signed-mode', (route) => route.fulfill(answer(NO_PCS)));
	await page.route('**/api/v1/tenants/*/devices/*/signed-mode', (route) =>
		route.fulfill(answer(NEVER_SAID))
	);
}
