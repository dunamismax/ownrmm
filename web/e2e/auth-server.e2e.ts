import { expect, test } from '@playwright/test';
import {
	NO_STACK,
	SERVER_TAG,
	STACK,
	startIsolatedStack,
	TotpSequence,
	type IsolatedStack
} from './lib/stack.ts';
import { watch } from './lib/watch.ts';

// Full end-to-end console flows against a real ownrmm-server and PostgreSQL database (P1.8b, OA-92).
// Each browser project spins up its own isolated throwaway database and server on `https://localhost:<port>`
// (reusing the binaries serve-stack.js built), keeping all production rate limits, TLS cookies and
// WebAuthn RP ID (`localhost`) intact across all five browser projects.

test.describe(
	'console auth and operator lifecycle against a real server',
	{ tag: SERVER_TAG },
	() => {
		test.skip(!STACK, NO_STACK);

		let stack: IsolatedStack | undefined;

		test.beforeAll(async () => {
			if (!STACK) return;
			stack = await startIsolatedStack();
		});

		test.afterAll(async () => {
			if (stack) {
				await stack.stop();
				stack = undefined;
			}
		});

		test('walks from bootstrap operator to second operator setup, abandoned rotation, step-up, disabling, and sign-out', async ({
			browser,
			page
		}) => {
			test.setTimeout(180_000);
			if (!stack) throw new Error('isolated stack not started');
			const activeStack = stack;
			const seen = watch(page);

			// 1. Sign in as the bootstrapped super_admin through the real UI.
			await page.goto(activeStack.origin, { waitUntil: 'networkidle' });
			await expect(page.getByRole('heading', { name: 'Sign in to OwnRMM' })).toBeVisible();

			await page.getByLabel('Email address').fill(activeStack.operator.email);
			await page.getByLabel('Password').fill(activeStack.operator.password);
			await page.getByLabel('Authenticator code').fill(await activeStack.totp.nextCode());
			await page.getByRole('button', { name: 'Sign in with password' }).click();
			await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();

			// 2. Create a tenant and create a second operator (non-super-admin) via /operators.
			await page.getByLabel('Tenant name').fill('Lab Clinic');
			await page.getByRole('button', { name: 'Create tenant' }).click();
			await expect(page.getByText('Tenant "Lab Clinic" created.')).toBeVisible();

			await page.getByRole('link', { name: 'Operators' }).click();
			await expect(page.getByRole('heading', { name: 'Create operator' })).toBeVisible();

			const secondEmail = 'morgan@example.test';
			const secondPassword = 'correct-horse-battery-staple-42';
			await page.getByLabel('Email address').fill(secondEmail);
			await page.getByLabel('Display name').fill('Morgan Tech');
			await page.getByRole('button', { name: 'Create operator' }).click();

			const tokenEl = page.getByTestId('issued-setup-token');
			await expect(tokenEl).toBeVisible();
			const setupToken = (await tokenEl.textContent())?.trim() ?? '';
			expect(setupToken).toMatch(/^[A-Za-z0-9_-]{43}$/);

			// Assign Morgan a technician role in Lab Clinic so we verify role gating on a real account.
			await page.getByRole('link', { name: 'Overview', exact: true }).click();
			await expect(page.getByRole('heading', { name: 'Manage tenant roles' })).toBeVisible();
			await page.getByLabel('Operator email').fill(secondEmail);
			await page.getByLabel('Role').selectOption('technician');
			await page.getByRole('button', { name: 'Save role' }).click();
			await expect(page.getByText(`Role Technician saved for ${secondEmail}.`)).toBeVisible();

			// 3. Second operator sets up password + TOTP in a separate browser context (OA-25, OA-31).
			const secondContext = await browser.newContext({ ignoreHTTPSErrors: true });
			try {
				const secondPage = await secondContext.newPage();
				const secondSeen = watch(secondPage);

				// OA-25: query and fragment tokens must be ignored.
				await secondPage.goto(`${activeStack.origin}/setup?token=IGNORED#ALSO_IGNORED`, {
					waitUntil: 'networkidle'
				});
				await expect(secondPage.getByLabel('Setup token', { exact: true })).toHaveValue('');

				await secondPage.getByLabel('Setup token', { exact: true }).fill(setupToken);
				await secondPage.getByLabel('New password').fill(secondPassword);
				await secondPage.getByLabel('Confirm password').fill(secondPassword);
				await secondPage.getByRole('button', { name: 'Continue to authenticator setup' }).click();

				const secretEl = secondPage.getByTestId('setup-totp-secret');
				await expect(secretEl).toBeVisible();
				const secondTotpSecret = ((await secretEl.textContent()) ?? '').replace(/\s+/g, '');
				expect(secondTotpSecret.length).toBeGreaterThanOrEqual(16);
				await expect(secondPage.getByTestId('setup-otpauth-uri')).toContainText(
					`otpauth://totp/OwnRMM:`
				);

				const secondTotp = new TotpSequence(secondTotpSecret);
				await secondPage
					.getByLabel('Six-digit confirmation code')
					.fill(await secondTotp.nextCode());
				await secondPage.getByRole('button', { name: 'Confirm and finish setup' }).click();
				await expect(
					secondPage.getByText(
						'Your password and authenticator app are confirmed and your setup token has been spent.'
					)
				).toBeVisible();

				// 4. Second operator signs in with their new password + TOTP.
				await secondPage.getByRole('link', { name: 'Continue to sign in' }).click();
				await secondPage.getByLabel('Email address').fill(secondEmail);
				await secondPage.getByLabel('Password').fill(secondPassword);
				await secondPage.getByLabel('Authenticator code').fill(await secondTotp.nextCode());
				await secondPage.getByRole('button', { name: 'Sign in with password' }).click();
				await expect(secondPage.getByRole('heading', { name: 'Overview' })).toBeVisible();

				// Verify technician role gating against real session data (no Operators, no Audit, no Create tenant, no Manage roles).
				await expect(secondPage.getByRole('link', { name: 'Operators' })).toHaveCount(0);
				await expect(secondPage.getByRole('link', { name: 'Audit' })).toHaveCount(0);
				await expect(secondPage.getByRole('heading', { name: 'Create tenant' })).toHaveCount(0);
				await expect(secondPage.getByRole('heading', { name: 'Manage tenant roles' })).toHaveCount(
					0
				);

				// 5. Abandoned TOTP rotation leaves the original authenticator seed working (OA-39).
				await secondPage.getByRole('link', { name: 'Account' }).click();
				await expect(secondPage.getByRole('heading', { name: 'Account security' })).toBeVisible();
				await secondPage.getByRole('button', { name: 'Replace authenticator seed' }).click();
				await expect(secondPage.getByTestId('rotate-totp-secret')).toBeVisible();
				await secondPage.getByRole('button', { name: 'Cancel rotation' }).click();
				await expect(
					secondPage.getByText(
						'Authenticator rotation cancelled. Your existing authenticator still works.'
					)
				).toBeVisible();

				// Sign out and sign back in with the ORIGINAL TOTP seed to prove it still works.
				await secondPage.getByRole('button', { name: 'Sign out' }).click();
				await expect(secondPage.getByRole('heading', { name: 'Sign in to OwnRMM' })).toBeVisible();

				await secondPage.getByLabel('Email address').fill(secondEmail);
				await secondPage.getByLabel('Password').fill(secondPassword);
				await secondPage.getByLabel('Authenticator code').fill(await secondTotp.nextCode());
				await secondPage.getByRole('button', { name: 'Sign in with password' }).click();
				await expect(secondPage.getByRole('heading', { name: 'Overview' })).toBeVisible();
				expect(secondSeen.errors).toEqual([]);
				expect(secondSeen.foreign(activeStack.origin)).toEqual([]);

				// 6. Exercise real TOTP step-up against ownrmm-server triggered by 403 step_up_required.
				await secondPage.getByRole('link', { name: 'Account' }).click();
				await expect(secondPage.getByRole('heading', { name: 'Password' })).toBeVisible();
				let interceptedOnce = false;
				await secondPage.route('**/api/v1/account/password', async (route) => {
					if (!interceptedOnce) {
						interceptedOnce = true;
						await route.fulfill({
							status: 403,
							contentType: 'application/json',
							body: JSON.stringify({
								error: 'step_up_required',
								message: 'Fresh verification required.'
							})
						});
						return;
					}
					await route.continue();
				});

				const rotatedPassword = 'second-password-after-real-step-up-99';
				await secondPage.getByLabel('New password', { exact: true }).fill(rotatedPassword);
				await secondPage.getByLabel('Confirm new password').fill(rotatedPassword);
				await secondPage.getByRole('button', { name: 'Change password' }).click();

				const stepUpDialog = secondPage.getByRole('dialog');
				await expect(stepUpDialog).toBeVisible();
				await expect(stepUpDialog).toContainText('A one-time code is accepted once.');
				await stepUpDialog
					.getByLabel('Six-digit authenticator code')
					.fill(await secondTotp.nextCode());
				await stepUpDialog.getByRole('button', { name: 'Verify code' }).click();

				await expect(stepUpDialog).toBeHidden();
				await expect(
					secondPage.getByText('Password updated. Any other active sessions were ended.')
				).toBeVisible();

				// 7. Bootstrap super_admin checks OA-22 self-protection, recovers & disables Morgan -> Morgan's active session ends immediately.
				await page.getByRole('link', { name: 'Operators' }).click();
				// OA-22: self-edit disables demote/disable checkboxes.
				const selfRow = page.locator('tbody tr', { hasText: activeStack.operator.email });
				await selfRow.getByRole('button', { name: 'Edit' }).click();
				await expect(
					page.getByText('You cannot disable or demote your own account.')
				).toBeVisible();
				await expect(page.getByLabel('Disabled')).toBeDisabled();
				await page.getByRole('button', { name: 'Cancel' }).click();

				// OA-33: operator recovery UI flow removes Morgan's factors, ends Morgan's session, and shows one-time token.
				const morganRow = page.locator('tbody tr', { hasText: secondEmail });
				await morganRow.getByRole('button', { name: 'Recover' }).click();
				await page.getByRole('button', { name: 'Remove factors and issue recovery token' }).click();
				await expect(
					page.getByRole('heading', { name: 'Recovery setup token issued' })
				).toBeVisible();
				const recoveryToken =
					(await page.getByTestId('issued-setup-token').textContent())?.trim() ?? '';
				expect(recoveryToken).toMatch(/^[A-Za-z0-9_-]{43}$/);
				await page.getByRole('button', { name: 'Done' }).click();

				// Also disable Morgan via Edit (OA-22) and confirm Disabled badge.
				await morganRow.getByRole('button', { name: 'Edit' }).click();
				await page.getByLabel('Disabled').check();
				await page.getByRole('button', { name: 'Save changes' }).click();
				await expect(page.getByText(`Updated Morgan Tech (${secondEmail}).`)).toBeVisible();
				await expect(morganRow.getByText('Disabled', { exact: true })).toBeVisible();

				// Morgan's next read gets 401 -> console returns Morgan to sign-in.
				await secondPage.getByRole('button', { name: 'Refresh factors' }).click();
				await expect(secondPage.getByRole('heading', { name: 'Sign in to OwnRMM' })).toBeVisible();
				await expect(secondPage.getByText('Your session has ended. Sign in again.')).toBeVisible();

				// Disabled operator cannot sign in (asked via request so expected 401 stays clean).
				const refused = await secondContext.request.post(`${activeStack.origin}/api/v1/session`, {
					headers: { origin: activeStack.origin },
					data: {
						email: secondEmail,
						password: rotatedPassword,
						totp: await secondTotp.nextCode()
					}
				});
				expect(refused.status()).toBe(401);
			} finally {
				await secondContext.close();
			}

			// 8. Verify real platform audit entries appear in /audit, then sign out cleanly.
			await page.getByRole('link', { name: 'Audit' }).click();
			await expect(page.getByRole('heading', { name: 'Platform audit entries' })).toBeVisible();
			await expect(page.locator('tbody')).toContainText('operator.create');
			await expect(page.locator('tbody')).toContainText('operator.setup_complete');
			await expect(page.locator('tbody')).toContainText('operator.change');

			await page.getByRole('button', { name: 'Sign out' }).click();
			await expect(page.getByRole('heading', { name: 'Sign in to OwnRMM' })).toBeVisible();
			await expect(page.getByText('You have signed out.')).toBeVisible();
			expect(await page.context().cookies()).toEqual([]);

			expect(seen.errors).toEqual([]);
			expect(seen.foreign(activeStack.origin)).toEqual([]);
		});

		test('passkey ceremonies over localhost TLS: full discoverable passkey lifecycle on Chromium CDP and options/cookie proof across all engines', async ({
			browser,
			browserName,
			page
		}) => {
			test.setTimeout(180_000);
			if (!stack) throw new Error('isolated stack not started');
			const activeStack = stack;

			if (browserName !== 'chromium') {
				// Firefox and WebKit do not expose CDP WebAuthn virtual authenticators; prove real
				// server WebAuthn options (RP ID `localhost`, OA-3), ceremony cookie (__Host-, Secure,
				// HttpOnly, SameSite=Strict, OA-17), and Level 3 option parsing in this engine.
				const seen = watch(page);
				await page.goto(activeStack.origin, { waitUntil: 'networkidle' });
				const parsed = await page.evaluate(async () => {
					const response = await fetch('/api/v1/session/passkey/options', {
						method: 'POST',
						headers: { 'content-type': 'application/json' },
						body: '{}'
					});
					const body = (await response.json()) as {
						ceremony_id: string;
						public_key: { rpId: string; allowCredentials: unknown[]; userVerification: string };
					};
					const canParse =
						typeof (PublicKeyCredential as unknown as { parseRequestOptionsFromJSON?: unknown })
							.parseRequestOptionsFromJSON === 'function';
					if (canParse) {
						(
							PublicKeyCredential as unknown as {
								parseRequestOptionsFromJSON: (input: unknown) => unknown;
							}
						).parseRequestOptionsFromJSON(body.public_key);
					}
					return { status: response.status, body, canParse };
				});
				expect(parsed.status).toBe(200);
				expect(parsed.body.public_key.rpId).toBe('localhost');
				expect(parsed.body.public_key.allowCredentials).toEqual([]);
				expect(parsed.body.public_key.userVerification).toBe('required');
				const ceremonyCookie = (await page.context().cookies()).find(
					(cookie) => cookie.name === '__Host-ownrmm_ceremony'
				);
				expect(ceremonyCookie).toMatchObject({
					name: '__Host-ownrmm_ceremony',
					domain: 'localhost',
					path: '/',
					secure: true,
					httpOnly: true,
					sameSite: 'Strict'
				});
				expect(seen.errors).toEqual([]);
				expect(seen.foreign(activeStack.origin)).toEqual([]);
				return;
			}

			// Chromium & Mobile Chrome: REAL browser WebAuthn discoverable passkey setup (2 gestures),
			// discoverable passkey sign-in (empty allowCredentials), and transports-free passkey step-up!
			const adminSeen = watch(page);
			await page.goto(activeStack.origin, { waitUntil: 'networkidle' });
			await page.getByLabel('Email address').fill(activeStack.operator.email);
			await page.getByLabel('Password').fill(activeStack.operator.password);
			await page.getByLabel('Authenticator code').fill(await activeStack.totp.nextCode());
			await page.getByRole('button', { name: 'Sign in with password' }).click();
			await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();

			await page.getByRole('link', { name: 'Operators' }).click();
			const passkeyEmail = 'pat-passkey@example.test';
			await page.getByLabel('Email address').fill(passkeyEmail);
			await page.getByLabel('Display name').fill('Pat Passkey');
			await page.getByRole('button', { name: 'Create operator' }).click();
			const setupToken = (await page.getByTestId('issued-setup-token').textContent())?.trim() ?? '';
			expect(setupToken).toMatch(/^[A-Za-z0-9_-]{43}$/);

			await page.getByRole('button', { name: 'Sign out' }).click();
			expect(adminSeen.errors).toEqual([]);

			// New browser context for Pat with a real CTAP2 discoverable-credential virtual authenticator.
			const patContext = await browser.newContext({ ignoreHTTPSErrors: true });
			try {
				const patPage = await patContext.newPage();
				const cdp = await patContext.newCDPSession(patPage);
				await cdp.send('WebAuthn.enable');
				const { authenticatorId: primaryAuthId } = await cdp.send(
					'WebAuthn.addVirtualAuthenticator',
					{
						options: {
							protocol: 'ctap2',
							transport: 'internal',
							hasResidentKey: true,
							hasUserVerification: true,
							isUserVerified: true,
							automaticPresenceSimulation: true
						}
					}
				);

				const patSeen = watch(patPage);
				const observedPayloads: Array<{ path: string; attachment: unknown; extensions: unknown }> =
					[];
				patPage.on('request', (request) => {
					const pathname = new URL(request.url()).pathname;
					if (
						pathname === '/api/v1/setup/passkey' ||
						pathname === '/api/v1/setup/passkey/confirm' ||
						pathname === '/api/v1/session/passkey' ||
						pathname === '/api/v1/session/step-up/passkey'
					) {
						const raw = request.postDataJSON() as {
							credential?: { authenticatorAttachment?: unknown; clientExtensionResults?: unknown };
						};
						observedPayloads.push({
							path: pathname,
							attachment: raw?.credential?.authenticatorAttachment,
							extensions: raw?.credential?.clientExtensionResults
						});
					}
				});

				// 1. Two-gesture passkey setup (OA-30, OA-68).
				await patPage.goto(`${activeStack.origin}/setup`, { waitUntil: 'networkidle' });
				await patPage.getByLabel('Setup token', { exact: true }).fill(setupToken);
				await patPage.getByLabel('Passkey (recommended)').check();
				await patPage.getByLabel('Passkey label').fill('Virtual Platform Key');
				await patPage.getByRole('button', { name: 'Register passkey' }).click();

				await expect(patPage.getByRole('button', { name: 'Confirm passkey' })).toBeVisible();
				await patPage.getByRole('button', { name: 'Confirm passkey' }).click();
				await expect(
					patPage.getByText('Your passkey is confirmed and your setup token has been spent.')
				).toBeVisible();

				// 2. Real discoverable passkey sign-in (OA-41: allowCredentials: []).
				await patPage.getByRole('link', { name: 'Continue to sign in' }).click();
				await patPage.getByRole('button', { name: 'Sign in with passkey' }).click();
				await expect(patPage.getByRole('heading', { name: 'Overview' })).toBeVisible();
				await expect(patPage.getByRole('main').getByText('Pat Passkey')).toBeVisible();

				// 3. View passkey on /account: sole usable method cannot be removed (OA-38).
				await patPage.getByRole('link', { name: 'Account' }).click();
				await expect(patPage.getByText('Virtual Platform Key')).toBeVisible();
				await expect(patPage.getByRole('button', { name: 'Remove passkey' })).toBeDisabled();
				expect(patSeen.errors).toEqual([]);
				expect(patSeen.foreign(activeStack.origin)).toEqual([]);

				// 4. Real transports-free passkey step-up triggered by 403 step_up_required (OA-43, OA-92).
				let blockedOnce = false;
				await patPage.route('**/api/v1/account/password', async (route) => {
					if (!blockedOnce) {
						blockedOnce = true;
						await route.fulfill({
							status: 403,
							contentType: 'application/json',
							body: JSON.stringify({
								error: 'step_up_required',
								message: 'Fresh verification required.'
							})
						});
						return;
					}
					await route.continue();
				});

				const newPw = 'pat-passkey-added-password-1234';
				await patPage.getByLabel('New password', { exact: true }).fill(newPw);
				await patPage.getByLabel('Confirm new password').fill(newPw);
				await patPage.getByRole('button', { name: 'Set password' }).click();

				const dialog = patPage.getByRole('dialog');
				await expect(dialog).toBeVisible();
				// Passkey-only operator sees ONLY passkey step-up and NO unusable TOTP code input.
				await expect(dialog.getByLabel('Six-digit authenticator code')).toHaveCount(0);
				await dialog.getByRole('button', { name: 'Verify with passkey' }).click();
				await expect(dialog).toBeHidden();
				await expect(
					patPage.getByText('Password updated. Any other active sessions were ended.')
				).toBeVisible();

				// 5. Browser-level cross-tab and cross-purpose ceremony replay refusal (OA-92, P1.2i).
				// Tab B opens a separate sign_in ceremony sharing this browser's __Host-ownrmm_ceremony cookie;
				// Tab A (patPage) signs its own ceremony challenge and tries to replay that assertion against
				// Tab B's ceremony_id (401) and against the step-up endpoint (403).
				const tabB = await patContext.newPage();
				try {
					await tabB.goto(activeStack.origin, { waitUntil: 'networkidle' });
					const tabBCeremonyId = await tabB.evaluate(async () => {
						const opts = (await (
							await fetch('/api/v1/session/passkey/options', {
								method: 'POST',
								headers: { 'content-type': 'application/json' },
								body: '{}'
							})
						).json()) as { ceremony_id: string };
						return opts.ceremony_id;
					});
					const replayCheck = await patPage.evaluate(async (otherTabCeremonyId) => {
						const optsA = (await (
							await fetch('/api/v1/session/passkey/options', {
								method: 'POST',
								headers: { 'content-type': 'application/json' },
								body: '{}'
							})
						).json()) as { ceremony_id: string; public_key: unknown };
						const parsedA = (
							PublicKeyCredential as unknown as {
								parseRequestOptionsFromJSON: (input: unknown) => PublicKeyCredentialRequestOptions;
							}
						).parseRequestOptionsFromJSON(optsA.public_key);
						const credA = (await navigator.credentials.get({
							publicKey: parsedA
						})) as PublicKeyCredential & { toJSON: () => Record<string, unknown> };
						const jsonA = credA.toJSON();

						// Submitting Tab A's assertion against Tab B's ceremony_id must fail (401).
						const crossTab = await fetch('/api/v1/session/passkey', {
							method: 'POST',
							headers: { 'content-type': 'application/json' },
							body: JSON.stringify({ ceremony_id: otherTabCeremonyId, credential: jsonA })
						});
						// Submitting a sign_in ceremony to step-up must fail (403, wrong purpose OA-11).
						const crossPurpose = await fetch('/api/v1/session/step-up/passkey', {
							method: 'POST',
							headers: { 'content-type': 'application/json' },
							body: JSON.stringify({ ceremony_id: optsA.ceremony_id, credential: jsonA })
						});
						return { crossTabStatus: crossTab.status, crossPurposeStatus: crossPurpose.status };
					}, tabBCeremonyId);
					expect(replayCheck.crossTabStatus).toBe(401);
					expect(replayCheck.crossPurposeStatus).toBe(403);
				} finally {
					await tabB.close();
				}

				// 6. Logged-in /account 2-gesture passkey addition and passkey deletion (OA-37, OA-38, OA-68).
				// Detach the first authenticator (which matches excludeCredentials) and attach a second
				// hardware key to register and then remove a backup passkey.
				await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: primaryAuthId });
				await cdp.send('WebAuthn.addVirtualAuthenticator', {
					options: {
						protocol: 'ctap2',
						transport: 'usb',
						hasResidentKey: true,
						hasUserVerification: true,
						isUserVerified: true,
						automaticPresenceSimulation: true
					}
				});
				await patPage.getByLabel('New passkey label').fill('Backup Security Key');
				await patPage.getByRole('button', { name: 'Add passkey' }).click();
				await expect(patPage.getByRole('button', { name: 'Confirm new passkey' })).toBeVisible();
				await patPage.getByRole('button', { name: 'Confirm new passkey' }).click();
				await expect(
					patPage.getByText(
						'Passkey "Backup Security Key" added. Any other active sessions were ended.'
					)
				).toBeVisible();

				// Now with 2 passkeys, Remove passkey is enabled; removing one succeeds and leaves the other protected.
				const backupRow = patPage.locator('tbody tr', { hasText: 'Backup Security Key' });
				await expect(backupRow.getByRole('button', { name: 'Remove passkey' })).toBeEnabled();
				await backupRow.getByRole('button', { name: 'Remove passkey' }).click();
				await expect(
					patPage.getByText(
						'Passkey "Backup Security Key" removed. Any other active sessions were ended.'
					)
				).toBeVisible();
				await expect(patPage.getByRole('button', { name: 'Remove passkey' })).toBeDisabled();

				// OA-54 & P1.2i observation: Chromium's virtual CTAP2 authenticator sends
				// authenticatorAttachment: "platform" and empty clientExtensionResults: {}.
				expect(observedPayloads).toHaveLength(6);
				for (const entry of observedPayloads) {
					expect(entry.attachment).toBe('platform');
					expect(entry.extensions).toEqual({});
				}
			} finally {
				await patContext.close();
			}
		});
	}
);
