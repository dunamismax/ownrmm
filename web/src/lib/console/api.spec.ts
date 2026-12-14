import { describe, expect, it, vi } from 'vitest';
import {
	ApiClient,
	ConsoleApiError,
	DuplicateSubmissionError,
	RequestCancelledError
} from './api.ts';

function jsonResponse(
	status: number,
	body: unknown,
	headers: Record<string, string> = {}
): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': 'application/json', ...headers }
	});
}

describe('ApiClient invariants (P1.8b)', () => {
	it('asks for step-up ONLY when the server returns 403 step_up_required and replays once on approval', async () => {
		let calls = 0;
		const fetchFn = vi.fn(async () => {
			calls += 1;
			if (calls === 1) {
				return jsonResponse(403, { error: 'step_up_required', message: 'Fresh proof needed.' });
			}
			return jsonResponse(201, {
				id: 't1',
				name: 'Acme',
				archived: false,
				role: 'super_admin'
			});
		});
		const onStepUpRequired = vi.fn(async () => true);
		const onWrite = vi.fn();

		const client = new ApiClient({ fetchFn, onStepUpRequired, onWrite });
		const tenant = await client.createTenant({ name: 'Acme' });

		expect(tenant.name).toBe('Acme');
		expect(fetchFn).toHaveBeenCalledTimes(2);
		expect(onStepUpRequired).toHaveBeenCalledTimes(1);
		expect(onWrite).toHaveBeenCalledTimes(2);
	});

	it('does NOT open step-up on 403 permission_denied', async () => {
		const fetchFn = vi.fn(async () =>
			jsonResponse(403, { error: 'permission_denied', message: 'Forbidden.' })
		);
		const onStepUpRequired = vi.fn(async () => true);

		const client = new ApiClient({ fetchFn, onStepUpRequired });
		await expect(client.createTenant({ name: 'Acme' })).rejects.toMatchObject({
			status: 403,
			code: 'permission_denied'
		});
		expect(onStepUpRequired).not.toHaveBeenCalled();
	});

	it('prevents duplicate submissions while a request is in flight', async () => {
		let release!: (response: Response) => void;
		const fetchFn = vi.fn(
			() =>
				new Promise<Response>((resolve) => {
					release = resolve;
				})
		);
		const client = new ApiClient({ fetchFn });

		const first = client.createTenant({ name: 'Acme' });
		expect(client.isSubmitting('create-tenant')).toBe(true);
		await expect(client.createTenant({ name: 'Acme' })).rejects.toBeInstanceOf(
			DuplicateSubmissionError
		);
		expect(fetchFn).toHaveBeenCalledTimes(1);

		release(jsonResponse(201, { id: 't1', name: 'Acme', archived: false, role: 'super_admin' }));
		await expect(first).resolves.toMatchObject({ id: 't1' });
		expect(client.isSubmitting('create-tenant')).toBe(false);
	});

	it('never replays a pending step-up request after a tenant switch', async () => {
		const fetchFn = vi.fn(async () =>
			jsonResponse(403, { error: 'step_up_required', message: 'Fresh proof needed.' })
		);
		let finishStepUp!: (approved: boolean) => void;
		let notifyPromptOpened!: () => void;
		const promptOpened = new Promise<void>((resolve) => {
			notifyPromptOpened = resolve;
		});
		const client = new ApiClient({
			fetchFn,
			onStepUpRequired: () => {
				notifyPromptOpened();
				return new Promise<boolean>((resolve) => {
					finishStepUp = resolve;
				});
			}
		});

		const pending = client.setTenantRole('tenant-a', { email: 'u@example.test', role: 'auditor' });
		await promptOpened;
		expect(fetchFn).toHaveBeenCalledTimes(1);

		// Operator switches tenants while step-up is pending.
		client.switchTenantEpoch();
		finishStepUp(true);

		await expect(pending).rejects.toBeInstanceOf(RequestCancelledError);
		// Must NEVER send a second request after the tenant switch!
		expect(fetchFn).toHaveBeenCalledTimes(1);
	});

	it('aborts and discards in-flight tenant reads when switching tenants', async () => {
		let capturedSignal: AbortSignal | undefined;
		let finish!: (response: Response) => void;
		const fetchFn = vi.fn((_input: RequestInfo | URL, init?: RequestInit) => {
			capturedSignal = init?.signal ?? undefined;
			return new Promise<Response>((resolve) => {
				finish = resolve;
			});
		});

		const client = new ApiClient({ fetchFn });
		const pending = client.getTenant('tenant-a');
		client.switchTenantEpoch();
		expect(capturedSignal?.aborted).toBe(true);

		finish(
			jsonResponse(200, { id: 'tenant-a', name: 'Old Tenant', archived: false, role: 'auditor' })
		);
		await expect(pending).rejects.toBeInstanceOf(RequestCancelledError);
	});

	it('invokes onUnauthorized on 401 from any authenticated route, and NOT on open sign-in routes', async () => {
		const onUnauthorized = vi.fn();
		const fetchFn = vi.fn(async () =>
			jsonResponse(401, { error: 'unauthenticated', message: 'Sign in required.' })
		);
		const client = new ApiClient({ fetchFn, onUnauthorized });

		await expect(
			client.signIn({ email: 'a@b.test', password: 'wrongpassword', totp: '000000' })
		).rejects.toBeInstanceOf(ConsoleApiError);
		expect(onUnauthorized).not.toHaveBeenCalled();

		await expect(client.getSession()).rejects.toBeInstanceOf(ConsoleApiError);
		expect(onUnauthorized).toHaveBeenCalledTimes(1);
	});

	it('does NOT call onWrite for unauthenticated setup or sign-in requests', async () => {
		const onWrite = vi.fn();
		const fetchFn = vi.fn(async () =>
			jsonResponse(200, { ceremony_id: 'c1', totp_secret: 'JBSWY3DPEHPK3PXP', expires_ms: 999 })
		);
		const client = new ApiClient({ fetchFn, onWrite });
		await client.setupPassword({ setup_token: 't'.repeat(43), new_password: 'long-password-123' });
		expect(onWrite).not.toHaveBeenCalled();
	});
});
