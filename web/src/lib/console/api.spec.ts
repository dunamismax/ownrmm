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

	it('sends signed_script_mode: false with opt-out step-up action label (MT-277)', async () => {
		const bodies: string[] = [];
		const labels: string[] = [];
		let calls = 0;
		const fetchFn = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
			calls += 1;
			if (typeof init?.body === 'string') bodies.push(init.body);
			if (calls === 1) {
				return jsonResponse(403, { error: 'step_up_required', message: 'Fresh proof needed.' });
			}
			return jsonResponse(201, {
				id: 't2',
				name: 'Unsigned Lab',
				archived: false,
				role: 'super_admin',
				signed_script_mode: false
			});
		});
		const onStepUpRequired = vi.fn(async (ctx: { actionLabel: string }) => {
			labels.push(ctx.actionLabel);
			return true;
		});

		const client = new ApiClient({ fetchFn, onStepUpRequired });
		const tenant = await client.createTenant({ name: 'Unsigned Lab', signed_script_mode: false });

		expect(tenant.signed_script_mode).toBe(false);
		expect(labels).toEqual(['create a tenant without signed-script mode']);
		expect(bodies).toEqual([
			JSON.stringify({ name: 'Unsigned Lab', signed_script_mode: false }),
			JSON.stringify({ name: 'Unsigned Lab', signed_script_mode: false })
		]);
	});

	it('allows step-up replay ONLY for away_sessions=after_notice on restartDevice (Q-239, MT-261)', async () => {
		const labels: string[] = [];
		let afterNoticeCalls = 0;
		const fetchFn = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
			const body = JSON.parse(String(init?.body ?? '{}')) as { away_sessions?: string };
			if (body.away_sessions === 'after_notice') {
				afterNoticeCalls += 1;
				if (afterNoticeCalls === 1) {
					return jsonResponse(403, { error: 'step_up_required', message: 'Fresh proof needed.' });
				}
				return jsonResponse(201, { job: { id: 'j-after', kind: 'restart' } });
			}
			// Even if a server returned 403 step_up_required for wait, wait must NOT open step-up.
			return jsonResponse(403, { error: 'step_up_required', message: 'Fresh proof needed.' });
		});
		const onStepUpRequired = vi.fn(async (ctx: { actionLabel: string }) => {
			labels.push(ctx.actionLabel);
			return true;
		});

		const client = new ApiClient({ fetchFn, onStepUpRequired });
		const after = await client.restartDevice('t1', 'd1', {
			request_id: 'r1',
			away_sessions: 'after_notice'
		});
		expect(after.job.id).toBe('j-after');
		expect(labels).toEqual(['restart this PC while signed-in users are away']);
		expect(onStepUpRequired).toHaveBeenCalledTimes(1);

		await expect(
			client.restartDevice('t1', 'd1', { request_id: 'r2', away_sessions: 'wait' })
		).rejects.toMatchObject({ status: 403, code: 'step_up_required' });
		expect(onStepUpRequired).toHaveBeenCalledTimes(1);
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

	it('omits empty query parameters and URL-encodes software search filters strictly (MT-103, MT-107)', async () => {
		const requestedUrls: string[] = [];
		const fetchFn = vi.fn(async (input: RequestInfo | URL) => {
			requestedUrls.push(String(input));
			return jsonResponse(200, { items: [], next_cursor: null });
		});
		const client = new ApiClient({ fetchFn });

		await client.searchTenantSoftware('t1', {
			name: 'Contoso PDF 100%',
			version: '2.0.0',
			siteId: '',
			includeRevoked: false
		});
		await client.listTenantDevices('t1', { includeRevoked: true, siteId: 's1' });
		await client.listFleetDevices({ includeRevoked: false });

		expect(requestedUrls).toEqual([
			'/api/v1/tenants/t1/inventory/software?name=Contoso%20PDF%20100%25&version=2.0.0',
			'/api/v1/tenants/t1/devices?site_id=s1&include_revoked=true',
			'/api/v1/fleet/devices'
		]);
	});

	it('aborts in-flight device list and software search reads on tenant switch (P1.8c)', async () => {
		const signals: Array<AbortSignal | undefined> = [];
		const resolvers: Array<(response: Response) => void> = [];
		const fetchFn = vi.fn((_input: RequestInfo | URL, init?: RequestInit) => {
			signals.push(init?.signal ?? undefined);
			return new Promise<Response>((resolve) => {
				resolvers.push(resolve);
			});
		});
		const client = new ApiClient({ fetchFn });

		const devicesReq = client.listTenantDevices('tenant-a');
		const softwareReq = client.searchTenantSoftware('tenant-a', { name: 'Reader' });
		client.switchTenantEpoch();

		expect(signals).toHaveLength(2);
		expect(signals.every((sig) => sig?.aborted === true)).toBe(true);

		for (const done of resolvers) {
			done(jsonResponse(200, { items: [], next_cursor: null }));
		}
		await expect(devicesReq).rejects.toBeInstanceOf(RequestCancelledError);
		await expect(softwareReq).rejects.toBeInstanceOf(RequestCancelledError);
	});

	it('replays createEnrollmentToken, revokeDevice and archiveTenant once after step-up approval', async () => {
		const calls: Array<{ url: string; method: string }> = [];
		const seenStepUp = new Set<string>();
		const fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			const method = init?.method ?? 'GET';
			calls.push({ url, method });
			if (!seenStepUp.has(url)) {
				seenStepUp.add(url);
				return jsonResponse(403, { error: 'step_up_required', message: 'Step-up required.' });
			}
			if (url.endsWith('/enrollment-tokens')) {
				return jsonResponse(201, {
					enrollment_token: {
						id: 'tok1',
						site_id: 's1',
						max_uses: 1,
						uses: 0,
						created_by: 'op1',
						created_ms: 1,
						expires_ms: 2,
						revoked_ms: null
					},
					token: 'ownrmm-enroll-v1.' + 'a'.repeat(43)
				});
			}
			if (url.endsWith('/archive')) {
				return jsonResponse(200, {
					tenant: { id: 't1', name: 'Alpha', archived: true, role: 'super_admin' },
					tokens_revoked: 1,
					devices_revoked: 2,
					jobs_revoked: 0
				});
			}
			return jsonResponse(200, {
				id: 'd1',
				site_id: 's1',
				hostname: 'LAB-01',
				os_family: 'windows',
				os_version: null,
				arch: 'x86_64',
				agent_version: null,
				ring: 'standard',
				connected: false,
				enrolled_ms: 1,
				last_seen_ms: null,
				revoked_ms: 10,
				enrollment_token_id: null,
				capabilities: {},
				reported_policy_sha256: null,
				last_protocol_version: 1
			});
		});
		const onStepUpRequired = vi.fn(async () => true);
		const client = new ApiClient({ fetchFn, onStepUpRequired });

		const created = await client.createEnrollmentToken('t1', {
			site_id: 's1',
			lifetime_s: null,
			max_uses: 1
		});
		expect(created.token).toContain('ownrmm-enroll-v1.');

		const revoked = await client.revokeDevice('t1', 'd1');
		expect(revoked.revoked_ms).toBe(10);

		const archived = await client.archiveTenant('t1');
		expect(archived.tenant.archived).toBe(true);
		expect(archived.devices_revoked).toBe(2);
		expect(onStepUpRequired).toHaveBeenCalledTimes(3);
		expect(calls).toHaveLength(6);
	});

	it('preserves PR-158 request_id on step-up replay and formats script/job query parameters (P1.8d)', async () => {
		const seenBodies: string[] = [];
		const seenUrls: string[] = [];
		let runAttempts = 0;
		const fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			seenUrls.push(url);
			if (typeof init?.body === 'string') seenBodies.push(init.body);
			if (url.endsWith('/jobs')) {
				runAttempts += 1;
				if (runAttempts === 1) {
					return jsonResponse(403, { error: 'step_up_required', message: 'Step-up required.' });
				}
				return jsonResponse(201, { request_id: 'req-1', jobs: [] });
			}
			return jsonResponse(200, { items: [], next_cursor: null });
		});
		const onStepUpRequired = vi.fn(async () => true);
		const client = new ApiClient({ fetchFn, onStepUpRequired });

		await client.listTenantScriptVersions('t1', 's1', 5);
		await client.listJobs('t1', { deviceId: 'd1', after: 'j9' });
		await client.getJobOutput('t1', 'j1', 128);
		await client.runLibraryScript('t1', {
			request_id: 'req-1',
			library: 'tenant',
			script_version_id: 'v1',
			device_ids: ['d1'],
			parameters: { MODE: 'quick' },
			timeout_s: null,
			output_cap_bytes: null,
			expires_in_s: 3600
		});

		expect(seenUrls.slice(0, 3)).toEqual([
			'/api/v1/tenants/t1/scripts/s1/versions?before=5',
			'/api/v1/tenants/t1/jobs?device_id=d1&after=j9',
			'/api/v1/tenants/t1/jobs/j1/output?from_offset=128'
		]);
		expect(onStepUpRequired).toHaveBeenCalledTimes(1);
		expect(seenBodies).toHaveLength(2);
		expect(seenBodies[0]).toBe(seenBodies[1]);
	});

	it('formats policy, tag, assignment, and global policy queries and replays after step-up (P2.5b)', async () => {
		const calls: Array<{ url: string; method: string; body: string | null }> = [];
		const seenStepUp = new Set<string>();
		const fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			const method = init?.method ?? 'GET';
			const body = typeof init?.body === 'string' ? init.body : null;
			calls.push({ url, method, body });

			if (
				(method === 'PUT' && url.includes('/policies/')) ||
				(method === 'DELETE' && url.includes('/policies/'))
			) {
				const key = `${method}:${url}`;
				if (!seenStepUp.has(key)) {
					seenStepUp.add(key);
					return jsonResponse(403, { error: 'step_up_required', message: 'Step-up required.' });
				}
			}
			if (method === 'DELETE') {
				return new Response(null, { status: 204 });
			}
			if (url.includes('/policies/global/defender') && method === 'PUT') {
				return jsonResponse(200, {
					policy: {
						id: 'gp1',
						family: 'defender',
						version: 1,
						global_policy_version: 1,
						builtin_policy_version: 1,
						document: {},
						updated_by: 'op1',
						updated_ms: 10
					},
					weakened: true
				});
			}
			if (url.includes('/tenants/t1/policies/p1') && method === 'PUT') {
				return jsonResponse(200, {
					policy: {
						id: 'p1',
						family: 'defender',
						name: 'Updated',
						version: 2,
						document: {},
						updated_by: 'op1',
						updated_ms: 10,
						tenant_revision: 4
					},
					weakened: true,
					compiled_devices: 1,
					changed_devices: 1
				});
			}
			return jsonResponse(200, { items: [], next_cursor: null });
		});
		const onStepUpRequired = vi.fn(async () => true);
		const client = new ApiClient({ fetchFn, onStepUpRequired });

		await client.listTags('t1', 0);
		await client.listPolicyAssignments('t1', { family: 'defender', level: 'tag', after: 'a1' });
		await client.deletePolicy('t1', 'p1', {
			baseVersion: 2,
			baseTenantRevision: 3,
			baseGlobalVersion: 0
		});
		await client.unassignPolicy('t1', 'as1', { baseTenantRevision: 4, baseGlobalVersion: 1 });
		await client.updatePolicy('t1', 'p1', {
			base_version: 1,
			base_tenant_revision: 3,
			base_global_version: 0,
			name: 'Updated',
			document: {}
		});
		await client.updateGlobalPolicy('defender', { base_version: 0, document: {} });

		expect(calls.map((c) => `${c.method} ${c.url}`)).toEqual([
			'GET /api/v1/tenants/t1/tags?after=0',
			'GET /api/v1/tenants/t1/policy-assignments?family=defender&level=tag&after=a1',
			'DELETE /api/v1/tenants/t1/policies/p1?base_version=2&base_tenant_revision=3&base_global_version=0',
			'DELETE /api/v1/tenants/t1/policies/p1?base_version=2&base_tenant_revision=3&base_global_version=0',
			'DELETE /api/v1/tenants/t1/policy-assignments/as1?base_tenant_revision=4&base_global_version=1',
			'PUT /api/v1/tenants/t1/policies/p1',
			'PUT /api/v1/tenants/t1/policies/p1',
			'PUT /api/v1/policies/global/defender',
			'PUT /api/v1/policies/global/defender'
		]);
		expect(onStepUpRequired).toHaveBeenCalledTimes(3);
	});

	it('formats fleet/tenant alert queries, member pagination, and acknowledge payloads (P2.6c, AL-19, AL-20)', async () => {
		const calls: Array<{ url: string; method: string; body: string | null }> = [];
		const fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			const method = init?.method ?? 'GET';
			const body = typeof init?.body === 'string' ? init.body : null;
			calls.push({ url, method, body });
			if (url.endsWith('/acknowledge')) {
				return jsonResponse(200, { alert: { id: 'a1', state: 'acknowledged' }, event: { seq: 2 } });
			}
			if (url.includes('/members')) {
				return jsonResponse(200, { members: [], next_cursor: null });
			}
			if (url.endsWith('/alerts/a1')) {
				return jsonResponse(200, {
					alert: { id: 'a1' },
					detail: {},
					acknowledged_note: null,
					events: [],
					events_truncated: false,
					offline_members: [],
					offline_members_truncated: false
				});
			}
			return jsonResponse(200, {
				alerts: [],
				next_cursor: null,
				totals: { open: 0, acknowledged: 0, suppressed: 0, resolved: 0 }
			});
		});
		const client = new ApiClient({ fetchFn });

		await client.listFleetAlerts({
			tenantId: 't1',
			siteId: 's1',
			status: 'suppressed',
			severity: 'high',
			kind: 'device_offline',
			after: '1800000000000:a1',
			limit: 50
		});
		await client.listTenantAlerts('t1', {
			siteId: 's1',
			deviceId: 'd1',
			state: 'open',
			limit: 25
		});
		await client.getAlertDetail('t1', 'a1');
		await client.listSiteOfflineMembers('t1', 'a1', {
			activeOnly: true,
			after: '0:1800000000000:d1',
			limit: 200
		});
		await client.acknowledgeAlert('t1', 'a1', { note: 'Investigating outage' });
		await client.acknowledgeAlert('t1', 'a2');

		expect(calls).toEqual([
			{
				method: 'GET',
				url: '/api/v1/fleet/alerts?tenant_id=t1&site_id=s1&status=suppressed&severity=high&kind=device_offline&after=1800000000000%3Aa1&limit=50',
				body: null
			},
			{
				method: 'GET',
				url: '/api/v1/tenants/t1/alerts?site_id=s1&device_id=d1&state=open&limit=25',
				body: null
			},
			{
				method: 'GET',
				url: '/api/v1/tenants/t1/alerts/a1',
				body: null
			},
			{
				method: 'GET',
				url: '/api/v1/tenants/t1/alerts/a1/members?active_only=true&after=0%3A1800000000000%3Ad1&limit=200',
				body: null
			},
			{
				method: 'POST',
				url: '/api/v1/tenants/t1/alerts/a1/acknowledge',
				body: JSON.stringify({ note: 'Investigating outage' })
			},
			{
				method: 'POST',
				url: '/api/v1/tenants/t1/alerts/a2/acknowledge',
				body: JSON.stringify({})
			}
		]);
	});

	it('formats alert route CRUD, PATCH, test-send, Retry-After 429, and delivery list requests (P2.6e, AL-32, AL-33, AL-34)', async () => {
		const calls: Array<{ url: string; method: string; body: string | null }> = [];
		let testCallCount = 0;
		const fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			const method = init?.method ?? 'GET';
			const body = typeof init?.body === 'string' ? init.body : null;
			calls.push({ url, method, body });

			if (method === 'DELETE') {
				return new Response(null, { status: 204 });
			}
			if (url.endsWith('/test')) {
				testCallCount += 1;
				if (testCallCount === 1) {
					return jsonResponse(200, {
						delivered: true,
						http_status: 202,
						error_code: null,
						error_summary: null
					});
				}
				return jsonResponse(
					429,
					{ error: 'rate_limited', message: 'Too many test notifications.' },
					{ 'retry-after': '17' }
				);
			}
			if (url.includes('/deliveries')) {
				return jsonResponse(200, { deliveries: [], truncated: false });
			}
			if (url.endsWith('/alert-routes') && method === 'POST') {
				return jsonResponse(201, { id: 'r1', name: 'Primary Webhook' });
			}
			if (url.includes('/alert-routes/r1')) {
				return jsonResponse(200, { id: 'r1', name: 'Primary Webhook' });
			}
			return jsonResponse(200, { items: [], next_cursor: null });
		});
		const onWrite = vi.fn();
		const client = new ApiClient({ fetchFn, onWrite });

		await client.listAlertRoutes('t1', { after: 'UHJpbWFyeQ', limit: 25 });
		await client.getAlertRoute('t1', 'r1');
		await client.createAlertRoute('t1', {
			name: 'Primary Webhook',
			min_severity: 'high',
			enabled: true,
			config: { channel: 'webhook', url: 'https://tickets.example/hooks' }
		});
		await client.updateAlertRoute('t1', 'r1', {
			enabled: false,
			secret_update: { action: 'clear' }
		});
		const testOk = await client.testAlertRoute('t1', 'r1');
		expect(testOk.delivered).toBe(true);
		expect(testOk.http_status).toBe(202);

		await expect(client.testAlertRoute('t1', 'r1')).rejects.toMatchObject({
			status: 429,
			code: 'rate_limited',
			retryAfterSeconds: 17
		});
		await client.deleteAlertRoute('t1', 'r1');
		await client.listAlertDeliveries('t1', 'a1', { limit: 50 });

		expect(calls).toEqual([
			{
				method: 'GET',
				url: '/api/v1/tenants/t1/alert-routes?after=UHJpbWFyeQ&limit=25',
				body: null
			},
			{
				method: 'GET',
				url: '/api/v1/tenants/t1/alert-routes/r1',
				body: null
			},
			{
				method: 'POST',
				url: '/api/v1/tenants/t1/alert-routes',
				body: JSON.stringify({
					name: 'Primary Webhook',
					min_severity: 'high',
					enabled: true,
					config: { channel: 'webhook', url: 'https://tickets.example/hooks' }
				})
			},
			{
				method: 'PATCH',
				url: '/api/v1/tenants/t1/alert-routes/r1',
				body: JSON.stringify({
					enabled: false,
					secret_update: { action: 'clear' }
				})
			},
			{
				method: 'POST',
				url: '/api/v1/tenants/t1/alert-routes/r1/test',
				body: JSON.stringify({})
			},
			{
				method: 'POST',
				url: '/api/v1/tenants/t1/alert-routes/r1/test',
				body: JSON.stringify({})
			},
			{
				method: 'DELETE',
				url: '/api/v1/tenants/t1/alert-routes/r1',
				body: null
			},
			{
				method: 'GET',
				url: '/api/v1/tenants/t1/alerts/a1/deliveries?limit=50',
				body: null
			}
		]);
		// 5 write calls (POST create, PATCH update, 2x POST test, DELETE) notify onWrite.
		expect(onWrite).toHaveBeenCalledTimes(5);
	});

	it('supports step-up replay on uninstallDevice and keyset pagination queries on listUninstallHistory (P2.6f, MT-141)', async () => {
		const calls: Array<{ method: string; url: string; body: string | null }> = [];
		let uninstallAttempts = 0;
		const fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			const method = init?.method ?? 'GET';
			calls.push({ method, url, body: typeof init?.body === 'string' ? init.body : null });
			if (method === 'POST' && url.endsWith('/uninstall')) {
				uninstallAttempts += 1;
				if (uninstallAttempts === 1) {
					return jsonResponse(403, { error: 'step_up_required', message: 'Step-up required.' });
				}
				return jsonResponse(200, {
					request: {
						id: 'req-1',
						device_id: 'd1',
						requested_by: 'op-1',
						requested_by_display_name: 'Alice Admin',
						status: 'pending',
						requested_at_ms: 1_800_000_000_000,
						dispatched_at_ms: 1_800_000_000_100,
						resolved_at_ms: null
					},
					already_pending: false,
					dispatched: true,
					device_connected: true,
					agent_supports_uninstall: true
				});
			}
			return jsonResponse(200, { items: [], next_cursor: null });
		});
		const onStepUpRequired = vi.fn(async () => true);
		const onWrite = vi.fn();
		const client = new ApiClient({ fetchFn, onStepUpRequired, onWrite });

		const uninstallRes = await client.uninstallDevice('t1', 'd1');
		expect(uninstallRes.dispatched).toBe(true);
		expect(uninstallRes.request.id).toBe('req-1');
		expect(onStepUpRequired).toHaveBeenCalledTimes(1);
		expect(onWrite).toHaveBeenCalledTimes(2);

		await client.listUninstallHistory('t1', {
			siteId: 's1',
			deviceId: 'd1',
			source: 'local',
			after: '1800000000000:rec-1',
			limit: 25
		});
		await client.listUninstallHistory('t1');

		expect(calls).toEqual([
			{
				method: 'POST',
				url: '/api/v1/tenants/t1/devices/d1/uninstall',
				body: JSON.stringify({})
			},
			{
				method: 'POST',
				url: '/api/v1/tenants/t1/devices/d1/uninstall',
				body: JSON.stringify({})
			},
			{
				method: 'GET',
				url: '/api/v1/tenants/t1/uninstall-history?site_id=s1&device_id=d1&source=local&after=1800000000000%3Arec-1&limit=25',
				body: null
			},
			{
				method: 'GET',
				url: '/api/v1/tenants/t1/uninstall-history',
				body: null
			}
		]);
	});

	it('gets and updates tenant remote-access policy with step-up replay, duplicate guard, and tenant-switch cancellation (P2.6, MT-145)', async () => {
		const calls: Array<{ method: string; url: string; body: string | null }> = [];
		let putAttempts = 0;
		const samplePolicy = {
			catalog_version: '2026-12-22',
			catalog: [
				{ product_id: 'anydesk', display_name: 'AnyDesk', supports_tenant_relay_exception: false },
				{ product_id: 'rustdesk', display_name: 'RustDesk', supports_tenant_relay_exception: true }
			],
			allowed_products: ['anydesk'],
			rustdesk_relay: {
				host: 'rustdesk.example.com',
				port: 21116,
				public_key: 'SyntheticKey123456=='
			},
			updated_ms: 1_800_000_000_000
		};

		const fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			const method = init?.method ?? 'GET';
			calls.push({ method, url, body: typeof init?.body === 'string' ? init.body : null });
			if (method === 'PUT' && url.endsWith('/remote-access-policy')) {
				putAttempts += 1;
				if (putAttempts === 1) {
					return jsonResponse(403, { error: 'step_up_required', message: 'Step-up required.' });
				}
				return jsonResponse(200, samplePolicy);
			}
			return jsonResponse(200, samplePolicy);
		});

		const onStepUpRequired = vi.fn(async () => true);
		const onWrite = vi.fn();
		const client = new ApiClient({ fetchFn, onStepUpRequired, onWrite });

		const loaded = await client.getRemoteAccessPolicy('t1');
		expect(loaded.catalog_version).toBe('2026-12-22');

		const updated = await client.updateRemoteAccessPolicy('t1', {
			allowed_products: ['anydesk'],
			rustdesk_relay: {
				host: 'rustdesk.example.com',
				port: 21116,
				public_key: 'SyntheticKey123456=='
			}
		});
		expect(updated.allowed_products).toEqual(['anydesk']);
		expect(onStepUpRequired).toHaveBeenCalledTimes(1);
		expect(onWrite).toHaveBeenCalledTimes(2);
		expect(calls).toEqual([
			{
				method: 'GET',
				url: '/api/v1/tenants/t1/remote-access-policy',
				body: null
			},
			{
				method: 'PUT',
				url: '/api/v1/tenants/t1/remote-access-policy',
				body: JSON.stringify({
					allowed_products: ['anydesk'],
					rustdesk_relay: {
						host: 'rustdesk.example.com',
						port: 21116,
						public_key: 'SyntheticKey123456=='
					}
				})
			},
			{
				method: 'PUT',
				url: '/api/v1/tenants/t1/remote-access-policy',
				body: JSON.stringify({
					allowed_products: ['anydesk'],
					rustdesk_relay: {
						host: 'rustdesk.example.com',
						port: 21116,
						public_key: 'SyntheticKey123456=='
					}
				})
			}
		]);

		// Duplicate submission guard + tenant switch cancellation while PUT is in flight.
		let releasePut!: (response: Response) => void;
		const slowFetch = vi.fn(
			() =>
				new Promise<Response>((resolve) => {
					releasePut = resolve;
				})
		);
		const client2 = new ApiClient({ fetchFn: slowFetch });
		const first = client2.updateRemoteAccessPolicy('t2', {
			allowed_products: [],
			rustdesk_relay: null
		});
		await expect(
			client2.updateRemoteAccessPolicy('t2', { allowed_products: [], rustdesk_relay: null })
		).rejects.toBeInstanceOf(DuplicateSubmissionError);

		client2.switchTenantEpoch();
		releasePut(jsonResponse(200, samplePolicy));
		await expect(first).rejects.toBeInstanceOf(RequestCancelledError);
	});

	it('reads rules and their runs by page, and replays each change of a rule after step-up (MT-155)', async () => {
		const calls: string[] = [];
		const refused = new Set<string>();
		const fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const method = init?.method ?? 'GET';
			const call = `${method} ${String(input)}`;
			calls.push(typeof init?.body === 'string' ? `${call} ${init.body}` : call);
			if (method !== 'GET' && !refused.has(call)) {
				refused.add(call);
				return jsonResponse(403, { error: 'step_up_required', message: 'Step-up required.' });
			}
			return method === 'DELETE'
				? new Response(null, { status: 204 })
				: jsonResponse(200, { items: [], next_cursor: null });
		});
		const onStepUpRequired = vi.fn(async () => true);
		const client = new ApiClient({ fetchFn, onStepUpRequired });
		const rule = { name: 'n' } as Parameters<typeof client.createRule>[1];

		await client.listRules('t1');
		await client.listRules('t1', 'r1');
		await client.getRule('t1', 'r1');
		await client.listRuleRuns('t1', 'r1', '17:o1');
		expect(onStepUpRequired).not.toHaveBeenCalled();
		await client.createRule('t1', rule);
		await client.saveRule('t1', 'r1', { revision: 2, rule });
		await client.enableRule('t1', 'r1', { revision: 3 });
		await client.disableRule('t1', 'r1');
		await client.deleteRule('t1', 'r1');
		expect(onStepUpRequired).toHaveBeenCalledTimes(5);

		const base = '/api/v1/tenants/t1/rules';
		const twice = (call: string) => [call, call];
		expect(calls.map((call) => call.replace(/ \{\}$/, ''))).toEqual([
			`GET ${base}`,
			`GET ${base}?after=r1`,
			`GET ${base}/r1`,
			`GET ${base}/r1/runs?after=17%3Ao1`,
			...twice(`POST ${base} {"name":"n"}`),
			...twice(`PUT ${base}/r1 {"revision":2,"rule":{"name":"n"}}`),
			...twice(`POST ${base}/r1/enable {"revision":3}`),
			...twice(`POST ${base}/r1/disable`),
			...twice(`DELETE ${base}/r1`)
		]);
	});

	it('posts audited RustDesk connect without step-up, preserves expected ID, and guards duplicate submissions (MT-273–MT-275)', async () => {
		const seenBodies: Array<{ url: string; method: string; body: string }> = [];
		const sampleResponse = {
			device_id: 'dev-1',
			rustdesk_client_id: '001234567',
			launch_uri: 'rustdesk://001234567',
			audit_recorded_ms: 1_766_880_000_000,
			rustdesk_status: 'configured',
			rustdesk_service_state: 'running',
			rustdesk_relay_verdict: 'trusted_match',
			observation_stale: false
		};
		const fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			seenBodies.push({
				url: String(input),
				method: init?.method ?? 'GET',
				body: typeof init?.body === 'string' ? init.body : ''
			});
			return jsonResponse(200, sampleResponse);
		});
		const onStepUpRequired = vi.fn(async () => true);
		const onWrite = vi.fn();
		const client = new ApiClient({ fetchFn, onStepUpRequired, onWrite });

		const res = await client.connectRustDesk('tenant-1', 'dev-1', {
			expected_rustdesk_client_id: '001234567'
		});
		expect(res).toEqual(sampleResponse);
		expect(seenBodies).toEqual([
			{
				url: '/api/v1/tenants/tenant-1/devices/dev-1/rustdesk/connect',
				method: 'POST',
				body: '{"expected_rustdesk_client_id":"001234567"}'
			}
		]);
		expect(onWrite).toHaveBeenCalledTimes(1);
		expect(onStepUpRequired).not.toHaveBeenCalled();

		// 403 permission_denied and 409 rustdesk_id_changed surface directly without step-up.
		const deniedClient = new ApiClient({
			fetchFn: vi.fn(async () =>
				jsonResponse(403, { error: 'permission_denied', message: 'Not allowed.' })
			),
			onStepUpRequired
		});
		await expect(deniedClient.connectRustDesk('tenant-1', 'dev-1', {})).rejects.toMatchObject({
			status: 403,
			code: 'permission_denied'
		});
		expect(onStepUpRequired).not.toHaveBeenCalled();

		const changedClient = new ApiClient({
			fetchFn: vi.fn(async () =>
				jsonResponse(409, { error: 'rustdesk_id_changed', message: 'ID changed.' })
			)
		});
		await expect(
			changedClient.connectRustDesk('tenant-1', 'dev-1', {
				expected_rustdesk_client_id: '001234567'
			})
		).rejects.toMatchObject({
			status: 409,
			code: 'rustdesk_id_changed'
		});

		// Duplicate submission guard blocks concurrent connects for the same device.
		let release!: (response: Response) => void;
		const slowClient = new ApiClient({
			fetchFn: vi.fn(
				() =>
					new Promise<Response>((resolve) => {
						release = resolve;
					})
			)
		});
		const first = slowClient.connectRustDesk('tenant-1', 'dev-1', {});
		await expect(slowClient.connectRustDesk('tenant-1', 'dev-1', {})).rejects.toBeInstanceOf(
			DuplicateSubmissionError
		);
		release(jsonResponse(200, sampleResponse));
		await expect(first).resolves.toEqual(sampleResponse);
	});

	it('calls protection-floor status and prepare/apply signing endpoints with step-up replay (P4.7, MT-286 to MT-288)', async () => {
		const calls: Array<{ method: string; url: string; body: string | null }> = [];
		const stepUpNeeded = new Set([
			'/api/v1/tenants/t1/protection-exceptions/signing-requests/req-ex/apply',
			'/api/v1/tenants/t1/devices/d1/policy-statement/signing-requests/req-pc/apply',
			'/api/v1/tenants/t1/devices/d1/uninstall/signing-requests',
			'/api/v1/tenants/t1/devices/d1/uninstall/signing-requests/req-rm/apply'
		]);
		const seen = new Set<string>();
		const fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			const method = init?.method ?? 'GET';
			const body = typeof init?.body === 'string' ? init.body : null;
			calls.push({ method, url, body });
			if (stepUpNeeded.has(url) && !seen.has(url)) {
				seen.add(url);
				return jsonResponse(403, { error: 'step_up_required', message: 'Step up.' });
			}
			if (url.endsWith('/protection-exceptions')) {
				return jsonResponse(200, {
					signed_script_mode: true,
					active_device_count: 1,
					protection_enforced_count: 1,
					exceptions_list: null,
					refusing_devices: [],
					refusing_device_count: 0,
					raised_devices: [],
					raised_device_count: 0,
					awaiting_signature_devices: [],
					awaiting_signature_device_count: 0
				});
			}
			if (url.endsWith('/signing-requests')) {
				const id = url.includes('protection-exceptions')
					? 'req-ex'
					: url.includes('policy-statement')
						? 'req-pc'
						: 'req-rm';
				return jsonResponse(201, { id, code: 'ABCD-1234', ends_ms: 1_900_000_000_000, devices: 1 });
			}
			return jsonResponse(200, { ok: true });
		});
		const onStepUpRequired = vi.fn(async () => true);
		const client = new ApiClient({ fetchFn, onStepUpRequired });

		const status = await client.getTenantProtectionStatus('t1');
		expect(status.signed_script_mode).toBe(true);

		const exReq = await client.prepareProtectionExceptions('t1', {
			exceptions: [{ family: 'defender', setting: 'pua_protection', value: 'off' }]
		});
		expect(exReq.id).toBe('req-ex');
		await client.applyProtectionExceptions('t1', 'req-ex');

		const pcReq = await client.preparePolicyStatement('t1', 'd1', {
			policy_sha256: 'a'.repeat(64),
			exceptions: [{ family: 'defender', setting: 'realtime_protection', value: 'off' }],
			expires_in_days: 7
		});
		expect(pcReq.id).toBe('req-pc');
		await client.applyPolicyStatement('t1', 'd1', 'req-pc');

		const rmReq = await client.prepareRemoveAgent('t1', 'd1', { expires_in_days: 5 });
		expect(rmReq.id).toBe('req-rm');
		await client.applyRemoveAgent('t1', 'd1', 'req-rm');

		expect(onStepUpRequired).toHaveBeenCalledTimes(4);
		expect(calls.map((c) => `${c.method} ${c.url}`)).toEqual([
			'GET /api/v1/tenants/t1/protection-exceptions',
			'POST /api/v1/tenants/t1/protection-exceptions/signing-requests',
			'POST /api/v1/tenants/t1/protection-exceptions/signing-requests/req-ex/apply',
			'POST /api/v1/tenants/t1/protection-exceptions/signing-requests/req-ex/apply',
			'POST /api/v1/tenants/t1/devices/d1/policy-statement/signing-requests',
			'POST /api/v1/tenants/t1/devices/d1/policy-statement/signing-requests/req-pc/apply',
			'POST /api/v1/tenants/t1/devices/d1/policy-statement/signing-requests/req-pc/apply',
			'POST /api/v1/tenants/t1/devices/d1/uninstall/signing-requests',
			'POST /api/v1/tenants/t1/devices/d1/uninstall/signing-requests',
			'POST /api/v1/tenants/t1/devices/d1/uninstall/signing-requests/req-rm/apply',
			'POST /api/v1/tenants/t1/devices/d1/uninstall/signing-requests/req-rm/apply'
		]);
	});

	it('calls patch compliance summary/devices/pending-reboots/history, patch-targets, and close_missing exceptions (P3.3a, P3.3b, MT-290 to MT-296)', async () => {
		const calls: Array<{ method: string; url: string; body: string | null }> = [];
		const fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			const method = init?.method ?? 'GET';
			const body = typeof init?.body === 'string' ? init.body : null;
			calls.push({ method, url, body });
			return jsonResponse(method === 'POST' ? 201 : 200, { ok: true });
		});

		const client = new ApiClient({ fetchFn });

		await client.getFleetPatchComplianceSummary({
			tenantId: 't1',
			siteId: 's1',
			ring: 'standard',
			state: 'behind',
			servicing: 'esu_covered'
		});
		await client.getTenantPatchComplianceSummary('t1', {
			siteId: 's1',
			ring: 'critical',
			state: 'unverified',
			servicing: 'out_of_servicing'
		});
		await client.getFleetPatchComplianceDevices({
			tenantId: 't1',
			ring: 'canary',
			q: 'desk',
			after: 'd0',
			limit: 50
		});
		await client.getTenantPatchComplianceDevices('t1', {
			siteId: 's1',
			state: 'stale',
			q: 'laptop',
			after: 'd1',
			limit: 100
		});
		await client.getFleetPendingReboots({
			tenantId: 't1',
			siteId: 's1',
			ring: 'standard',
			q: 'srv',
			after: '0.1000.d1',
			limit: 25
		});
		await client.getTenantPendingReboots('t1', {
			siteId: 's1',
			ring: 'critical',
			q: 'dc',
			after: '1.none.d2',
			limit: 50
		});
		await client.getDevicePatchHistory('t1', 'd1');
		await client.getPatchLatencyTargets('t1');
		await client.setPatchLatencyTargets('t1', {
			critical_days: 7,
			important_days: 21,
			moderate_days: 45,
			low_days: null,
			not_rated_days: null
		});
		await client.createUpdateException('t1', {
			key: 'kb:5031234',
			target: { level: 'device', device_id: 'd1' },
			reason: 'Withdrawn from WSUS',
			close_missing: true
		});

		expect(calls.map((c) => `${c.method} ${c.url}`)).toEqual([
			'GET /api/v1/patch-compliance/summary?tenant_id=t1&site_id=s1&ring=standard&state=behind&servicing=esu_covered',
			'GET /api/v1/tenants/t1/patch-compliance/summary?site_id=s1&ring=critical&state=unverified&servicing=out_of_servicing',
			'GET /api/v1/patch-compliance/devices?tenant_id=t1&ring=canary&q=desk&after=d0&limit=50',
			'GET /api/v1/tenants/t1/patch-compliance/devices?site_id=s1&state=stale&q=laptop&after=d1&limit=100',
			'GET /api/v1/patch-compliance/pending-reboots?tenant_id=t1&site_id=s1&ring=standard&q=srv&after=0.1000.d1&limit=25',
			'GET /api/v1/tenants/t1/patch-compliance/pending-reboots?site_id=s1&ring=critical&q=dc&after=1.none.d2&limit=50',
			'GET /api/v1/tenants/t1/devices/d1/patch-history',
			'GET /api/v1/tenants/t1/patch-targets',
			'PUT /api/v1/tenants/t1/patch-targets',
			'POST /api/v1/tenants/t1/update-exceptions'
		]);
		expect(JSON.parse(calls[8]!.body!)).toEqual({
			critical_days: 7,
			important_days: 21,
			moderate_days: 45,
			low_days: null,
			not_rated_days: null
		});
		expect(JSON.parse(calls[9]!.body!)).toEqual({
			key: 'kb:5031234',
			target: { level: 'device', device_id: 'd1' },
			reason: 'Withdrawn from WSUS',
			close_missing: true
		});
	});

	it('downloads frozen-scope CSV and PDF exports with GET only, forwards filters, and surfaces 409 export_too_large (MT-298, MT-299)', async () => {
		const calls: Array<{ method: string; url: string }> = [];
		const onWrite = vi.fn();
		const fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			const method = init?.method ?? 'GET';
			calls.push({ method, url });
			if (url.includes('q=huge')) {
				return jsonResponse(409, {
					error: 'export_too_large',
					message: 'This export has 6000 rows, which exceeds the 5000-row PDF limit.'
				});
			}
			const isPdf = url.includes('format=pdf');
			return new Response(isPdf ? '%PDF-1.4\n%%EOF\n' : '"record_type"\r\n"summary"\r\n', {
				status: 200,
				headers: {
					'content-type': isPdf ? 'application/pdf' : 'text/csv; charset=utf-8',
					'content-disposition': `attachment; filename="ownrmm-test-20261229T120000Z.${isPdf ? 'pdf' : 'csv'}"`
				}
			});
		});

		const client = new ApiClient({ fetchFn, onWrite });

		const patchCsv = await client.exportPatchCompliance({
			format: 'csv',
			tenantId: 't1',
			siteId: 's1',
			ring: 'canary',
			state: 'behind',
			servicing: 'esu_covered',
			q: 'clinic'
		});
		expect(patchCsv.filename).toBe('ownrmm-test-20261229T120000Z.csv');
		expect(await patchCsv.blob.text()).toContain('"summary"');

		const patchFleetPdf = await client.exportPatchCompliance({ format: 'pdf', state: 'stale' });
		expect(patchFleetPdf.filename).toBe('ownrmm-test-20261229T120000Z.pdf');

		await client.exportDefenderCompliance({
			format: 'csv',
			tenantId: 't1',
			status: 'failing',
			df56State: 'defender_off',
			owner: 'group_policy'
		});
		await client.exportDefenderCompliance({ format: 'pdf', siteId: 's1' });
		await client.exportInventory({ format: 'csv', tenantId: 't1', siteId: 's1', ring: 'standard' });
		await client.exportInventory({ format: 'pdf' });

		await expect(
			client.exportPatchCompliance({ format: 'pdf', tenantId: 't1', q: 'huge' })
		).rejects.toMatchObject({
			status: 409,
			code: 'export_too_large',
			message: 'This export has 6000 rows, which exceeds the 5000-row PDF limit.'
		});

		expect(onWrite).not.toHaveBeenCalled();
		expect(calls.map((c) => `${c.method} ${c.url}`)).toEqual([
			'GET /api/v1/tenants/t1/patch-compliance/export?format=csv&site_id=s1&ring=canary&state=behind&servicing=esu_covered&q=clinic',
			'GET /api/v1/patch-compliance/export?format=pdf&state=stale',
			'GET /api/v1/tenants/t1/compliance/defender/export?format=csv&status=failing&df56_state=defender_off&owner=group_policy',
			'GET /api/v1/fleet/compliance/defender/export?format=pdf&site_id=s1',
			'GET /api/v1/tenants/t1/inventory/export?format=csv&site_id=s1&ring=standard',
			'GET /api/v1/fleet/inventory/export?format=pdf',
			'GET /api/v1/tenants/t1/patch-compliance/export?format=pdf&q=huge'
		]);
	});

	it('wires all 7 backup monitor API routes with exact paths, queries, and write tracking (MT-305 to MT-307)', async () => {
		const calls: Array<{ method: string; url: string; body?: string }> = [];
		const onWrite = vi.fn();
		const fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			calls.push({
				method: init?.method ?? 'GET',
				url: String(input),
				body: typeof init?.body === 'string' ? init.body : undefined
			});
			return jsonResponse(200, {});
		});

		const client = new ApiClient({ fetchFn, onWrite });

		await client.getDeviceBackup('t1', 'd1');
		await client.getTenantBackupSummary('t1', { siteId: 's1' });
		await client.listTenantBackupDevices('t1', {
			siteId: 's1',
			status: 'overdue',
			q: 'clinic',
			cursor: '1.00000000-0000-4000-8000-000000000001',
			limit: 50
		});
		await client.getFleetBackupSummary({ tenantId: 't1', siteId: 's1' });
		await client.listFleetBackupDevices({
			tenantId: 't1',
			siteId: 's1',
			status: 'failed',
			q: 'ws',
			cursor: '0.00000000-0000-4000-8000-000000000002',
			limit: 25
		});
		await client.getTenantBackupSettings('t1');
		expect(onWrite).not.toHaveBeenCalled();

		await client.updateTenantBackupSettings('t1', {
			mode: 'required',
			overdue_after_hours: 24,
			report_stale_after_hours: 4,
			transient_after_hours: 8,
			no_report_grace_hours: 2
		});
		expect(onWrite).toHaveBeenCalledTimes(1);

		expect(calls.map((c) => `${c.method} ${c.url}`)).toEqual([
			'GET /api/v1/tenants/t1/devices/d1/backup',
			'GET /api/v1/tenants/t1/backups/summary?site_id=s1',
			'GET /api/v1/tenants/t1/backups/devices?site_id=s1&status=overdue&q=clinic&cursor=1.00000000-0000-4000-8000-000000000001&limit=50',
			'GET /api/v1/backups/summary?tenant_id=t1&site_id=s1',
			'GET /api/v1/backups/devices?tenant_id=t1&site_id=s1&status=failed&q=ws&cursor=0.00000000-0000-4000-8000-000000000002&limit=25',
			'GET /api/v1/tenants/t1/backups/settings',
			'PUT /api/v1/tenants/t1/backups/settings'
		]);
		expect(JSON.parse(calls[6]!.body!)).toEqual({
			mode: 'required',
			overdue_after_hours: 24,
			report_stale_after_hours: 4,
			transient_after_hours: 8,
			no_report_grace_hours: 2
		});
	});
});
