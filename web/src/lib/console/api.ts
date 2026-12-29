import type {
	AccountFactors,
	AcknowledgeAlertRequest,
	AcknowledgeAlertResponse,
	AlertDeliveryListResponse,
	AlertDetailResponse,
	AlertEffectiveStatus,
	AlertListResponse,
	AlertRouteInfo,
	AlertSeverity,
	AlertState,
	ApiError,
	ArchivedTenant,
	AssignPolicyRequest,
	AuditEvent,
	BackupDeviceHealth,
	BackupDevicesResponse,
	BackupMonitorSettingsResponse,
	BackupSummaryResponse,
	CancelJobResponse,
	ChangeOperatorRequest,
	ChangePasswordRequest,
	ComplianceState,
	ComplianceStatus,
	ConfirmTotpRequest,
	CreateAlertRouteRequest,
	CreatedEnrollmentToken,
	CreatedJobs,
	CreatedOperator,
	CreatedScript,
	CreatedSigningRequest,
	CreateEnrollmentTokenRequest,
	CreateOperatorRequest,
	CreatePolicyRequest,
	CreateScriptRequest,
	CreateScriptVersionRequest,
	CreateSiteRequest,
	CreateTagRequest,
	CreateTenantRequest,
	CreateUpdateExceptionRequest,
	DecideGlobalUpdateRequest,
	DecideUpdateRequest,
	DefenderComplianceMatrixResponse,
	DeviceBackupResponse,
	DeviceDefenderComplianceDetail,
	DeviceEffectivePolicy,
	DeviceInfo,
	DeviceInventory,
	DeviceInventorySection,
	DevicePatchHistoryResponse,
	DevicePlacementInfo,
	DevicePlacementResponse,
	DeviceRing,
	DeviceSignedModeInfo,
	DeviceSummary,
	DeviceUninstallHistoryResponse,
	DeviceUninstallRequestResponse,
	DeviceUpdatesResponse,
	EnableRuleRequest,
	EndedUpdateDecisionInfo,
	EnrollmentTokenInfo,
	FleetDeviceInfo,
	GlobalPolicyInfo,
	GlobalPolicyPreviewResponse,
	GlobalPolicyUpdateResponse,
	GlobalUpdateDecisionPreviewResponse,
	GlobalUpdateDecisionResponse,
	GlobalUpdateDecisionWithdrawalResponse,
	InventoryHistoryEntry,
	InventorySection,
	IssuedSetupToken,
	IssueSetupTokenRequest,
	InstallUpdatesRequest,
	InstallUpdatesResponse,
	JobInfo,
	JobOutputPage,
	JobSummary,
	OperatorInfo,
	Page,
	PasskeyAssertionCeremony,
	PasskeyAssertionRequest,
	PasskeyInfo,
	PasskeyRegistrationCeremony,
	PasskeyRegistrationRequest,
	PatchComplianceDevicesResponse,
	PatchComplianceSummaryResponse,
	PatchDeviceState,
	PatchLatencyTargetsResponse,
	PatchServicingStatus,
	PendingRebootsResponse,
	PendingTotp,
	PolicyAssignmentInfo,
	PolicyAssignmentResponse,
	PolicyInfo,
	PolicyOwner,
	PolicyPreviewRequest,
	PolicyPreviewResponse,
	PolicyStatementResponse,
	PolicySummary,
	PolicyUpdateResponse,
	PreparePolicyStatementRequest,
	PrepareProtectionExceptionsRequest,
	PrepareRemoveAgentRequest,
	PrepareRuleSigningRequest,
	PreviewGlobalPolicyRequest,
	PreviewGlobalUpdateDecisionRequest,
	PreviewUpdateDecisionRequest,
	ProtectionExceptionsResponse,
	RenameSiteRequest,
	RequireSignaturesRequest,
	RestartDeviceRequest,
	RestartDeviceResponse,
	SetPatchLatencyTargetsRequest,
	SetTerminalPolicyRequest,
	RuleInfo,
	RuleInput,
	RuleRunInfo,
	RuleSummary,
	RunAdHocScriptRequest,
	RunLibraryScriptRequest,
	RustDeskConnectRequest,
	RustDeskConnectResponse,
	SaveRuleRequest,
	ScriptInfo,
	ScriptVersionInfo,
	SessionInfo,
	SetScriptApprovalRequest,
	SetTenantRoleRequest,
	SetupPasskeyConfirmRequest,
	SetupPasskeyRegistrationRequest,
	SetupPasswordConfirmRequest,
	SetupPasswordRequest,
	SetupRequest,
	SignAdHocScriptRequest,
	SignatureWithdrawalsPage,
	SignedStatementsDownload,
	SigningRequestInfo,
	SignInRequest,
	SignRuleRequest,
	SiteInfo,
	SiteOfflineMembersPage,
	SoftwareSearchHit,
	StepUpRequest,
	StoredTrustChanges,
	StoreTrustChangesRequest,
	TagInfo,
	TagUpdateResponse,
	TenantInfo,
	TenantProtectionStatus,
	TenantRemoteAccessPolicyResponse,
	TenantSignedModeInfo,
	TenantSigningInfo,
	TenantTerminalPolicy,
	TenantSummary,
	TenantUpdateInfo,
	TestAlertRouteResponse,
	TrustChangesPage,
	TrustChangeState,
	TrustPcsDownload,
	UninstallSource,
	UpdateAlertRouteRequest,
	UpdateAgentsResponse,
	UpdateBackupMonitorSettingsRequest,
	UpdateDecisionInfo,
	UpdateDecisionPreviewResponse,
	UpdateDecisionResponse,
	UpdateDecisionWithdrawalResponse,
	UpdateDevicePlacementRequest,
	UpdateExceptionInfo,
	UpdateGlobalPolicyRequest,
	UpdatePolicyRequest,
	UpdateTagRequest,
	UpdateTenantRemoteAccessPolicyRequest,
	UpdateTenantSigningRequest,
	WithdrawGlobalUpdateDecisionRequest,
	WithdrawnSignatures,
	WithdrawSignaturesRequest,
	WithdrawUpdateDecisionRequest,
	WindowsHoldResponse
} from '#lib/api/types.ts';

import { parseExportFilename, type ExportDownload, type ExportFormat } from './exports.ts';

/**
 * The console's API client.
 *
 * Enforces five invariants in one place:
 * 1. Step-up is requested ONLY when the server answers `403 step_up_required` (never preemptively).
 * 2. Duplicate submissions with the same `submissionKey` are prevented while a request (or its
 *    step-up prompt) is in flight.
 * 3. Tenant switches increment `tenantEpoch`, abort in-flight tenant requests, cancel any pending
 *    step-up prompt, and never replay a request that started before the switch.
 * 4. Any `401` on an authenticated endpoint immediately triggers `onUnauthorized`.
 * 5. Every non-GET/non-HEAD request notifies `onWrite` so the activity tracker knows the session
 *    was renewed by an operator action (Q-45).
 */

export class ConsoleApiError extends Error {
	readonly status: number;
	readonly code: string;
	readonly retryAfterSeconds: number | null;

	constructor(
		status: number,
		code: string,
		message: string,
		retryAfterSeconds: number | null = null
	) {
		super(message);
		this.name = 'ConsoleApiError';
		this.status = status;
		this.code = code;
		this.retryAfterSeconds = retryAfterSeconds;
	}
}

export class DuplicateSubmissionError extends Error {
	constructor(submissionKey: string) {
		super(`Request "${submissionKey}" is already in progress.`);
		this.name = 'DuplicateSubmissionError';
	}
}

export class RequestCancelledError extends Error {
	readonly reason: 'step_up_cancelled' | 'tenant_switched' | 'aborted';

	constructor(reason: 'step_up_cancelled' | 'tenant_switched' | 'aborted') {
		super(
			reason === 'tenant_switched'
				? 'The request was cancelled because you switched tenants.'
				: reason === 'step_up_cancelled'
					? 'Additional verification was cancelled.'
					: 'The request was cancelled.'
		);
		this.name = 'RequestCancelledError';
		this.reason = reason;
	}
}

export type StepUpPromptContext = {
	actionLabel: string;
	tenantEpoch: number;
};

export type ApiClientHooks = {
	fetchFn?: typeof globalThis.fetch;
	onUnauthorized?: () => void;
	onStepUpRequired?: (context: StepUpPromptContext) => Promise<boolean>;
	onWrite?: () => void;
};

export type RequestOptions = {
	method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
	path: string;
	body?: unknown;
	authenticated?: boolean;
	allowStepUp?: boolean;
	actionLabel?: string;
	submissionKey?: string;
	tenantScoped?: boolean;
	expectEmpty?: boolean;
	signal?: AbortSignal;
};

function buildQuery(params: Record<string, string | boolean | undefined>): string {
	const parts: string[] = [];
	for (const [key, value] of Object.entries(params)) {
		if (value === undefined) continue;
		if (typeof value === 'boolean') {
			parts.push(`${encodeURIComponent(key)}=${value ? 'true' : 'false'}`);
		} else if (value !== '') {
			parts.push(`${encodeURIComponent(key)}=${encodeURIComponent(value)}`);
		}
	}
	return parts.length > 0 ? `?${parts.join('&')}` : '';
}

/** Where decisions about Windows updates are, for one tenant or for all of them (MT-183). */
function decisionsPath(tenantId: string | null): string {
	return tenantId === null
		? '/api/v1/update-decisions/global'
		: `/api/v1/tenants/${encodeURIComponent(tenantId)}/update-decisions`;
}

async function parseError(response: Response): Promise<ConsoleApiError> {
	const retryHeader = response.headers.get('retry-after');
	const retrySeconds =
		retryHeader !== null && /^\d+$/.test(retryHeader.trim()) ? Number(retryHeader) : null;
	try {
		const parsed = (await response.json()) as Partial<ApiError>;
		return new ConsoleApiError(
			response.status,
			typeof parsed.error === 'string' ? parsed.error : `http_${response.status}`,
			typeof parsed.message === 'string' && parsed.message !== ''
				? parsed.message
				: `Request failed (${response.status}).`,
			retrySeconds
		);
	} catch {
		return new ConsoleApiError(
			response.status,
			`http_${response.status}`,
			`Request failed (${response.status}).`,
			retrySeconds
		);
	}
}

export class ApiClient {
	readonly #fetch: typeof globalThis.fetch;
	readonly #onUnauthorized: () => void;
	readonly #onStepUpRequired: (context: StepUpPromptContext) => Promise<boolean>;
	readonly #onWrite: () => void;
	readonly #inFlight = new Set<string>();
	readonly #tenantControllers = new Set<AbortController>();
	#tenantEpoch = 0;

	constructor(hooks: ApiClientHooks = {}) {
		this.#fetch = hooks.fetchFn ?? ((input, init) => globalThis.fetch(input, init));
		this.#onUnauthorized = hooks.onUnauthorized ?? (() => {});
		this.#onStepUpRequired = hooks.onStepUpRequired ?? (async () => false);
		this.#onWrite = hooks.onWrite ?? (() => {});
	}

	get tenantEpoch(): number {
		return this.#tenantEpoch;
	}

	isSubmitting(submissionKey: string): boolean {
		return this.#inFlight.has(submissionKey);
	}

	/**
	 * Advances the tenant epoch and aborts every in-flight tenant-scoped request. Any request that
	 * was paused waiting for step-up will see the changed epoch and will never replay.
	 */
	switchTenantEpoch(): number {
		this.#tenantEpoch += 1;
		for (const controller of this.#tenantControllers) {
			controller.abort();
		}
		this.#tenantControllers.clear();
		return this.#tenantEpoch;
	}

	/** For the routes that a module of their own describes, such as `rollout-api.ts`: the same five invariants. */
	call<T>(options: RequestOptions): Promise<T> {
		return this.#send(options);
	}

	async #send<T>(options: RequestOptions): Promise<T> {
		const {
			method,
			path,
			body,
			authenticated = true,
			allowStepUp = false,
			actionLabel = 'this action',
			submissionKey,
			tenantScoped = false,
			expectEmpty = false,
			signal: externalSignal
		} = options;

		if (submissionKey !== undefined) {
			if (this.#inFlight.has(submissionKey)) {
				throw new DuplicateSubmissionError(submissionKey);
			}
			this.#inFlight.add(submissionKey);
		}

		const startEpoch = this.#tenantEpoch;

		const executeOnce = async (): Promise<Response> => {
			if (tenantScoped && this.#tenantEpoch !== startEpoch) {
				throw new RequestCancelledError('tenant_switched');
			}
			if (externalSignal?.aborted) {
				throw new RequestCancelledError('aborted');
			}
			const controller = tenantScoped || externalSignal ? new AbortController() : null;
			if (controller && tenantScoped) this.#tenantControllers.add(controller);
			const onExternalAbort = () => {
				controller?.abort();
			};
			if (externalSignal && controller) {
				externalSignal.addEventListener('abort', onExternalAbort, { once: true });
			}

			const headers: Record<string, string> = {};
			const init: RequestInit = {
				method,
				credentials: 'same-origin',
				signal: controller?.signal
			};
			if (body !== undefined) {
				headers['content-type'] = 'application/json';
				init.body = JSON.stringify(body);
			}
			if (Object.keys(headers).length > 0) {
				init.headers = headers;
			}
			if (authenticated && method !== 'GET') {
				this.#onWrite();
			}
			try {
				const response = await this.#fetch(path, init);
				if (tenantScoped && this.#tenantEpoch !== startEpoch) {
					throw new RequestCancelledError('tenant_switched');
				}
				return response;
			} catch (error) {
				if (error instanceof RequestCancelledError) throw error;
				if (externalSignal?.aborted) {
					throw new RequestCancelledError('aborted');
				}
				if (controller?.signal.aborted) {
					throw new RequestCancelledError('tenant_switched');
				}
				throw error;
			} finally {
				if (externalSignal) {
					externalSignal.removeEventListener('abort', onExternalAbort);
				}
				if (controller && tenantScoped) this.#tenantControllers.delete(controller);
			}
		};

		try {
			let response = await executeOnce();

			if (response.status === 401 && authenticated) {
				const error = await parseError(response);
				this.#onUnauthorized();
				throw error;
			}

			if (response.status === 403 && allowStepUp) {
				const error = await parseError(response);
				if (error.code === 'step_up_required') {
					const approved = await this.#onStepUpRequired({
						actionLabel,
						tenantEpoch: startEpoch
					});
					// Never replay a request after a tenant switch (even for non-tenantScoped
					// actions if the operator switched context while the prompt was open).
					if (this.#tenantEpoch !== startEpoch) {
						throw new RequestCancelledError('tenant_switched');
					}
					if (!approved) {
						throw new RequestCancelledError('step_up_cancelled');
					}
					response = await executeOnce();
					if (response.status === 401 && authenticated) {
						const afterError = await parseError(response);
						this.#onUnauthorized();
						throw afterError;
					}
				} else {
					throw error;
				}
			}

			if (!response.ok) {
				throw await parseError(response);
			}

			if (expectEmpty || response.status === 204) {
				return undefined as T;
			}

			return (await response.json()) as T;
		} finally {
			if (submissionKey !== undefined) {
				this.#inFlight.delete(submissionKey);
			}
		}
	}

	async #downloadBinary(options: {
		path: string;
		fallbackFilename: string;
		tenantScoped?: boolean;
		signal?: AbortSignal;
	}): Promise<ExportDownload> {
		const { path, fallbackFilename, tenantScoped = false, signal: externalSignal } = options;
		const startEpoch = this.#tenantEpoch;
		if (tenantScoped && this.#tenantEpoch !== startEpoch) {
			throw new RequestCancelledError('tenant_switched');
		}
		if (externalSignal?.aborted) {
			throw new RequestCancelledError('aborted');
		}
		const controller = tenantScoped || externalSignal ? new AbortController() : null;
		if (controller && tenantScoped) this.#tenantControllers.add(controller);
		const onExternalAbort = () => {
			controller?.abort();
		};
		if (externalSignal && controller) {
			externalSignal.addEventListener('abort', onExternalAbort, { once: true });
		}
		try {
			// Strict GET: never calls #onWrite (Q-45).
			const response = await this.#fetch(path, {
				method: 'GET',
				credentials: 'same-origin',
				signal: controller?.signal
			});
			if (tenantScoped && this.#tenantEpoch !== startEpoch) {
				throw new RequestCancelledError('tenant_switched');
			}
			if (response.status === 401) {
				const error = await parseError(response);
				this.#onUnauthorized();
				throw error;
			}
			if (!response.ok) {
				throw await parseError(response);
			}
			const blob = await response.blob();
			const contentType = response.headers.get('content-type') ?? blob.type;
			const filename = parseExportFilename(
				response.headers.get('content-disposition'),
				fallbackFilename
			);
			return { blob, filename, contentType };
		} catch (error) {
			if (error instanceof RequestCancelledError || error instanceof ConsoleApiError) throw error;
			if (externalSignal?.aborted) {
				throw new RequestCancelledError('aborted');
			}
			if (controller?.signal.aborted) {
				throw new RequestCancelledError('tenant_switched');
			}
			throw error;
		} finally {
			if (externalSignal) {
				externalSignal.removeEventListener('abort', onExternalAbort);
			}
			if (controller && tenantScoped) this.#tenantControllers.delete(controller);
		}
	}

	// ---- Session & sign-in ----

	getSession(): Promise<SessionInfo> {
		return this.#send({ method: 'GET', path: '/api/v1/session', authenticated: true });
	}

	signIn(body: SignInRequest): Promise<SessionInfo> {
		return this.#send({
			method: 'POST',
			path: '/api/v1/session',
			body,
			authenticated: false,
			submissionKey: 'sign-in-password'
		});
	}

	beginPasskeySignIn(): Promise<PasskeyAssertionCeremony> {
		return this.#send({
			method: 'POST',
			path: '/api/v1/session/passkey/options',
			body: {},
			authenticated: false,
			submissionKey: 'sign-in-passkey-options'
		});
	}

	finishPasskeySignIn(body: PasskeyAssertionRequest): Promise<SessionInfo> {
		return this.#send({
			method: 'POST',
			path: '/api/v1/session/passkey',
			body,
			authenticated: false,
			submissionKey: 'sign-in-passkey-finish'
		});
	}

	signOut(): Promise<void> {
		return this.#send({
			method: 'DELETE',
			path: '/api/v1/session',
			authenticated: true,
			expectEmpty: true,
			submissionKey: 'sign-out'
		});
	}

	sendActivity(): Promise<void> {
		return this.#send({
			method: 'POST',
			path: '/api/v1/session/activity',
			authenticated: true,
			expectEmpty: true
		});
	}

	stepUpTotp(body: StepUpRequest): Promise<SessionInfo> {
		return this.#send({
			method: 'POST',
			path: '/api/v1/session/step-up',
			body,
			authenticated: true,
			submissionKey: 'step-up-totp'
		});
	}

	beginPasskeyStepUp(): Promise<PasskeyAssertionCeremony> {
		return this.#send({
			method: 'POST',
			path: '/api/v1/session/step-up/passkey/options',
			body: {},
			authenticated: true,
			submissionKey: 'step-up-passkey-options'
		});
	}

	finishPasskeyStepUp(body: PasskeyAssertionRequest): Promise<SessionInfo> {
		return this.#send({
			method: 'POST',
			path: '/api/v1/session/step-up/passkey',
			body,
			authenticated: true,
			submissionKey: 'step-up-passkey-finish'
		});
	}

	// ---- Operator's own factors ----

	getFactors(): Promise<AccountFactors> {
		return this.#send({ method: 'GET', path: '/api/v1/account/factors', authenticated: true });
	}

	changePassword(body: ChangePasswordRequest): Promise<void> {
		return this.#send({
			method: 'PUT',
			path: '/api/v1/account/password',
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'change your password',
			submissionKey: 'change-password',
			expectEmpty: true
		});
	}

	beginAddPasskey(): Promise<PasskeyRegistrationCeremony> {
		return this.#send({
			method: 'POST',
			path: '/api/v1/account/passkeys/options',
			body: {},
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'register a passkey',
			submissionKey: 'add-passkey-options'
		});
	}

	registerAddPasskey(body: PasskeyRegistrationRequest): Promise<PasskeyAssertionCeremony> {
		return this.#send({
			method: 'POST',
			path: '/api/v1/account/passkeys',
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'register a passkey',
			submissionKey: 'add-passkey-register'
		});
	}

	confirmAddPasskey(body: PasskeyAssertionRequest): Promise<PasskeyInfo> {
		return this.#send({
			method: 'POST',
			path: '/api/v1/account/passkeys/confirm',
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'confirm your new passkey',
			submissionKey: 'add-passkey-confirm'
		});
	}

	removePasskey(passkeyId: string): Promise<void> {
		return this.#send({
			method: 'DELETE',
			path: `/api/v1/account/passkeys/${encodeURIComponent(passkeyId)}`,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'remove a passkey',
			submissionKey: `remove-passkey:${passkeyId}`,
			expectEmpty: true
		});
	}

	beginReplaceTotp(): Promise<PendingTotp> {
		return this.#send({
			method: 'POST',
			path: '/api/v1/account/totp',
			body: {},
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'replace your authenticator seed',
			submissionKey: 'totp-begin'
		});
	}

	confirmReplaceTotp(body: ConfirmTotpRequest): Promise<void> {
		return this.#send({
			method: 'PUT',
			path: '/api/v1/account/totp',
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'confirm your new authenticator seed',
			submissionKey: 'totp-confirm',
			expectEmpty: true
		});
	}

	// ---- Operator management (super_admin) ----

	listOperators(after?: string): Promise<Page<OperatorInfo>> {
		const query = after ? `?after=${encodeURIComponent(after)}` : '';
		return this.#send({ method: 'GET', path: `/api/v1/operators${query}`, authenticated: true });
	}

	getOperator(operatorId: string): Promise<OperatorInfo> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/operators/${encodeURIComponent(operatorId)}`,
			authenticated: true
		});
	}

	createOperator(body: CreateOperatorRequest): Promise<CreatedOperator> {
		return this.#send({
			method: 'POST',
			path: '/api/v1/operators',
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'create an operator',
			submissionKey: 'create-operator'
		});
	}

	changeOperator(operatorId: string, body: ChangeOperatorRequest): Promise<OperatorInfo> {
		return this.#send({
			method: 'PUT',
			path: `/api/v1/operators/${encodeURIComponent(operatorId)}`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'update this operator',
			submissionKey: `change-operator:${operatorId}`
		});
	}

	issueSetupToken(operatorId: string, body: IssueSetupTokenRequest): Promise<IssuedSetupToken> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/operators/${encodeURIComponent(operatorId)}/setup-token`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: body.recover ? 'recover this operator' : 'issue a setup token',
			submissionKey: `issue-setup-token:${operatorId}`
		});
	}

	// ---- Setup token flows (unauthenticated, OA-25 to OA-32) ----

	setupPassword(body: SetupPasswordRequest): Promise<PendingTotp> {
		return this.#send({
			method: 'POST',
			path: '/api/v1/setup/password',
			body,
			authenticated: false,
			submissionKey: 'setup-password-begin'
		});
	}

	confirmSetupPassword(body: SetupPasswordConfirmRequest): Promise<void> {
		return this.#send({
			method: 'POST',
			path: '/api/v1/setup/password/confirm',
			body,
			authenticated: false,
			submissionKey: 'setup-password-confirm',
			expectEmpty: true
		});
	}

	beginSetupPasskey(body: SetupRequest): Promise<PasskeyRegistrationCeremony> {
		return this.#send({
			method: 'POST',
			path: '/api/v1/setup/passkey/options',
			body,
			authenticated: false,
			submissionKey: 'setup-passkey-options'
		});
	}

	registerSetupPasskey(body: SetupPasskeyRegistrationRequest): Promise<PasskeyAssertionCeremony> {
		return this.#send({
			method: 'POST',
			path: '/api/v1/setup/passkey',
			body,
			authenticated: false,
			submissionKey: 'setup-passkey-register'
		});
	}

	confirmSetupPasskey(body: SetupPasskeyConfirmRequest): Promise<void> {
		return this.#send({
			method: 'POST',
			path: '/api/v1/setup/passkey/confirm',
			body,
			authenticated: false,
			submissionKey: 'setup-passkey-confirm',
			expectEmpty: true
		});
	}

	// ---- Tenants, sites, enrollment tokens & audit ----

	listTenants(after?: string): Promise<Page<TenantSummary>> {
		const query = buildQuery({ after });
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants${query}`,
			authenticated: true
		});
	}

	createTenant(body: CreateTenantRequest): Promise<TenantInfo> {
		return this.#send({
			method: 'POST',
			path: '/api/v1/tenants',
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel:
				body.signed_script_mode === false
					? 'create a tenant without signed-script mode'
					: 'create a tenant',
			submissionKey: 'create-tenant'
		});
	}

	getTenant(tenantId: string): Promise<TenantInfo> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	archiveTenant(tenantId: string): Promise<ArchivedTenant> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/archive`,
			body: {},
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'archive this tenant',
			submissionKey: `archive-tenant:${tenantId}`,
			tenantScoped: true
		});
	}

	setTenantRole(tenantId: string, body: SetTenantRoleRequest): Promise<void> {
		return this.#send({
			method: 'PUT',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/roles`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'update tenant roles',
			submissionKey: `set-tenant-role:${tenantId}`,
			tenantScoped: true,
			expectEmpty: true
		});
	}

	listSites(tenantId: string, after?: string): Promise<Page<SiteInfo>> {
		const query = buildQuery({ after });
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/sites${query}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	getSite(tenantId: string, siteId: string): Promise<SiteInfo> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/sites/${encodeURIComponent(siteId)}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	createSite(tenantId: string, body: CreateSiteRequest): Promise<SiteInfo> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/sites`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'create a site',
			submissionKey: `create-site:${tenantId}`,
			tenantScoped: true
		});
	}

	renameSite(tenantId: string, siteId: string, body: RenameSiteRequest): Promise<SiteInfo> {
		return this.#send({
			method: 'PUT',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/sites/${encodeURIComponent(siteId)}`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'rename this site',
			submissionKey: `rename-site:${siteId}`,
			tenantScoped: true
		});
	}

	deleteSite(tenantId: string, siteId: string): Promise<void> {
		return this.#send({
			method: 'DELETE',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/sites/${encodeURIComponent(siteId)}`,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'delete this site',
			submissionKey: `delete-site:${siteId}`,
			tenantScoped: true,
			expectEmpty: true
		});
	}

	listEnrollmentTokens(
		tenantId: string,
		options: { siteId?: string; after?: string } = {}
	): Promise<Page<EnrollmentTokenInfo>> {
		const query = buildQuery({ site_id: options.siteId, after: options.after });
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/enrollment-tokens${query}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	createEnrollmentToken(
		tenantId: string,
		body: CreateEnrollmentTokenRequest
	): Promise<CreatedEnrollmentToken> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/enrollment-tokens`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'create an enrollment token',
			submissionKey: `create-enrollment-token:${tenantId}`,
			tenantScoped: true
		});
	}

	revokeEnrollmentToken(tenantId: string, tokenId: string): Promise<EnrollmentTokenInfo> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/enrollment-tokens/${encodeURIComponent(tokenId)}/revoke`,
			body: {},
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'revoke this enrollment token',
			submissionKey: `revoke-enrollment-token:${tokenId}`,
			tenantScoped: true
		});
	}

	// ---- Fleet, devices & endpoint inventory ----

	listFleetDevices(
		options: { includeRevoked?: boolean; after?: string } = {}
	): Promise<Page<FleetDeviceInfo>> {
		const query = buildQuery({
			include_revoked: options.includeRevoked ? true : undefined,
			after: options.after
		});
		return this.#send({
			method: 'GET',
			path: `/api/v1/fleet/devices${query}`,
			authenticated: true
		});
	}

	listTenantDevices(
		tenantId: string,
		options: { siteId?: string; includeRevoked?: boolean; after?: string } = {}
	): Promise<Page<DeviceSummary>> {
		const query = buildQuery({
			site_id: options.siteId,
			include_revoked: options.includeRevoked ? true : undefined,
			after: options.after
		});
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/devices${query}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	getDevice(tenantId: string, deviceId: string): Promise<DeviceInfo> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/devices/${encodeURIComponent(deviceId)}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	revokeDevice(tenantId: string, deviceId: string): Promise<DeviceInfo> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/devices/${encodeURIComponent(deviceId)}/revoke`,
			body: {},
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'revoke this device',
			submissionKey: `revoke-device:${deviceId}`,
			tenantScoped: true
		});
	}

	uninstallDevice(tenantId: string, deviceId: string): Promise<DeviceUninstallRequestResponse> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/devices/${encodeURIComponent(deviceId)}/uninstall`,
			body: {},
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'uninstall the agent from this device',
			submissionKey: `uninstall-device:${deviceId}`,
			tenantScoped: true
		});
	}

	listUninstallHistory(
		tenantId: string,
		options: {
			siteId?: string;
			deviceId?: string;
			source?: UninstallSource;
			after?: string;
			limit?: number;
		} = {},
		signal?: AbortSignal
	): Promise<DeviceUninstallHistoryResponse> {
		const query = buildQuery({
			site_id: options.siteId,
			device_id: options.deviceId,
			source: options.source,
			after: options.after,
			limit: options.limit !== undefined ? String(options.limit) : undefined
		});
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/uninstall-history${query}`,
			authenticated: true,
			tenantScoped: true,
			signal
		});
	}

	getDeviceInventory(tenantId: string, deviceId: string): Promise<DeviceInventory> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/devices/${encodeURIComponent(deviceId)}/inventory`,
			authenticated: true,
			tenantScoped: true
		});
	}

	getDeviceInventorySection(
		tenantId: string,
		deviceId: string,
		section: InventorySection
	): Promise<DeviceInventorySection> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/devices/${encodeURIComponent(deviceId)}/inventory/${encodeURIComponent(section)}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	listDeviceInventoryHistory(
		tenantId: string,
		deviceId: string,
		section: InventorySection,
		after?: string
	): Promise<Page<InventoryHistoryEntry>> {
		const query = buildQuery({ after });
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/devices/${encodeURIComponent(deviceId)}/inventory/${encodeURIComponent(section)}/history${query}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	searchTenantSoftware(
		tenantId: string,
		options: {
			name?: string;
			version?: string;
			siteId?: string;
			includeRevoked?: boolean;
			after?: string;
		} = {}
	): Promise<Page<SoftwareSearchHit>> {
		const query = buildQuery({
			name: options.name,
			version: options.version,
			site_id: options.siteId,
			include_revoked: options.includeRevoked ? true : undefined,
			after: options.after
		});
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/inventory/software${query}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	// ---- Tenant script library (MT-70, MT-71, PR-150) ----

	listTenantScripts(tenantId: string, after?: string): Promise<Page<ScriptInfo>> {
		const query = buildQuery({ after });
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/scripts${query}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	createTenantScript(tenantId: string, body: CreateScriptRequest): Promise<CreatedScript> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/scripts`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'create a script in this tenant library',
			submissionKey: `create-tenant-script:${tenantId}`,
			tenantScoped: true
		});
	}

	getTenantScript(tenantId: string, scriptId: string): Promise<ScriptInfo> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/scripts/${encodeURIComponent(scriptId)}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	listTenantScriptVersions(
		tenantId: string,
		scriptId: string,
		before?: number
	): Promise<Page<ScriptVersionInfo>> {
		const query = buildQuery({ before: before !== undefined ? String(before) : undefined });
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/scripts/${encodeURIComponent(scriptId)}/versions${query}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	createTenantScriptVersion(
		tenantId: string,
		scriptId: string,
		body: CreateScriptVersionRequest
	): Promise<ScriptVersionInfo> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/scripts/${encodeURIComponent(scriptId)}/versions`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'add a new script version',
			submissionKey: `create-tenant-script-version:${scriptId}`,
			tenantScoped: true
		});
	}

	getTenantScriptVersion(
		tenantId: string,
		scriptId: string,
		versionId: string
	): Promise<ScriptVersionInfo> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/scripts/${encodeURIComponent(scriptId)}/versions/${encodeURIComponent(versionId)}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	setTenantScriptVersionApproval(
		tenantId: string,
		scriptId: string,
		versionId: string,
		body: SetScriptApprovalRequest
	): Promise<ScriptVersionInfo> {
		return this.#send({
			method: 'PUT',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/scripts/${encodeURIComponent(scriptId)}/versions/${encodeURIComponent(versionId)}/approval`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: body.approved_for_technicians
				? 'approve this script version for technicians'
				: 'withdraw technician approval for this script version',
			submissionKey: `tenant-script-approval:${versionId}`,
			tenantScoped: true
		});
	}

	archiveTenantScript(tenantId: string, scriptId: string): Promise<ScriptInfo> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/scripts/${encodeURIComponent(scriptId)}/archive`,
			body: {},
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'archive this script',
			submissionKey: `archive-tenant-script:${scriptId}`,
			tenantScoped: true
		});
	}

	// ---- Global script library (MT-45, MT-70, MT-71, MT-99) ----

	listGlobalScripts(after?: string): Promise<Page<ScriptInfo>> {
		const query = buildQuery({ after });
		return this.#send({
			method: 'GET',
			path: `/api/v1/scripts${query}`,
			authenticated: true
		});
	}

	createGlobalScript(body: CreateScriptRequest): Promise<CreatedScript> {
		return this.#send({
			method: 'POST',
			path: '/api/v1/scripts',
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'create a script in the global library',
			submissionKey: 'create-global-script'
		});
	}

	getGlobalScript(scriptId: string): Promise<ScriptInfo> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/scripts/${encodeURIComponent(scriptId)}`,
			authenticated: true
		});
	}

	listGlobalScriptVersions(scriptId: string, before?: number): Promise<Page<ScriptVersionInfo>> {
		const query = buildQuery({ before: before !== undefined ? String(before) : undefined });
		return this.#send({
			method: 'GET',
			path: `/api/v1/scripts/${encodeURIComponent(scriptId)}/versions${query}`,
			authenticated: true
		});
	}

	createGlobalScriptVersion(
		scriptId: string,
		body: CreateScriptVersionRequest
	): Promise<ScriptVersionInfo> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/scripts/${encodeURIComponent(scriptId)}/versions`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'add a new global script version',
			submissionKey: `create-global-script-version:${scriptId}`
		});
	}

	getGlobalScriptVersion(scriptId: string, versionId: string): Promise<ScriptVersionInfo> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/scripts/${encodeURIComponent(scriptId)}/versions/${encodeURIComponent(versionId)}`,
			authenticated: true
		});
	}

	setGlobalScriptVersionApproval(
		scriptId: string,
		versionId: string,
		body: SetScriptApprovalRequest
	): Promise<ScriptVersionInfo> {
		return this.#send({
			method: 'PUT',
			path: `/api/v1/scripts/${encodeURIComponent(scriptId)}/versions/${encodeURIComponent(versionId)}/approval`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: body.approved_for_technicians
				? 'approve this global script version for technicians'
				: 'withdraw technician approval for this global script version',
			submissionKey: `global-script-approval:${versionId}`
		});
	}

	archiveGlobalScript(scriptId: string): Promise<ScriptInfo> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/scripts/${encodeURIComponent(scriptId)}/archive`,
			body: {},
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'archive this global script',
			submissionKey: `archive-global-script:${scriptId}`
		});
	}

	// ---- Tenant jobs (MT-70, MT-88, MT-99, PR-155, PR-156, PR-158) ----

	listJobs(
		tenantId: string,
		options: { deviceId?: string; after?: string } = {}
	): Promise<Page<JobSummary>> {
		const query = buildQuery({ device_id: options.deviceId, after: options.after });
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/jobs${query}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	getJob(tenantId: string, jobId: string): Promise<JobInfo> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/jobs/${encodeURIComponent(jobId)}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	runLibraryScript(tenantId: string, body: RunLibraryScriptRequest): Promise<CreatedJobs> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/jobs`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'run this library script',
			submissionKey: `run-library-script:${body.request_id}`,
			tenantScoped: true
		});
	}

	runAdHocScript(tenantId: string, body: RunAdHocScriptRequest): Promise<CreatedJobs> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/jobs/ad-hoc`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'run an ad-hoc script',
			submissionKey: `run-ad-hoc-script:${body.request_id}`,
			tenantScoped: true
		});
	}

	cancelJob(tenantId: string, jobId: string): Promise<CancelJobResponse> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/jobs/${encodeURIComponent(jobId)}/cancel`,
			body: {},
			authenticated: true,
			submissionKey: `cancel-job:${jobId}`,
			tenantScoped: true
		});
	}

	getJobOutput(tenantId: string, jobId: string, fromOffset?: number): Promise<JobOutputPage> {
		const query = buildQuery({
			from_offset: fromOffset !== undefined ? String(fromOffset) : undefined
		});
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/jobs/${encodeURIComponent(jobId)}/output${query}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	// ---- Policies, assignments, tags, device placement & global policy (MT-116 to MT-120) ----

	listPolicies(
		tenantId: string,
		options: { family?: string; after?: string } = {}
	): Promise<Page<PolicySummary>> {
		const query = buildQuery({ family: options.family, after: options.after });
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/policies${query}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	createPolicy(tenantId: string, body: CreatePolicyRequest): Promise<PolicyInfo> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/policies`,
			body,
			authenticated: true,
			submissionKey: `create-policy:${tenantId}`,
			tenantScoped: true
		});
	}

	getPolicy(tenantId: string, policyId: string): Promise<PolicyInfo> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/policies/${encodeURIComponent(policyId)}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	updatePolicy(
		tenantId: string,
		policyId: string,
		body: UpdatePolicyRequest
	): Promise<PolicyUpdateResponse> {
		return this.#send({
			method: 'PUT',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/policies/${encodeURIComponent(policyId)}`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'save this Defender policy change',
			submissionKey: `update-policy:${policyId}`,
			tenantScoped: true
		});
	}

	deletePolicy(
		tenantId: string,
		policyId: string,
		options: {
			baseVersion: number;
			baseTenantRevision?: number | null;
			baseGlobalVersion?: number | null;
		}
	): Promise<void> {
		const query = buildQuery({
			base_version: String(options.baseVersion),
			base_tenant_revision:
				options.baseTenantRevision !== undefined && options.baseTenantRevision !== null
					? String(options.baseTenantRevision)
					: undefined,
			base_global_version:
				options.baseGlobalVersion !== undefined && options.baseGlobalVersion !== null
					? String(options.baseGlobalVersion)
					: undefined
		});
		return this.#send({
			method: 'DELETE',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/policies/${encodeURIComponent(policyId)}${query}`,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'delete this Defender policy',
			submissionKey: `delete-policy:${policyId}`,
			tenantScoped: true,
			expectEmpty: true
		});
	}

	listPolicyAssignments(
		tenantId: string,
		options: { family?: string; policyId?: string; level?: string; after?: string } = {}
	): Promise<Page<PolicyAssignmentInfo>> {
		const query = buildQuery({
			family: options.family,
			policy_id: options.policyId,
			level: options.level,
			after: options.after
		});
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/policy-assignments${query}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	assignPolicy(tenantId: string, body: AssignPolicyRequest): Promise<PolicyAssignmentResponse> {
		return this.#send({
			method: 'PUT',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/policy-assignments`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'assign this Defender policy',
			submissionKey: `assign-policy:${tenantId}`,
			tenantScoped: true
		});
	}

	unassignPolicy(
		tenantId: string,
		assignmentId: string,
		options: {
			baseTenantRevision?: number | null;
			baseGlobalVersion?: number | null;
		} = {}
	): Promise<void> {
		const query = buildQuery({
			base_tenant_revision:
				options.baseTenantRevision !== undefined && options.baseTenantRevision !== null
					? String(options.baseTenantRevision)
					: undefined,
			base_global_version:
				options.baseGlobalVersion !== undefined && options.baseGlobalVersion !== null
					? String(options.baseGlobalVersion)
					: undefined
		});
		return this.#send({
			method: 'DELETE',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/policy-assignments/${encodeURIComponent(assignmentId)}${query}`,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'remove this Defender policy assignment',
			submissionKey: `unassign-policy:${assignmentId}`,
			tenantScoped: true,
			expectEmpty: true
		});
	}

	previewPolicyChange(
		tenantId: string,
		body: PolicyPreviewRequest
	): Promise<PolicyPreviewResponse> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/policies/preview`,
			body,
			authenticated: true,
			submissionKey: `preview-policy:${tenantId}`,
			tenantScoped: true
		});
	}

	getDevicePolicy(tenantId: string, deviceId: string): Promise<DeviceEffectivePolicy> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/devices/${encodeURIComponent(deviceId)}/policy`,
			authenticated: true,
			tenantScoped: true
		});
	}

	getDevicePlacement(tenantId: string, deviceId: string): Promise<DevicePlacementInfo> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/devices/${encodeURIComponent(deviceId)}/placement`,
			authenticated: true,
			tenantScoped: true
		});
	}

	updateDevicePlacement(
		tenantId: string,
		deviceId: string,
		body: UpdateDevicePlacementRequest
	): Promise<DevicePlacementResponse> {
		return this.#send({
			method: 'PUT',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/devices/${encodeURIComponent(deviceId)}/placement`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'update this device’s site, ring, or tags',
			submissionKey: `update-device-placement:${deviceId}`,
			tenantScoped: true
		});
	}

	listTags(tenantId: string, after?: number): Promise<Page<TagInfo>> {
		const query = buildQuery({ after: after !== undefined ? String(after) : undefined });
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/tags${query}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	createTag(tenantId: string, body: CreateTagRequest): Promise<TagInfo> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/tags`,
			body,
			authenticated: true,
			submissionKey: `create-tag:${tenantId}`,
			tenantScoped: true
		});
	}

	getTag(tenantId: string, tagId: string): Promise<TagInfo> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/tags/${encodeURIComponent(tagId)}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	updateTag(tenantId: string, tagId: string, body: UpdateTagRequest): Promise<TagUpdateResponse> {
		return this.#send({
			method: 'PUT',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/tags/${encodeURIComponent(tagId)}`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'update this tag',
			submissionKey: `update-tag:${tagId}`,
			tenantScoped: true
		});
	}

	deleteTag(
		tenantId: string,
		tagId: string,
		options: {
			baseTenantRevision?: number | null;
			baseGlobalVersion?: number | null;
		} = {}
	): Promise<void> {
		const query = buildQuery({
			base_tenant_revision:
				options.baseTenantRevision !== undefined && options.baseTenantRevision !== null
					? String(options.baseTenantRevision)
					: undefined,
			base_global_version:
				options.baseGlobalVersion !== undefined && options.baseGlobalVersion !== null
					? String(options.baseGlobalVersion)
					: undefined
		});
		return this.#send({
			method: 'DELETE',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/tags/${encodeURIComponent(tagId)}${query}`,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'delete this tag',
			submissionKey: `delete-tag:${tagId}`,
			tenantScoped: true,
			expectEmpty: true
		});
	}

	getGlobalPolicy(family: string = 'defender'): Promise<GlobalPolicyInfo> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/policies/global/${encodeURIComponent(family)}`,
			authenticated: true
		});
	}

	previewGlobalPolicy(
		family: string,
		body: PreviewGlobalPolicyRequest
	): Promise<GlobalPolicyPreviewResponse> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/policies/global/${encodeURIComponent(family)}/preview`,
			body,
			authenticated: true,
			submissionKey: `preview-global-policy:${family}`
		});
	}

	updateGlobalPolicy(
		family: string,
		body: UpdateGlobalPolicyRequest
	): Promise<GlobalPolicyUpdateResponse> {
		return this.#send({
			method: 'PUT',
			path: `/api/v1/policies/global/${encodeURIComponent(family)}`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'save the global policy',
			submissionKey: `update-global-policy:${family}`
		});
	}

	// ---- Windows updates: what PCs were offered, decisions and exceptions (MT-183, MT-188) ----

	listUpdates(tenantId: string, after?: string): Promise<Page<TenantUpdateInfo>> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/updates${buildQuery({ after })}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	/** The PCs that go back to Windows' own updating, or have (`MT-250`). */
	getWindowsHolds(tenantId: string): Promise<WindowsHoldResponse> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/updates/hold`,
			authenticated: true,
			tenantScoped: true
		});
	}

	/** On how many PCs of the tenant the agent acts on policies for Windows updates (`MT-265`). */
	getUpdateAgents(tenantId: string): Promise<UpdateAgentsResponse> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/updates/agents`,
			authenticated: true,
			tenantScoped: true
		});
	}

	getDeviceUpdates(tenantId: string, deviceId: string): Promise<DeviceUpdatesResponse> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/devices/${encodeURIComponent(deviceId)}/updates`,
			authenticated: true,
			tenantScoped: true
		});
	}

	/** Asks one PC to install updates by name (`MT-197`). It needs no fresh proof. */
	installUpdates(
		tenantId: string,
		deviceId: string,
		body: InstallUpdatesRequest
	): Promise<InstallUpdatesResponse> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/devices/${encodeURIComponent(deviceId)}/updates/install`,
			body,
			authenticated: true,
			submissionKey: `install-updates:${body.request_id}`,
			tenantScoped: true
		});
	}

	/** Asks one PC to restart, with the notice that its policy promises (`MT-261`). `after_notice` asks for fresh verification (`Q-239`). */
	restartDevice(
		tenantId: string,
		deviceId: string,
		body: RestartDeviceRequest
	): Promise<RestartDeviceResponse> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/devices/${encodeURIComponent(deviceId)}/restart`,
			body,
			authenticated: true,
			allowStepUp: body.away_sessions === 'after_notice',
			actionLabel: 'restart this PC while signed-in users are away',
			submissionKey: `restart-device:${body.request_id}`,
			tenantScoped: true
		});
	}

	/** `null` as the tenant asks for the decisions for every tenant. */
	listUpdateDecisions(tenantId: string | null, after?: string): Promise<Page<UpdateDecisionInfo>> {
		return this.#send({
			method: 'GET',
			path: `${decisionsPath(tenantId)}${buildQuery({ after })}`,
			authenticated: true,
			tenantScoped: tenantId !== null
		});
	}

	listEndedUpdateDecisions(
		tenantId: string | null,
		after?: string
	): Promise<Page<EndedUpdateDecisionInfo>> {
		return this.#send({
			method: 'GET',
			path: `${decisionsPath(tenantId)}${buildQuery({ ended: true, after })}`,
			authenticated: true,
			tenantScoped: tenantId !== null
		});
	}

	previewUpdateDecision(
		tenantId: string,
		body: PreviewUpdateDecisionRequest
	): Promise<UpdateDecisionPreviewResponse> {
		return this.#send({
			method: 'POST',
			path: `${decisionsPath(tenantId)}/preview`,
			body,
			authenticated: true,
			submissionKey: `preview-update-decision:${tenantId}`,
			tenantScoped: true
		});
	}

	decideUpdate(tenantId: string, body: DecideUpdateRequest): Promise<UpdateDecisionResponse> {
		return this.#send({
			method: 'POST',
			path: decisionsPath(tenantId),
			body,
			authenticated: true,
			submissionKey: `decide-update:${tenantId}`,
			tenantScoped: true
		});
	}

	withdrawUpdateDecision(
		tenantId: string,
		decisionId: string,
		body: WithdrawUpdateDecisionRequest
	): Promise<UpdateDecisionWithdrawalResponse> {
		return this.#send({
			method: 'POST',
			path: `${decisionsPath(tenantId)}/${encodeURIComponent(decisionId)}/withdraw`,
			body,
			authenticated: true,
			submissionKey: `decide-update:${tenantId}`,
			tenantScoped: true
		});
	}

	previewGlobalUpdateDecision(
		body: PreviewGlobalUpdateDecisionRequest
	): Promise<GlobalUpdateDecisionPreviewResponse> {
		return this.#send({
			method: 'POST',
			path: `${decisionsPath(null)}/preview`,
			body,
			authenticated: true,
			submissionKey: 'preview-update-decision:global'
		});
	}

	decideGlobalUpdate(body: DecideGlobalUpdateRequest): Promise<GlobalUpdateDecisionResponse> {
		return this.#send({
			method: 'POST',
			path: decisionsPath(null),
			body,
			authenticated: true,
			submissionKey: 'decide-update:global'
		});
	}

	withdrawGlobalUpdateDecision(
		decisionId: string,
		body: WithdrawGlobalUpdateDecisionRequest
	): Promise<GlobalUpdateDecisionWithdrawalResponse> {
		return this.#send({
			method: 'POST',
			path: `${decisionsPath(null)}/${encodeURIComponent(decisionId)}/withdraw`,
			body,
			authenticated: true,
			submissionKey: 'decide-update:global'
		});
	}

	listUpdateExceptions(tenantId: string, after?: string): Promise<Page<UpdateExceptionInfo>> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/update-exceptions${buildQuery({ after })}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	createUpdateException(
		tenantId: string,
		body: CreateUpdateExceptionRequest
	): Promise<UpdateExceptionInfo> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/update-exceptions`,
			body,
			authenticated: true,
			submissionKey: `create-update-exception:${tenantId}`,
			tenantScoped: true
		});
	}

	// ---- Patch compliance, latency targets, pending reboots & device patch history (P3.3a, P3.3b, MT-290 to MT-296) ----

	getPatchLatencyTargets(
		tenantId: string,
		signal?: AbortSignal
	): Promise<PatchLatencyTargetsResponse> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/patch-targets`,
			authenticated: true,
			tenantScoped: true,
			signal
		});
	}

	setPatchLatencyTargets(
		tenantId: string,
		body: SetPatchLatencyTargetsRequest
	): Promise<PatchLatencyTargetsResponse> {
		return this.#send({
			method: 'PUT',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/patch-targets`,
			body,
			authenticated: true,
			submissionKey: `set-patch-targets:${tenantId}`,
			tenantScoped: true
		});
	}

	getFleetPatchComplianceSummary(
		options: {
			tenantId?: string;
			siteId?: string;
			ring?: DeviceRing;
			state?: PatchDeviceState;
			servicing?: PatchServicingStatus;
		} = {},
		signal?: AbortSignal
	): Promise<PatchComplianceSummaryResponse> {
		const query = buildQuery({
			tenant_id: options.tenantId,
			site_id: options.siteId,
			ring: options.ring,
			state: options.state,
			servicing: options.servicing
		});
		return this.#send({
			method: 'GET',
			path: `/api/v1/patch-compliance/summary${query}`,
			authenticated: true,
			signal
		});
	}

	getTenantPatchComplianceSummary(
		tenantId: string,
		options: {
			siteId?: string;
			ring?: DeviceRing;
			state?: PatchDeviceState;
			servicing?: PatchServicingStatus;
		} = {},
		signal?: AbortSignal
	): Promise<PatchComplianceSummaryResponse> {
		const query = buildQuery({
			site_id: options.siteId,
			ring: options.ring,
			state: options.state,
			servicing: options.servicing
		});
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/patch-compliance/summary${query}`,
			authenticated: true,
			tenantScoped: true,
			signal
		});
	}

	getFleetPatchComplianceDevices(
		options: {
			tenantId?: string;
			siteId?: string;
			ring?: DeviceRing;
			state?: PatchDeviceState;
			servicing?: PatchServicingStatus;
			q?: string;
			after?: string;
			limit?: number;
		} = {},
		signal?: AbortSignal
	): Promise<PatchComplianceDevicesResponse> {
		const query = buildQuery({
			tenant_id: options.tenantId,
			site_id: options.siteId,
			ring: options.ring,
			state: options.state,
			servicing: options.servicing,
			q: options.q,
			after: options.after,
			limit: options.limit !== undefined ? String(options.limit) : undefined
		});
		return this.#send({
			method: 'GET',
			path: `/api/v1/patch-compliance/devices${query}`,
			authenticated: true,
			signal
		});
	}

	getTenantPatchComplianceDevices(
		tenantId: string,
		options: {
			siteId?: string;
			ring?: DeviceRing;
			state?: PatchDeviceState;
			servicing?: PatchServicingStatus;
			q?: string;
			after?: string;
			limit?: number;
		} = {},
		signal?: AbortSignal
	): Promise<PatchComplianceDevicesResponse> {
		const query = buildQuery({
			site_id: options.siteId,
			ring: options.ring,
			state: options.state,
			servicing: options.servicing,
			q: options.q,
			after: options.after,
			limit: options.limit !== undefined ? String(options.limit) : undefined
		});
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/patch-compliance/devices${query}`,
			authenticated: true,
			tenantScoped: true,
			signal
		});
	}

	getFleetPendingReboots(
		options: {
			tenantId?: string;
			siteId?: string;
			ring?: DeviceRing;
			q?: string;
			after?: string;
			limit?: number;
		} = {},
		signal?: AbortSignal
	): Promise<PendingRebootsResponse> {
		const query = buildQuery({
			tenant_id: options.tenantId,
			site_id: options.siteId,
			ring: options.ring,
			q: options.q,
			after: options.after,
			limit: options.limit !== undefined ? String(options.limit) : undefined
		});
		return this.#send({
			method: 'GET',
			path: `/api/v1/patch-compliance/pending-reboots${query}`,
			authenticated: true,
			signal
		});
	}

	getTenantPendingReboots(
		tenantId: string,
		options: {
			siteId?: string;
			ring?: DeviceRing;
			q?: string;
			after?: string;
			limit?: number;
		} = {},
		signal?: AbortSignal
	): Promise<PendingRebootsResponse> {
		const query = buildQuery({
			site_id: options.siteId,
			ring: options.ring,
			q: options.q,
			after: options.after,
			limit: options.limit !== undefined ? String(options.limit) : undefined
		});
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/patch-compliance/pending-reboots${query}`,
			authenticated: true,
			tenantScoped: true,
			signal
		});
	}

	getDevicePatchHistory(
		tenantId: string,
		deviceId: string,
		signal?: AbortSignal
	): Promise<DevicePatchHistoryResponse> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/devices/${encodeURIComponent(deviceId)}/patch-history`,
			authenticated: true,
			tenantScoped: true,
			signal
		});
	}

	listTenantAudit(tenantId: string, after?: string): Promise<Page<AuditEvent>> {
		const query = buildQuery({ after });
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/audit${query}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	listPlatformAudit(after?: string): Promise<Page<AuditEvent>> {
		const query = buildQuery({ after });
		return this.#send({ method: 'GET', path: `/api/v1/audit${query}`, authenticated: true });
	}

	getFleetDefenderCompliance(
		options: {
			tenantId?: string;
			siteId?: string;
			status?: ComplianceStatus;
			df56State?: ComplianceState;
			owner?: PolicyOwner;
			q?: string;
			after?: string;
			limit?: number;
		} = {},
		signal?: AbortSignal
	): Promise<DefenderComplianceMatrixResponse> {
		const query = buildQuery({
			tenant_id: options.tenantId,
			site_id: options.siteId,
			status: options.status,
			df56_state: options.df56State,
			owner: options.owner,
			q: options.q,
			after: options.after,
			limit: options.limit !== undefined ? String(options.limit) : undefined
		});
		return this.#send({
			method: 'GET',
			path: `/api/v1/fleet/compliance/defender${query}`,
			authenticated: true,
			signal
		});
	}

	getTenantDefenderCompliance(
		tenantId: string,
		options: {
			siteId?: string;
			status?: ComplianceStatus;
			df56State?: ComplianceState;
			owner?: PolicyOwner;
			q?: string;
			after?: string;
			limit?: number;
		} = {},
		signal?: AbortSignal
	): Promise<DefenderComplianceMatrixResponse> {
		const query = buildQuery({
			site_id: options.siteId,
			status: options.status,
			df56_state: options.df56State,
			owner: options.owner,
			q: options.q,
			after: options.after,
			limit: options.limit !== undefined ? String(options.limit) : undefined
		});
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/compliance/defender${query}`,
			authenticated: true,
			tenantScoped: true,
			signal
		});
	}

	getDeviceDefenderCompliance(
		tenantId: string,
		deviceId: string,
		signal?: AbortSignal
	): Promise<DeviceDefenderComplianceDetail> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/devices/${encodeURIComponent(deviceId)}/compliance`,
			authenticated: true,
			tenantScoped: true,
			signal
		});
	}

	// ---- Incidents & alerts (P2.6c, AL-19, AL-20, MT-133, MT-134) ----

	listFleetAlerts(
		options: {
			tenantId?: string;
			siteId?: string;
			deviceId?: string;
			state?: AlertState;
			status?: AlertEffectiveStatus;
			severity?: AlertSeverity;
			kind?: string;
			after?: string;
			limit?: number;
		} = {},
		signal?: AbortSignal
	): Promise<AlertListResponse> {
		const query = buildQuery({
			tenant_id: options.tenantId,
			site_id: options.siteId,
			device_id: options.deviceId,
			state: options.state,
			status: options.status,
			severity: options.severity,
			kind: options.kind,
			after: options.after,
			limit: options.limit !== undefined ? String(options.limit) : undefined
		});
		return this.#send({
			method: 'GET',
			path: `/api/v1/fleet/alerts${query}`,
			authenticated: true,
			signal
		});
	}

	listTenantAlerts(
		tenantId: string,
		options: {
			siteId?: string;
			deviceId?: string;
			state?: AlertState;
			status?: AlertEffectiveStatus;
			severity?: AlertSeverity;
			kind?: string;
			after?: string;
			limit?: number;
		} = {},
		signal?: AbortSignal
	): Promise<AlertListResponse> {
		const query = buildQuery({
			site_id: options.siteId,
			device_id: options.deviceId,
			state: options.state,
			status: options.status,
			severity: options.severity,
			kind: options.kind,
			after: options.after,
			limit: options.limit !== undefined ? String(options.limit) : undefined
		});
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/alerts${query}`,
			authenticated: true,
			tenantScoped: true,
			signal
		});
	}

	getAlertDetail(
		tenantId: string,
		alertId: string,
		signal?: AbortSignal
	): Promise<AlertDetailResponse> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/alerts/${encodeURIComponent(alertId)}`,
			authenticated: true,
			tenantScoped: true,
			signal
		});
	}

	listSiteOfflineMembers(
		tenantId: string,
		alertId: string,
		options: {
			activeOnly?: boolean;
			after?: string;
			limit?: number;
		} = {},
		signal?: AbortSignal
	): Promise<SiteOfflineMembersPage> {
		const query = buildQuery({
			active_only: options.activeOnly,
			after: options.after,
			limit: options.limit !== undefined ? String(options.limit) : undefined
		});
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/alerts/${encodeURIComponent(alertId)}/members${query}`,
			authenticated: true,
			tenantScoped: true,
			signal
		});
	}

	acknowledgeAlert(
		tenantId: string,
		alertId: string,
		body: AcknowledgeAlertRequest = {}
	): Promise<AcknowledgeAlertResponse> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/alerts/${encodeURIComponent(alertId)}/acknowledge`,
			body,
			authenticated: true,
			submissionKey: `acknowledge-alert:${tenantId}:${alertId}`,
			tenantScoped: true
		});
	}

	// ---- Alert notification routes & delivery history (P2.6e, AL-31 to AL-36, MT-138) ----

	listAlertRoutes(
		tenantId: string,
		options: {
			after?: string;
			limit?: number;
		} = {},
		signal?: AbortSignal
	): Promise<Page<AlertRouteInfo>> {
		const query = buildQuery({
			after: options.after,
			limit: options.limit !== undefined ? String(options.limit) : undefined
		});
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/alert-routes${query}`,
			authenticated: true,
			tenantScoped: true,
			signal
		});
	}

	getAlertRoute(tenantId: string, routeId: string, signal?: AbortSignal): Promise<AlertRouteInfo> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/alert-routes/${encodeURIComponent(routeId)}`,
			authenticated: true,
			tenantScoped: true,
			signal
		});
	}

	createAlertRoute(tenantId: string, body: CreateAlertRouteRequest): Promise<AlertRouteInfo> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/alert-routes`,
			body,
			authenticated: true,
			submissionKey: `create-alert-route:${tenantId}`,
			tenantScoped: true
		});
	}

	updateAlertRoute(
		tenantId: string,
		routeId: string,
		body: UpdateAlertRouteRequest
	): Promise<AlertRouteInfo> {
		return this.#send({
			method: 'PATCH',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/alert-routes/${encodeURIComponent(routeId)}`,
			body,
			authenticated: true,
			submissionKey: `update-alert-route:${tenantId}:${routeId}`,
			tenantScoped: true
		});
	}

	deleteAlertRoute(tenantId: string, routeId: string): Promise<void> {
		return this.#send({
			method: 'DELETE',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/alert-routes/${encodeURIComponent(routeId)}`,
			authenticated: true,
			submissionKey: `delete-alert-route:${tenantId}:${routeId}`,
			tenantScoped: true,
			expectEmpty: true
		});
	}

	testAlertRoute(tenantId: string, routeId: string): Promise<TestAlertRouteResponse> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/alert-routes/${encodeURIComponent(routeId)}/test`,
			body: {},
			authenticated: true,
			submissionKey: `test-alert-route:${tenantId}:${routeId}`,
			tenantScoped: true
		});
	}

	listAlertDeliveries(
		tenantId: string,
		alertId: string,
		options: { limit?: number } = {},
		signal?: AbortSignal
	): Promise<AlertDeliveryListResponse> {
		const query = buildQuery({
			limit: options.limit !== undefined ? String(options.limit) : undefined
		});
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/alerts/${encodeURIComponent(alertId)}/deliveries${query}`,
			authenticated: true,
			tenantScoped: true,
			signal
		});
	}

	// ---- Rules: schedules, onboarding and triggered remediations (P2.7, MT-155) ----

	listRules(tenantId: string, after?: string): Promise<Page<RuleSummary>> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/rules${buildQuery({ after })}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	getRule(tenantId: string, ruleId: string): Promise<RuleInfo> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/rules/${encodeURIComponent(ruleId)}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	listRuleRuns(tenantId: string, ruleId: string, after?: string): Promise<Page<RuleRunInfo>> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/rules/${encodeURIComponent(ruleId)}/runs${buildQuery({ after })}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	createRule(tenantId: string, body: RuleInput): Promise<RuleInfo> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/rules`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'create a rule',
			submissionKey: `create-rule:${tenantId}`,
			tenantScoped: true
		});
	}

	saveRule(tenantId: string, ruleId: string, body: SaveRuleRequest): Promise<RuleInfo> {
		return this.#send({
			method: 'PUT',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/rules/${encodeURIComponent(ruleId)}`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'save this rule',
			submissionKey: `change-rule:${tenantId}:${ruleId}`,
			tenantScoped: true
		});
	}

	enableRule(tenantId: string, ruleId: string, body: EnableRuleRequest): Promise<RuleInfo> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/rules/${encodeURIComponent(ruleId)}/enable`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'enable this rule',
			submissionKey: `change-rule:${tenantId}:${ruleId}`,
			tenantScoped: true
		});
	}

	disableRule(tenantId: string, ruleId: string): Promise<RuleInfo> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/rules/${encodeURIComponent(ruleId)}/disable`,
			body: {},
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'disable this rule',
			submissionKey: `change-rule:${tenantId}:${ruleId}`,
			tenantScoped: true
		});
	}

	deleteRule(tenantId: string, ruleId: string): Promise<void> {
		return this.#send({
			method: 'DELETE',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/rules/${encodeURIComponent(ruleId)}`,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'delete this rule',
			submissionKey: `change-rule:${tenantId}:${ruleId}`,
			tenantScoped: true,
			expectEmpty: true
		});
	}

	// ---- Tenant remote-access allowlist & RustDesk relay policy (P2.6, MT-145) ----

	getRemoteAccessPolicy(
		tenantId: string,
		signal?: AbortSignal
	): Promise<TenantRemoteAccessPolicyResponse> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/remote-access-policy`,
			authenticated: true,
			tenantScoped: true,
			signal
		});
	}

	updateRemoteAccessPolicy(
		tenantId: string,
		body: UpdateTenantRemoteAccessPolicyRequest
	): Promise<TenantRemoteAccessPolicyResponse> {
		return this.#send({
			method: 'PUT',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/remote-access-policy`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'update the tenant remote-access policy',
			submissionKey: `update-remote-access-policy:${tenantId}`,
			tenantScoped: true
		});
	}

	/**
	 * MT-273–MT-275: atomically records `device.rustdesk_launch_request` and returns the canonical
	 * `rustdesk://<id>` launch URI (`Action::StartRustDesk`, `StepUp::Never`).
	 */
	connectRustDesk(
		tenantId: string,
		deviceId: string,
		body: RustDeskConnectRequest = {}
	): Promise<RustDeskConnectResponse> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/devices/${encodeURIComponent(deviceId)}/rustdesk/connect`,
			body,
			authenticated: true,
			allowStepUp: false,
			submissionKey: `rustdesk-connect:${tenantId}:${deviceId}`,
			tenantScoped: true
		});
	}

	/** Who may sign scripts for a tenant (MT-163). */
	getTenantSigning(tenantId: string): Promise<TenantSigningInfo> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/signing`,
			authenticated: true,
			tenantScoped: true
		});
	}

	updateTenantSigning(
		tenantId: string,
		body: UpdateTenantSigningRequest
	): Promise<TenantSigningInfo> {
		return this.#send({
			method: 'PUT',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/signing`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'store the list of signing keys',
			submissionKey: `update-signing:${tenantId}`,
			tenantScoped: true
		});
	}

	/** How many of a tenant's PCs are in each state of signed-script mode, by their own word (MT-165). */
	getTenantSignedMode(tenantId: string): Promise<TenantSignedModeInfo> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/signed-mode`,
			authenticated: true,
			tenantScoped: true
		});
	}

	/** Who may open terminals in a tenant, and whether this server opens any (MT-162, MT-243). */
	getTerminalPolicy(tenantId: string, signal?: AbortSignal): Promise<TenantTerminalPolicy> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/terminal-policy`,
			authenticated: true,
			tenantScoped: true,
			signal
		});
	}

	/** MT-162: turning it on asks for a fresh proof, and turning it off ends the technicians' terminals there. */
	setTechnicianTerminals(tenantId: string, allowed: boolean): Promise<TenantTerminalPolicy> {
		return this.#send({
			method: 'PUT',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/terminal-policy`,
			body: { technician_terminals: allowed } satisfies SetTerminalPolicyRequest,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'let technicians open terminals',
			submissionKey: `terminal-policy:${tenantId}`,
			tenantScoped: true
		});
	}

	/**
	 * Whether this operator may open a terminal on a device now (RT-59, item 3; MT-159, item 1). A page cannot read why its
	 * WebSocket was refused, so it asks first, and this is where the fresh proof is asked for. Nothing is opened.
	 */
	mayOpenTerminal(tenantId: string, deviceId: string): Promise<void> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/devices/${encodeURIComponent(deviceId)}/terminal`,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'open a terminal as SYSTEM',
			tenantScoped: true
		});
	}

	/** Whether the tenant requires a signature on every script (MT-166). It changes nothing on a PC. */
	requireSignatures(tenantId: string, required: boolean): Promise<TenantSigningInfo> {
		return this.#send({
			method: 'PUT',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/signed-mode`,
			body: { required } satisfies RequireSignaturesRequest,
			authenticated: true,
			allowStepUp: true,
			actionLabel: required
				? 'require a signature on every script'
				: 'allow scripts without a signature',
			submissionKey: `require-signatures:${tenantId}`,
			tenantScoped: true
		});
	}

	/** What one PC said last about signed-script mode (MT-165). */
	getDeviceSignedMode(tenantId: string, deviceId: string): Promise<DeviceSignedModeInfo> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/devices/${encodeURIComponent(deviceId)}/signed-mode`,
			authenticated: true,
			tenantScoped: true
		});
	}

	/** The file of PCs for the root holder's tool (MT-174). The tool believes none of it. */
	getTrustPcs(tenantId: string): Promise<TrustPcsDownload> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/trust-changes/pcs`,
			authenticated: true,
			tenantScoped: true
		});
	}

	/** How far the trust changes have come, by what each PC said last (MT-175). */
	listTrustChanges(
		tenantId: string,
		query: { state?: TrustChangeState; after?: string } = {}
	): Promise<TrustChangesPage> {
		const asked = new URLSearchParams(query).toString();
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/trust-changes${asked && `?${asked}`}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	/** Stores what the root holder signed (MT-174). Each PC judges its own change. */
	storeTrustChanges(tenantId: string, file: string): Promise<StoredTrustChanges> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/trust-changes`,
			body: { file } satisfies StoreTrustChangesRequest,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'store signed changes of what PCs trust',
			submissionKey: `store-trust-changes:${tenantId}`,
			tenantScoped: true
		});
	}

	/** Takes a trust change off this server (MT-174). It binds nobody else who has it. */
	cancelTrustChange(tenantId: string, deviceId: string): Promise<void> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/trust-changes/${encodeURIComponent(deviceId)}/cancel`,
			body: {},
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'take a signed change off this server',
			submissionKey: `cancel-trust-change:${tenantId}:${deviceId}`,
			tenantScoped: true
		});
	}

	/** What is signed and still stored here, for the signing tool (MT-177). */
	getSignedStatements(tenantId: string): Promise<SignedStatementsDownload> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/signature-withdrawals/statements`,
			authenticated: true,
			tenantScoped: true
		});
	}

	/** What was taken back, and which PCs say that they have it (MT-177). */
	listSignatureWithdrawals(
		tenantId: string,
		after: string | null = null
	): Promise<SignatureWithdrawalsPage> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/signature-withdrawals${after === null ? '' : `?after=${encodeURIComponent(after)}`}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	/** Stores what an operator took back, and stops here what it can (MT-177, MT-178). */
	withdrawSignatures(tenantId: string, file: string): Promise<WithdrawnSignatures> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/signature-withdrawals`,
			body: { file } satisfies WithdrawSignaturesRequest,
			authenticated: true,
			submissionKey: `withdraw-signatures:${tenantId}`,
			tenantScoped: true
		});
	}

	/** A code with which the signing tool hands in what this operator takes back (MT-210). */
	createWithdrawalCode(tenantId: string): Promise<CreatedSigningRequest> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/signature-withdrawals/code`,
			body: {},
			authenticated: true,
			submissionKey: `withdrawal-code:${tenantId}`,
			tenantScoped: true
		});
	}

	/** Prepares a library run for the signing tool (MT-164). It starts nothing. */
	createSigningRequest(
		tenantId: string,
		body: RunLibraryScriptRequest
	): Promise<CreatedSigningRequest> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/signing-requests`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'prepare this script for signing',
			submissionKey: `create-signing-request:${body.request_id}`,
			tenantScoped: true
		});
	}

	/** Prepares a one-off script for the signing tool (MT-168). It saves nothing in a library, and starts nothing. */
	createAdHocSigningRequest(
		tenantId: string,
		body: SignAdHocScriptRequest
	): Promise<CreatedSigningRequest> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/signing-requests/ad-hoc`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'prepare this script for signing',
			submissionKey: `create-ad-hoc-signing-request:${tenantId}`,
			tenantScoped: true
		});
	}

	/** Prepares a rule for the signing tool (MT-169). It changes nothing. */
	createRuleSigningRequest(
		tenantId: string,
		ruleId: string,
		body: PrepareRuleSigningRequest
	): Promise<CreatedSigningRequest> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/rules/${encodeURIComponent(ruleId)}/signing-requests`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'prepare this rule for signing',
			submissionKey: `create-rule-signing-request:${tenantId}:${ruleId}`,
			tenantScoped: true
		});
	}

	/** Stores the signature with the rule and switches the rule on (MT-169). */
	signRule(tenantId: string, ruleId: string, body: SignRuleRequest): Promise<RuleInfo> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/rules/${encodeURIComponent(ruleId)}/sign`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'switch this signed rule on',
			submissionKey: `change-rule:${tenantId}:${ruleId}`,
			tenantScoped: true
		});
	}

	getSigningRequest(tenantId: string, requestId: string): Promise<SigningRequestInfo> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/signing-requests/${encodeURIComponent(requestId)}`,
			authenticated: true,
			tenantScoped: true
		});
	}

	runSigningRequest(tenantId: string, requestId: string): Promise<CreatedJobs> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/signing-requests/${encodeURIComponent(requestId)}/run`,
			body: {},
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'start this signed script',
			submissionKey: `run-signing-request:${requestId}`,
			tenantScoped: true
		});
	}

	cancelSigningRequest(tenantId: string, requestId: string): Promise<void> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/signing-requests/${encodeURIComponent(requestId)}/cancel`,
			body: {},
			authenticated: true,
			submissionKey: `cancel-signing-request:${requestId}`,
			tenantScoped: true,
			expectEmpty: true
		});
	}

	// ---- Protection floor exceptions, per-PC statements & signed removal (P4.7, MT-285 to MT-288) ----

	/** Tenant protection-floor status, active exceptions list, refusing/raised/awaiting devices (MT-286). */
	getTenantProtectionStatus(tenantId: string): Promise<TenantProtectionStatus> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/protection-exceptions`,
			authenticated: true,
			tenantScoped: true
		});
	}

	/** Prepares a tenant exceptions list for `ownrmm-cli signing exceptions` (MT-288). Changes nothing. */
	prepareProtectionExceptions(
		tenantId: string,
		body: PrepareProtectionExceptionsRequest
	): Promise<CreatedSigningRequest> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/protection-exceptions/signing-requests`,
			body,
			authenticated: true,
			submissionKey: `prepare-protection-exceptions:${tenantId}`,
			tenantScoped: true
		});
	}

	/** Stores the signed tenant exceptions list with step-up (MT-288, MT-285). */
	applyProtectionExceptions(
		tenantId: string,
		requestId: string
	): Promise<ProtectionExceptionsResponse> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/protection-exceptions/signing-requests/${encodeURIComponent(requestId)}/apply`,
			body: {},
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'store the signed protection exceptions list',
			submissionKey: `apply-protection-exceptions:${requestId}`,
			tenantScoped: true
		});
	}

	/** Prepares a per-PC exception statement for `ownrmm-cli signing pc-exception` (MT-288). Changes nothing. */
	preparePolicyStatement(
		tenantId: string,
		deviceId: string,
		body: PreparePolicyStatementRequest
	): Promise<CreatedSigningRequest> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/devices/${encodeURIComponent(deviceId)}/policy-statement/signing-requests`,
			body,
			authenticated: true,
			submissionKey: `prepare-policy-statement:${deviceId}`,
			tenantScoped: true
		});
	}

	/** Attaches the signed per-PC exception statement to the device with step-up (MT-288, MT-285). */
	applyPolicyStatement(
		tenantId: string,
		deviceId: string,
		requestId: string
	): Promise<PolicyStatementResponse> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/devices/${encodeURIComponent(deviceId)}/policy-statement/signing-requests/${encodeURIComponent(requestId)}/apply`,
			body: {},
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'attach the signed policy exception to this PC',
			submissionKey: `apply-policy-statement:${requestId}`,
			tenantScoped: true
		});
	}

	/** Prepares a signed agent removal for `ownrmm-cli signing remove-agent` (MT-288, PF-23). Step-up always. */
	prepareRemoveAgent(
		tenantId: string,
		deviceId: string,
		body: PrepareRemoveAgentRequest
	): Promise<CreatedSigningRequest> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/devices/${encodeURIComponent(deviceId)}/uninstall/signing-requests`,
			body,
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'prepare a signed agent removal for this PC',
			submissionKey: `prepare-remove-agent:${deviceId}`,
			tenantScoped: true
		});
	}

	/** Sends the signed agent removal to the device with step-up (MT-288, MT-283, PF-23). */
	applyRemoveAgent(
		tenantId: string,
		deviceId: string,
		requestId: string
	): Promise<DeviceUninstallRequestResponse> {
		return this.#send({
			method: 'POST',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/devices/${encodeURIComponent(deviceId)}/uninstall/signing-requests/${encodeURIComponent(requestId)}/apply`,
			body: {},
			authenticated: true,
			allowStepUp: true,
			actionLabel: 'send the signed agent removal to this PC',
			submissionKey: `apply-remove-agent:${requestId}`,
			tenantScoped: true
		});
	}

	// ---- Frozen-scope CSV & PDF exports (P3.3c, P3.3; MT-298 to MT-303, WU-109) ----

	exportPatchCompliance(
		options: {
			format: ExportFormat;
			tenantId?: string;
			siteId?: string;
			ring?: DeviceRing;
			state?: PatchDeviceState;
			servicing?: PatchServicingStatus;
			q?: string;
		},
		signal?: AbortSignal
	): Promise<ExportDownload> {
		const isTenant = Boolean(options.tenantId);
		const query = buildQuery({
			format: options.format,
			site_id: options.siteId,
			ring: options.ring,
			state: options.state,
			servicing: options.servicing,
			q: options.q
		});
		const path = isTenant
			? `/api/v1/tenants/${encodeURIComponent(options.tenantId!)}/patch-compliance/export${query}`
			: `/api/v1/patch-compliance/export${query}`;
		return this.#downloadBinary({
			path,
			fallbackFilename: `ownrmm-patch-compliance.${options.format}`,
			tenantScoped: isTenant,
			signal
		});
	}

	exportDefenderCompliance(
		options: {
			format: ExportFormat;
			tenantId?: string;
			siteId?: string;
			status?: ComplianceStatus;
			df56State?: ComplianceState;
			owner?: PolicyOwner;
			q?: string;
		},
		signal?: AbortSignal
	): Promise<ExportDownload> {
		const isTenant = Boolean(options.tenantId);
		const query = buildQuery({
			format: options.format,
			site_id: options.siteId,
			status: options.status,
			df56_state: options.df56State,
			owner: options.owner,
			q: options.q
		});
		const path = isTenant
			? `/api/v1/tenants/${encodeURIComponent(options.tenantId!)}/compliance/defender/export${query}`
			: `/api/v1/fleet/compliance/defender/export${query}`;
		return this.#downloadBinary({
			path,
			fallbackFilename: `ownrmm-defender-compliance.${options.format}`,
			tenantScoped: isTenant,
			signal
		});
	}

	exportInventory(
		options: {
			format: ExportFormat;
			tenantId?: string;
			siteId?: string;
			ring?: DeviceRing;
			q?: string;
		},
		signal?: AbortSignal
	): Promise<ExportDownload> {
		const isTenant = Boolean(options.tenantId);
		const query = buildQuery({
			format: options.format,
			site_id: options.siteId,
			ring: options.ring,
			q: options.q
		});
		const path = isTenant
			? `/api/v1/tenants/${encodeURIComponent(options.tenantId!)}/inventory/export${query}`
			: `/api/v1/fleet/inventory/export${query}`;
		return this.#downloadBinary({
			path,
			fallbackFilename: `ownrmm-inventory.${options.format}`,
			tenantScoped: isTenant,
			signal
		});
	}

	// ---- Duplicati backup monitors (P4.2, BK-18 to BK-28, MT-305 to MT-307) ----

	/** Per-device evaluated Duplicati backup detail (`MT-305`, `Action::SeeDevices`). */
	getDeviceBackup(
		tenantId: string,
		deviceId: string,
		signal?: AbortSignal
	): Promise<DeviceBackupResponse> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/devices/${encodeURIComponent(deviceId)}/backup`,
			authenticated: true,
			tenantScoped: true,
			signal
		});
	}

	/** Tenant-scoped backup monitor summary (`MT-306`, `Action::SeeDevices`). */
	getTenantBackupSummary(
		tenantId: string,
		options: { siteId?: string } = {},
		signal?: AbortSignal
	): Promise<BackupSummaryResponse> {
		const query = buildQuery({ site_id: options.siteId });
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/backups/summary${query}`,
			authenticated: true,
			tenantScoped: true,
			signal
		});
	}

	/** Tenant-scoped paginated backup devices drilldown (`MT-306`, `Action::SeeDevices`). */
	listTenantBackupDevices(
		tenantId: string,
		options: {
			siteId?: string;
			status?: BackupDeviceHealth;
			q?: string;
			cursor?: string;
			limit?: number;
		} = {},
		signal?: AbortSignal
	): Promise<BackupDevicesResponse> {
		const query = buildQuery({
			site_id: options.siteId,
			status: options.status,
			q: options.q,
			cursor: options.cursor,
			limit: options.limit !== undefined ? String(options.limit) : undefined
		});
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/backups/devices${query}`,
			authenticated: true,
			tenantScoped: true,
			signal
		});
	}

	/** Fleet-wide backup monitor summary (`MT-306`, `Access::Session`). */
	getFleetBackupSummary(
		options: { tenantId?: string; siteId?: string } = {},
		signal?: AbortSignal
	): Promise<BackupSummaryResponse> {
		const query = buildQuery({
			tenant_id: options.tenantId,
			site_id: options.siteId
		});
		return this.#send({
			method: 'GET',
			path: `/api/v1/backups/summary${query}`,
			authenticated: true,
			signal
		});
	}

	/** Fleet-wide paginated backup devices drilldown (`MT-306`, `Access::Session`). */
	listFleetBackupDevices(
		options: {
			tenantId?: string;
			siteId?: string;
			status?: BackupDeviceHealth;
			q?: string;
			cursor?: string;
			limit?: number;
		} = {},
		signal?: AbortSignal
	): Promise<BackupDevicesResponse> {
		const query = buildQuery({
			tenant_id: options.tenantId,
			site_id: options.siteId,
			status: options.status,
			q: options.q,
			cursor: options.cursor,
			limit: options.limit !== undefined ? String(options.limit) : undefined
		});
		return this.#send({
			method: 'GET',
			path: `/api/v1/backups/devices${query}`,
			authenticated: true,
			signal
		});
	}

	/** Reads a tenant's backup monitor settings (`MT-307.1`, `Action::SeeDevices`). */
	getTenantBackupSettings(
		tenantId: string,
		signal?: AbortSignal
	): Promise<BackupMonitorSettingsResponse> {
		return this.#send({
			method: 'GET',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/backups/settings`,
			authenticated: true,
			tenantScoped: true,
			signal
		});
	}

	/** Updates a tenant's backup monitor settings (`MT-307.2`, `Action::ManageTenantObjects`). */
	updateTenantBackupSettings(
		tenantId: string,
		body: UpdateBackupMonitorSettingsRequest
	): Promise<BackupMonitorSettingsResponse> {
		return this.#send({
			method: 'PUT',
			path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/backups/settings`,
			body,
			authenticated: true,
			submissionKey: `update-backup-settings:${tenantId}`,
			tenantScoped: true
		});
	}
}
