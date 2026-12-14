import type { AccountFactors, Role, SessionInfo, TenantInfo } from '#lib/api/types.ts';
import { ActivityTracker } from './activity.ts';
import { ApiClient, ConsoleApiError, type StepUpPromptContext } from './api.ts';

const SESSION_HINT_KEY = 'ownrmm.session';

function readSessionHint(): boolean {
	try {
		return globalThis.localStorage?.getItem(SESSION_HINT_KEY) === '1';
	} catch {
		return false;
	}
}

function writeSessionHint(present: boolean): void {
	try {
		if (present) globalThis.localStorage?.setItem(SESSION_HINT_KEY, '1');
		else globalThis.localStorage?.removeItem(SESSION_HINT_KEY);
	} catch {
		// Private browsing or disabled storage: keep operating in memory.
	}
}

export type ActiveStepUpPrompt = {
	actionLabel: string;
	tenantEpoch: number;
	resolve: (approved: boolean) => void;
};

export type KnownTenant = {
	tenant_id: string;
	name: string;
	role: Role;
	archived?: boolean;
};

class ConsoleStore {
	status = $state<'loading' | 'signed_out' | 'signed_in'>('loading');
	session = $state<SessionInfo | null>(null);
	factors = $state<AccountFactors | null>(null);
	extraTenants = $state<KnownTenant[]>([]);
	selectedTenantId = $state<string | null>(null);
	sessionNotice = $state<string | null>(null);
	stepUpPrompt = $state<ActiveStepUpPrompt | null>(null);

	readonly api: ApiClient;
	readonly activity: ActivityTracker;
	#loadPromise: Promise<void> | null = null;

	constructor() {
		this.activity = new ActivityTracker({
			sendActivity: async () => {
				try {
					await this.api.sendActivity();
				} catch {
					// 401 is handled centrally by onUnauthorized; transient errors stay quiet.
				}
			}
		});

		this.api = new ApiClient({
			onUnauthorized: () => {
				this.handleUnauthorized();
			},
			onStepUpRequired: (context) => this.#openStepUpPrompt(context),
			onWrite: () => {
				this.activity.recordWrite();
			}
		});
	}

	/** All tenants visible to the operator in the switcher (session memberships plus newly created). */
	get tenants(): KnownTenant[] {
		const merged: KnownTenant[] = (this.session?.tenants ?? []).map((membership) => ({
			...membership
		}));
		for (const created of this.extraTenants) {
			if (!merged.some((item) => item.tenant_id === created.tenant_id)) {
				merged.push(created);
			}
		}
		return merged.sort((a, b) => a.name.localeCompare(b.name));
	}

	async ensureLoaded(options: { forceCheck?: boolean } = {}): Promise<void> {
		if (this.status === 'signed_in') return;
		if (this.#loadPromise) return this.#loadPromise;

		const hadHint = readSessionHint();
		const shouldQuery = options.forceCheck === true || hadHint;
		if (!shouldQuery) {
			this.status = 'signed_out';
			return;
		}

		this.status = 'loading';
		this.#loadPromise = (async () => {
			try {
				const info = await this.api.getSession();
				this.applySignedIn(info, { clearNotice: false });
			} catch (error) {
				if (error instanceof ConsoleApiError && error.status === 401) {
					// Direct navigation to a protected route when never signed in should not claim an
					// active session expired.
					if (!hadHint) {
						this.sessionNotice = null;
					}
					return;
				}
				this.status = 'signed_out';
				this.session = null;
			} finally {
				this.#loadPromise = null;
			}
		})();

		return this.#loadPromise;
	}

	applySignedIn(info: SessionInfo, options: { clearNotice?: boolean } = {}): void {
		this.session = info;
		this.status = 'signed_in';
		if (options.clearNotice !== false) {
			this.sessionNotice = null;
		}
		writeSessionHint(true);
		this.activity.start();

		const available = this.tenants;
		if (
			this.selectedTenantId === null ||
			!available.some((tenant) => tenant.tenant_id === this.selectedTenantId)
		) {
			this.selectedTenantId = available[0]?.tenant_id ?? null;
		}
	}

	updateSession(info: SessionInfo): void {
		this.session = info;
		const available = this.tenants;
		const previous = this.selectedTenantId;
		if (previous === null || !available.some((tenant) => tenant.tenant_id === previous)) {
			const next = available[0]?.tenant_id ?? null;
			if (previous !== null && next !== previous) {
				this.api.switchTenantEpoch();
			}
			this.selectedTenantId = next;
		}
	}

	rememberTenant(tenant: TenantInfo): void {
		const entry: KnownTenant = {
			tenant_id: tenant.id,
			name: tenant.name,
			role: tenant.role,
			archived: tenant.archived
		};
		this.extraTenants = [
			...this.extraTenants.filter((item) => item.tenant_id !== tenant.id),
			entry
		];
		this.switchTenant(tenant.id);
	}

	switchTenant(tenantId: string | null): void {
		if (this.selectedTenantId === tenantId) return;
		this.selectedTenantId = tenantId;
		this.api.switchTenantEpoch();
		if (this.stepUpPrompt !== null) {
			const pending = this.stepUpPrompt;
			this.stepUpPrompt = null;
			pending.resolve(false);
		}
	}

	async refreshSession(): Promise<SessionInfo | null> {
		if (this.status !== 'signed_in') return null;
		const info = await this.api.getSession();
		this.updateSession(info);
		return info;
	}

	async loadFactors(): Promise<AccountFactors | null> {
		if (this.status !== 'signed_in') return null;
		const loaded = await this.api.getFactors();
		this.factors = loaded;
		return loaded;
	}

	async signOut(): Promise<void> {
		try {
			await this.api.signOut();
		} catch (error) {
			if (!(error instanceof ConsoleApiError && error.status === 401)) {
				throw error;
			}
		}
		this.#clearState('You have signed out.');
	}

	handleUnauthorized(notice = 'Your session has ended. Sign in again.'): void {
		this.#clearState(notice);
	}

	/** Called after a super_admin recovers themself (OA-33): session is already ended on the server. */
	handleSelfRecovery(): void {
		this.#clearState(null);
	}

	setNotice(message: string | null): void {
		this.sessionNotice = message;
	}

	recordUserGesture(): void {
		if (this.status === 'signed_in') {
			this.activity.onUserInteraction();
		}
	}

	async #openStepUpPrompt(context: StepUpPromptContext): Promise<boolean> {
		if (this.stepUpPrompt !== null) {
			return false;
		}
		// Load factors before showing the prompt so only methods this operator actually has are offered.
		if (this.factors === null && this.status === 'signed_in') {
			try {
				await this.loadFactors();
			} catch {
				// If loading factors fails (e.g. 401 already handled), abort if signed out, else fall back.
				if (this.status !== 'signed_in') return false;
			}
		}
		if (this.status !== 'signed_in' || this.api.tenantEpoch !== context.tenantEpoch) {
			return false;
		}
		return new Promise<boolean>((resolve) => {
			this.stepUpPrompt = {
				actionLabel: context.actionLabel,
				tenantEpoch: context.tenantEpoch,
				resolve
			};
		});
	}

	completeStepUp(updatedSession: SessionInfo): void {
		const pending = this.stepUpPrompt;
		this.stepUpPrompt = null;
		this.updateSession(updatedSession);
		if (pending) {
			pending.resolve(this.api.tenantEpoch === pending.tenantEpoch);
		}
	}

	cancelStepUp(): void {
		const pending = this.stepUpPrompt;
		this.stepUpPrompt = null;
		if (pending) pending.resolve(false);
	}

	#clearState(notice: string | null): void {
		writeSessionHint(false);
		this.activity.stop();
		this.api.switchTenantEpoch();
		if (this.stepUpPrompt !== null) {
			const pending = this.stepUpPrompt;
			this.stepUpPrompt = null;
			pending.resolve(false);
		}
		this.status = 'signed_out';
		this.session = null;
		this.factors = null;
		this.extraTenants = [];
		this.selectedTenantId = null;
		this.sessionNotice = notice;
	}
}

export const consoleStore = new ConsoleStore();
