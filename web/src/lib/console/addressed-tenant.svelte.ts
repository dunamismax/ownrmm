import { untrack } from 'svelte';
import { consoleStore } from './store.svelte.ts';

/**
 * Opens the tenant a page's address names, whichever one was selected (P1.13), and says when the
 * operator has since chosen another.
 *
 * The console's own first selection is not a choice: for a super administrator it is made when the
 * list of tenants arrives, which can be after the page.
 */
export class AddressedTenant {
	/** The address's tenant once it was looked up, and what was selected then. */
	#settled = $state.raw<{ tenantId: string; selected: string | null } | null>(null);
	#turn = 0;

	/**
	 * Selects the tenant if the operator can see it, and leaves the selection alone if not. Answers
	 * whether the page should go on and load: not after `forget`, a later `open`, or a choice of the
	 * operator's while the server was asked.
	 */
	async open(tenantId: string): Promise<boolean> {
		const turn = ++this.#turn;
		this.#settled = null;
		// The caller is an effect, and must not run again for a change of tenant.
		const found = await untrack(() => consoleStore.findTenant(tenantId));
		if (turn !== this.#turn) return false;
		if (found === 'visible') consoleStore.switchTenant(tenantId);
		this.#settled = {
			tenantId,
			selected: found === 'superseded' ? tenantId : consoleStore.selectedTenantId
		};
		return found !== 'superseded';
	}

	forget(): void {
		this.#turn += 1;
		this.#settled = null;
	}

	/** Whether `open` has finished for this tenant. */
	ready(tenantId: string): boolean {
		return this.#settled?.tenantId === tenantId;
	}

	/** Whether another tenant was chosen since `open` finished for this one. */
	left(tenantId: string): boolean {
		const settled = this.#settled;
		const current = consoleStore.selectedTenantId;
		if (settled === null || settled.tenantId !== tenantId || current === null) return false;
		settled.selected ??= current;
		return settled.selected !== current;
	}
}
