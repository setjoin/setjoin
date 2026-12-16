import { registerAuthSessionTeardown } from '$lib/stores/auth';
import { isPersonalApproval, type ApprovalRequest } from '$lib/types/approvals';

export function countPendingApprovals(pendingForMe: ApprovalRequest[], userEmail: string): number {
	return pendingForMe.filter((r) => isPersonalApproval(r) && r.requesterEmail !== userEmail).length;
}

// Singleton for the pending-count rail badge; hydrated lazily after idle and updated by ApprovalsApp.
class ApprovalsCountStore {
	count = $state(0);
	#generation = 0;

	get generation(): number {
		return this.#generation;
	}

	set(n: number): void {
		this.count = n;
	}

	setForGeneration(generation: number, n: number): void {
		if (generation !== this.#generation) return;
		this.count = n;
	}

	reset(): void {
		this.#generation += 1;
		this.count = 0;
	}
}

export const approvalsCount = new ApprovalsCountStore();

if (typeof registerAuthSessionTeardown === 'function') {
	registerAuthSessionTeardown(() => approvalsCount.reset());
}
