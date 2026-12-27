import { registerAuthSessionTeardown } from '$lib/stores/auth';
import { isPersonalApproval, type ApprovalRequest } from '$lib/types/approvals';

function normalizeEmail(value: string | undefined): string {
	return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

export function isValidApprovalRequestId(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

export function isPendingApprovalForUser(
	pending: ApprovalRequest,
	userEmail: string,
	userId?: number
): boolean {
	if (!isValidApprovalRequestId(pending.id) ||
		pending.status !== 'pending' || !isPersonalApproval(pending)) return false;
	const idMatches =
		typeof userId === 'number' &&
		typeof pending.requesterUserId === 'number' &&
		Number.isFinite(userId) &&
		Number.isFinite(pending.requesterUserId) &&
		pending.requesterUserId === userId;
	if (idMatches) return false;
	const requesterEmail = normalizeEmail(pending.requesterEmail);
	const currentEmail = normalizeEmail(userEmail);
	return requesterEmail === '' || currentEmail === '' || requesterEmail !== currentEmail;
}

export function countPendingApprovals(
	pendingForMe: ApprovalRequest[],
	userEmail: string,
	userId?: number
): number {
	return pendingForMe.filter((r) =>
		isValidApprovalRequestId(r.id) && isPendingApprovalForUser(r, userEmail, userId)
	).length;
}

// Singleton for the pending-count rail badge; hydrated lazily after idle and updated by ApprovalsApp.
class ApprovalsCountStore {
	count = $state(0);
	#generation = 0;
	#publication = 0;

	get generation(): number {
		return this.#generation;
	}

	get publication(): number {
		return this.#publication;
	}

	set(n: number): void {
		this.#publication += 1;
		this.count = n;
	}

	setForGeneration(generation: number, n: number): void {
		if (generation !== this.#generation) return;
		this.set(n);
	}

	setForGenerationIfUnchanged(generation: number, publication: number, n: number): void {
		if (publication !== this.#publication) return;
		this.setForGeneration(generation, n);
	}

	reset(): void {
		this.#generation += 1;
		this.#publication += 1;
		this.count = 0;
	}
}

export const approvalsCount = new ApprovalsCountStore();

if (typeof registerAuthSessionTeardown === 'function') {
	registerAuthSessionTeardown(() => approvalsCount.reset());
}
