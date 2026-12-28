import type { ApprovalRequest } from '$lib/types/approvals';

export interface ApprovalTier {
	readonly upToMinor: number;
	readonly approverUserId: number;
	readonly approverName: string;
}

/** One authorized company snapshot. Monetary limits are in hundredths of the same currency. */
export interface PurchaseOrderPolicy {
	readonly asOfMs: number;
	readonly currency: 'CNY' | 'EUR' | 'USD';
	readonly budgetCapMinor: number;
	readonly requesterUserId: number;
	readonly tiers: readonly ApprovalTier[];
}

export interface PurchaseOrderInput {
	readonly enabled?: boolean;
	readonly policy?: PurchaseOrderPolicy | null;
	readonly total: string;
}

type ApprovalTarget = Pick<ApprovalRequest, 'approverKind' | 'approverRef'>;

export type BudgetCheck =
	| { status: 'disabled' | 'invalidPolicy' | 'empty' | 'invalidAmount' | 'selfApproval' }
	| { status: 'overBudget'; excessMinor: number }
	| {
			status: 'approvals';
			tier: ApprovalTier;
			remainingMinor: number;
			target: ApprovalTarget;
	  };

function positiveInteger(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function validPolicy(policy: PurchaseOrderPolicy): boolean {
	if (!positiveInteger(policy.requesterUserId) ||
		!positiveInteger(policy.asOfMs) || policy.asOfMs > 8_640_000_000_000_000 ||
		!['CNY', 'EUR', 'USD'].includes(policy.currency) ||
		!Number.isSafeInteger(policy.budgetCapMinor) || policy.budgetCapMinor < 0 ||
		!Array.isArray(policy.tiers) || policy.tiers.length === 0) return false;

	// Check the whole matrix before selecting a row. Never silently reorder a policy.
	let previous = 0;
	for (const tier of policy.tiers) {
		if (!tier || !positiveInteger(tier.upToMinor) || tier.upToMinor <= previous ||
			!positiveInteger(tier.approverUserId) ||
			typeof tier.approverName !== 'string' || !tier.approverName.trim()) return false;
		previous = tier.upToMinor;
	}
	return previous >= policy.budgetCapMinor;
}

// Accept either decimal mark across live locale switches, but never interpret grouping.
function parseTotal(text: string): number | null {
	const match = /^(\d{1,14})(?:[.,](\d{1,2}))?$/.exec(text);
	if (!match) return null;
	const minor = Number(match[1] + (match[2] ?? '').padEnd(2, '0'));
	return positiveInteger(minor) ? minor : null;
}

/** Preview only. CompanyTx and native Approvals must recheck authority at decision time. */
export function validatePurchaseOrder(input: PurchaseOrderInput): BudgetCheck {
	if (input.enabled !== true) return { status: 'disabled' };
	const { policy, total } = input;
	if (!policy || !validPolicy(policy)) return { status: 'invalidPolicy' };
	if (typeof total !== 'string') return { status: 'invalidAmount' };
	if (!total.trim()) return { status: 'empty' };

	const minor = parseTotal(total.trim());
	if (minor === null) return { status: 'invalidAmount' };
	if (minor > policy.budgetCapMinor) {
		return { status: 'overBudget', excessMinor: minor - policy.budgetCapMinor };
	}

	const tier = policy.tiers.find((row) => minor <= row.upToMinor);
	if (!tier) return { status: 'invalidPolicy' };
	if (tier.approverUserId === policy.requesterUserId) return { status: 'selfApproval' };
	return {
		status: 'approvals',
		tier,
		remainingMinor: policy.budgetCapMinor - minor,
		target: { approverKind: 'user', approverRef: tier.approverUserId }
	};
}
