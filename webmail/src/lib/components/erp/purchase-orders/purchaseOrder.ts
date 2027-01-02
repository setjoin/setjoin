import type { ApprovalRequest } from '$lib/types/approvals';

export interface ApprovalTier {
	readonly upToMinor: bigint;
	readonly approverUserId: number;
	readonly approverName: string;
}

/** One authorized company snapshot. Monetary limits are in hundredths of the same currency. */
export interface PurchaseOrderPolicy {
	readonly companyId: string;
	readonly asOfMs: number;
	readonly currency: 'CNY' | 'EUR' | 'USD';
	readonly budgetCapMinor: bigint;
	readonly requesterUserId: number;
	readonly tiers: readonly ApprovalTier[];
}

/** Live session and entitlement values must be supplied independently of the cached policy. */
export interface PurchaseOrderContext {
	readonly enabled?: boolean;
	readonly activeCompanyId?: string | null;
	readonly authenticatedUserId?: number | null;
	readonly revoked?: boolean;
	readonly policy?: PurchaseOrderPolicy | null;
}

export interface PurchaseOrderInput extends PurchaseOrderContext {
	readonly total: string;
}

type ApprovalTarget = Pick<ApprovalRequest, 'approverKind' | 'approverRef'>;

export type BudgetCheck =
	| { status: 'disabled' | 'revoked' | 'invalidPolicy' | 'empty' | 'invalidAmount' | 'selfApproval' }
	| { status: 'overBudget'; excessMinor: bigint }
	| {
			status: 'approvals';
			tier: ApprovalTier;
			remainingMinor: bigint;
			target: ApprovalTarget;
	  };

function positiveInteger(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

function validIdentityText(value: unknown): value is string {
	// A reviewer name shares the live status line with the remaining balance.
	return typeof value === 'string' && !/[\p{Cc}\p{Cs}\p{Zl}\p{Zp}\p{Bidi_Control}\u2800]/u.test(value) &&
		/[^\s\p{Cf}\p{M}\p{Default_Ignorable_Code_Point}]/u.test(value);
}

function readPolicy(input: PurchaseOrderContext): PurchaseOrderPolicy | 'disabled' | 'revoked' | 'invalidPolicy' {
	if (input.enabled !== true) return 'disabled';
	// Return the same opaque tombstone for revoked, unresolved and mismatched access.
	const { activeCompanyId, authenticatedUserId } = input;
	if (input.revoked !== false || !validIdentityText(activeCompanyId) ||
		activeCompanyId.trim() !== activeCompanyId ||
		!positiveInteger(authenticatedUserId)) return 'revoked';

	const { policy } = input;
	if (!policy) return 'invalidPolicy';
	if (policy.companyId !== activeCompanyId || policy.requesterUserId !== authenticatedUserId) {
		return 'revoked';
	}

	// Route and render from the same checked values, even for getter-backed policies.
	const { asOfMs, currency, budgetCapMinor, tiers } = policy;
	if (!positiveInteger(asOfMs) || asOfMs > 8_640_000_000_000_000 ||
		!['CNY', 'EUR', 'USD'].includes(currency) ||
		typeof budgetCapMinor !== 'bigint' || budgetCapMinor < 0n ||
		!Array.isArray(tiers) || tiers.length === 0) return 'invalidPolicy';

	// Check the whole matrix before selecting a row. Never silently reorder a policy.
	let previous = 0n;
	const checked: ApprovalTier[] = [];
	for (const tier of tiers) {
		if (!tier) return 'invalidPolicy';
		const { upToMinor, approverUserId, approverName } = tier;
		if (typeof upToMinor !== 'bigint' || upToMinor <= previous ||
			!positiveInteger(approverUserId) ||
			!validIdentityText(approverName)) return 'invalidPolicy';
		checked.push({ upToMinor, approverUserId, approverName });
		previous = upToMinor;
	}
	if (previous < budgetCapMinor) return 'invalidPolicy';
	return {
		companyId: activeCompanyId, requesterUserId: authenticatedUserId,
		asOfMs, currency, budgetCapMinor, tiers: checked
	};
}

// Accept either decimal mark across live locale switches, but never interpret grouping.
function parseTotal(text: string): bigint | null {
	// Bound synchronous BigInt parsing and excess formatting even on a large paste.
	const match = /^(\d{1,128})(?:[.,](\d{1,2}))?$/.exec(text);
	if (!match) return null;
	const minor = BigInt(match[1] + (match[2] ?? '').padEnd(2, '0'));
	return minor > 0n ? minor : null;
}

/** Preview only. CompanyTx and native Approvals must recheck authority at decision time. */
export function validatePurchaseOrder(input: PurchaseOrderInput): BudgetCheck {
	return purchaseOrderPreview(input).check;
}

export function purchaseOrderPreview(input: PurchaseOrderInput): { policy: PurchaseOrderPolicy | null; check: BudgetCheck } {
	const policy = readPolicy(input);
	if (typeof policy === 'string') return { policy: null, check: { status: policy } };
	return { policy, check: checkTotal(policy, input.total) };
}

function checkTotal(policy: PurchaseOrderPolicy, total: string): BudgetCheck {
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
