/** Display fence only. The host supplies the authenticated CompanyTx projection.
 * Setjoin Approvals owns decisions, eligibility and revocation in the same database. */
interface Scope {
	tenantId: string;
	companyId: string;
	identityId: string;
}

export interface PolicyContext extends Scope {
	canPreview: boolean;
}

export interface ApprovalTier {
	id: string;
	label: string;
	/** Inclusive, cumulative floor in the request currency's minor units. */
	thresholdMinor: number;
	access: 'active' | 'revoked';
	approvers: readonly { id: string; name: string }[];
	approvedById?: string;
}

export interface ActivePolicy extends Scope {
	kind: 'active';
	requestId: string;
	/** Changes with the request, policy, eligibility or approval history. */
	revision: string;
	subject: string;
	requesterId: string;
	createdAtMs: number;
	currency: 'CNY' | 'EUR' | 'USD';
	amountMinor: number;
	tiers: readonly ApprovalTier[];
}

export type PolicySnapshot = ActivePolicy | { kind: 'revoked' };

export interface RoutingPreview {
	requestId: string;
	revision: string;
	assignments: { tierId: string; approverId: string }[];
}

type Conflict = 'self' | 'repeated' | 'ineligible';
type Row = {
	tier: ApprovalTier;
	index: number;
	status: 'below' | 'approved' | 'missing' | 'assigned' | Conflict;
	approvedName?: string;
};

type Evaluation =
	| { state: 'unavailable' | 'invalid' }
	| {
			state: 'visible';
			policy: ActivePolicy;
			rows: Row[];
			pending: boolean;
			outcome: 'below' | 'complete' | 'missing' | 'ready' | Conflict;
			preview: RoutingPreview | null;
	  };

function validId(id: string): boolean {
	return typeof id === 'string' && id.length > 0 && id.trim() === id;
}

function validAmount(value: number): boolean {
	// Keep cent precision when formatting the major-unit value with Intl.
	return Number.isSafeInteger(value) && value >= 0 && value < 2 ** 52;
}

function validTier(tier: ApprovalTier, previous: number): boolean {
	const ids = new Set<string>();
	return validId(tier.id) && !!tier.label.trim() &&
		validAmount(tier.thresholdMinor) && tier.thresholdMinor > previous &&
		tier.approvers.every(({ id, name }) => {
			if (!validId(id) || !name.trim() || ids.has(id)) return false;
			ids.add(id);
			return true;
		});
}

/** Check the entire chain, including linked references above the current amount,
 * before returning display data. A tombstone carries no request or scope fields. */
export function validatePolicy(
	context: PolicyContext | undefined,
	policy: PolicySnapshot | undefined,
	selections: readonly string[] = [],
): Evaluation {
	if (context?.canPreview !== true || policy?.kind !== 'active' ||
		!validId(context.tenantId) || context.tenantId !== policy.tenantId ||
		!validId(context.companyId) || context.companyId !== policy.companyId ||
		!validId(context.identityId) || context.identityId !== policy.identityId ||
		policy.tiers.some((tier) => tier.access !== 'active')) {
		return { state: 'unavailable' };
	}

	const invalid = { state: 'invalid' } as const;
	if (!validId(policy.requestId) || !validId(policy.revision) || !validId(policy.requesterId) ||
		!policy.subject.trim() || !['CNY', 'EUR', 'USD'].includes(policy.currency) ||
		!Number.isSafeInteger(policy.createdAtMs) || Math.abs(policy.createdAtMs) > 8.64e15 ||
		!validAmount(policy.amountMinor) || policy.tiers.length === 0) return invalid;

	const rows: Row[] = [];
	const tierIds = new Set<string>();
	const used = new Set<string>();
	const locked = new Set([policy.requesterId]);
	const assignments: RoutingPreview['assignments'] = [];
	let conflict: Conflict | undefined;
	let missing = false;
	let pending = false;
	for (const [index, tier] of policy.tiers.entries()) {
		if (tierIds.has(tier.id) || !validTier(tier, policy.tiers[index - 1]?.thresholdMinor ?? -1)) {
			return invalid;
		}
		tierIds.add(tier.id);
		if (tier.thresholdMinor > policy.amountMinor) {
			if (tier.approvedById !== undefined) return invalid;
			rows.push({ tier, index, status: 'below' });
			continue;
		}

		// Recorded decisions must form a contiguous prefix of the required tiers.
		if (tier.approvedById !== undefined) {
			const id = tier.approvedById;
			const person = tier.approvers.find((candidate) => candidate.id === id);
			if (pending || !person || locked.has(id)) return invalid;
			locked.add(id);
			rows.push({ tier, index, status: 'approved', approvedName: person.name });
			continue;
		}

		// A draft cannot resolve a tier with no candidates outside the fixed exclusions.
		if (!tier.approvers.some(({ id }) => !locked.has(id))) return invalid;
		pending = true;
		const id = selections[index];
		if (!id) {
			missing = true;
			rows.push({ tier, index, status: 'missing' });
			continue;
		}
		let reason: Conflict | undefined;
		if (!tier.approvers.some((person) => person.id === id)) reason = 'ineligible';
		else if (id === policy.requesterId) reason = 'self';
		else if (locked.has(id) || used.has(id)) reason = 'repeated';
		if (reason) {
			conflict ??= reason;
			rows.push({ tier, index, status: reason });
			continue;
		}
		used.add(id);
		rows.push({ tier, index, status: 'assigned' });
		assignments.push({ tierId: tier.id, approverId: id });
	}

	const outcome = pending
		? conflict ?? (missing ? 'missing' : 'ready')
		: rows[0].status === 'below' ? 'below' : 'complete';
	const preview = outcome === 'ready'
		? { requestId: policy.requestId, revision: policy.revision, assignments }
		: null;
	return { state: 'visible', policy, rows, pending, outcome, preview };
}
