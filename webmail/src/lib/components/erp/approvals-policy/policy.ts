import { untrack } from 'svelte';
import { SvelteMap, SvelteSet } from 'svelte/reactivity';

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
	thresholdMinor: bigint;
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
	amountMinor: bigint;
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

function validAmount(value: unknown): boolean {
	return typeof value === 'bigint' && value >= 0n;
}

function hasTierAccess(tiers: readonly ApprovalTier[]): boolean {
	if (!Array.isArray(tiers)) return false;
	for (const tier of tiers) {
		if (tier?.access !== 'active') return false;
	}
	return true;
}

function validTier(tier: ApprovalTier, previous: bigint): boolean {
	if (!validId(tier.id) || typeof tier.label !== 'string' || !tier.label.trim() ||
		!validAmount(tier.thresholdMinor) || tier.thresholdMinor <= previous ||
		!Array.isArray(tier.approvers)) return false;

	const ids = new SvelteSet<string>();
	for (const person of tier.approvers) {
		if (!validId(person?.id) || typeof person.name !== 'string' || !person.name.trim() ||
			ids.has(person.id)) return false;
		// Validation runs in a derived. Keep only the local collection writes untracked.
		untrack(() => ids.add(person.id));
	}
	return true;
}

/** Only the requester and recorded signers are fixed. A draft can still be edited. */
function hasDistinctApprovers(tiers: readonly ApprovalTier[], locked: ReadonlySet<string>): boolean {
	const matched = new SvelteMap<string, ApprovalTier>();

	function assign(tier: ApprovalTier, visited: Set<string>): boolean {
		for (const { id } of tier.approvers) {
			if (locked.has(id) || visited.has(id)) continue;
			untrack(() => visited.add(id));
			// Free this approver if their current tier can use someone else.
			const current = matched.get(id);
			if (current && !assign(current, visited)) continue;
			untrack(() => matched.set(id, tier));
			return true;
		}
		return false;
	}

	return tiers.every((tier) => assign(tier, new SvelteSet<string>()));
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
		!hasTierAccess(policy.tiers)) {
		return { state: 'unavailable' };
	}

	const invalid = { state: 'invalid' } as const;
	if (!validId(policy.requestId) || !validId(policy.revision) || !validId(policy.requesterId) ||
		typeof policy.subject !== 'string' || !policy.subject.trim() ||
		!['CNY', 'EUR', 'USD'].includes(policy.currency) ||
		!Number.isSafeInteger(policy.createdAtMs) || Math.abs(policy.createdAtMs) > 8.64e15 ||
		!validAmount(policy.amountMinor) || policy.tiers.length === 0) return invalid;

	const rows: Row[] = [];
	const tierIds = new SvelteSet<string>();
	const used = new SvelteSet<string>();
	const locked = new SvelteSet([policy.requesterId]);
	const assignments: RoutingPreview['assignments'] = [];
	let conflict: Conflict | undefined;
	let missing = false;
	const pendingTiers: ApprovalTier[] = [];
	for (const [index, tier] of policy.tiers.entries()) {
		if (tierIds.has(tier.id) || !validTier(tier, policy.tiers[index - 1]?.thresholdMinor ?? -1n)) {
			return invalid;
		}
		untrack(() => tierIds.add(tier.id));
		if (tier.thresholdMinor > policy.amountMinor) {
			if (tier.approvedById !== undefined) return invalid;
			rows.push({ tier, index, status: 'below' });
			continue;
		}

		// Recorded decisions must form a contiguous prefix of the required tiers.
		if (tier.approvedById !== undefined) {
			const id = tier.approvedById;
			const person = tier.approvers.find((candidate) => candidate.id === id);
			if (pendingTiers.length > 0 || !person || locked.has(id)) return invalid;
			untrack(() => locked.add(id));
			rows.push({ tier, index, status: 'approved', approvedName: person.name });
			continue;
		}

		pendingTiers.push(tier);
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
		untrack(() => used.add(id));
		rows.push({ tier, index, status: 'assigned' });
		assignments.push({ tierId: tier.id, approverId: id });
	}

	if (!hasDistinctApprovers(pendingTiers, locked)) return invalid;
	const pending = pendingTiers.length > 0;
	const outcome = pending
		? conflict ?? (missing ? 'missing' : 'ready')
		: rows[0].status === 'below' ? 'below' : 'complete';
	const preview = outcome === 'ready'
		? { requestId: policy.requestId, revision: policy.revision, assignments }
		: null;
	return { state: 'visible', policy, rows, pending, outcome, preview };
}
