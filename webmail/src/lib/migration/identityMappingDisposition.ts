// H04 Stage 0. Synthetic snapshots only. A reviewed plan grants no live access.
const accessLevels = ['none', 'read', 'edit', 'owner'] as const;
type Access = (typeof accessLevels)[number];
type Disposition = 'keep' | 'convert' | 'resend' | 'source-read-only' | 'block';

/** Each decision describes the exact terms reviewed in one inventory revision. */
interface Review {
	readonly scopeId: string;
	readonly sourceId: string;
	readonly targetId: string | null;
	readonly decision: 'approved' | 'pending' | 'rejected';
	readonly evidenceId: string;
}

export interface SourceIdentity {
	readonly sourceId: string;
	readonly displayName: string;
	readonly state: 'active' | 'expired-guest' | 'deleted' | 'orphaned';
	readonly sourceAccess: Access;
	readonly mapping: (Review & {
		readonly adminId: string;
		readonly basis: 'stable-id' | 'display-name';
		readonly ceiling: Access;
	}) | null;
}

export interface SourceCustody {
	readonly custodianId: string;
	readonly custodianActive: boolean;
	readonly approvedByAdminId: string | null;
	/** Opaque entry in the synthetic source inventory. Never dereferenced here. */
	readonly lookupId: string;
	readonly verifiedItemId: string;
	readonly verificationId: string;
	readonly access: Access;
	readonly reviewOn: string;
}

export interface MigrationItem {
	readonly itemId: string;
	readonly sourceId: string;
	/** Accountable owner, including for material left by a deleted principal. */
	readonly ownerId: string;
	readonly eligibility: 'migratable' | 'unmigratable' | 'unknown-protection';
	readonly sourceAccess: Access;
	readonly effectiveTargetAccess: Access;
	readonly ownerReview: (Review & {
		readonly ownerId: string;
		readonly itemId: string;
		readonly action: Disposition;
		readonly access: Access;
		readonly custody: SourceCustody | null;
	}) | null;
}

export interface MigrationInventory {
	readonly scopeId: string;
	readonly asOf: string;
	readonly identities: readonly SourceIdentity[];
	readonly items: readonly MigrationItem[];
}

type Finding =
	| 'invalid-inventory' | 'source-conflict' | 'target-conflict' | 'name-only'
	| 'inactive-source' | 'invalid-access' | 'review-mismatch' | 'rejected'
	| 'pending' | 'duplicate-item' | 'missing-identity' | 'unknown-protection'
	| 'explicit-block' | 'source-only-required' | 'invalid-custody';

interface MappingResult {
	readonly sourceId: string;
	readonly state: SourceIdentity['state'];
	readonly adminId: string | null;
	readonly basis: NonNullable<SourceIdentity['mapping']>['basis'] | null;
	readonly issue: Finding | null;
	readonly targetId: string | null;
	readonly ceiling: Access;
	readonly evidenceId: string | null;
}

function validId(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]*$/.test(value);
}

function validDay(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const day = new Date(value);
	return Number.isFinite(day.getTime()) && day.toISOString().slice(0, 10) === value;
}

function within(access: Access, limit: Access): boolean {
	const rank = accessLevels.indexOf(access);
	return rank >= 0 && rank <= accessLevels.indexOf(limit);
}

function duplicates(ids: readonly (string | null)[]): ReadonlySet<string> {
	const seen = new Set<string>();
	const conflicts = new Set<string>();
	for (const id of ids) {
		if (id === null) continue;
		if (seen.has(id)) conflicts.add(id);
		seen.add(id);
	}
	return conflicts;
}

function checkReview(review: Review, scopeId: string, sourceId: string): Finding | null {
	if (review.scopeId !== scopeId || review.sourceId !== sourceId) return 'review-mismatch';
	if (review.decision === 'rejected') return 'rejected';
	if (review.decision !== 'approved' || !validId(review.evidenceId)) return 'pending';
	return null;
}

function checkIdentity(
	source: SourceIdentity, scopeId: string, sources: ReadonlySet<string>, targets: ReadonlySet<string>
): Finding | null {
	const { sourceId, mapping, state } = source;
	if (!validId(sourceId) || !['active', 'expired-guest', 'deleted', 'orphaned'].includes(state)) {
		return 'invalid-inventory';
	}
	if (sources.has(sourceId)) return 'source-conflict';
	if (!mapping) return 'pending';
	if (mapping.targetId !== null && targets.has(mapping.targetId)) return 'target-conflict';
	if (mapping.basis !== 'stable-id') return 'name-only';
	if (mapping.targetId !== null) {
		if (!validId(mapping.targetId)) return 'invalid-inventory';
		if (state !== 'active') return 'inactive-source';
		if (mapping.ceiling === 'none') return 'invalid-access';
	} else if (mapping.ceiling !== 'none') return 'invalid-access';
	if (!within(mapping.ceiling, source.sourceAccess)) return 'invalid-access';
	if (!validId(mapping.adminId)) return 'pending';
	return checkReview(mapping, scopeId, sourceId);
}

function checkCustody(custody: SourceCustody | null, itemId: string, asOf: string): Finding | null {
	if (!custody || custody.custodianActive !== true || !validId(custody.custodianId) || !validId(custody.lookupId)
		|| custody.access !== 'read' || !validDay(custody.reviewOn) || custody.reviewOn <= asOf) {
		return 'invalid-custody';
	}
	if (custody.verifiedItemId !== itemId) return 'invalid-custody';
	if (!custody.approvedByAdminId || !validId(custody.approvedByAdminId) || !validId(custody.verificationId)) {
		return 'pending';
	}
	return null;
}

function checkItem(
	item: MigrationItem, mapping: MappingResult, scopeId: string, asOf: string
): Finding | null {
	const { ownerReview, itemId, effectiveTargetAccess, eligibility } = item;
	if (mapping.issue) return mapping.issue;
	if (eligibility === 'unknown-protection') return 'unknown-protection';
	if (eligibility !== 'migratable' && eligibility !== 'unmigratable') return 'invalid-inventory';
	if (!ownerReview) return 'pending';
	const { action, custody } = ownerReview;
	if (action === 'block') return 'explicit-block';
	if (!validId(item.ownerId) || ownerReview.ownerId !== item.ownerId || ownerReview.itemId !== itemId
		|| ownerReview.access !== effectiveTargetAccess) return 'review-mismatch';
	if (!within(effectiveTargetAccess, mapping.ceiling) || !within(effectiveTargetAccess, item.sourceAccess)) {
		return 'invalid-access';
	}
	if (action === 'source-read-only') {
		if (ownerReview.targetId !== null || effectiveTargetAccess !== 'none') return 'invalid-access';
		const issue = checkCustody(custody, itemId, asOf);
		if (issue) return issue;
	} else {
		if (!['keep', 'convert', 'resend'].includes(action) || custody !== null) return 'invalid-inventory';
		if (eligibility !== 'migratable' || mapping.targetId === null) return 'source-only-required';
		if (ownerReview.targetId !== mapping.targetId) return 'review-mismatch';
		if (effectiveTargetAccess === 'none') return 'invalid-access';
	}
	return checkReview(ownerReview, scopeId, item.sourceId);
}

/** Preserve every input slot, including both sides of a conflict. Never choose a first match. */
export function assessIdentityMappingDisposition(inventory: MigrationInventory) {
	const { scopeId, asOf, identities, items } = inventory;
	const validScope = validId(scopeId) && validDay(asOf);
	const sources = duplicates(identities.map(row => row.sourceId));
	const targets = duplicates(identities.map(row => row.mapping?.targetId ?? null));
	const repeatedItems = duplicates(items.map(row => row.itemId));
	const mappings = identities.map((source): MappingResult => {
		const issue = validScope ? checkIdentity(source, scopeId, sources, targets) : 'invalid-inventory';
		return Object.freeze({
			sourceId: source.sourceId, state: source.state, issue,
			adminId: source.mapping?.adminId ?? null,
			basis: source.mapping?.basis ?? null,
			targetId: issue ? null : source.mapping?.targetId ?? null,
			ceiling: issue ? 'none' : source.mapping?.ceiling ?? 'none',
			evidenceId: source.mapping?.evidenceId ?? null
		});
	});
	const bySource = new Map(mappings.map(row => [row.sourceId, row] as const));
	const dispositions = items.map(item => {
		const { itemId, sourceId, ownerReview } = item;
		const mapping = bySource.get(sourceId);
		let issue: Finding | null;
		if (!validScope || !validId(itemId) || !validId(sourceId)) issue = 'invalid-inventory';
		else if (repeatedItems.has(itemId)) issue = 'duplicate-item';
		else if (!mapping) issue = 'missing-identity';
		else issue = checkItem(item, mapping, scopeId, asOf);

		const custody = issue ? null : ownerReview?.custody;
		return Object.freeze({
			itemId, sourceId, ownerId: item.ownerId, issue,
			requested: ownerReview?.action ?? null,
			disposition: issue ? 'block' : ownerReview?.action ?? 'block',
			targetId: issue ? null : ownerReview?.targetId ?? null,
			access: issue ? 'none' : item.effectiveTargetAccess,
			evidenceId: ownerReview?.evidenceId ?? null,
			custody: custody ? Object.freeze<SourceCustody>({
				custodianId: custody.custodianId,
				custodianActive: custody.custodianActive,
				approvedByAdminId: custody.approvedByAdminId,
				lookupId: custody.lookupId,
				verifiedItemId: custody.verifiedItemId,
				verificationId: custody.verificationId,
				access: custody.access,
				reviewOn: custody.reviewOn
			}) : null
		});
	});
	return Object.freeze({
		scopeId, asOf,
		mappings: Object.freeze(mappings),
		dispositions: Object.freeze(dispositions),
		cutoverBlocked: dispositions.length === 0 || mappings.some(row => row.issue !== null)
			|| [...dispositions].some(row => !row || row.issue !== null),
		comparison: 'pending' as const
	});
}
