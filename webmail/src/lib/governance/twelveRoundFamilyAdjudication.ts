import { SvelteMap, SvelteSet } from 'svelte/reactivity';

// J02 Stage 0. Original numbers are opaque keys, including any leading zeroes.
const classifiedKinds = Object.freeze(['feature', 'version-note', 'license-note', 'duplicate'] as const);

export type FamilyCandidate = Readonly<{
	originalId: string;
	title: string;
	sourceRef: string;
	kind: (typeof classifiedKinds)[number] | 'unclassified';
	duplicateOf?: string;
	requiresDevice: boolean;
}>;

export type DowngradeProposal = Readonly<{
	originalId: string;
	sourceRef: string;
	impact: 'reduce-scope' | 'defer' | 'exclude';
	proposal: string;
	rationale: string;
}>;

type OwnerDecision = Readonly<{
	ownerId: string;
	decision: 'approve' | 'return';
	receiptRef: string;
	target: string;
}>;

export type FamilyReview = Readonly<{
	originalId: string;
	scope: string;
	evidenceKind: 'source-comparison' | 'installation' | 'screenshot' | 'mock' | 'missing';
	evidenceRef: string;
	expected: string;
	actual: string;
	difference: string;
	rationale: string;
	dispute?: string;
	resolutionRef?: string;
	recommendation: 'adopt' | 'accept-downgrade' | 'decline';
	ownerDecision?: OwnerDecision;
}>;

type Checklist = Readonly<{ sourceRef: string; originalIds: readonly string[] }>;

export type TwelveRoundDossier = Readonly<{
	ownerId: string;
	// The candidate extract of the original table. The checklists may cover other rows too.
	originals: readonly FamilyCandidate[];
	firstRound: Checklist;
	stillUnverified: Checklist;
	downgrades: readonly DowngradeProposal[];
	reviews: readonly FamilyReview[];
}>;

function present(value: string | undefined): boolean {
	return typeof value === 'string' && value.trim().length > 0;
}

function validIds(ids: readonly string[]): boolean {
	if (!Array.isArray(ids)) return false;
	// Array.every skips holes, which would let an empty slot count as a first-round ID.
	for (const id of ids) {
		if (!present(id) || id !== id.trim()) return false;
	}
	return new SvelteSet(ids).size === ids.length;
}

function checklistIds(list: Checklist): ReadonlySet<string> | null {
	return present(list.sourceRef) && validIds(list.originalIds) ? new SvelteSet(list.originalIds) : null;
}

function snapshotReview({ ownerDecision, ...review }: FamilyReview) {
	return Object.freeze({
		...review,
		ownerDecision: ownerDecision ? Object.freeze({ ...ownerDecision }) : null
	});
}

function checkReview(review: ReturnType<typeof snapshotReview>, proposal?: DowngradeProposal) {
	const blockers: string[] = [];
	if (review.evidenceKind !== 'source-comparison' || !present(review.evidenceRef)) {
		blockers.push('comparison-required');
	}
	for (const field of ['scope', 'expected', 'actual', 'difference', 'rationale'] as const) {
		if (!present(review[field])) blockers.push(`missing:${field}`);
	}
	if (present(review.dispute) && !present(review.resolutionRef)) blockers.push('open-dispute');
	if (review.recommendation === 'accept-downgrade' && !proposal) blockers.push('no-downgrade');
	if (!['adopt', 'accept-downgrade', 'decline'].includes(review.recommendation)) {
		blockers.push('unknown-recommendation');
	}
	return blockers;
}

function checkCandidate(
	candidate: FamilyCandidate,
	originals: ReadonlyMap<string, FamilyCandidate>,
	firstRound: ReadonlySet<string> | null,
	downgrade?: DowngradeProposal
) {
	const blockers: string[] = [];
	const { kind, duplicateOf } = candidate;
	if (!present(candidate.sourceRef) || !present(candidate.title)) blockers.push('missing-original');
	if (!classifiedKinds.some(allowed => allowed === kind)) blockers.push('classification-required');
	if (kind === 'duplicate') {
		const canonical = duplicateOf ? originals.get(duplicateOf) : undefined;
		if (!duplicateOf || !(canonical ? canonical.kind === 'feature' : firstRound?.has(duplicateOf))) {
			blockers.push('invalid-duplicate-link');
		}
	} else if (duplicateOf !== undefined) {
		blockers.push('conflicting-duplicate-link');
	}
	if (candidate.requiresDevice !== false) blockers.push('device-pending');
	if (downgrade && (!present(downgrade.sourceRef) || !present(downgrade.rationale) ||
		!present(downgrade.proposal) || !['reduce-scope', 'defer', 'exclude'].includes(downgrade.impact))) {
		blockers.push('incomplete-downgrade');
	}
	return blockers;
}

function approvedStatus(recommendation: FamilyReview['recommendation'], downgrade?: DowngradeProposal) {
	if (recommendation === 'decline') return 'declined';
	if (recommendation === 'adopt') return 'adopted';
	if (downgrade?.impact === 'reduce-scope') return 'reduced';
	if (downgrade?.impact === 'defer') return 'deferred';
	if (downgrade?.impact === 'exclude') return 'excluded';
	return 'pending';
}

/** Compare synthetic records by original number. A target binds a decision to the
 * exact material reviewed locally. Authenticating the owner requires a server. */
export function adjudicateTwelveRoundFamilies(input: TwelveRoundDossier) {
	const { firstRound, stillUnverified, ownerId } = input;
	// Keep empty slots out of joins, but count them as errors even in an otherwise full batch.
	const originals = input.originals.filter(row => row != null);
	const ids = originals.map(row => row.originalId);
	const originalById = new SvelteMap(originals.map(row => [row.originalId, row] as const));
	const firstRoundIds = firstRound.originalIds?.length ? checklistIds(firstRound) : null;
	const unverifiedIds = checklistIds(stillUnverified);
	const problems: string[] = [];
	if (ids.length !== 65 || ids.length !== input.originals.length || !validIds(ids)) {
		problems.push('expected-65-unique-originals');
	}
	if (!firstRoundIds) problems.push('invalid-first-round');
	if (!unverifiedIds) problems.push('invalid-unverified-list');

	const downgrades = Object.freeze(input.downgrades.filter(row => row != null).map(proposal => Object.freeze({
		...proposal,
		matched: originalById.has(proposal.originalId),
		stillUnverified: unverifiedIds?.has(proposal.originalId) ?? null
	})));
	if (downgrades.length !== 17 || downgrades.length !== input.downgrades.length ||
		!validIds(downgrades.map(row => row.originalId))) {
		problems.push('expected-17-unique-downgrades');
	}
	if (downgrades.some(row => !row.matched)) problems.push('unmatched-downgrade');
	const reviews = Object.freeze(input.reviews.filter(row => row != null).map(snapshotReview));
	if (reviews.length !== input.reviews.length || !validIds(reviews.map(row => row.originalId))) {
		problems.push('invalid-review-ids');
	}
	if (reviews.some(row => !originalById.has(row.originalId))) problems.push('unmatched-review');
	// As in j02_candidate_audit::verify, check the whole batch before applying any decision.
	const receiptRefs = reviews.flatMap(({ ownerDecision }) => ownerDecision ? [ownerDecision.receiptRef] : []);
	if (new SvelteSet(receiptRefs).size !== receiptRefs.length) problems.push('duplicate-receipt-ref');

	const rows = originals.map(original => {
		const candidate = Object.freeze({ ...original });
		const { originalId, kind } = candidate;
		const inFirstRound = firstRoundIds?.has(originalId) ?? null;
		const unverified = unverifiedIds?.has(originalId) ?? null;
		const downgrade = downgrades.find(row => row.originalId === originalId);
		const review = reviews.find(row => row.originalId === originalId) ?? null;
		const blockers = checkCandidate(candidate, originalById, firstRoundIds, downgrade);
		if (problems.length) blockers.push('invalid-dossier');
		if (unverified) blockers.push('still-unverified');

		const eligible = kind === 'feature' && inFirstRound === false;
		if (review) blockers.push(...checkReview(review, downgrade));
		else if (eligible) blockers.push('missing-review');
		if (eligible && !present(ownerId)) blockers.push('missing-owner');

		// Project fields in a fixed order. A changed proposal, dispute or outcome needs fresh approval.
		const ownerTarget = eligible && review && !blockers.length ? JSON.stringify([
			ownerId, originalId, candidate.title, candidate.sourceRef, firstRound.sourceRef,
			stillUnverified.sourceRef, downgrade?.sourceRef, downgrade?.impact, downgrade?.proposal,
			downgrade?.rationale, review.scope, review.evidenceRef, review.expected, review.actual,
			review.difference, review.rationale, review.dispute, review.resolutionRef, review.recommendation
		]) : null;
		const decision = review?.ownerDecision;
		const approved = ownerTarget !== null && decision?.decision === 'approve' &&
			decision.ownerId === ownerId && present(decision.receiptRef) && decision.target === ownerTarget;
		if (ownerTarget && !approved) blockers.push('owner-approval-required');
		const status = approved && review ? approvedStatus(review.recommendation, downgrade)
			: blockers.length ? 'pending' : 'reference-only';
		return Object.freeze({
			candidate, inFirstRound, unverified, downgrade, review, ownerTarget, status,
			blockers: Object.freeze(blockers)
		});
	});

	const commitments = rows.flatMap(({ candidate, status, review, downgrade }) => {
		const scope = status === 'adopted' ? review?.scope : status === 'reduced' ? downgrade?.proposal : null;
		return scope ? [Object.freeze({ originalId: candidate.originalId, scope })] : [];
	});
	return Object.freeze({
		ownerId, firstRoundRef: firstRound.sourceRef, unverifiedRef: stillUnverified.sourceRef,
		problems: Object.freeze(problems), rows: Object.freeze(rows), downgrades, reviews,
		devicePendingIds: Object.freeze(originals.filter(row => row.requiresDevice).map(row => row.originalId)),
		commitments: Object.freeze(commitments),
		enabled: false, comparison: 'untested', productPassed: false
	} as const);
}
