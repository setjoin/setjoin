import { SvelteDate } from 'svelte/reactivity';

// J03 Stage 0. Slots identify the frozen population, never the order of submissions.
export const rollingAuditSize = 68;

export type AuditWindow = Readonly<{ finalRound: number; asOf: string }>;
export type AuditDecision = 'propose' | 'observe' | 'exclude' | 'duplicate';

export type OwnerReview = Readonly<{
	ownerId: string;
	receiptRef: string;
	decidedOn: string;
	decision: AuditDecision;
	target: string;
}>;

export type RollingCandidate = Readonly<{
	slot: number;
	round: number;
	kind: 'version' | 'service-change' | 'preview';
	product: string;
	scope: string;
	applicable?: boolean;
	changeId: string;
	source: 'public-ga' | 'public-preview' | 'tenant-admin' | 'independent' | 'retirement'
		| 'installation' | 'screenshot' | 'mock';
	sourceRef: string;
	publishedOn: string;
	verifiedOn: string;
	verified: boolean;
	fromVersion: string;
	toVersion: string;
	basis: string;
	expected: string;
	actual: string;
	difference: string;
	// null records a completed unique check. Omission leaves the check open.
	duplicateOf?: number | null;
	review?: OwnerReview;
}>;

function present(value: string): boolean {
	return typeof value === 'string' && value.trim().length > 0;
}

function calendarDay(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const day = new SvelteDate(value + 'T00:00:00Z');
	return Number.isFinite(day.getTime()) && day.toISOString().slice(0, 10) === value;
}

function identity(value: string): string {
	return value.normalize('NFKC').trim().toLowerCase();
}

// Within a release channel, a version and a service change can describe the same update.
function sameChange(a: RollingCandidate, b: RollingCandidate): boolean {
	return a.source === b.source &&
		identity(a.product) === identity(b.product) && identity(a.scope) === identity(b.scope) &&
		identity(a.changeId) === identity(b.changeId) &&
		a.fromVersion.trim() === b.fromVersion.trim() && a.toVersion.trim() === b.toVersion.trim();
}

function checkEvidence(row: RollingCandidate, window: AuditWindow): string[] {
	const issues: string[] = [];
	if (!Number.isSafeInteger(row.round) || row.round < 1 || row.round > window.finalRound) {
		issues.push('invalid-round');
	}
	if (![row.product, row.scope, row.changeId].every(present) || typeof row.applicable !== 'boolean') {
		issues.push('missing-applicability');
	}
	if (!['version', 'service-change', 'preview'].includes(row.kind) ||
		!['public-ga', 'public-preview', 'tenant-admin', 'independent', 'retirement'].includes(row.source)) {
		issues.push('unsupported-evidence');
	}
	if (row.kind === 'preview' && row.source === 'public-ga') issues.push('preview-ga-conflict');
	if (!present(row.sourceRef) || row.verified !== true) issues.push('unverified-source');
	if (!calendarDay(row.publishedOn) || !calendarDay(row.verifiedOn) ||
		row.publishedOn > row.verifiedOn || row.verifiedOn > window.asOf) {
		issues.push('invalid-source-dates');
	}
	if (!present(row.fromVersion) || !present(row.toVersion) ||
		row.fromVersion.trim() === row.toVersion.trim()) {
		issues.push('missing-version-delta');
	}
	if (![row.basis, row.expected, row.actual, row.difference].every(present)) {
		issues.push('incomplete-comparison');
	}
	if (row.duplicateOf === undefined) issues.push('unchecked-duplicate');
	return issues;
}

function choices(row: RollingCandidate, observationOnly: boolean): readonly AuditDecision[] {
	if (row.duplicateOf !== null) return ['duplicate'];
	if (!row.applicable || row.source === 'retirement') return ['exclude'];
	if (observationOnly || row.source !== 'public-ga') return ['observe', 'exclude'];
	return ['propose', 'observe', 'exclude'];
}

// A local review target detects edits. Only a server could authenticate a receipt.
function reviewTarget(row: RollingCandidate, finalRound: number): string {
	return JSON.stringify([
		finalRound, row.slot, row.round, row.kind, row.product, row.scope, row.applicable,
		row.changeId, row.source, row.sourceRef, row.publishedOn, row.verifiedOn, row.verified,
		row.fromVersion, row.toVersion, row.basis, row.expected, row.actual, row.difference,
		row.duplicateOf
	]);
}

function snapshot(row: RollingCandidate): RollingCandidate {
	const { review } = row;
	return Object.freeze({
		slot: row.slot,
		round: row.round,
		kind: row.kind,
		product: row.product,
		scope: row.scope,
		applicable: row.applicable,
		changeId: row.changeId,
		source: row.source,
		sourceRef: row.sourceRef,
		publishedOn: row.publishedOn,
		verifiedOn: row.verifiedOn,
		verified: row.verified,
		fromVersion: row.fromVersion,
		toVersion: row.toVersion,
		basis: row.basis,
		expected: row.expected,
		actual: row.actual,
		difference: row.difference,
		duplicateOf: row.duplicateOf,
		review: review && Object.freeze({
			ownerId: review.ownerId,
			receiptRef: review.receiptRef,
			decidedOn: review.decidedOn,
			decision: review.decision,
			target: review.target
		})
	});
}

export function adjudicateRollingAudit(candidates: readonly RollingCandidate[], window: AuditWindow) {
	const { finalRound, asOf } = window;
	const validWindow = Number.isSafeInteger(finalRound) && finalRound >= 2 && calendarDay(asOf);
	const slots = Array.from({ length: rollingAuditSize }, (): RollingCandidate[] => []);
	const outsideScope: RollingCandidate[] = [];
	for (const candidate of candidates) {
		if (candidate == null) continue;
		const { slot } = candidate;
		const bucket = Number.isInteger(slot) && slot >= 1 && slot <= rollingAuditSize
			? slots[slot - 1] : outsideScope;
		bucket.push(snapshot(candidate));
	}

	// A reference identifies a specific notice or section, not a whole release feed.
	const submissions = slots.flat();
	const prepared = slots.map((bucket) => {
		const row = bucket.length === 1 ? bucket[0] : undefined;
		const issues: string[] = [];
		if (!validWindow) issues.push('invalid-window');
		if (!row) {
			issues.push(bucket.length === 0 ? 'missing-candidate' : 'conflicting-slot');
		} else {
			issues.push(...checkEvidence(row, window));
			if (present(row.sourceRef) && submissions.some((other) =>
				other.source !== row.source && present(other.sourceRef) && other.sourceRef.trim() === row.sourceRef.trim()
			)) {
				issues.push('conflicting-source');
			}
		}
		return { row, issues, submissions: Object.freeze(bucket) };
	});

	// Resolve duplicate links against unambiguous, complete originals only.
	const originals = prepared.flatMap(({ row, issues }) =>
		row && !issues.length && row.duplicateOf === null ? [row] : []
	);
	const counts = { pending: 0, propose: 0, observe: 0, exclude: 0, duplicate: 0 };
	const rows = prepared.map(({ row, issues, submissions }, index) => {
		if (row && issues.length === 0) {
			const matches = originals.filter((other) => sameChange(row, other));
			if (matches.length !== 1 || matches[0].slot !== (row.duplicateOf ?? row.slot) ||
				matches[0].round > row.round) {
				issues.push('unresolved-duplicate');
			}
		}
		const observationOnly = !!row && validWindow &&
			(row.round === finalRound - 1 || row.round === finalRound);
		const target = row && !issues.length ? reviewTarget(row, finalRound) : null;
		const allowed: readonly AuditDecision[] = Object.freeze(row && target ? choices(row, observationOnly) : []);
		let verdict: AuditDecision | 'pending' = 'pending';
		if (row && target) {
			const review = row.review;
			if (!review || !present(review.ownerId) || !present(review.receiptRef) ||
				!calendarDay(review.decidedOn) || review.decidedOn < row.verifiedOn || review.decidedOn > asOf) {
				issues.push('owner-review-required');
			} else if (review.target !== target) {
				issues.push('stale-review');
			} else if (!allowed.includes(review.decision)) {
				issues.push('decision-outside-scope');
			} else {
				verdict = review.decision;
			}
		}
		counts[verdict]++;
		return Object.freeze({
			slot: index + 1, submissions, observationOnly, target, allowed,
			verdict, issues: Object.freeze(issues)
		});
	});
	return Object.freeze({
		asOf, finalRound, rows: Object.freeze(rows), counts: Object.freeze(counts),
		outsideScope: Object.freeze(outsideScope),
		scopeFrozen: true, newRequirements: 0, comparison: 'not-run', enabled: false
	} as const);
}
