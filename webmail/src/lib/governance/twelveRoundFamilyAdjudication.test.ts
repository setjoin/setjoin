import { describe, expect, it } from 'vitest';
import {
	adjudicateTwelveRoundFamilies as adjudicate,
	type DowngradeProposal,
	type FamilyCandidate,
	type FamilyReview,
	type TwelveRoundDossier
} from './twelveRoundFamilyAdjudication';

// Fictional source numbers and references. No fixture stands for a reviewed product.
function original(n: number, change: Partial<FamilyCandidate> = {}): FamilyCandidate {
	return {
		originalId: `F-${String(n).padStart(3, '0')}`,
		title: `Family ${n}`,
		sourceRef: `table/row-${n}`,
		kind: 'feature',
		requiresDevice: false,
		...change
	};
}

function proposal(n: number, change: Partial<DowngradeProposal> = {}): DowngradeProposal {
	return {
		originalId: original(n).originalId,
		sourceRef: `proposals/row-${n}`,
		impact: 'reduce-scope',
		proposal: 'Desktop preview only',
		rationale: 'Mobile preview needs separate work',
		...change
	};
}

function review(change: Partial<FamilyReview> = {}): FamilyReview {
	return {
		originalId: 'F-001',
		scope: 'Desktop and mobile preview',
		evidenceKind: 'source-comparison',
		evidenceRef: 'comparison/preview-1',
		expected: 'Open on both platforms',
		actual: 'Only desktop is documented',
		difference: 'Mobile support is undocumented',
		rationale: 'Keep the original scope for review',
		recommendation: 'adopt',
		...change
	};
}

const originals = Array.from({ length: 65 }, (_, i) => original(i + 1));
const downgrades = Array.from({ length: 17 }, (_, i) => proposal(i + 1));
const dossier: TwelveRoundDossier = {
	ownerId: 'product-owner',
	originals,
	firstRound: { sourceRef: 'first-round', originalIds: ['F-1', 'F-064'] },
	stillUnverified: { sourceRef: 'open-questions', originalIds: ['F-003', 'F-018'] },
	downgrades,
	reviews: [review()]
};

function findRow(report: ReturnType<typeof adjudicate>, id = 'F-001') {
	const row = report.rows.find(item => item.candidate.originalId === id);
	if (!row) throw new Error(`Missing fixture row ${id}`);
	return row;
}

function approve(draft: FamilyReview, input = dossier) {
	const report = adjudicate({ ...input, reviews: [draft] });
	const target = findRow(report, draft.originalId).ownerTarget;
	if (!target) throw new Error('Fixture is not ready for owner review');
	const ownerDecision = {
		ownerId: input.ownerId, receiptRef: `decisions/${draft.originalId}`, decision: 'approve', target
	} as const;
	return { ...draft, ownerDecision };
}

describe('J02 synthetic twelve-round review', () => {
	it('joins by exact original number across reordered tables and keeps coverage separate from acceptance', () => {
		const report = adjudicate({
			...dossier, originals: [...originals].reverse(), downgrades: [...downgrades].reverse()
		});
		expect(report.problems).toEqual([]);
		expect(report.rows).toHaveLength(65);
		expect(report.downgrades).toHaveLength(17);
		for (const candidate of originals) {
			expect(findRow(report, candidate.originalId).candidate.sourceRef).toBe(candidate.sourceRef);
		}
		expect(findRow(report)).toMatchObject({
			inFirstRound: false, status: 'pending', blockers: ['owner-approval-required'],
			downgrade: { sourceRef: 'proposals/row-1', rationale: proposal(1).rationale }
		});
		expect(findRow(report, 'F-064')).toMatchObject({ inFirstRound: true, status: 'reference-only' });
		expect(report.downgrades.filter(row => row.stillUnverified).map(row => row.originalId))
			.toEqual(['F-003']);
		expect(findRow(report, 'F-018').blockers).toContain('still-unverified');
		expect(report).toMatchObject({ commitments: [], enabled: false, comparison: 'untested', productPassed: false });
	});

	it('blocks incomplete, ambiguous and orphaned inputs even with a valid receipt for another row', () => {
		const signed = approve(review());
		const cases: readonly [Partial<TwelveRoundDossier>, string][] = [
			[{ originals: originals.slice(0, 64) }, 'expected-65-unique-originals'],
			[{ originals: [...originals.slice(0, 64), original(2)] }, 'expected-65-unique-originals'],
			[{ downgrades: downgrades.slice(1) }, 'expected-17-unique-downgrades'],
			[{ downgrades: [...downgrades.slice(0, 16), proposal(2)] }, 'expected-17-unique-downgrades'],
			[{ downgrades: [...downgrades.slice(0, 16), proposal(99)] }, 'unmatched-downgrade'],
			[{ reviews: [signed, review()] }, 'invalid-review-ids'],
			[{ reviews: [signed, review({ originalId: 'other' })] }, 'unmatched-review'],
			[{ firstRound: { sourceRef: ' ', originalIds: [] } }, 'invalid-first-round'],
			[{ firstRound: { ...dossier.firstRound, sourceRef: ' ' } }, 'invalid-first-round'],
			[{ stillUnverified: { sourceRef: 'ref', originalIds: ['a', 'a'] } }, 'invalid-unverified-list']
		];
		for (const [change, problem] of cases) {
			const result = adjudicate({ ...dossier, reviews: [signed], ...change });
			expect(result.problems).toContain(problem);
			expect(findRow(result).status).toBe('pending');
			expect(result.commitments).toEqual([]);
		}
	});

	it('withholds every approval for empty slots in otherwise complete input tables', () => {
		const signed = approve(review());
		const cases: readonly [Partial<TwelveRoundDossier>, string][] = [
			[{ originals: Array<FamilyCandidate>(1).concat(originals) }, 'expected-65-unique-originals'],
			[{ downgrades: Array<DowngradeProposal>(1).concat(downgrades) }, 'expected-17-unique-downgrades'],
			[{ reviews: Array<FamilyReview>(1).concat(signed) }, 'invalid-review-ids']
		];
		for (const [change, problem] of cases) {
			const result = adjudicate({ ...dossier, reviews: [signed], ...change });
			expect(result.problems).toEqual([problem]);
			expect(result.rows).toHaveLength(65);
			expect(result.rows.every(row => row.ownerTarget === null && row.status === 'pending')).toBe(true);
			expect(result.commitments).toEqual([]);
		}
	});

	it('requires first-round IDs even when the unverified checklist is empty', () => {
		const signed = approve(review());
		const input = {
			...dossier, reviews: [signed],
			stillUnverified: { ...dossier.stillUnverified, originalIds: [] }
		};
		const valid = adjudicate(input);
		expect(valid.problems).toEqual([]);
		expect(valid.commitments).toEqual([{ originalId: 'F-001', scope: signed.scope }]);

		for (const originalIds of [[], [''], [' '], Array<string>(1), '123' as unknown as string[]]) {
			const result = adjudicate({ ...input, firstRound: { ...dossier.firstRound, originalIds } });
			expect(result.problems).toEqual(['invalid-first-round']);
			expect(findRow(result)).toMatchObject({
				inFirstRound: null, status: 'pending', ownerTarget: null, blockers: ['invalid-dossier']
			});
			expect(result.commitments).toEqual([]);
		}
	});

	it('rejects the entire dossier when different families share a decision receipt', () => {
		const adopted = approve(review());
		const reduced = approve(review({ originalId: 'F-002', recommendation: 'accept-downgrade' }));
		const other = approve(review({ originalId: 'F-019' }));
		const reused = {
			...reduced, ownerDecision: { ...reduced.ownerDecision, receiptRef: adopted.ownerDecision.receiptRef }
		};
		const returned: FamilyReview = {
			...reused, ownerDecision: { ...reused.ownerDecision, decision: 'return' }
		};
		for (const reviews of [[adopted, other, reused], [reused, other, adopted], [adopted, other, returned]]) {
			const result = adjudicate({ ...dossier, reviews });
			expect(result.problems).toEqual(['duplicate-receipt-ref']);
			expect(result.reviews).toEqual(reviews);
			for (const { originalId } of reviews) {
				expect(findRow(result, originalId)).toMatchObject({
					status: 'pending', ownerTarget: null, blockers: ['invalid-dossier']
				});
			}
			expect(result.commitments).toEqual([]);
		}

		const corrected = adjudicate({ ...dossier, reviews: [reduced, other, adopted] });
		expect(corrected.problems).toEqual([]);
		expect(corrected.commitments).toEqual([
			{ originalId: 'F-001', scope: adopted.scope },
			{ originalId: 'F-002', scope: proposal(2).proposal },
			{ originalId: 'F-019', scope: other.scope }
		]);
	});

	it('keeps annotations, duplicates and first-round overlaps out of delivery scope', () => {
		const signed = approve(review());
		const rows = [
			original(1, { kind: 'license-note' }),
			original(2, { kind: 'version-note' }),
			original(3),
			original(4, { kind: 'duplicate', duplicateOf: 'F-005' }),
			original(5),
			original(6, { kind: 'duplicate', duplicateOf: 'F-006' }),
			original(7, { kind: 'unclassified' }),
			...originals.slice(7)
		];
		const result = adjudicate({ ...dossier, originals: rows, reviews: [signed] });
		for (const id of ['F-001', 'F-002', 'F-004', 'F-064']) {
			expect(findRow(result, id)).toMatchObject({ status: 'reference-only', ownerTarget: null });
		}
		expect(findRow(result, 'F-006').blockers).toContain('invalid-duplicate-link');
		expect(findRow(result, 'F-007').blockers).toContain('classification-required');
		expect(result.commitments).toEqual([]);
	});

	it('keeps an unrecognized runtime kind pending even with a prior feature approval', () => {
		const candidate = original(1, { kind: 'future-kind' as FamilyCandidate['kind'] });
		const result = adjudicate({
			...dossier, originals: [candidate, ...originals.slice(1)], reviews: [approve(review())]
		});
		expect(findRow(result)).toMatchObject({
			status: 'pending', blockers: ['classification-required'], ownerTarget: null
		});
		expect(result.commitments).toEqual([]);
	});

	it('retains open disputes and separates device and verification holds from weak evidence', () => {
		const disputed = review({ dispute: 'Mobile scope contested' });
		const result = adjudicate({
			...dossier,
			originals: [original(1, { requiresDevice: true }), original(2, { sourceRef: '' }), ...originals.slice(2)],
			reviews: [disputed, review({ originalId: 'F-003' })]
		});
		expect(result.devicePendingIds).toEqual(['F-001']);
		expect(findRow(result)).toMatchObject({
			status: 'pending', review: disputed, blockers: ['device-pending', 'open-dispute'], ownerTarget: null
		});
		expect(findRow(result, 'F-002').blockers).toContain('missing-original');
		expect(findRow(result, 'F-003').blockers).toEqual(['still-unverified']);
		for (const evidenceKind of ['installation', 'screenshot', 'mock', 'missing'] as const) {
			const weak = adjudicate({ ...dossier, reviews: [review({ evidenceKind })] });
			expect(findRow(weak)).toMatchObject({ ownerTarget: null, blockers: ['comparison-required'] });
		}
	});

	it('requires rationale, evidence and a complete account of the difference', () => {
		const incomplete = review({ scope: ' ', evidenceRef: '', expected: '', actual: '', difference: '', rationale: '' });
		const result = adjudicate({
			...dossier, reviews: [incomplete], downgrades: [proposal(1, { rationale: ' ' }), ...downgrades.slice(1)]
		});
		expect(findRow(result).blockers).toEqual([
			'incomplete-downgrade', 'comparison-required', 'missing:scope', 'missing:expected',
			'missing:actual', 'missing:difference', 'missing:rationale'
		]);
		expect(findRow(result).ownerTarget).toBeNull();
	});

	it('requires explicit approval of the current record by the designated owner', () => {
		const signed = approve(review({ dispute: 'Mobile scope contested', resolutionRef: 'resolution/2' }));
		const receipt = signed.ownerDecision;
		const invalid: readonly FamilyReview[] = [
			{ ...signed, ownerDecision: { ...receipt, ownerId: 'reviewer' } },
			{ ...signed, ownerDecision: { ...receipt, decision: 'return' } },
			{ ...signed, ownerDecision: { ...receipt, receiptRef: ' ' } },
			{ ...signed, scope: 'Desktop only' },
			{ ...signed, actual: 'Changed observation' },
			{ ...signed, resolutionRef: 'resolution/3' },
			{ ...signed, recommendation: 'accept-downgrade' }
		];
		for (const draft of invalid) {
			const result = adjudicate({ ...dossier, reviews: [draft] });
			expect(findRow(result).blockers).toContain('owner-approval-required');
			expect(result.commitments).toEqual([]);
		}
		const accepted = adjudicate({ ...dossier, reviews: [signed] });
		expect(accepted.commitments).toEqual([{ originalId: 'F-001', scope: signed.scope }]);
		expect(accepted.productPassed).toBe(false);
		expect(findRow(accepted).review?.dispute).toBe(signed.dispute);
	});

	it('limits commitments to adopted scope and invalidates approval after a proposal edit', () => {
		const draft = review({ recommendation: 'accept-downgrade' });
		const signed = approve(draft);
		const result = adjudicate({ ...dossier, reviews: [signed] });
		expect(result.commitments).toEqual([{ originalId: 'F-001', scope: proposal(1).proposal }]);
		for (const impact of ['exclude', 'defer'] as const) {
			const input = { ...dossier, downgrades: [proposal(1, { impact }), ...downgrades.slice(1)] };
			const stale = adjudicate({ ...input, reviews: [signed] });
			expect(findRow(stale).status).toBe('pending');
			const updated = adjudicate({ ...input, reviews: [approve(draft, input)] });
			expect(findRow(updated).status).toBe(impact === 'exclude' ? 'excluded' : 'deferred');
			expect(updated.commitments).toEqual([]);
		}
		const declined = adjudicate({ ...dossier, reviews: [approve(review({ recommendation: 'decline' }))] });
		expect(findRow(declined).status).toBe('declined');
		expect(declined.commitments).toEqual([]);
	});

	it('freezes nested output snapshots without freezing caller records', () => {
		const source = { ...original(1) };
		const signed = approve(review());
		const result = adjudicate({ ...dossier, originals: [source, ...originals.slice(1)], reviews: [signed] });
		source.title = 'Edited later';
		const row = findRow(result);
		expect(row.candidate.title).toBe('Family 1');
		for (const value of [
			result, result.rows, result.problems, result.devicePendingIds, result.downgrades, result.reviews,
			row, row.blockers, row.candidate, row.downgrade, row.review, row.review?.ownerDecision,
			result.commitments, ...result.commitments
		]) expect(Object.isFrozen(value)).toBe(true);
	});
});
