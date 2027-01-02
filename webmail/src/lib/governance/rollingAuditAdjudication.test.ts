import { describe, expect, it } from 'vitest';
import {
	adjudicateRollingAudit,
	type AuditDecision,
	type RollingCandidate
} from './rollingAuditAdjudication';

const period = { finalRound: 6, asOf: '2024-06-15' } as const;

function candidate(slot: number, changes: Partial<RollingCandidate> = {}): RollingCandidate {
	return {
		slot, round: 4, kind: 'version', product: 'Mail', scope: 'Desktop',
		applicable: true, changeId: `change-${slot}`, source: 'public-ga',
		sourceRef: `fixture:release-${slot}`, publishedOn: '2024-06-01',
		verifiedOn: '2024-06-10', verified: true, fromVersion: '1.0', toVersion: '1.1',
		basis: 'Synthetic release note', expected: 'Manual refresh', actual: 'Automatic refresh',
		difference: 'Refresh trigger changed', duplicateOf: null, ...changes
	};
}

function reviewed(row: RollingCandidate, decision: AuditDecision, others: readonly RollingCandidate[] = []) {
	const draft = adjudicateRollingAudit([...others, row], period);
	const target = draft.rows[row.slot - 1]?.target;
	if (!target) throw new Error('Fixture needs a complete candidate before owner review');
	return {
		...row,
		review: {
			ownerId: 'synthetic-owner', receiptRef: `fixture:review-${row.slot}`,
			decidedOn: period.asOf, decision, target
		}
	};
}

describe('J03 rolling audit adjudication', () => {
	it('starts with 68 pending slots and never infers sign-off from complete evidence', () => {
		const empty = adjudicateRollingAudit([], period);
		expect(empty.rows).toHaveLength(68);
		expect(empty.rows.every((row) => row.issues.includes('missing-candidate'))).toBe(true);
		const full = adjudicateRollingAudit(Array.from({ length: 68 }, (_, i) => candidate(i + 1)), period);
		expect(full.counts).toEqual({ pending: 68, propose: 0, observe: 0, exclude: 0, duplicate: 0 });
		expect(full.rows.every((row) => row.issues.includes('owner-review-required'))).toBe(true);
		expect(full.counts).toEqual(empty.counts);
	});

	it('preserves conflicts and overflow without replacing missing slots or expanding scope', () => {
		const first = reviewed(candidate(1), 'propose');
		const result = adjudicateRollingAudit([
			candidate(69), first, candidate(0), candidate(1.5), first, reviewed(candidate(68), 'exclude')
		], period);
		expect(result.rows[0].issues).toEqual(['conflicting-slot']);
		expect(result.rows[0].submissions).toHaveLength(2);
		expect(result.outsideScope.map((item) => item.slot)).toEqual([69, 0, 1.5]);
		expect(result.counts).toEqual({ pending: 67, propose: 0, observe: 0, exclude: 1, duplicate: 0 });
	});

	it('keeps the final two rounds observation-only even with a proposal receipt', () => {
		const result = adjudicateRollingAudit([
			reviewed(candidate(1), 'propose'),
			reviewed(candidate(2, { round: 5 }), 'propose'),
			reviewed(candidate(3, { round: 6 }), 'observe'),
			reviewed(candidate(4, { round: 6 }), 'propose')
		], period);
		expect(result.rows.slice(0, 4).map((row) => row.observationOnly)).toEqual([false, true, true, true]);
		expect(result.rows[1].issues).toEqual(['decision-outside-scope']);
		expect(result.rows[3].allowed).not.toContain('propose');
		expect(result.counts).toEqual({ pending: 66, propose: 1, observe: 1, exclude: 0, duplicate: 0 });
		expect(result).toMatchObject({ scopeFrozen: true, newRequirements: 0, enabled: false, comparison: 'not-run' });
	});

	it('separates source channels, even for the same service change and version pair', () => {
		const change = candidate(1, { kind: 'service-change' });
		const rows = [
			reviewed(change, 'propose'),
			reviewed({ ...change, slot: 2, source: 'tenant-admin', sourceRef: 'fixture:notice' }, 'observe'),
			reviewed({ ...change, slot: 3, source: 'independent', sourceRef: 'fixture:report' }, 'propose'),
			reviewed({ ...change, slot: 4, source: 'public-preview', sourceRef: 'fixture:preview', kind: 'preview' }, 'observe'),
			reviewed({ ...change, slot: 5, source: 'retirement', sourceRef: 'fixture:retired' }, 'exclude'),
			reviewed(candidate(6, { applicable: false }), 'propose')
		];
		const result = adjudicateRollingAudit(rows, period);
		expect(result.counts).toEqual({ pending: 64, propose: 1, observe: 2, exclude: 1, duplicate: 0 });
		expect(result.rows.slice(1, 4).map((row) => row.allowed)).toEqual([
			['observe', 'exclude'], ['observe', 'exclude'], ['observe', 'exclude']
		]);
		expect(result.rows[4].allowed).toEqual(['exclude']);
		expect(result.rows[5].allowed).toEqual(['exclude']);
	});

	// J03 rolling_candidate_audit::Provenance::validate requires a case-sensitive
	// version difference before any disposition, even for observations and exclusions.
	it('withholds review targets for unchanged or incomplete versions across candidate kinds', () => {
		const signed = reviewed(candidate(1, { kind: 'service-change' }), 'propose');
		const rows = [
			{ ...signed, toVersion: '1.0' },
			candidate(2, {
				kind: 'service-change', changeId: signed.changeId, round: 5, duplicateOf: 1, toVersion: '1.0'
			}),
			candidate(3, { kind: 'preview', source: 'public-preview', toVersion: '1.0' }),
			candidate(4, { source: 'retirement', toVersion: '1.0' }),
			candidate(5, { kind: 'service-change', source: 'tenant-admin', toVersion: ' 1.0 ' }),
			candidate(6, { kind: 'service-change', fromVersion: ' ' }),
			candidate(7, { kind: 'preview', source: 'public-preview', toVersion: '' }),
			candidate(8, { kind: 'service-change', toVersion: '1.0' })
		];
		const result = adjudicateRollingAudit(rows, period);
		for (const row of result.rows.slice(0, rows.length)) {
			expect(row).toMatchObject({
				verdict: 'pending', issues: ['missing-version-delta'], target: null, allowed: []
			});
		}
		expect(result.counts).toEqual({ pending: 68, propose: 0, observe: 0, exclude: 0, duplicate: 0 });
	});

	it('requires a current owner decision for each case-sensitive service version pair', () => {
		const change = candidate(1, { kind: 'service-change', fromVersion: 'v2', toVersion: 'V2' });
		const draft = adjudicateRollingAudit([change], period).rows[0];
		expect(draft).toMatchObject({
			verdict: 'pending', issues: ['owner-review-required'], allowed: ['propose', 'observe', 'exclude']
		});
		const signed = reviewed(change, 'propose');
		expect(adjudicateRollingAudit([signed], period).rows[0].verdict).toBe('propose');
		const revised = { ...signed, toVersion: 'v3' };
		expect(adjudicateRollingAudit([revised], period).rows[0]).toMatchObject({
			verdict: 'pending', issues: ['stale-review']
		});
		const updated = adjudicateRollingAudit([reviewed(revised, 'observe')], period);
		expect(updated.counts).toEqual({ pending: 67, propose: 0, observe: 1, exclude: 0, duplicate: 0 });
	});

	it('keeps missing submissions and non-text references from interrupting unrelated reviews', () => {
		const ga = reviewed(candidate(1), 'propose');
		const notice = candidate(3, { source: 'tenant-admin', sourceRef: [ga.sourceRef] as unknown as string });
		const rows = Array<RollingCandidate>(3);
		rows[0] = ga;
		rows[2] = notice;
		const report = adjudicateRollingAudit(rows, period);
		expect(report.rows[0]).toMatchObject({ verdict: 'propose', issues: [] });
		expect(report.rows[1]).toMatchObject({ verdict: 'pending', issues: ['missing-candidate'] });
		expect(report.rows[2]).toMatchObject({
			verdict: 'pending', issues: ['unverified-source'], target: null, allowed: []
		});
		expect(report.counts).toEqual({ pending: 67, propose: 1, observe: 0, exclude: 0, duplicate: 0 });
	});

	it('holds both sides of a source reference labelled as two different channels', () => {
		const ga = reviewed(candidate(1), 'propose');
		const notice = reviewed(candidate(2, { source: 'tenant-admin', sourceRef: ga.sourceRef }), 'observe');
		const result = adjudicateRollingAudit([ga, notice], period);
		expect(result.counts.pending).toBe(68);
		expect(result.rows[0].issues).toEqual(['conflicting-source']);
		expect(result.rows[1].issues).toEqual(['conflicting-source']);
	});

	it('does not let a receipt compensate for unverified or incomplete evidence', () => {
		const signed = reviewed(candidate(1), 'propose');
		const invalid: readonly Partial<RollingCandidate>[] = [
			{ product: '' }, { scope: ' ' }, { applicable: undefined }, { changeId: '' },
			{ sourceRef: ' ' }, { verified: false }, { publishedOn: '2024-02-30' },
			{ publishedOn: { toString: null } as unknown as string },
			{ publishedOn: '2024-06-11' }, { verifiedOn: '2024-06-16' }, { fromVersion: '' },
			{ toVersion: '1.0' }, { kind: 'preview' }, { duplicateOf: undefined },
			{ basis: '' }, { expected: '' }, { actual: ' ' }, { difference: '' },
			{ source: 'installation' }, { source: 'screenshot' }, { source: 'mock' },
			{ round: 0 }, { round: 2.5 }, { round: 7 }
		];
		for (const patch of invalid) {
			const result = adjudicateRollingAudit([{ ...signed, ...patch }], period);
			expect(result.rows[0]).toMatchObject({ verdict: 'pending', target: null, allowed: [] });
		}
		expect(adjudicateRollingAudit([signed], { ...period, finalRound: 1 }).counts.pending).toBe(68);
		expect(adjudicateRollingAudit([signed], { ...period, asOf: '2024-13-01' }).counts.pending).toBe(68);
	});

	it('requires a current, dated owner decision bound to the exact evidence and round boundary', () => {
		const signed = reviewed(candidate(1), 'propose');
		for (const patch of [
			{ ownerId: ' ' }, { receiptRef: '' }, { decidedOn: '2024-06-09' }, { decidedOn: '2024-06-16' }
		]) {
			const row = { ...signed, review: { ...signed.review, ...patch } };
			expect(adjudicateRollingAudit([row], period).rows[0].issues).toEqual(['owner-review-required']);
		}
		for (const patch of [{ actual: 'Changed' }, { sourceRef: 'fixture:other' }, { toVersion: '1.2' }]) {
			expect(adjudicateRollingAudit([{ ...signed, ...patch }], period).rows[0].issues).toEqual(['stale-review']);
		}
		const shifted = adjudicateRollingAudit([signed], { ...period, finalRound: 7 });
		expect(shifted.rows[0].issues).toEqual(['stale-review']);
	});

	it('holds a public change repeated as both version and service-change', () => {
		function audit(rows: readonly RollingCandidate[]) {
			const result = adjudicateRollingAudit(rows, period);
			expect(result).toMatchObject({
				scopeFrozen: true, newRequirements: 0, enabled: false, comparison: 'not-run'
			});
			return result;
		}

		function expectTwoProposals(result: ReturnType<typeof audit>) {
			expect(result.counts).toEqual({ pending: 66, propose: 2, observe: 0, exclude: 0, duplicate: 0 });
			expect(result.rows.filter((row) => row.verdict === 'propose').map((row) => row.slot)).toEqual([1, 68]);
		}

		const first = reviewed(candidate(1), 'propose');
		const last = candidate(68, { kind: 'service-change' });
		const roster = [
			first, ...Array.from({ length: 66 }, (_, i) => candidate(i + 2)), reviewed(last, 'propose')
		];
		const inputSnapshot = structuredClone(roster);
		const baseline = audit(roster);
		const outputSnapshot = structuredClone(baseline);
		expectTwoProposals(baseline);

		// Review each replacement in isolation so a stale receipt cannot explain a hold.
		const repeat = { ...last, changeId: first.changeId, sourceRef: first.sourceRef };
		const replaceLast = (row: RollingCandidate) => [...roster.slice(0, -1), reviewed(row, 'propose')];
		const mixed = replaceLast(repeat);
		const sameKind = replaceLast({ ...repeat, kind: 'version' });
		for (const rows of [mixed, [...mixed].reverse(), sameKind]) {
			const result = audit(rows);
			for (const slot of [1, 68]) {
				expect(result.rows[slot - 1]).toMatchObject({
					slot, issues: ['unresolved-duplicate'], verdict: 'pending', target: null, allowed: []
				});
			}
			expect(result.counts).toEqual({ pending: 68, propose: 0, observe: 0, exclude: 0, duplicate: 0 });
		}

		expectTwoProposals(audit(replaceLast({ ...repeat, toVersion: '1.2' })));
		expect(roster).toStrictEqual(inputSnapshot);
		expect(baseline).toStrictEqual(outputSnapshot);
		expect(audit(roster)).toStrictEqual(outputSnapshot);
	});

	it('counts a checked duplicate once and refuses ambiguous, circular or unrelated links', () => {
		const first = reviewed(candidate(1), 'propose');
		const repeat = candidate(2, { product: ' MAIL ', changeId: 'change-1', round: 5 });
		const duplicate = reviewed({ ...repeat, duplicateOf: 1 }, 'duplicate', [first]);
		const result = adjudicateRollingAudit([duplicate, first], period);
		expect(result.counts).toEqual({ pending: 66, propose: 1, observe: 0, exclude: 0, duplicate: 1 });
		expect(adjudicateRollingAudit([first, repeat], period).counts.pending).toBe(68);
		expect(adjudicateRollingAudit([duplicate], period).counts.pending).toBe(68);
		for (const other of [
			{ ...first, duplicateOf: 2 }, { ...first, scope: 'Mobile' }, { ...first, round: 6 },
			{ ...first, verified: false }, { ...first, toVersion: '1.2' }
		]) {
			expect(adjudicateRollingAudit([duplicate, other], period).rows[1].issues).toContain('unresolved-duplicate');
		}
	});

	it('keeps only declared candidate and review fields in snapshots', () => {
		const signed = reviewed(candidate(1), 'propose');
		const input = {
			...signed,
			extraRow: { note: 'internal' },
			review: { ...signed.review, extraReview: { note: 'private' } }
		};
		const result = adjudicateRollingAudit([input, { ...input, slot: 69 }], period);
		expect(result.rows[0].submissions).toStrictEqual([signed]);
		expect(result.outsideScope).toStrictEqual([{ ...signed, slot: 69 }]);
	});

	it('freezes detached snapshots including reviews, issue lists and out-of-scope entries', () => {
		const input = reviewed(candidate(1), 'propose');
		const result = adjudicateRollingAudit([input, candidate(69)], period);
		input.review.ownerId = 'changed';
		const row = result.rows[0];
		expect(row.submissions[0].review?.ownerId).toBe('synthetic-owner');
		for (const value of [
			result, result.counts, result.rows, row, row.allowed, row.issues, row.submissions,
			row.submissions[0], row.submissions[0].review, result.outsideScope, result.outsideScope[0]
		]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
	});
});
