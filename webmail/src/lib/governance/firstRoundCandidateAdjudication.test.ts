import { describe, expect, it } from 'vitest';
import {
	adjudicateFirstRound, type FirstRoundCandidate, type FirstRoundOriginal, type FirstRoundReview
} from './firstRoundCandidateAdjudication';

const asOf = '2024-06-15';
const original: FirstRoundOriginal = {
	originalId: 'fixture-1',
	app: 'Excel',
	requirement: 'Retain the named range on reopen',
	sourceUrl: 'https://example.invalid/source/1',
	sourceDate: '2024-02-29',
	version: 'fixture-v1',
	applicability: 'Desktop workbook with a sheet-local name',
	evidenceUrl: 'https://example.invalid/evidence/1',
	basis: 'synthetic-comparison',
	expected: 'Sheet-local name',
	actual: 'Workbook-wide name',
	difference: 'The scope changed',
	deviceCheck: 'not-required',
	minimumSample: null,
	classicLifecycle: 'unrelated',
	currentRetirementDate: null,
	duplicateOf: null
};
const candidate: FirstRoundCandidate = { ...original, proposedVerdict: 'new' };

// Fictional source extract. Keep it independent of submitted rows and owner decisions.
const originals = Array.from({ length: 68 }, (_, i) => ({
	...original, originalId: `fixture-${i + 1}`, app: i % 2 === 0 ? 'Excel' : 'Word'
}));

function submissions() {
	return Array.from({ length: 68 }, (_, i) => signed({
		originalId: `fixture-${i + 1}`, app: i % 2 === 0 ? 'Excel' : 'Word'
	}));
}

function signed(change: Partial<FirstRoundCandidate> = {}, signedOn = asOf, ownerId = 'owner-1'): FirstRoundReview {
	const snapshot = { ...candidate, ...change };
	return { candidate: snapshot, ownerSignOff: { ownerId, signedOn, reviewed: { ...snapshot } } };
}

function result(review: FirstRoundReview, day = asOf) {
	const row = adjudicateFirstRound([review], day).byApp[0]?.candidates[0];
	if (!row) throw new Error('Missing candidate');
	return row;
}

describe('J01 first-round candidate review', () => {
	it('counts 68 distinct original IDs across apps without granting adoption or rollout', () => {
		const reviews = submissions();
		const report = adjudicateFirstRound(reviews, asOf, [...originals].reverse());
		expect(report).toMatchObject({
			rosterStatus: 'matched', missingOriginalIds: [],
			expected: 68, reviewed: 68, missing: 0, complete: true, comparison: 'untested', rolloutEnabled: false
		});
		expect(report.byApp.map(({ app, candidates, pending }) => [app, candidates.length, pending]))
			.toEqual([['Excel', 34, 0], ['Word', 34, 0]]);
		for (const { candidates } of report.byApp) {
			for (const row of candidates) {
				expect(row).toMatchObject({
					verdict: 'new', disposition: 'propose-new', adopted: false, canAssignImplementation: false
				});
			}
		}
		expect(adjudicateFirstRound([...reviews, signed({ originalId: 'extra' })], asOf, originals).complete).toBe(false);
		expect(adjudicateFirstRound(reviews, asOf, originals)).toEqual(report);
		expect(adjudicateFirstRound(reviews, asOf)).toMatchObject({
			rosterStatus: 'not-provided', missingOriginalIds: null, complete: false
		});
	});

	it('reports the original missing from a sparse submission list and rejects extra empty slots', () => {
		const reviews = submissions();
		const gap = Array<FirstRoundReview>(1);
		const incomplete = adjudicateFirstRound(gap.concat(reviews.slice(1)), asOf, originals);
		expect(incomplete).toMatchObject({
			rosterStatus: 'mismatch', missingOriginalIds: ['fixture-1'], missing: 1, reviewed: 67, complete: false
		});
		expect(adjudicateFirstRound(gap.concat(reviews), asOf, originals)).toMatchObject({
			rosterStatus: 'mismatch', missingOriginalIds: [], missing: 0, reviewed: 68, complete: false
		});
	});

	it('keeps the original place missing when a different candidate has its own matching signature', () => {
		for (const originalId of ['fixture-69', 'fixture-068', 'FIXTURE-68']) {
			const rows = submissions();
			rows[67] = signed({ originalId, app: 'Word' });
			const report = adjudicateFirstRound(rows, asOf, originals);
			expect(report).toMatchObject({
				rosterStatus: 'mismatch', missingOriginalIds: ['fixture-68'], missing: 1, reviewed: 67, complete: false
			});
			expect(Object.isFrozen(report.missingOriginalIds)).toBe(true);
			expect(report.byApp[1]?.candidates[33]).toMatchObject({
				blockers: ['unexpected-id'], verdict: null, disposition: 'needs-decision', canAssignImplementation: false
			});
		}
	});

	it('checks re-signed facts against the original record even when all IDs are present', () => {
		const changes: readonly Partial<FirstRoundCandidate>[] = [
			{ app: 'Word' }, { requirement: 'Another requirement' }, { sourceUrl: 'https://example.invalid/other' },
			{ sourceDate: '2024-03-01' }, { version: 'fixture-v2' }, { applicability: 'Web' },
			{ evidenceUrl: 'https://example.invalid/evidence/2' }, { basis: 'document' },
			{ expected: 'Other target' }, { actual: 'Other result' }, { difference: 'Other difference' },
			{ deviceCheck: 'required' }, { minimumSample: 'Another fixture' }, { classicLifecycle: 'conflict' },
			{ currentRetirementDate: '2025-01-01' }, { proposedVerdict: 'duplicate', duplicateOf: 'existing-12' }
		];
		for (const change of changes) {
			const reviews = submissions();
			reviews[0] = signed(change);
			const report = adjudicateFirstRound(reviews, asOf, originals);
			expect(report).toMatchObject({ rosterStatus: 'mismatch', missing: 0, reviewed: 67, complete: false });
			const row = report.byApp[0]?.candidates[0];
			expect(row?.blockers).toContain('original-mismatch');
			expect(row).toMatchObject({ verdict: null, retirementDate: null, canAssignImplementation: false });
		}
	});

	it('rejects incomplete, duplicate and invalid original extracts even with 68 signed reviews', () => {
		const reviews = submissions();
		for (const invalid of [
			[], originals.slice(0, 67), [...originals, { ...original, originalId: 'fixture-69' }],
			[...originals.slice(0, 67), { ...original, app: 'Word' }],
			[{ ...original, currentRetirementDate: '2024-02-30' }, ...originals.slice(1)],
			...[' ', '-_:.', 'x'.repeat(129)].map(originalId => [{ ...original, originalId }, ...originals.slice(1)])
		]) {
			const report = adjudicateFirstRound(reviews, asOf, invalid);
			expect(report).toMatchObject({ rosterStatus: 'invalid', reviewed: 0, complete: false });
			expect(report.byApp[0]?.candidates[0]?.blockers).toEqual(['invalid-roster']);
		}
	});

	it('rejects submitted proposals passed back as a source extract at runtime', () => {
		const reviews = submissions();
		const copies = reviews.map(row => ({ ...row.candidate })) as unknown as FirstRoundOriginal[];
		expect(adjudicateFirstRound(reviews, asOf, copies)).toMatchObject({
			rosterStatus: 'invalid', reviewed: 0, complete: false
		});
	});

	it('keeps owner review and Classic conflicts pending even with a matching extract', () => {
		const rows = submissions();
		rows[0] = { candidate, ownerSignOff: null };
		expect(adjudicateFirstRound(rows, asOf, originals)).toMatchObject({
			rosterStatus: 'matched', reviewed: 67, complete: false
		});
		const classic = {
			...original, app: 'Outlook Classic', classicLifecycle: 'conflict', currentRetirementDate: '2026-04-01'
		} as const;
		const roster = [classic, ...originals.slice(1)];
		rows[0] = signed(classic);
		const pending = adjudicateFirstRound(rows, asOf, roster);
		expect(pending).toMatchObject({ rosterStatus: 'matched', reviewed: 67, complete: false });
		expect(pending.byApp[0]?.candidates[0]?.blockers).toEqual(['classic-lifecycle-conflict']);
		rows[0] = signed({ ...classic, classicLifecycle: 'unrelated', currentRetirementDate: '2024-01-01' });
		expect(adjudicateFirstRound(rows, asOf, roster).byApp[0]?.candidates[0]).toMatchObject({
			retirementDate: '2026-04-01', candidate: { currentRetirementDate: '2024-01-01' },
			verdict: null, blockers: ['original-mismatch']
		});
	});

	it('keeps absent rows and unsigned proposals pending even when the roster has 68 entries', () => {
		expect(adjudicateFirstRound([], asOf)).toMatchObject({ missing: 68, reviewed: 0, complete: false });
		const unsigned = { candidate, ownerSignOff: null };
		const rest = Array.from({ length: 67 }, (_, i) => signed({ originalId: `other-${i}` }));
		const report = adjudicateFirstRound([unsigned, ...rest], asOf);
		expect(report).toMatchObject({ missing: 0, reviewed: 67, complete: false });
		expect(report.byApp[0]?.pending).toBe(1);
		expect(result(unsigned)).toMatchObject({
			verdict: null, disposition: 'needs-decision', blockers: ['owner-sign-off-required']
		});
		expect(result(signed({ proposedVerdict: null })).blockers).toContain('missing-verdict');
	});

	it('blocks both occurrences of an ID repeated across apps and counts the missing place', () => {
		const report = adjudicateFirstRound([signed(), signed({ app: 'Word' })], asOf);
		expect(report).toMatchObject({ reviewed: 0, missing: 67, complete: false });
		expect(report.byApp.map((group) => group.candidates[0]?.blockers))
			.toEqual([['repeated-id'], ['repeated-id']]);
		expect(result(signed({ originalId: ' ' })).blockers).toContain('invalid-id');
	});

	it('distinguishes merging a duplicate from keeping out-of-scope evidence', () => {
		const duplicate = result(signed({ proposedVerdict: 'duplicate', duplicateOf: 'existing-12' }));
		expect(duplicate).toMatchObject({
			verdict: 'duplicate', disposition: 'merge', candidate: { duplicateOf: 'existing-12' }
		});
		expect(result(signed({ proposedVerdict: 'out-of-scope', basis: 'document' }))).toMatchObject({
			verdict: 'out-of-scope', disposition: 'retain-as-evidence', canAssignImplementation: false
		});
		for (const duplicateOf of [null, ' ', candidate.originalId]) {
			expect(result(signed({ proposedVerdict: 'duplicate', duplicateOf })).blockers).toContain('invalid-duplicate');
		}
		expect(result(signed({ duplicateOf: 'existing-12' })).blockers).toContain('invalid-duplicate');
	});

	it('retains the Classic conflict and original date despite a signed proposal', () => {
		const row = result(signed({
			app: 'Outlook Classic', classicLifecycle: 'conflict', currentRetirementDate: '2024-06-01',
			requirement: 'Review the fixture retirement date', expected: '2024-06-01',
			actual: '2024-05-01', difference: 'The supplement claims an earlier date'
		}));
		expect(row).toMatchObject({
			retirementDate: '2024-06-01', candidate: { actual: '2024-05-01' },
			verdict: null, disposition: 'needs-decision', blockers: ['classic-lifecycle-conflict'],
			canAssignImplementation: false
		});
	});

	it('requires scope, real calendar dates, usable references and a recorded difference', () => {
		const gaps: readonly Partial<FirstRoundCandidate>[] = [
			{ app: '' }, { version: ' ' }, { applicability: '' }, { requirement: '' },
			{ sourceDate: '2023-02-29' }, { sourceDate: '2024-06-16' }, { sourceUrl: '' },
			{ evidenceUrl: 'https://' }, { evidenceUrl: 'javascript:void(0)' },
			{ evidenceUrl: 'https://user@example.invalid/' }, { basis: null },
			{ expected: '' }, { actual: '' }, { difference: ' ' }
		];
		for (const gap of gaps) {
			expect(result(signed(gap))).toMatchObject({ verdict: null, disposition: 'needs-decision' });
		}
		const invalidLinks = result(signed({ sourceUrl: 'https://user@example.invalid/', evidenceUrl: 'file:///fixture' }));
		expect(invalidLinks.candidate).toMatchObject({ sourceUrl: null, evidenceUrl: null });
		expect(result(signed(), '2024-02-30').blockers).toContain('invalid-source');
	});

	it('holds weak evidence and device work even with a minimum sample and signature', () => {
		for (const basis of ['installation', 'screenshot', 'simulation'] as const) {
			expect(result(signed({ basis })).blockers).toContain('insufficient-evidence');
		}
		expect(result(signed({ deviceCheck: 'required' })).blockers).toContain('missing-device-sample');
		const minimumSample = 'One workbook with one sheet-local range';
		expect(result(signed({ deviceCheck: 'required', minimumSample }))).toMatchObject({
			candidate: { app: 'Excel', minimumSample }, blockers: ['device-check-pending'], verdict: null
		});
	});

	it('keeps a matched signed roster incomplete on weak evidence', () => {
		const control = { roster: originals, reviews: submissions() };
		function adjudicate(batch: typeof control) {
			const before = structuredClone(batch);
			const report = adjudicateFirstRound(batch.reviews, asOf, batch.roster);
			expect(batch).toEqual(before);
			return report;
		}

		const baseline = adjudicate(control);
		expect(baseline).toMatchObject({
			rosterStatus: 'matched', missingOriginalIds: [], missing: 0,
			reviewed: 68, complete: true, comparison: 'untested', rolloutEnabled: false
		});
		const counts = (report: typeof baseline) =>
			report.byApp.map(({ app, candidates, pending }) => [app, candidates.length, pending]);
		const otherRows = (report: typeof baseline) =>
			report.byApp.flatMap(({ candidates }) => candidates.filter(row => row.candidate.originalId !== 'fixture-1'));
		expect(counts(baseline)).toEqual([['Excel', 34, 0], ['Word', 34, 0]]);
		const unchanged = otherRows(baseline);
		expect(unchanged).toHaveLength(67);

		for (const basis of ['installation', 'screenshot', 'simulation'] as const) {
			const batch = structuredClone(control);
			batch.roster[0] = { ...original, basis };
			batch.reviews[0] = signed({ basis });
			const pending = adjudicate(batch);
			expect(pending, basis).toMatchObject({
				rosterStatus: 'matched', missingOriginalIds: [], missing: 0,
				reviewed: 67, complete: false, comparison: 'untested', rolloutEnabled: false
			});
			expect(counts(pending), basis).toEqual([['Excel', 34, 1], ['Word', 34, 0]]);
			const excel = pending.byApp.find(group => group.app === 'Excel');
			const row = excel?.candidates.find(item => item.candidate.originalId === 'fixture-1');
			expect(row?.blockers, basis).toEqual(['insufficient-evidence']);
			expect(row, basis).toMatchObject({
				candidate: { ...candidate, basis }, ownerId: 'owner-1', signedOn: asOf,
				verdict: null, disposition: 'needs-decision', adopted: false, canAssignImplementation: false
			});
			expect(otherRows(pending), basis).toEqual(unchanged);

			batch.roster[0] = original;
			batch.reviews[0] = control.reviews[0];
			expect(adjudicate(batch), basis).toEqual(baseline);
			expect(pending.reviewed, basis).toBe(67);
		}
	});

	it('clears both sign-off fields when the owner ID or signing date is invalid', () => {
		for (const review of [
			signed({}, asOf, ' '), signed({}, '2024-02-28'), signed({}, '2024-02-30'), signed({}, '2024-06-16')
		]) {
			expect(result(review)).toMatchObject({
				ownerId: null, signedOn: null, verdict: null, blockers: ['owner-sign-off-required']
			});
		}
	});

	it('keeps valid sign-off details but blocks changes to the reviewed proposal', () => {
		expect(result(signed())).toMatchObject({ ownerId: 'owner-1', signedOn: asOf });
		const edits: readonly Partial<FirstRoundCandidate>[] = [
			{ originalId: 'fixture-2' }, { app: 'Word' }, { version: 'fixture-v2' },
			{ applicability: 'Web' }, { evidenceUrl: 'https://example.invalid/evidence/2' },
			{ proposedVerdict: 'out-of-scope' }
		];
		for (const edit of edits) {
			const changed = result({ ...signed(), candidate: { ...candidate, ...edit } });
			expect(changed).toMatchObject({
				ownerId: 'owner-1', signedOn: asOf, verdict: null, blockers: ['review-changed']
			});
		}
	});

	it('freezes the report through each row without freezing or retaining caller objects', () => {
		const input = { ...candidate };
		const report = adjudicateFirstRound([{ ...signed(), candidate: input }], asOf);
		const group = report.byApp[0];
		const row = group?.candidates[0];
		if (!group || !row) throw new Error('Missing review');
		input.version = 'changed';
		expect(row.candidate).toEqual(candidate);
		for (const item of [report, report.byApp, group, group.candidates, row, row.candidate, row.blockers]) {
			expect(Object.isFrozen(item)).toBe(true);
		}
	});
});
