import { describe, expect, it } from 'vitest';
import type { MigrationInventory, SourceIdentity } from '$lib/migration/identityMappingDisposition';
import { previewPreflight, reviewIdentities, sumCounts, type Preview } from './preflight';

const clean: Preview = {
	drive: 'downloaded', teams: 'complete', mapping: 'stable', owner: 'retained'
};
const zero = { blockers: 0, warnings: 0 };
const max = Number.MAX_SAFE_INTEGER;

describe('checked preflight totals', () => {
	it('distinguishes absent or partial evidence from a measured zero', () => {
		expect(sumCounts([])).toBeNull();
		expect(sumCounts([zero, null])).toBeNull();
		expect(sumCounts([zero, zero])).toStrictEqual(zero);
		expect(reviewIdentities({
			scopeId: 'sample', asOf: '2026-01-01', identities: [], items: []
		})).toMatchObject({ counts: null, cutoverBlocked: true });
	});

	it.each([-1, 0.5, Number.NaN, Infinity, -Infinity, max + 1])('rejects %s in either column', invalid => {
		expect(sumCounts([zero, { blockers: invalid, warnings: 1 }])).toBeNull();
		expect(sumCounts([{ blockers: 1, warnings: invalid }, zero])).toBeNull();
	});

	it('keeps the exact safe limit and rejects overflow from individually valid counts', () => {
		for (const column of ['blockers', 'warnings'] as const) {
			const almost = { ...zero, [column]: max - 1 };
			const one = { ...zero, [column]: 1 };
			expect(sumCounts([almost, one])).toStrictEqual({ ...zero, [column]: max });
			expect(sumCounts([almost, one, one])).toBeNull();
		}
	});

	it('keeps OneDrive and Teams blockers distinct from advisory comparisons', () => {
		const result = previewPreflight({ ...clean, drive: 'external', teams: 'partial' });
		expect(result.drive).toStrictEqual({ blockers: 1, warnings: 1 });
		expect(result.teams).toStrictEqual({ blockers: 1, warnings: 0 });
		expect(result.totals).toStrictEqual({ blockers: 2, warnings: 1 });
		expect(result.blocked).toBe(true);
	});

	it('keeps warnings visible when there are no blockers', () => {
		const result = previewPreflight({ ...clean, drive: 'cloud', teams: 'edited' });
		expect(result.drive).toStrictEqual({ blockers: 0, warnings: 1 });
		expect(result.teams).toStrictEqual({ blockers: 0, warnings: 1 });
		expect(result.totals).toStrictEqual({ blockers: 0, warnings: 2 });
		expect(result.blocked).toBe(false);
		expect(previewPreflight(clean).totals).toStrictEqual(zero);
	});
});

describe('identity mapping and owner decisions', () => {
	const review = {
		scopeId: 'sample', sourceId: 'S1', targetId: 'T1', decision: 'approved', evidenceId: 'review-1'
	} as const;
	const source: SourceIdentity = {
		sourceId: 'S1', displayName: 'A. Lee', state: 'active', sourceAccess: 'read',
		mapping: { ...review, basis: 'stable-id', adminId: 'admin-1', ceiling: 'read' }
	};
	const inventory: MigrationInventory = {
		scopeId: review.scopeId, asOf: '2026-01-01', identities: [source],
		items: [{
			itemId: 'A1', sourceId: 'S1', ownerId: 'owner-1', eligibility: 'unmigratable',
			sourceAccess: 'read', effectiveTargetAccess: 'read',
			ownerReview: {
				...review, ownerId: 'owner-1', itemId: 'A1', action: 'keep', access: 'read', custody: null
			}
		}]
	};

	it('refuses an approved target transfer for an unmigratable item', () => {
		const result = reviewIdentities(inventory);
		expect(result.counts).toStrictEqual({ blockers: 1, warnings: 0 });
		expect(result.dispositions).toMatchObject([{
			requested: 'keep', issue: 'source-only-required', disposition: 'block', targetId: null, access: 'none'
		}]);
	});

	it('rejects even identical duplicate rows instead of selecting the first', () => {
		const result = reviewIdentities({ ...inventory, identities: [source, source] });
		expect(result.mappings.map(row => row.issue)).toStrictEqual(['source-conflict', 'source-conflict']);
		expect(result.counts).toStrictEqual({ blockers: 3, warnings: 0 });
	});

	it.each([
		{ mapping: 'duplicate', issue: 'source-conflict' },
		{ mapping: 'shared', issue: 'target-conflict' }
	] as const)('rejects all claimants for $mapping IDs and blocks dependent retention', ({ mapping, issue }) => {
		const result = previewPreflight({ ...clean, mapping });
		expect(result.blocked).toBe(true);
		expect(result.totals).toStrictEqual({ blockers: 3, warnings: 0 });
		expect(result.identities.mappings.map(row => [row.issue, row.targetId, row.ceiling]))
			.toStrictEqual([[issue, null, 'none'], [issue, null, 'none']]);
		expect(result.identities.dispositions).toMatchObject([{
			issue, requested: 'source-read-only', disposition: 'block', custody: null, access: 'none'
		}]);
	});

	it('rejects a name-only match without suppressing the other stable mapping', () => {
		const result = previewPreflight({ ...clean, mapping: 'name' });
		expect(result.identities.mappings).toMatchObject([
			{ sourceId: 'S1', targetId: 'T1', issue: null },
			{ sourceId: 'S2', targetId: null, issue: 'name-only', ceiling: 'none' }
		]);
		expect(result.identities.dispositions[0].disposition).toBe('source-read-only');
		expect(result.totals).toStrictEqual({ blockers: 1, warnings: 0 });
		expect(result.blocked).toBe(true);
	});

	it.each([
		{ owner: 'pending', requested: null, issue: 'pending' },
		{ owner: 'block', requested: 'block', issue: 'explicit-block' },
		{ owner: 'unverified', requested: 'source-read-only', issue: 'invalid-custody' }
	] as const)('keeps $owner items blocked without access', ({ owner, requested, issue }) => {
		const result = previewPreflight({ ...clean, owner });
		expect(result.identities.dispositions).toMatchObject([{
			itemId: 'A1', requested, issue, disposition: 'block', targetId: null, access: 'none', custody: null
		}]);
		expect(result.totals).toStrictEqual({ blockers: 1, warnings: 0 });
		expect(result.blocked).toBe(true);
	});

	it('accepts only reviewed source custody for the unmigratable item', () => {
		const { identities } = previewPreflight(clean);
		expect(identities.cutoverBlocked).toBe(false);
		expect(identities.comparison).toBe('pending');
		expect(identities.dispositions).toMatchObject([{
			itemId: 'A1', issue: null, disposition: 'source-read-only', targetId: null, access: 'none',
			custody: { verifiedItemId: 'A1', access: 'read', custodianActive: true, reviewOn: '2027-01-01' }
		}]);
	});
});
