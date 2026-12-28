import { describe, expect, it } from 'vitest';
import { context, first, policy, second, third } from './fixtures';
import { validatePolicy, type ApprovalTier } from './policy';

describe('approval policy', () => {
	it.each([
		[0, 1], [49_999, 1], [50_000, 2], [50_001, 2], [99_999, 2], [100_000, 3], [100_001, 3],
	])('requires cumulative tiers for %i minor units', (amountMinor, count) => {
		const ids = Object.freeze(['a', 'b', 'c']);
		const result = validatePolicy(context, { ...policy, amountMinor }, ids);
		expect(result).toMatchObject({
			state: 'visible',
			outcome: 'ready',
			preview: {
				assignments: policy.tiers.slice(0, count).map((tier, index) => ({
					tierId: tier.id, approverId: ids[index],
				})),
			},
		});
	});

	it.each([-1, 0.01, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1])('rejects invalid money (%s)', (value) => {
		expect(validatePolicy(context, { ...policy, amountMinor: value })).toEqual({ state: 'invalid' });
		expect(validatePolicy(context, {
			...policy, tiers: [first, { ...second, thresholdMinor: value }],
		})).toEqual({ state: 'invalid' });
	});

	it('distinguishes amounts below the first floor from completed approvals', () => {
		expect(validatePolicy(context, { ...policy, tiers: [third] }, ['a']))
			.toMatchObject({ outcome: 'below', preview: null });
	});

	it('rejects empty matrices, ambiguous floors, duplicate IDs and invalid dates', () => {
		const malformed: ApprovalTier[][] = [
			[], [first, third, second], [first, { ...second, thresholdMinor: 0 }],
			[first, { ...second, id: first.id }],
			[{ ...first, approvers: [...first.approvers, ...first.approvers] }],
			[{ ...first, approvers: [{ id: ' ', name: 'Alex' }] }],
		];
		for (const tiers of malformed) {
			expect(validatePolicy(context, { ...policy, tiers })).toEqual({ state: 'invalid' });
		}
		expect(validatePolicy(context, { ...policy, createdAtMs: NaN })).toEqual({ state: 'invalid' });
	});

	it.each([
		{ selections: [], outcome: 'missing' },
		{ selections: ['a'], outcome: 'missing' },
		{ selections: ['requester', 'b'], outcome: 'self' },
		{ selections: ['a', 'requester'], outcome: 'self' },
		{ selections: ['a', 'a'], outcome: 'repeated' },
		{ selections: ['a', 'unknown'], outcome: 'ineligible' },
	])('withholds the entire preview on $outcome', ({ selections, outcome }) => {
		expect(validatePolicy(context, policy, selections)).toMatchObject({ outcome, preview: null });
	});

	it('checks eligibility against each tier separately', () => {
		const finance = { ...second, approvers: [{ id: 'c', name: 'Casey' }] };
		expect(validatePolicy(context, { ...policy, tiers: [first, finance] }, ['a', 'b']))
			.toMatchObject({ outcome: 'ineligible', preview: null });
	});

	it('halts if the only candidates are the requester and an earlier signer', () => {
		const lead = { ...first, approvedById: 'a' };
		const finance = { ...second, approvers: second.approvers.slice(0, 2) };
		expect(validatePolicy(context, { ...policy, tiers: [lead, finance] }))
			.toEqual({ state: 'invalid' });
	});

	it('keeps recorded approvals immutable and excludes them from proposed assignments', () => {
		const lead = { ...first, approvedById: 'a' };
		const partial = { ...policy, tiers: [lead, second, third] };
		expect(validatePolicy(context, partial, ['b', 'a']))
			.toMatchObject({ outcome: 'repeated', preview: null });
		expect(validatePolicy(context, partial, ['b', 'c'])).toMatchObject({
			outcome: 'ready',
			preview: { assignments: [{ tierId: 'finance', approverId: 'c' }] },
		});
		expect(validatePolicy(context, {
			...policy, tiers: [lead, { ...second, approvedById: 'b' }, third],
		})).toMatchObject({ outcome: 'complete', preview: null });
	});

	it('halts on invalid historical decisions, including skipped or unneeded tiers', () => {
		const lead = { ...first, approvedById: 'a' };
		for (const tiers of [
			[{ ...first, approvedById: 'requester' }],
			[{ ...first, approvedById: 'unknown' }],
			[first, { ...second, approvedById: 'a' }],
			[lead, { ...second, approvedById: 'a' }],
			[lead, { ...second, approvedById: 'b' }, { ...third, approvedById: 'c' }],
		]) {
			expect(validatePolicy(context, { ...policy, tiers }, ['a', 'b'])).toEqual({ state: 'invalid' });
		}
	});

	it('returns only an opaque tombstone for missing access, stale scope or revoked references', () => {
		const tombstone = { state: 'unavailable' };
		for (const scope of [
			undefined, { ...context, canPreview: false }, { ...context, tenantId: 'other' },
			{ ...context, companyId: 'other' }, { ...context, identityId: 'other' },
		]) {
			expect(validatePolicy(scope, policy, ['a', 'b'])).toEqual(tombstone);
		}
		expect(validatePolicy(context, undefined)).toEqual(tombstone);
		expect(validatePolicy(context, { kind: 'revoked' })).toEqual(tombstone);
		for (const linked of policy.tiers) {
			const tiers = policy.tiers.map((tier): ApprovalTier =>
				tier === linked ? { ...tier, access: 'revoked' } : tier);
			expect(validatePolicy(context, { ...policy, tiers }, ['a', 'b'])).toEqual(tombstone);
		}
	});
});
