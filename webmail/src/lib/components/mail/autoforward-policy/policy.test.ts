import { describe, expect, it } from 'vitest';
import type { AutoForwardLoopReport, ForwardingCheck } from '$lib/mail/autoForwardLoop';
import { forwardingPolicy } from './policy';

const report: AutoForwardLoopReport = {
	tier: 'allowlist', maxHops: 3, externalRefusals: 2, hopLimitRefusals: 1,
	cycleRefusals: 4, adminOverrides: 1
};
const internal: ForwardingCheck = { hops: 2, external: false, loopDetected: false };
const external = { ...internal, external: true };

describe('forwarding policy review', () => {
	it.each([1, 3, 10])('includes the proposed hop in the limit of %i', maxHops => {
		const policy = { ...report, maxHops };
		expect(forwardingPolicy(policy, { ...internal, hops: maxHops })).toEqual({
			canReview: true, blocks: [], hops: maxHops, limit: maxHops, external: false
		});
		expect(forwardingPolicy(policy, { ...internal, hops: maxHops + 1 }))
			.toMatchObject({ canReview: false, blocks: ['overLimit'] });
	});

	it('blocks an actual loop independently of historical refusals', () => {
		expect(forwardingPolicy(report, internal).canReview).toBe(true);
		expect(forwardingPolicy({ ...report, cycleRefusals: 0 }, { ...internal, loopDetected: true }))
			.toMatchObject({ canReview: false, blocks: ['loop'] });
	});

	it.each(['allowlist', 'on'] as const)('requires explicit approval even under %s', tier => {
		const policy = { ...report, tier };
		for (const check of [external, { ...external, tenantApproved: false }]) {
			expect(forwardingPolicy(policy, check)).toMatchObject({ canReview: false, blocks: ['externalBlocked'] });
		}
		expect(forwardingPolicy(policy, { ...external, tenantApproved: true }))
			.toMatchObject({ canReview: true, blocks: [] });
	});

	it('gives the organization veto precedence and reports simultaneous route failures', () => {
		const policy = { ...report, tier: 'internal' } as const;
		expect(forwardingPolicy(policy, internal).canReview).toBe(true);
		expect(forwardingPolicy(policy, { ...external, tenantApproved: true, hops: 4, loopDetected: true }))
			.toMatchObject({ canReview: false, blocks: ['externalBlocked', 'loop', 'overLimit'] });
		expect(forwardingPolicy({ ...report, tier: 'off' }, internal))
			.toMatchObject({ canReview: false, blocks: ['off'] });
	});

	it('withholds review and untrusted counts for missing or invalid inputs', () => {
		expect(forwardingPolicy({ ...report, tier: 'off' })).toMatchObject({ canReview: false, blocks: ['off'] });
		expect(forwardingPolicy({ ...report, tier: 'internal' }))
			.toMatchObject({ canReview: false, blocks: ['internalOnly'] });
		for (const policy of [null, { ...report, maxHops: 11 }, { ...report, maxHops: 0 }]) {
			expect(forwardingPolicy(policy, internal)).toMatchObject({
				canReview: false, blocks: ['unavailable'], limit: null, hops: null
			});
		}
		for (const check of [undefined, ...[0, -1, 1.5, Infinity, NaN].map(hops => ({ ...internal, hops }))]) {
			expect(forwardingPolicy(report, check)).toMatchObject({
				canReview: false, blocks: ['unavailable'], limit: 3, hops: null
			});
		}
	});
});
