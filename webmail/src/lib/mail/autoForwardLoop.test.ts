import { describe, expect, it } from 'vitest';
import { forwardingGuard, type AutoForwardLoopReport, type ForwardingCheck } from './autoForwardLoop';

const report: AutoForwardLoopReport = {
	tier: 'allowlist', maxHops: 3, externalRefusals: 0, hopLimitRefusals: 0,
	cycleRefusals: 2, adminOverrides: 0
};
const internal = { hops: 3, external: false, loopDetected: false };
const external = { ...internal, external: true };

describe('automatic forwarding guard', () => {
	it.each([1, 3, 10])('includes the final hop in the tenant limit of %i', maxHops => {
		const policy = { ...report, maxHops };
		expect(forwardingGuard(policy, { ...internal, hops: maxHops }))
			.toMatchObject({ canReview: true, overLimit: false });
		expect(forwardingGuard(policy, { ...internal, hops: maxHops + 1 }))
			.toMatchObject({ canReview: false, overLimit: true });
	});

	it.each(['off', 'internal', 'allowlist', 'on'] as const)('requires policy and destination approval for %s', tier => {
		const policy = { ...report, tier };
		for (const check of [external, { ...external, tenantApproved: false },
			Object.assign(Object.create({ tenantApproved: true }) as ForwardingCheck, external),
			{ ...external, tenantApproved: 'true' }]) {
			expect(forwardingGuard(policy, check as ForwardingCheck))
				.toMatchObject({ canReview: false, externalApproved: false });
		}
		const approved = tier === 'allowlist' || tier === 'on';
		expect(forwardingGuard(policy, { ...external, tenantApproved: true }))
			.toMatchObject({ canReview: approved, externalApproved: approved });
		expect(forwardingGuard(policy, internal).canReview).toBe(tier !== 'off');
	});

	it('distinguishes historical refusals from the current loop check', () => {
		expect(forwardingGuard(report)).toMatchObject({ loop: 'blockedLoops', canReview: false });
		expect(forwardingGuard({ ...report, cycleRefusals: 0 })).toMatchObject({ loop: 'noneReported', canReview: false });
		expect(forwardingGuard(report, internal)).toMatchObject({ loop: 'clear', canReview: true });
		expect(forwardingGuard({ ...report, cycleRefusals: 0 }, { ...internal, loopDetected: true }))
			.toMatchObject({ loop: 'detected', canReview: false });
	});

	it.each([null, { ...report, maxHops: 0 }, { ...report, maxHops: 11 }, { ...report, cycleRefusals: -1 }])(
		'withdraws review when the report is unavailable or invalid (case %#)', policy => {
			expect(forwardingGuard(policy, { ...external, tenantApproved: true }))
				.toMatchObject({ view: null, loop: 'unknown', canReview: false, externalApproved: false });
		}
	);

	it.each([
		null, {}, Object.create(internal) as unknown, Object.assign([], internal),
		{ ...internal, external: 0 }, { ...internal, loopDetected: 'false' },
		{ ...internal, loopDetected: undefined }, { ...internal, hops: 0 },
		{ ...internal, hops: 1.5 }, { ...internal, hops: NaN }, { ...internal, hops: Infinity }
	])('withholds confirmation for malformed preflight (case %#)', check => {
		expect(forwardingGuard(report, check as ForwardingCheck))
			.toMatchObject({ loop: 'unknown', canReview: false, externalApproved: false });
	});
});
