import { describe, expect, it } from 'vitest';
import { validatePurchaseOrder, type PurchaseOrderPolicy } from './purchaseOrder';

const first = { upToMinor: 10_000n, approverUserId: 21, approverName: 'Morgan' };
const second = { upToMinor: 50_000n, approverUserId: 22, approverName: 'Sam' };
const last = { upToMinor: 90_000n, approverUserId: 23, approverName: 'Lin' };
const context = { enabled: true, activeCompanyId: 'company-a', authenticatedUserId: 20, revoked: false };
const policy: PurchaseOrderPolicy = {
	companyId: 'company-a',
	requesterUserId: 20,
	currency: 'CNY',
	asOfMs: Date.UTC(2026, 11, 1),
	budgetCapMinor: 80_000n,
	tiers: [first, second, last]
};

function check(total: string, changes: Partial<PurchaseOrderPolicy> = {}, authenticatedUserId = 20) {
	return validatePurchaseOrder({ ...context, authenticatedUserId, policy: { ...policy, ...changes }, total });
}

describe('purchase order budget checks', () => {
	it('requires explicit enablement before inspecting a policy', () => {
		expect(validatePurchaseOrder({ policy, total: '1' })).toEqual({ status: 'disabled' });
		expect(validatePurchaseOrder({ enabled: false, total: '' })).toEqual({ status: 'disabled' });
		expect(validatePurchaseOrder({ ...context, total: '1' })).toEqual({ status: 'invalidPolicy' });
	});

	it('returns only a tombstone before reading protected fields without current access', () => {
		const stale = {
			...policy,
			get budgetCapMinor(): bigint {
				throw new Error('Protected budget read');
			},
			get tiers(): never {
				throw new Error('Protected approvers read');
			}
		};
		for (const change of [
			{ activeCompanyId: undefined }, { activeCompanyId: null }, { activeCompanyId: 'company-b' },
			{ authenticatedUserId: undefined }, { authenticatedUserId: null }, { authenticatedUserId: 21 },
			{ revoked: undefined }, { revoked: true }
		]) {
			expect(validatePurchaseOrder({ ...context, ...change, policy: stale, total: '1' }))
				.toEqual({ status: 'revoked' });
		}
		for (const companyId of ['', ' ', ' company-a', '\u200b', '\u2800', 'company\u0000a', 'company\u202ea']) {
			expect(validatePurchaseOrder({
				...context, activeCompanyId: companyId, policy: { ...policy, companyId }, total: '1'
			})).toEqual({ status: 'revoked' });
		}
		for (const userId of [0, 2.5, Number.MAX_SAFE_INTEGER + 1]) {
			expect(check('1', { requesterUserId: userId }, userId)).toEqual({ status: 'revoked' });
		}
	});

	it.each([
		['0.01', first, 79_999n],
		[' 0,1 ', first, 79_990n],
		['100', first, 70_000n],
		['100.01', second, 69_999n],
		['500,00', second, 30_000n],
		['500,01', last, 29_999n],
		['800.00', last, 0n]
	] as const)('routes %s to the first covering native Approvals user', (total, tier, remainingMinor) => {
		expect(check(total)).toEqual({
			status: 'approvals', tier, remainingMinor,
			target: { approverKind: 'user', approverRef: tier.approverUserId }
		});
	});

	it('keeps the selected reviewer and target together across an in-place policy refresh', () => {
		const tier = { ...last };
		const limits = { tiers: [tier] };
		const result = check('1', limits);

		tier.approverUserId = policy.requesterUserId;
		tier.approverName = 'Pat';
		expect(result).toEqual({
			status: 'approvals', tier: last, remainingMinor: 79_900n,
			target: { approverKind: 'user', approverRef: last.approverUserId }
		});
		expect(check('1', limits)).toEqual({ status: 'selfApproval' });
	});

	it('routes only to the reviewer ID checked in the current snapshot', () => {
		let reads = 0;
		const tier = {
			...last,
			get approverUserId() {
				return reads++ === 0 ? last.approverUserId : 0;
			}
		};
		expect(check('1', { tiers: [tier] })).toEqual({
			status: 'approvals', tier: last, remainingMinor: 79_900n,
			target: { approverKind: 'user', approverRef: last.approverUserId }
		});
		expect(check('1', { tiers: [tier] })).toEqual({ status: 'invalidPolicy' });
	});

	it('enforces the cap even when a higher approval tier covers the total', () => {
		expect(check('800.01')).toEqual({ status: 'overBudget', excessMinor: 1n });
		expect(check('0.01', { budgetCapMinor: 0n })).toEqual({ status: 'overBudget', excessMinor: 1n });
	});

	it.each([
		['1', first], ['100.01', second], ['800', last]
	] as const)('blocks self-approval at %s without falling through to another tier', (total, tier) => {
		expect(check(total, { requesterUserId: tier.approverUserId }, tier.approverUserId))
			.toEqual({ status: 'selfApproval' });
	});

	it('compares user IDs only for the applicable tier', () => {
		expect(check('101', { requesterUserId: first.approverUserId }, first.approverUserId)).toMatchObject({
			status: 'approvals', target: { approverRef: second.approverUserId }
		});
	});

	it('distinguishes an empty draft from a malformed amount', () => {
		expect(check('  ')).toEqual({ status: 'empty' });
		for (const total of ['0', '0.00', '-1', '1.', '1.005', '1,000', '1,2.3', '1e2', 'NaN', 'Infinity']) {
			expect(check(total)).toEqual({ status: 'invalidAmount' });
		}
	});

	it('rejects oversized pasted totals without truncating or rounding them', () => {
		const whole = '9'.repeat(128);
		expect(check(whole + ',99')).toEqual({
			status: 'overBudget', excessMinor: 10n ** 130n - 1n - policy.budgetCapMinor
		});
		expect(check(whole + '9')).toEqual({ status: 'invalidAmount' });
		expect(check('0'.repeat(128) + '1.00')).toEqual({ status: 'invalidAmount' });
	});

	it('rejects invisible or direction-controlling reviewers even in an unselected tier', () => {
		for (const approverName of [' \u200b\u2060 ', '\u2800', 'Lin\u202e', 'Lin\u0000']) {
			expect(check('1', { tiers: [first, { ...last, approverName }] }))
				.toEqual({ status: 'invalidPolicy' });
		}
		const reviewer = { ...last, approverName: 'ليلى' };
		expect(check('1', { tiers: [reviewer] })).toMatchObject({ status: 'approvals', tier: reviewer });
	});

	it.each(['\u2800Lin', 'L\u2800in', 'Lin\u2800'])('rejects Braille blank in company and reviewer identities: %s', (identity) => {
		expect(validatePurchaseOrder({
			...context, activeCompanyId: identity, policy: { ...policy, companyId: identity }, total: '1'
		})).toEqual({ status: 'revoked' });
		expect(check('1', { tiers: [first, { ...last, approverName: identity }] }))
			.toEqual({ status: 'invalidPolicy' });
	});

	it('rejects annotation-only and multiline identities before exposing a preview', () => {
		for (const identity of ['\ufff9\ufffa\ufffb', 'A\u2028B', 'A\u2029B']) {
			expect(validatePurchaseOrder({
				...context, activeCompanyId: identity, policy: { ...policy, companyId: identity }, total: '1'
			})).toEqual({ status: 'revoked' });
			expect(check('1', { tiers: [{ ...last, approverName: identity }] }))
				.toEqual({ status: 'invalidPolicy' });
		}
		const reviewer = { ...last, approverName: 'علی\u200cرضا' };
		expect(check('1', { tiers: [reviewer] })).toMatchObject({ status: 'approvals', tier: reviewer });
	});

	it('rejects combining marks without a base character in company and reviewer identities', () => {
		for (const identity of ['\u0301', '\u200b\u0338']) {
			expect(validatePurchaseOrder({
				...context, activeCompanyId: identity, policy: { ...policy, companyId: identity }, total: '1'
			})).toEqual({ status: 'revoked' });
			expect(check('1', { tiers: [{ ...last, approverName: identity }] }))
				.toEqual({ status: 'invalidPolicy' });
		}
		const reviewer = { ...last, approverName: 'Jose\u0301' };
		expect(check('1', { tiers: [reviewer] })).toMatchObject({ status: 'approvals', tier: reviewer });
	});

	it('rejects unpaired surrogates in company and reviewer identities but accepts valid pairs', () => {
		for (const identity of ['A\ud800', '\udc00B']) {
			expect(validatePurchaseOrder({
				...context, activeCompanyId: identity, policy: { ...policy, companyId: identity }, total: '1'
			})).toEqual({ status: 'revoked' });
			expect(check('1', { tiers: [first, { ...last, approverName: identity }] }))
				.toEqual({ status: 'invalidPolicy' });
		}
		const reviewer = { ...last, approverName: '\u{20000}' };
		expect(check('1', { tiers: [reviewer] })).toMatchObject({ status: 'approvals', tier: reviewer });
	});

	it('keeps adjacent cents distinct beyond the safe integer boundary', () => {
		const limit = 9_007_199_254_740_993n;
		const limits = { budgetCapMinor: limit, tiers: [{ ...first, upToMinor: limit }] };
		expect(check('90071992547409.92', limits)).toMatchObject({ status: 'approvals', remainingMinor: 1n });
		expect(check('90071992547409.93', limits)).toMatchObject({ status: 'approvals', remainingMinor: 0n });
		expect(check('90071992547409.94', limits)).toEqual({ status: 'overBudget', excessMinor: 1n });
	});

	it('rejects invalid identities, budgets, dates and incomplete or ambiguous matrices', () => {
		const changes: Partial<PurchaseOrderPolicy>[] = [
			{ asOfMs: NaN }, { asOfMs: Number.MAX_SAFE_INTEGER },
			{ budgetCapMinor: -1n }, { budgetCapMinor: 80_000 as unknown as bigint },
			{ tiers: [] }, { tiers: [first, second] }, { tiers: [first, first, last] },
			{ tiers: [second, first, last] }, { tiers: [{ ...first, upToMinor: 0n }, last] },
			{ tiers: [first, { ...last, upToMinor: 90_000 as unknown as bigint }] },
			{ tiers: [first, { ...last, approverUserId: 0 }] },
			{ tiers: [first, { ...last, approverName: ' ' }] }
		];
		for (const change of changes) {
			expect(check('1', change)).toEqual({ status: 'invalidPolicy' });
		}
	});
});
