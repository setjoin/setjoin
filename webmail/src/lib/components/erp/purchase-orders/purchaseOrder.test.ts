import { describe, expect, it } from 'vitest';
import { validatePurchaseOrder, type PurchaseOrderPolicy } from './purchaseOrder';

const first = { upToMinor: 10_000, approverUserId: 21, approverName: 'Morgan' };
const second = { upToMinor: 50_000, approverUserId: 22, approverName: 'Sam' };
const last = { upToMinor: 90_000, approverUserId: 23, approverName: 'Lin' };
const policy: PurchaseOrderPolicy = {
	requesterUserId: 20,
	currency: 'CNY',
	asOfMs: Date.UTC(2026, 11, 1),
	budgetCapMinor: 80_000,
	tiers: [first, second, last]
};

function check(total: string, changes: Partial<PurchaseOrderPolicy> = {}) {
	return validatePurchaseOrder({ enabled: true, policy: { ...policy, ...changes }, total });
}

describe('purchase order budget checks', () => {
	it('requires explicit enablement before inspecting a policy', () => {
		expect(validatePurchaseOrder({ policy, total: '1' })).toEqual({ status: 'disabled' });
		expect(validatePurchaseOrder({ enabled: false, total: '' })).toEqual({ status: 'disabled' });
		expect(validatePurchaseOrder({ enabled: true, total: '1' })).toEqual({ status: 'invalidPolicy' });
	});

	it.each([
		['0.01', first, 79_999],
		[' 0,1 ', first, 79_990],
		['100', first, 70_000],
		['100.01', second, 69_999],
		['500,00', second, 30_000],
		['500,01', last, 29_999],
		['800.00', last, 0]
	] as const)('routes %s to the first covering native Approvals user', (total, tier, remainingMinor) => {
		expect(check(total)).toEqual({
			status: 'approvals', tier, remainingMinor,
			target: { approverKind: 'user', approverRef: tier.approverUserId }
		});
	});

	it('enforces the cap even when a higher approval tier covers the total', () => {
		expect(check('800.01')).toEqual({ status: 'overBudget', excessMinor: 1 });
		expect(check('0.01', { budgetCapMinor: 0 })).toEqual({ status: 'overBudget', excessMinor: 1 });
	});

	it.each([
		['1', first], ['100.01', second], ['800', last]
	] as const)('blocks self-approval at %s without falling through to another tier', (total, tier) => {
		expect(check(total, { requesterUserId: tier.approverUserId })).toEqual({ status: 'selfApproval' });
	});

	it('compares user IDs only for the applicable tier', () => {
		expect(check('101', { requesterUserId: first.approverUserId })).toMatchObject({
			status: 'approvals', target: { approverRef: second.approverUserId }
		});
	});

	it('distinguishes an empty draft from a malformed amount', () => {
		expect(check('  ')).toEqual({ status: 'empty' });
		for (const total of ['0', '0.00', '-1', '1.', '1.005', '1,000', '1,2.3', '1e2', 'NaN', 'Infinity', '90071992547409.92']) {
			expect(check(total)).toEqual({ status: 'invalidAmount' });
		}
	});

	it('keeps cents exact through the safe integer boundary', () => {
		const limit = Number.MAX_SAFE_INTEGER;
		expect(check('90071992547409.90', {
			budgetCapMinor: limit, tiers: [{ ...first, upToMinor: limit }]
		})).toMatchObject({ status: 'approvals', remainingMinor: 1 });
	});

	it('rejects invalid identities, budgets, dates and incomplete or ambiguous matrices', () => {
		const changes: Partial<PurchaseOrderPolicy>[] = [
			{ requesterUserId: 0 }, { requesterUserId: 2.5 },
			{ asOfMs: NaN }, { asOfMs: Number.MAX_SAFE_INTEGER },
			{ budgetCapMinor: -1 }, { budgetCapMinor: 0.5 },
			{ budgetCapMinor: Number.MAX_SAFE_INTEGER + 1 },
			{ tiers: [] }, { tiers: [first, second] }, { tiers: [first, first, last] },
			{ tiers: [second, first, last] }, { tiers: [{ ...first, upToMinor: 0 }, last] },
			{ tiers: [first, { ...last, upToMinor: Infinity }] },
			{ tiers: [first, { ...last, approverUserId: 0 }] },
			{ tiers: [first, { ...last, approverName: ' ' }] }
		];
		for (const change of changes) {
			expect(check('1', change)).toEqual({ status: 'invalidPolicy' });
		}
	});
});
