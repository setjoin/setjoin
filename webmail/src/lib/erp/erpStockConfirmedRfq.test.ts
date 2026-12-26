import { describe, expect, it } from 'vitest';
import {
	erpStockConfirmedRfq,
	evaluateStockConfirmedRfq,
	type StockRfqObservation,
	type StockRfqPlan
} from './erpStockConfirmedRfq';

function changes() {
	const key = {
		companyId: 'company-a', lineId: 'line-a', productId: 'part-a', warehouseId: 'warehouse-a',
		locationId: 'bin-a', lotId: 'lot-a', uomId: 'unit'
	};
	return [
		{
			...key, stockId: 'stock-a', ownerId: 'owner-a',
			before: { onHand: 8, reserved: 1, revision: 3 },
			after: { onHand: 8, reserved: 3, revision: 4 }
		},
		{
			...key, stockId: 'stock-b', ownerId: 'owner-b',
			before: { onHand: 7, reserved: 2, revision: 9 },
			after: { onHand: 7, reserved: 5, revision: 10 }
		},
		{
			...key, stockId: 'stock-c', ownerId: 'owner-c', lineId: 'line-b', productId: 'part-b',
			before: { onHand: 0, reserved: 0, revision: 2 },
			after: { onHand: 0, reserved: 0, revision: 2 }
		}
	];
}

function fixture(stock = changes()) {
	const scope = {
		buildId: 'build-a', fixedDate: '2024-06-15', organizationId: 'org-a', companyId: 'company-a',
		subjectId: 'manager-a', grantId: 'grant-a', grantGeneration: 3, operationId: 'op-a',
		orderId: 'order-a', orderRevision: 7, connectionId: 'connection-a', writerId: 'writer-a',
		queueWatermark: 42
	};
	const lines = [
		{ lineId: 'line-a', productId: 'part-a', warehouseId: 'warehouse-a', uomId: 'unit', revision: 4, quantity: 5 },
		{ lineId: 'line-b', productId: 'part-b', warehouseId: 'warehouse-a', uomId: 'unit', revision: 1, quantity: 2 }
	];
	const plan = {
		scope, lines, lockOrder: ['line-a', 'line-b'], stock, outcome: 'confirmed',
		job: {
			effectKey: 'effect-a', requestDigest: 'digest-a', contractId: 'contract-a',
			leaseId: 'lease-a', receiverId: 'receiver-a'
		}
	} satisfies StockRfqPlan;
	function snapshot(phase: 'before' | 'after') {
		return stock.map(({ before, after, ...key }) => ({
			...key, ...(phase === 'before' ? before : after)
		}));
	}
	const after = snapshot('after');
	const observed = {
		grant: {
			source: 'host', role: 'stock-manager', subjectId: 'manager-a', organizationId: 'org-a',
			companyId: 'company-a', currentCompanyId: 'company-a', grantId: 'grant-a', generation: 3,
			expiresOn: '2024-06-30', revoked: false
		},
		before: snapshot('before'), beforeSeq: 10,
		transaction: {
			scope: { ...scope }, lines: lines.map(line => ({ ...line })), lockOrder: [...plan.lockOrder],
			outcome: 'confirmed', receiptId: 'tx-a', eventSeq: 11
		},
		job: {
			...plan.job, scope: { ...scope }, action: 'confirm-stock', queuePosition: 41,
			transactionReceiptId: 'tx-a', isolatedReceiver: true, leaseExpiresOn: '2024-06-16',
			commitReceiptId: 'commit-a', commitSeq: 12, acceptanceReceiptId: 'accepted-a',
			acceptanceSeq: 13, status: 'accepted'
		},
		after, afterSeq: 14,
		rfq: {
			rfqId: 'rfq-a', scope: { ...scope }, acceptanceReceiptId: 'accepted-a', eventSeq: 15,
			lines: lines.map(line => ({ ...line })), stock: after.map(row => ({ ...row }))
		}
	} satisfies StockRfqObservation;
	return { plan, observed };
}

function expectBlocked(plan: StockRfqPlan, observed: StockRfqObservation, reason: string) {
	const result = evaluateStockConfirmedRfq(plan, observed);
	expect(result).toEqual({ status: 'blocked', reason, rfqId: null });
	expect(Object.isFrozen(result)).toBe(true);
}

describe('T10.c Stage-0 synthetic confirmed stock and RFQ comparison', () => {
	it('stays off even when a fixture matches', () => {
		expect(erpStockConfirmedRfq).toEqual({
			stage: 0, enabled: false, g0Status: 'no-go', liveVerification: 'pending'
		});
		expect(Object.isFrozen(erpStockConfirmedRfq)).toBe(true);
	});

	it.each([0, 1, 3])('checks %i stock records and the later RFQ by key, independent of row order', count => {
		const { plan, observed } = fixture(changes().slice(0, count));
		observed.after.reverse();
		observed.rfq.lines.reverse();
		observed.rfq.stock.reverse();
		expect(evaluateStockConfirmedRfq(plan, observed)).toEqual({
			status: 'matched', outcome: 'confirmed', rfqId: 'rfq-a', stock: plan.stock
		});
	});

	it('requires confirmation and an RFQ even for empty stock', () => {
		const { plan, observed } = fixture([]);
		expectBlocked(plan, { ...observed, transaction: null }, 'transaction');
		expectBlocked(plan, { ...observed, job: null }, 'job');
		expectBlocked(plan, { ...observed, rfq: null }, 'rfq');
		expectBlocked(plan, { ...observed, after: fixture().observed.after }, 'after');
	});

	it('detects swapped owners, redistributed reservations and a missing zero row at unchanged totals', () => {
		const { plan, observed } = fixture();
		const [a, b, c] = observed.after;
		const swapped = [{ ...a, ownerId: b.ownerId }, { ...b, ownerId: a.ownerId }, c];
		const shifted = [{ ...a, reserved: 4 }, { ...b, reserved: 4 }, c];
		for (const after of [swapped, shifted, [a, b], [a, b, b]]) {
			expectBlocked(plan, { ...observed, after }, 'after');
			expectBlocked(plan, { ...observed, rfq: { ...observed.rfq, stock: after } }, 'rfq');
		}
	});

	it('detects wrong keys, stale balances, partial commits and second reservations', () => {
		const { plan, observed } = fixture();
		const [first, ...rest] = observed.before;
		for (const patch of [
			{ companyId: 'company-b' }, { productId: 'part-b' }, { warehouseId: 'warehouse-b' },
			{ locationId: 'bin-b' }, { lotId: 'lot-b' }, { uomId: 'case' }, { lineId: 'line-b' },
			{ revision: 2 }, { onHand: 9 }, { reserved: Number.NaN }
		]) {
			expectBlocked(plan, { ...observed, before: [{ ...first, ...patch }, ...rest] }, 'before');
		}
		const [a, b, c] = observed.after;
		expectBlocked(plan, { ...observed, after: [a, observed.before[1], c] }, 'after');
		const repeated = [{ ...a, reserved: 5, revision: 5 }, b, c];
		expectBlocked(plan, { ...observed, rfq: { ...observed.rfq, stock: repeated } }, 'rfq');
	});

	it.each(['contention-lost', 'constraint-failed'] as const)('requires a clean rollback on %s', outcome => {
		const { plan, observed } = fixture();
		const stock = plan.stock.map(row => ({ ...row, after: { ...row.before } }));
		const rollback = { ...plan, outcome, stock, job: null };
		const result = {
			...observed, transaction: { ...observed.transaction, outcome },
			after: observed.before, job: null, rfq: null
		};
		expect(evaluateStockConfirmedRfq(rollback, result)).toEqual({
			status: 'matched', outcome, stock, rfqId: null
		});
		expectBlocked(rollback, { ...result, after: observed.after }, 'after');
		expectBlocked(rollback, { ...result, job: observed.job }, 'rollback');
		expectBlocked(rollback, { ...result, rfq: observed.rfq }, 'rollback');
		expectBlocked({ ...rollback, stock: plan.stock }, result, 'plan');
	});

	it('checks the acting grant and fixed date before exposing stock', () => {
		const { plan, observed } = fixture();
		for (const patch of [
			{ role: 'viewer' }, { role: 'unknown' }, { source: 'client' }, { currentCompanyId: 'company-b' },
			{ companyId: 'company-b' }, { organizationId: 'org-b' }, { subjectId: 'manager-b' },
			{ generation: 2 }, { grantId: 'other' }, { expiresOn: '2024-06-15' },
			{ expiresOn: '2024-06-14' }, { expiresOn: '2024-06-31' }, { revoked: true }
		]) {
			const grant = { ...observed.grant, ...patch } as StockRfqObservation['grant'];
			expectBlocked(plan, { ...observed, grant }, 'authorization');
		}
		for (const patch of [{ operationId: '' }, { writerId: 'writer\n' }, { fixedDate: '2024-02-30' },
			{ orderRevision: Infinity }, { queueWatermark: Number.NaN }]) {
			expectBlocked({ ...plan, scope: { ...plan.scope, ...patch } }, observed, 'authorization');
		}
	});

	it('rejects inconsistent plans even when observations repeat the same invalid data', () => {
		const [a, b] = changes();
		for (const stock of [
			[a, a], [a, { ...a, stockId: 'alias' }], [{ ...a, ownerId: ' ' }], [{ ...a, lotId: 'x/y' }],
			[{ ...a, lineId: 'missing' }], [{ ...a, companyId: 'company-b' }],
			[{ ...a, after: { ...a.after, reserved: 4 } }, b]
		]) {
			const { plan, observed } = fixture(stock);
			expectBlocked(plan, observed, 'plan');
		}
		for (const patch of [
			{ onHand: Infinity }, { onHand: 7 }, { reserved: Number.NaN }, { reserved: 9 },
			{ reserved: -1 }, { reserved: 0 }, { reserved: 1.5 }, { revision: 3 },
			{ revision: Number.MAX_SAFE_INTEGER + 1 }
		]) {
			const { plan, observed } = fixture([{ ...a, after: { ...a.after, ...patch } }]);
			expectBlocked(plan, observed, 'plan');
		}
	});

	it('binds every receipt to the preregistered scope', () => {
		const { plan, observed } = fixture();
		for (const patch of [
			{ buildId: 'other' }, { connectionId: 'other' }, { writerId: 'other' }, { operationId: 'other' },
			{ fixedDate: '2024-06-14' }, { orderId: 'other' }, { orderRevision: 6 }, { grantGeneration: 2 },
			{ queueWatermark: 41 }, { companyId: 'other' }
		]) {
			const scope = { ...plan.scope, ...patch };
			expectBlocked(plan, { ...observed, transaction: { ...observed.transaction, scope } }, 'transaction');
			expectBlocked(plan, { ...observed, job: { ...observed.job, scope } }, 'job');
			expectBlocked(plan, { ...observed, rfq: { ...observed.rfq, scope } }, 'rfq');
		}
	});

	it('requires complete unique line keys, revisions and the expected lock order', () => {
		const { plan, observed } = fixture();
		const [a, b] = plan.lines;
		for (const lines of [[a], [a, a], [a, { ...b, revision: 2 }], [a, { ...b, quantity: 1 }]]) {
			expectBlocked(plan, { ...observed, transaction: { ...observed.transaction, lines } }, 'transaction');
			expectBlocked(plan, { ...observed, rfq: { ...observed.rfq, lines } }, 'rfq');
		}
		expectBlocked({ ...plan, lines: [a, a] }, observed, 'plan');
		expectBlocked({ ...plan, lockOrder: [a.lineId, a.lineId] }, observed, 'plan');
		for (const patch of [
			{ lockOrder: [b.lineId, a.lineId] }, { receiptId: '' }, { eventSeq: 10 }, { eventSeq: 14 }
		]) {
			expectBlocked(plan, { ...observed, transaction: { ...observed.transaction, ...patch } }, 'transaction');
		}
	});

	it('blocks missing, stale, reused, mismatched or out-of-order job and RFQ receipts', () => {
		const { plan, observed } = fixture();
		for (const patch of [
			{ effectKey: 'other' }, { requestDigest: 'other' }, { contractId: 'other' },
			{ transactionReceiptId: 'other' }, { leaseId: '' }, { leaseId: 'other' }, { leaseExpiresOn: '2024-06-15' },
			{ receiverId: 'other' }, { isolatedReceiver: false },
			{ commitReceiptId: '' }, { acceptanceReceiptId: '' }, { acceptanceReceiptId: 'commit-a' },
			{ commitSeq: 11 }, { acceptanceSeq: 12 }, { acceptanceSeq: 14 }, { queuePosition: 43 },
			{ status: 'pending' }, { status: 'rejected' }, { status: 'unknown' }, { action: 'unknown' }
		]) {
			const job = { ...observed.job, ...patch } as StockRfqObservation['job'];
			expectBlocked(plan, { ...observed, job }, 'job');
		}
		for (const patch of [{ rfqId: '' }, { acceptanceReceiptId: 'other' }, { eventSeq: 14 }, { eventSeq: Infinity }]) {
			expectBlocked(plan, { ...observed, rfq: { ...observed.rfq, ...patch } }, 'rfq');
		}
		const outcome = 'unknown' as StockRfqPlan['outcome'];
		const transaction = { ...observed.transaction, outcome };
		expectBlocked(plan, { ...observed, transaction }, 'transaction');
		expectBlocked({ ...plan, outcome }, { ...observed, transaction }, 'plan');
	});

	it('freezes detached copies without freezing or changing the inputs', () => {
		const { plan, observed } = fixture();
		const result = evaluateStockConfirmedRfq(plan, observed);
		if (result.status !== 'matched') throw new Error(result.reason);
		const row = result.stock[0];
		for (const value of [result, result.stock, row, row.before, row.after]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
		expect({ plan, observed }).toEqual(fixture());
		plan.stock[0].before.onHand = 20;
		plan.stock[0].after.reserved = 6;
		observed.rfq.stock[0].ownerId = 'other';
		observed.after.pop();
		expect(result.stock).toEqual(changes());
	});
});
