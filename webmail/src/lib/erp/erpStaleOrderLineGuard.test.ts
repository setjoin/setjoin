import { describe, expect, it } from 'vitest';
import {
	modelErpStaleOrderLineGuard,
	type ErpOrderLine,
	type ErpOrderSnapshot,
	type ErpStaleOrderLineScenario
} from './erpStaleOrderLineGuard';

type Scenario = ErpStaleOrderLineScenario;
type Reason = NonNullable<ReturnType<typeof modelErpStaleOrderLineGuard>['reason']>;

const scope = { organizationId: 'org-a', companyId: 'company-a', orderId: 'order-a' } as const;
const attempt = {
	...scope, subjectId: 'manager-a', grantId: 'grant-a', grantGeneration: 3,
	action: 'reserve', operationId: 'op-a', buildId: 'build-a', connectionId: 'connection-a',
	effectKey: 'effect-a', requestDigest: 'digest-a', contractId: 'contract-a',
	asOf: '2024-06-15', eventSequence: 17, queueWatermark: 9
} as const;
const grant = {
	organizationId: scope.organizationId, companyId: scope.companyId,
	subjectId: attempt.subjectId, grantId: attempt.grantId, generation: 3,
	role: 'inventory-manager', status: 'active', expiresOn: '2024-06-20'
} as const;
const first: ErpOrderLine = {
	lineId: 'line-a', revision: 2, companyId: scope.companyId, productId: 'part-a',
	warehouseId: 'warehouse-a', locationId: 'bin-a', lotId: 'lot-a', ownerId: 'owner-a',
	unitId: 'piece', quantity: 2, unitPriceMinor: 150, amountMinor: 300,
	stockApplicability: 'eligible'
};
const second: ErpOrderLine = {
	...first, lineId: 'line-b', revision: 4, productId: 'part-b',
	quantity: 1, unitPriceMinor: 200, amountMinor: 200
};
const preview: ErpOrderSnapshot = {
	...scope, revision: 7, currency: 'USD', totalMinor: 500, lines: [first, second]
};
const current: ErpOrderSnapshot = { ...preview, lines: [{ ...second }, { ...first }] };
const t07 = {
	attempt: { ...attempt }, writerId: 'writer-a', allWritersCovered: true,
	negativeControlsPassed: true, orderRevision: 7,
	completeLineKeys: [{ lineId: 'line-a', revision: 2 }, { lineId: 'line-b', revision: 4 }]
} as const;
const t08 = {
	attempt: { ...attempt }, leaseId: 'lease-a', commitReceiptId: 'commit-a',
	isolatedAcceptanceId: 'accept-a', commit: 'committed', acceptance: 'accepted'
} as const;
const scenario = {
	attempt, currentCompanyId: scope.companyId, grant, preview, current, t07, t08
} as const satisfies Scenario;

function replay(patch: Partial<Scenario> = {}) {
	const result = modelErpStaleOrderLineGuard({ ...scenario, ...patch });
	expect(result).toMatchObject({
		enabled: false, g0Status: 'no-go', liveVerification: 'pending',
		effects: { reservations: 0, jobs: 0 }
	});
	expect(Object.isFrozen(result)).toBe(true);
	expect(Object.isFrozen(result.effects)).toBe(true);
	return result;
}

function blocked(patch: Partial<Scenario>, reason: Reason) {
	expect(replay(patch)).toMatchObject({ status: 'blocked', reason });
}

function changeLine(patch: Partial<ErpOrderLine>): ErpOrderSnapshot {
	return { ...current, lines: [second, { ...first, ...patch }] };
}

describe('T10.a synthetic order revalidation', () => {
	it('matches a complete reordered set without mutating or freezing caller data', () => {
		const line = { ...first };
		const lines = [{ ...second }, line];
		const order = { ...current, lines };
		const result = replay({ current: order });
		expect(result).toMatchObject({ status: 'matched', reason: null });
		expect(order).toEqual(current);
		for (const input of [order, lines, line, attempt, grant, t07, t07.completeLineKeys, t08]) {
			expect(Object.isFrozen(input)).toBe(false);
		}
		line.productId = 'replacement';
		blocked({ current: order }, 'stock-scope');
		expect(result.status).toBe('matched');
		expect(Object.isFrozen(line)).toBe(false);
	});

	it('rejects insertion, deletion, equal-count substitution and repeated keys on either side', () => {
		const extra = { ...first, lineId: 'line-c' };
		for (const lines of [
			[], [first], [first, second, extra], [extra, second], [first, first],
			[first, { ...second, lineId: first.lineId }], [first, { ...second, lineId: ' ' }]
		]) {
			blocked({ current: { ...current, lines } }, 'line-set');
			blocked({ preview: { ...preview, lines } }, 'line-set');
		}
	});

	it('requires the independent complete manifest even if both snapshots agree', () => {
		const partial = { ...preview, lines: [first], totalMinor: 300 };
		blocked({ preview: partial, current: partial }, 'line-set');
		const [a, b] = t07.completeLineKeys;
		for (const completeLineKeys of [[], [a], [a, a], [a, { ...b, lineId: a.lineId }]]) {
			blocked({ t07: { ...t07, completeLineKeys } }, 'line-set');
		}
		blocked({ t07: { ...t07, completeLineKeys: [a, { ...b, revision: 3 }] } }, 'line-revision');
	});

	it('fences order scope and both revision levels independently', () => {
		for (const field of ['organizationId', 'companyId', 'orderId'] as const) {
			blocked({ current: { ...current, [field]: 'other' } }, 'order-scope');
			blocked({ preview: { ...preview, [field]: 'other' } }, 'order-scope');
		}
		blocked({ current: { ...current, revision: 8 } }, 'order-revision');
		blocked({ preview: { ...preview, revision: 6 } }, 'order-revision');
		blocked({ t07: { ...t07, orderRevision: 8 } }, 'order-revision');
		blocked({ current: changeLine({ revision: 3 }) }, 'line-revision');
		blocked({ preview: changeLine({ revision: 1 }) }, 'line-revision');
	});

	it('detects a product swap and each stock dimension even with unchanged amounts', () => {
		for (const field of [
			'companyId', 'productId', 'warehouseId', 'locationId', 'lotId', 'ownerId', 'unitId'
		] as const) {
			blocked({ current: changeLine({ [field]: 'other' }) }, 'stock-scope');
		}
		const ineligible = changeLine({ stockApplicability: 'ineligible' });
		blocked({ current: ineligible }, 'stock-applicability');
		blocked({ preview: ineligible, current: ineligible }, 'stock-applicability');
	});

	it('rejects repricing even when the order total is preserved', () => {
		const lines = [
			{ ...first, unitPriceMinor: 140, amountMinor: 280 },
			{ ...second, unitPriceMinor: 220, amountMinor: 220 }
		];
		blocked({ current: { ...current, lines } }, 'amount');
		blocked({ current: changeLine({ amountMinor: 301 }) }, 'amount');
		blocked({ current: changeLine({ quantity: 1, unitPriceMinor: 300 }) }, 'quantity');
		blocked({ current: { ...current, currency: 'EUR' } }, 'amount');
		blocked({ current: { ...current, totalMinor: 501 } }, 'amount');
	});

	it('rejects matching but inconsistent line arithmetic and totals', () => {
		const mispriced = changeLine({ unitPriceMinor: 149 });
		blocked({ preview: mispriced, current: mispriced }, 'amount');
		const wrongTotal = { ...preview, totalMinor: 499 };
		blocked({ preview: wrongTotal, current: wrongTotal }, 'amount');
		const huge = {
			...preview, totalMinor: Number.MAX_SAFE_INTEGER + 200,
			lines: [{ ...first, quantity: 1, unitPriceMinor: Number.MAX_SAFE_INTEGER,
				amountMinor: Number.MAX_SAFE_INTEGER }, second]
		};
		blocked({ preview: huge, current: huge }, 'amount');
	});

	it('rejects non-finite, fractional, negative and unsafe numeric input', () => {
		for (const value of [NaN, Infinity, -Infinity, 1.5, -1, Number.MAX_SAFE_INTEGER + 1]) {
			blocked({ attempt: { ...attempt, queueWatermark: value } }, 'invalid-attempt');
			blocked({ attempt: { ...attempt, eventSequence: value } }, 'invalid-attempt');
			blocked({ current: { ...current, revision: value } }, 'order-revision');
			blocked({ current: changeLine({ revision: value }) }, 'line-revision');
			const invalidQuantity = changeLine({ quantity: value });
			blocked({ preview: invalidQuantity, current: invalidQuantity }, 'quantity');
			for (const field of ['unitPriceMinor', 'amountMinor'] as const) {
				const invalid = changeLine({ [field]: value });
				blocked({ preview: invalid, current: invalid }, 'amount');
			}
			blocked({ current: { ...current, totalMinor: value } }, 'amount');
		}
		blocked({ current: changeLine({ quantity: 0 }) }, 'quantity');
	});

	it('rejects malformed identifiers even when repeated consistently', () => {
		for (const id of ['', ' ', 'part a', 'part\n', 'a\u0000b']) {
			blocked({ attempt: { ...attempt, operationId: id } }, 'invalid-attempt');
			const invalid = changeLine({ productId: id });
			blocked({ preview: invalid, current: invalid }, 'stock-scope');
		}
	});

	it('requires an active current grant for this principal, generation and company', () => {
		blocked({ currentCompanyId: 'company-b' }, 'unauthorized');
		for (const patch of [
			{ role: 'viewer' }, { status: 'revoked' }, { generation: 2 }, { grantId: 'other' },
			{ companyId: 'other' }, { organizationId: 'other' }, { subjectId: 'other' },
			{ expiresOn: '2024-06-14' }, { expiresOn: attempt.asOf }, { expiresOn: '2024-06-31' }
		] as const) {
			blocked({ grant: { ...grant, ...patch } }, 'unauthorized');
		}
		blocked({ attempt: { ...attempt, asOf: '2024-02-30' } }, 'invalid-attempt');
		blocked({ attempt: { ...attempt, grantGeneration: 0 } }, 'invalid-attempt');
	});

	it('requires both prerequisite receipts and affirmative controls', () => {
		blocked({ t07: null }, 'writer-receipt');
		blocked({ t07: { ...t07, writerId: '' } }, 'writer-receipt');
		blocked({ t07: { ...t07, allWritersCovered: false } }, 'writer-receipt');
		blocked({ t07: { ...t07, negativeControlsPassed: false } }, 'writer-receipt');
		blocked({ t08: null }, 'job-receipt');
		for (const patch of [
			{ leaseId: '' }, { commitReceiptId: '' }, { isolatedAcceptanceId: '' },
			{ commit: 'pending' }, { acceptance: 'rejected' }
		] as const) {
			blocked({ t08: { ...t08, ...patch } }, 'job-receipt');
		}
	});

	it('rejects evidence from a different attempt or observation window', () => {
		for (const patch of [
			{ buildId: 'other' }, { connectionId: 'other' }, { eventSequence: 18 },
			{ queueWatermark: 10 }, { asOf: '2024-06-14' }, { grantGeneration: 2 },
			{ companyId: 'other' }, { organizationId: 'other' }, { subjectId: 'other' },
			{ grantId: 'other' }, { orderId: 'other' }, { operationId: 'other' },
			{ effectKey: 'other' }, { requestDigest: 'other' }, { contractId: 'other' }
		] as const) {
			const other = { ...attempt, ...patch };
			blocked({ t07: { ...t07, attempt: other } }, 'writer-receipt');
			blocked({ t08: { ...t08, attempt: other } }, 'job-receipt');
		}
	});

	it('fails closed on unknown runtime enums and missing rows', () => {
		// Deliberately cross the typed boundary with malformed fixture data.
		const malformed = (patch: unknown, reason: Reason) => blocked(patch as Partial<Scenario>, reason);
		malformed({ attempt: { ...attempt, action: 'unknown' } }, 'invalid-attempt');
		malformed({ grant: { ...grant, role: 'unknown' } }, 'unauthorized');
		malformed({ grant: { ...grant, status: 'unknown' } }, 'unauthorized');
		malformed({ t08: { ...t08, commit: 'unknown' } }, 'job-receipt');
		malformed({ t08: { ...t08, acceptance: 'unknown' } }, 'job-receipt');
		malformed({ current: { ...current, lines: null } }, 'line-set');
		malformed({ current: { ...current, lines: [null, second] } }, 'line-set');
		const unknownStock = { ...first, stockApplicability: 'unknown' };
		malformed({ current: { ...current, lines: [unknownStock, second] } }, 'stock-applicability');
	});
});
