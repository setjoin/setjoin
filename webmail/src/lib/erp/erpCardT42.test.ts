import { describe, expect, it } from 'vitest';
import {
	erpCardT42, evaluateErpCardT42,
	type T42Grant, type T42Input, type T42Line, type T42Movement, type T42StockReceipt
} from './erpCardT42';

const period = { validFrom: '2024-06-01', expiresOn: '2024-07-01' } as const;
const companyId = 'company-a';
const buyer: T42Grant = { ...period, companyId, actorId: 'buyer-a', role: 'buyer', revoked: false };
const receiver: T42Grant = { ...buyer, actorId: 'receiver-a', role: 'receiver' };
const stock = {
	productId: 'item-a', unitId: 'case', warehouseId: 'warehouse-a',
	locationId: 'bin-a', ownerId: 'owner-a'
} as const;
const line: T42Line = {
	...stock, lineId: 'line-a', revision: 3, unitCategoryId: 'count',
	baseUnitsPerUnit: 6, unitPriceMinor: 1250, quantity: 10
};
const other: T42Line = { ...line, lineId: 'line-b', quantity: 5 };
const quotation = {
	quotationId: 'quote-a', companyId, revision: 4, supplierId: 'supplier-a',
	supplierRevision: 2, currency: 'USD', lines: [line, other]
} as const;
const reopened = { ...quotation, saveReceiptId: 'save-a' };
const supplier = { ...period, companyId, supplierId: 'supplier-a', revision: 2, approved: true };
const confirmation = {
	companyId, actorId: buyer.actorId, grant: buyer, on: '2024-06-15', requestId: 'confirm-a',
	quotationId: 'quote-a', revision: 4, orderId: 'order-a', receiptId: 'confirmed-a'
};

function movement(version: number, quantity: number, netAfter: number,
	changes: Partial<T42StockReceipt> = {}) {
	const receipt: T42StockReceipt = {
		...stock, companyId, orderId: 'order-a', lineId: 'line-a', lineRevision: 3,
		lotId: 'lot-a', requestId: 'request-' + version, receiptId: 'receipt-' + version,
		kind: 'receive', returnOf: null, quantity, version, netAfter, reserved: 0, ...changes
	};
	return {
		...receipt, actorId: receiver.actorId, grant: receiver, on: '2024-06-16',
		expectedVersion: version - 1, stockReceipt: receipt
	};
}

const first = movement(1, 4, 4);
const second = movement(2, 3, 7, { lotId: 'lot-b' });
const source = { kind: 'return', returnOf: 'receipt-1' } as const;
const returned = movement(3, 2, 5, source);
const input: T42Input = { quotation, reopened, supplier, confirmation, movements: [first, second, returned] };

function denied(changes: Partial<T42Input>) {
	const result = evaluateErpCardT42({ ...input, ...changes });
	expect(result).toMatchObject({ ...erpCardT42, ok: false, movements: [] });
	expect(result).not.toHaveProperty('balances');
	expect(Object.isFrozen(result)).toBe(true);
	expect(Object.isFrozen(result.movements)).toBe(true);
}

describe('T42.AC1 synthetic purchase confirmation', () => {
	it('stays off and preserves the original line order before arrivals', () => {
		expect(erpCardT42).toEqual({ enabled: false, g0Status: 'no-go', liveVerification: 'pending' });
		expect(Object.isFrozen(erpCardT42)).toBe(true);
		expect(evaluateErpCardT42({ ...input, movements: [] })).toMatchObject({
			...erpCardT42, ok: true, quotationId: 'quote-a', orderId: 'order-a',
			confirmationReceiptId: 'confirmed-a', movements: [],
			balances: [
				{ lineId: 'line-a', ordered: 10, outstanding: 10, version: 0 },
				{ lineId: 'line-b', ordered: 5, outstanding: 5, version: 0 }
			]
		});
	});

	it('requires a current approved supplier in the same company', () => {
		for (const change of [
			{ approved: false }, { supplierId: 'supplier-b' }, { companyId: 'company-b' },
			{ revision: 1 }, { revision: NaN }, { validFrom: '2024-06-16' }, { expiresOn: '2024-06-15' }
		]) denied({ supplier: { ...supplier, ...change } });
	});

	it('requires the buyer, save evidence and a matching confirmation', () => {
		for (const change of [
			{ grant: null }, { grant: { ...buyer, revoked: true } }, { grant: receiver, actorId: receiver.actorId },
			{ actorId: 'other' }, { companyId: 'company-b' }, { quotationId: 'other' }, { revision: 3 },
			{ requestId: ' ' }, { orderId: 'bad/id' }, { receiptId: '' }, { receiptId: reopened.saveReceiptId }
		]) denied({ confirmation: { ...confirmation, ...change } });
		for (const change of [
			{ saveReceiptId: '' }, { supplierId: 'other' }, { supplierRevision: 1 }, { currency: 'EUR' },
			{ companyId: 'other' }, { revision: 5 }, { lines: [other, line] }, { lines: [line] }
		]) denied({ reopened: { ...reopened, ...change } });
	});

	it('rechecks product, unit, price, quantity and revision even on an untouched second line', () => {
		for (const change of [
			{ productId: 'other' }, { unitId: 'each' }, { unitCategoryId: 'weight' },
			{ baseUnitsPerUnit: 12 }, { unitPriceMinor: 1251 }, { quantity: 6 }, { revision: 4 }
		]) denied({ reopened: { ...reopened, lines: [line, { ...other, ...change }] } });
	});

	it('rejects matching but malformed or duplicate lines', () => {
		for (const lines of [
			[], [line, line], [{ ...line, lineId: 'line-a\n' }], [{ ...line, revision: 0 }],
			[{ ...line, unitPriceMinor: Infinity }], [{ ...line, unitPriceMinor: 0 }],
			[{ ...line, quantity: 0.5 }], [{ ...line, baseUnitsPerUnit: NaN }],
			[{ ...line, quantity: Number.MAX_SAFE_INTEGER }]
		]) denied({ quotation: { ...quotation, lines }, reopened: { ...reopened, lines }, movements: [] });
	});
});

describe('T42.AC2 partial arrivals and returns', () => {
	it('reconciles two lots and one return against the original line', () => {
		const result = evaluateErpCardT42(input);
		expect(result).toMatchObject({
			ok: true,
			movements: [
				{ receiptId: 'receipt-1', netAfter: 4 },
				{ receiptId: 'receipt-2', netAfter: 7 },
				{ returnOf: 'receipt-1', netAfter: 5 }
			],
			balances: [
				{ lineId: 'line-a', unitId: 'case', ordered: 10, received: 7, returned: 2,
					net: 5, outstanding: 5, version: 3 },
				{ lineId: 'line-b', ordered: 5, received: 0, returned: 0, net: 0, outstanding: 5 }
			]
		});
	});

	it('keeps interleaved lines separate and allows replacement up to the reopened balance', () => {
		const interleaved = movement(1, 5, 5, {
			lineId: 'line-b', requestId: 'request-b', receiptId: 'receipt-b'
		});
		expect(evaluateErpCardT42({
			...input, movements: [first, interleaved, second, returned, movement(4, 5, 10)]
		})).toMatchObject({
			ok: true, balances: [
				{ received: 12, returned: 2, net: 10, outstanding: 0, version: 4 },
				{ received: 5, returned: 0, net: 5, outstanding: 0, version: 1 }
			]
		});
	});

	it('detaches and deeply freezes outputs without freezing or changing the supplied records', () => {
		const receipt = { ...first.stockReceipt, extra: { value: 1 } };
		const lines = [{ ...line }, { ...other }];
		const movements = [{ ...first, stockReceipt: receipt }];
		const sample = { ...input, quotation: { ...quotation, lines }, movements };
		const before = structuredClone(sample);
		const result = evaluateErpCardT42(sample);
		expect(sample).toEqual(before);
		if (!result.ok) throw new Error(result.reason);
		for (const value of [result, result.balances, result.movements, ...result.balances, ...result.movements]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
		for (const value of [sample, lines, ...lines, movements, ...movements, receipt, receipt.extra, receiver]) {
			expect(Object.isFrozen(value)).toBe(false);
		}
		receipt.quantity = 9;
		lines[0].quantity = 12;
		movements.pop();
		expect(result.movements).toEqual([first.stockReceipt]);
		expect(result.balances[0].ordered).toBe(10);
	});
});

describe('T42.AC3 rejection exposes no partial stock history', () => {
	it('requires a valid receiver grant for every arrival and return', () => {
		for (const grant of [
			null, { ...receiver, actorId: 'other' }, { ...receiver, companyId: 'other' },
			{ ...receiver, revoked: true }, { ...receiver, validFrom: '2024-06-17' },
			{ ...receiver, expiresOn: '2024-06-16' }, { ...receiver, validFrom: '2024-02-30' },
			{ ...receiver, role: 'buyer' as const }, { ...receiver, role: 'unknown' as T42Grant['role'] }
		]) {
			denied({ movements: [first, { ...second, grant }] });
			denied({ movements: [first, second, { ...returned, grant }] });
		}
	});

	it('rejects wrong stock keys even when echoed on the receipt', () => {
		for (const change of [
			{ companyId: 'other' }, { orderId: 'other' }, { lineId: 'other' }, { lineRevision: 2 },
			{ unitId: 'each' }, { productId: 'other' }, { warehouseId: 'other' }, { locationId: 'other' },
			{ ownerId: 'other' }, { lotId: '' }, { kind: 'adjust' as T42Movement['kind'] },
			{ returnOf: 'receipt-1' }, { requestId: 'bad id' }
		]) denied({ movements: [first, movement(2, 3, 7, change)] });
	});

	it('rejects missing, mismatched or stale evidence and out-of-order operations', () => {
		denied({ movements: [first, { ...second, stockReceipt: null }] });
		denied({ movements: [first, { ...second, expectedVersion: 0 }] });
		denied({ movements: [first, { ...second, on: '2024-06-15' }] });
		for (const change of [
			{ quantity: 4 }, { requestId: 'other' }, { receiptId: '' }, { lotId: 'lot-a' },
			{ netAfter: 8 }, { netAfter: NaN }, { version: 1 }, { reserved: Infinity }
		]) denied({ movements: [first, { ...second, stockReceipt: { ...second.stockReceipt, ...change } }] });
	});

	it('rejects replays and reused request or receipt IDs even with a fresh version', () => {
		denied({ movements: [first, first] });
		for (const change of [
			{ requestId: first.requestId }, { receiptId: first.stockReceipt.receiptId },
			{ requestId: confirmation.requestId }, { receiptId: confirmation.receiptId }
		]) denied({ movements: [first, movement(2, 3, 7, change)] });
	});

	it('rejects invalid quantities, over-receipts and returns beyond available source stock', () => {
		for (const quantity of [0, -1, 1.5, NaN, Infinity, -Infinity, 7]) {
			denied({ movements: [first, movement(2, quantity, 4 + quantity)] });
		}
		for (const change of [
			{ returnOf: null }, { returnOf: 'missing' }, { lotId: 'lot-b' }, { reserved: 3 }, { reserved: -1 }
		]) denied({ movements: [first, second, movement(3, 2, 5, { ...source, ...change })] });
		denied({ movements: [first, second, movement(3, 5, 2, source)] });
		denied({ movements: [...input.movements, movement(4, 3, 2, source)] });
		denied({ movements: [...input.movements, movement(4, 1, 4, { ...source, returnOf: 'receipt-3' })] });
	});
});
