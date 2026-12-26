import { describe, expect, it } from 'vitest';
import {
	createT37Catalog, erpCardT37,
	type T37Access, type T37Revision, type T37Selection
} from './erpCardT37';

const today = '2024-06-15';
const scope = { companyId: 1, productId: 10 } as const;
const price = {
	currency: 'USD', validFrom: '2024-06-01', validThrough: '2024-06-30',
	priceMinor: 101, costMinor: 42
} as const;
const each = { code: 'each', category: 'count', numerator: 1, denominator: 1 } as const;
const pack = { ...each, code: 'pack', numerator: 6 } as const;
const goods = {
	...scope, receiptId: 'r1', revision: 1, code: 'P10', name: 'Sample',
	kind: 'goods', baseUnit: 'each', units: [each, pack], prices: [price]
} as const satisfies T37Revision;
const hour = { ...each, code: 'hour', category: 'time' } as const;
const service = {
	...goods, productId: 11, receiptId: 'r2', code: 'P11', kind: 'service', baseUnit: 'hour',
	units: [hour, { ...hour, code: 'half', denominator: 2 }, { ...hour, code: 'quarter', denominator: 4 }]
} as const satisfies T37Revision;
const selection = {
	...scope, partnerId: 20, revision: 1, generation: 1, receiptId: 'b1',
	unitCode: 'pack', currency: 'USD'
} as const satisfies T37Selection;

function access(currentRevision = 1, target: Pick<T37Revision, 'companyId' | 'productId'> = scope, generation = 1) {
	const { companyId, productId } = target;
	return {
		companyId, productId, actorId: 7, today,
		grant: {
			companyId, productId, actorId: 7, currentRevision, generation,
			role: 'product-admin', status: 'active', canReadCost: true, receiptId: 'scope-1',
			validFrom: '2024-01-01', validThrough: '2024-12-31'
		},
		entry: { companyId, generation, status: 'enabled', receiptId: 'entry-1' }
	} as const satisfies T37Access;
}

const admin = access();
const sales = {
	...admin, grant: { ...admin.grant, role: 'sales', canReadCost: false }
} as const satisfies T37Access;

function accepted<T>(result: Readonly<{ ok: true; value: T }> | Readonly<{ ok: false; reason: string }>): T {
	if (!result.ok) throw new Error(`Unexpected denial: ${result.reason}`);
	return result.value;
}

function initial(product: T37Revision = goods) {
	return accepted(createT37Catalog().revise({ ...access(0, product), today: '2024-05-31' }, product));
}

describe('T37.AC1 • company product codes, conversion and dated currency', () => {
	it('keeps Stage-0 off and separates a service and goods with the same name', () => {
		expect(erpCardT37).toEqual({ enabled: false, g0Status: 'no-go', liveVerification: 'pending' });
		expect(Object.isFrozen(erpCardT37)).toBe(true);
		const catalog = accepted(initial().revise(access(0, service), service));
		const { basis, catalog: saved } = accepted(catalog.capture(sales, selection));
		expect(basis).toEqual({
			...selection, revisionReceiptId: 'r1', capturedOn: today, name: 'Sample', code: 'P10',
			kind: 'goods', baseUnit: 'each', unit: pack, basePriceMinor: 101, unitPriceMinor: 606,
			validFrom: price.validFrom, validThrough: price.validThrough
		});
		const request = { ...selection, productId: 11, receiptId: 'b2', unitCode: 'half' };
		const half = accepted(saved.capture(access(1, service), request));
		expect(half.basis).toMatchObject({ name: 'Sample', code: 'P11', unitPriceMinor: 51 });
		const quarter = accepted(half.catalog.capture(access(1, service), {
			...request, receiptId: 'b3', unitCode: 'quarter'
		}));
		expect(quarter.basis.unitPriceMinor).toBe(25);
		expect(accepted(quarter.catalog.history(sales, 20, 'b1'))).toEqual(basis);
	});

	it('selects one currency on inclusive first and last days and preserves its window', () => {
		const july = { ...price, validFrom: '2024-07-01', validThrough: '2024-07-31', priceMinor: 110 };
		const euro = { ...price, currency: 'EUR', priceMinor: 90 } as const;
		const catalog = initial({ ...goods, prices: [july, euro, price] });
		for (const day of [price.validFrom, price.validThrough]) {
			const { basis } = accepted(catalog.capture({ ...admin, today: day }, { ...selection, currency: 'EUR' }));
			expect(basis).toMatchObject({
				currency: 'EUR', unitPriceMinor: 540, validFrom: euro.validFrom, validThrough: euro.validThrough
			});
		}
		const { basis } = accepted(catalog.capture({ ...admin, today: july.validFrom }, selection));
		expect(basis).toMatchObject({ currency: 'USD', unitPriceMinor: 660, validFrom: july.validFrom });
	});
});

describe('T37.AC2 • fail closed', () => {
	it('isolates companies with identical keys and restricts cost to the granted field and role', () => {
		const other = { ...goods, companyId: 2, receiptId: 'r2', prices: [{ ...price, costMinor: 73 }] };
		const catalog = accepted(initial().revise(access(0, other), other));
		const second = access(1, other);
		expect(accepted(catalog.cost(admin, 'USD'))).toBe(42);
		expect(accepted(catalog.cost(second, 'USD'))).toBe(73);
		for (const denied of [
			sales, { ...sales, grant: { ...sales.grant, canReadCost: true } },
			{ ...admin, grant: { ...admin.grant, canReadCost: false } }, { ...admin, companyId: 2 }
		]) {
			expect(catalog.cost(denied, 'USD')).toEqual({ ok: false, reason: 'cost' });
			expect(catalog.revise(denied, { ...goods, receiptId: 'r3', revision: 2 }).ok).toBe(false);
		}
		expect(catalog.capture(second, selection).ok).toBe(false);
		const { basis, catalog: saved } = accepted(catalog.capture(sales, selection));
		expect(basis).not.toHaveProperty('costMinor');
		expect(saved.history(second, 20, 'b1').ok).toBe(false);
		expect(saved.history(sales, 21, 'b1').ok).toBe(false);
		expect(saved.history(sales, 20, '').ok).toBe(false);
	});

	it('requires current synthetic grants and entry observations on every read and revision', () => {
		const { catalog } = accepted(initial().capture(admin, selection));
		const { grant, entry } = admin;
		const invalid: readonly T37Access[] = [
			{ ...admin, grant: null }, { ...admin, entry: null }, { ...admin, actorId: 8 },
			{ ...admin, actorId: 0, grant: { ...grant, actorId: 0 } },
			{ ...admin, today: '2024-02-30' }, { ...admin, grant: { ...grant, receiptId: '' } },
			{ ...admin, grant: { ...grant, status: 'revoked' } },
			{ ...admin, grant: { ...grant, validThrough: '2024-06-14' } },
			{ ...admin, grant: { ...grant, validFrom: '2024-06-16' } },
			{ ...admin, grant: { ...grant, productId: 11 } }, access(0),
			{ ...admin, grant: { ...grant, role: 'owner' as typeof grant.role } },
			{ ...admin, grant: { ...grant, status: 'unknown' as typeof grant.status } },
			{ ...admin, entry: { ...entry, receiptId: grant.receiptId } },
			{ ...admin, entry: { ...entry, status: 'disabled' } },
			{ ...admin, entry: { ...entry, status: 'unknown' as typeof entry.status } },
			{ ...admin, entry: { ...entry, companyId: 2 } },
			{ ...admin, entry: { ...entry, generation: 2 } }, access(1, scope, NaN)
		];
		for (const denied of invalid) {
			expect(catalog.capture(denied, { ...selection, receiptId: 'b2' }).ok).toBe(false);
			expect(catalog.history(denied, 20, 'b1').ok).toBe(false);
			expect(catalog.cost(denied, 'USD').ok).toBe(false);
			expect(catalog.revise(denied, { ...goods, receiptId: 'r2', revision: 2 }).ok).toBe(false);
		}
	});

	it('rejects invalid masters, duplicate codes, ambiguous prices and incompatible conversions', () => {
		const invalid: readonly T37Revision[] = [
			{ ...goods, code: ' ' }, { ...goods, companyId: 0 }, { ...goods, productId: NaN },
			{ ...goods, receiptId: '' }, { ...goods, revision: Infinity },
			{ ...goods, kind: 'unknown' as typeof goods.kind },
			{ ...goods, units: [] }, { ...goods, units: [pack] }, { ...goods, units: [each, hour] },
			{ ...goods, units: [each, { ...pack, category: 'unknown' as typeof pack.category }] },
			{ ...goods, units: [each, pack, { ...pack, numerator: 7 }] },
			{ ...goods, units: [{ ...each, numerator: 2 }] },
			{ ...goods, units: [each, { ...pack, denominator: 0 }] },
			{ ...goods, units: [each, { ...pack, numerator: NaN }] },
			{ ...goods, prices: [] }, { ...goods, prices: [price, price] },
			{ ...goods, prices: [price, { ...price, validFrom: price.validThrough, priceMinor: 77 }] },
			{ ...goods, prices: [{ ...price, validThrough: '2024-06-31' }] },
			{ ...goods, prices: [{ ...price, validThrough: '2024-05-31' }] },
			{ ...goods, prices: [{ ...price, currency: 'XXX' as typeof price.currency }] },
			{ ...goods, prices: [{ ...price, priceMinor: Infinity }] },
			{ ...goods, prices: [{ ...price, costMinor: NaN }] }
		];
		for (const product of invalid) {
			expect(createT37Catalog().revise(access(0, product), product).ok).toBe(false);
		}
		expect(initial().revise(access(0, service), { ...service, code: goods.code }))
			.toEqual({ ok: false, reason: 'product' });
	});

	it('denies missing or reused receipts, bad IDs, stale selections, wrong units and unavailable prices', () => {
		const { catalog } = accepted(initial().capture(admin, selection));
		const request = { ...selection, receiptId: 'b2' };
		for (const invalid of [
			{ receiptId: '' }, { receiptId: 'b1' }, { receiptId: 'r1' }, { partnerId: -1 },
			{ partnerId: NaN }, { revision: 0 }, { generation: Infinity }, { unitCode: 'hour' },
			{ currency: 'EUR' as const }, { currency: 'XXX' as typeof selection.currency }
		]) {
			expect(catalog.capture(admin, { ...request, ...invalid }).ok).toBe(false);
		}
		for (const day of ['2024-05-31', '2024-07-01']) {
			const outside = { ...admin, today: day };
			expect(catalog.capture(outside, request)).toEqual({ ok: false, reason: 'price' });
			expect(catalog.cost(outside, 'USD')).toEqual({ ok: false, reason: 'price' });
		}
		const huge = initial({ ...goods, prices: [{ ...price, priceMinor: Number.MAX_SAFE_INTEGER }] });
		expect(huge.capture(admin, selection)).toEqual({ ok: false, reason: 'price' });
	});
});

describe('T37.AC3 • current revisions and historical snapshots', () => {
	it('uses only the latest revision for new selections and retains the original basis after expiry', () => {
		const saved = accepted(initial().capture(sales, selection));
		const july = { ...admin, today: '2024-07-01' };
		const next = {
			...goods, receiptId: 'r2', revision: 2, name: 'Updated',
			units: [each, { ...pack, numerator: 8 }],
			prices: [{ ...price, priceMinor: 125, validFrom: july.today, validThrough: '2024-07-31' }]
		};
		expect(saved.catalog.revise(july, { ...next, revision: 3 }).ok).toBe(false);
		expect(saved.catalog.revise(july, { ...next, receiptId: 'b1' }).ok).toBe(false);
		const revised = accepted(saved.catalog.revise(july, next));
		const now = { ...access(2), today: july.today };
		const request = { ...selection, receiptId: 'b2' };
		expect(revised.capture(now, request)).toEqual({ ok: false, reason: 'revision' });
		expect(revised.capture(july, { ...request, revision: 2 }).ok).toBe(false);
		const current = accepted(revised.capture(now, { ...request, revision: 2 }));
		expect(current.basis).toMatchObject({ name: 'Updated', revision: 2, unitPriceMinor: 1000 });
		expect(accepted(current.catalog.history(now, 20, 'b1'))).toEqual(saved.basis);
		expect(saved.basis).toMatchObject({ name: 'Sample', unit: pack, revision: 1, unitPriceMinor: 606 });
	});

	it('requires a fresh revision after re-enablement while permitting authorized history', () => {
		const saved = accepted(initial().capture(admin, selection));
		const renewed = access(1, scope, 2);
		const request = { ...selection, receiptId: 'b2', generation: 2 };
		expect(saved.catalog.capture(renewed, request)).toEqual({ ok: false, reason: 'revision' });
		expect(accepted(saved.catalog.history(renewed, 20, 'b1'))).toEqual(saved.basis);
		const revised = accepted(saved.catalog.revise(renewed, { ...goods, revision: 2, receiptId: 'r2' }));
		const current = access(2, scope, 2);
		expect(revised.capture(current, { ...request, revision: 2, generation: 1 }).ok).toBe(false);
		expect(revised.capture(current, { ...request, revision: 2 }).ok).toBe(true);
	});

	it('detaches nested inputs and freezes results without freezing caller data', () => {
		const unit = { ...pack, numerator: 6 };
		const amount = { ...price, priceMinor: 101 };
		const product = { ...goods, units: [each, unit], prices: [amount] };
		const catalog = initial(product);
		unit.numerator = 99;
		amount.priceMinor = 1;
		product.units.pop();
		const request = { ...selection, partnerId: 20 };
		const result = catalog.capture(admin, request);
		const saved = accepted(result);
		request.partnerId = 21;
		expect(saved.basis).toMatchObject({ partnerId: 20, unit: pack, unitPriceMinor: 606 });
		expect(saved.basis.unit).not.toBe(unit);
		for (const output of [catalog, result, saved, saved.catalog, saved.basis, saved.basis.unit]) {
			expect(Object.isFrozen(output)).toBe(true);
		}
		expect(catalog.history(admin, 20, 'b1').ok).toBe(false);
		expect(Object.isFrozen(product)).toBe(false);
		expect(Object.isFrozen(admin.grant)).toBe(false);
	});
});
