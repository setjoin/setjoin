import { describe, expect, it } from 'vitest';
import { validateVendorRfq, type Bid, type BidStatus, type Vendor } from './vendorRfq';
import { bid, catalog, scope, snapshot, vendor } from './vendorRfq.fixtures';

function evaluate(overrides: Partial<Vendor>) {
	return validateVendorRfq(scope, snapshot([vendor(overrides)]))?.rows[0];
}

describe('vendor RFQ projection', () => {
	it('compares integer minor units on the inclusive UTC expiry day without changing input order', () => {
		const request = snapshot([
			vendor({ bid: { ...bid, unitPriceMinor: 1300 } }),
			vendor({ id: 'V-2', name: 'Elm', bid: { ...bid, leadDays: 0 } }),
			vendor({ id: 'V-3', name: 'Lime' })
		]);
		const before = structuredClone(request);
		const result = validateVendorRfq(scope, request);
		expect(result?.rows).toMatchObject([
			{ id: 'V-1', bidStatus: 'current', deltaMinor: 50, totalMinor: 13000 },
			{ id: 'V-2', bidStatus: 'current', leadDays: 0, deltaMinor: -51, totalMinor: 11990 },
			{ id: 'V-3', bidStatus: 'current', deltaMinor: -51, totalMinor: 11990 }
		]);
		expect(request).toEqual(before);
		expect(validateVendorRfq(scope, request)).toEqual(result);
	});

	const blocked: [Bid, BidStatus][] = [
		[{ validThrough: '2026-04-30' }, 'expired'],
		[{ validFrom: '2026-05-02', validThrough: '2026-05-31' }, 'future'],
		[{ revision: 2 }, 'superseded'],
		[{ validFrom: '2026-02-29' }, 'incomplete'],
		[{ validThrough: '2026-05-01T23:59:59Z' }, 'incomplete'],
		[{ validFrom: '2026-05-02' }, 'incomplete'],
		[{ validThrough: undefined }, 'incomplete'],
		[{ complete: false }, 'incomplete'],
		[{ complete: undefined }, 'incomplete'],
		[{ leadDays: undefined }, 'incomplete'],
		[{ leadDays: -1 }, 'incomplete'],
		[{ leadDays: 1.5 }, 'incomplete'],
		[{ unitPriceMinor: undefined }, 'incomplete'],
		[{ unitPriceMinor: Number.NaN }, 'incomplete'],
		[{ unitPriceMinor: Number.POSITIVE_INFINITY }, 'incomplete'],
		[{ unitPriceMinor: 0 }, 'incomplete'],
		[{ unitPriceMinor: -5 }, 'incomplete'],
		[{ unitPriceMinor: 1.25 }, 'incomplete'],
		[{ unitPriceMinor: Number.MAX_SAFE_INTEGER }, 'incomplete'],
		[{ rfqId: 'RFQ-41' }, 'mismatch'],
		[{ sku: 'P-13' }, 'mismatch'],
		[{ unit: 'g' }, 'mismatch'],
		[{ quantity: 9 }, 'mismatch'],
		[{ currency: 'USD' }, 'mismatch']
	];

	it.each(blocked)('case %# excludes %j from comparison (%s)', (change, reason) => {
		expect(evaluate({ bid: { ...bid, ...change } })).toMatchObject({
			bidStatus: reason, bidMinor: null, totalMinor: null, deltaMinor: null, catalogMinor: 1250
		});
	});

	it('does not substitute catalog prices for absent bids or evaluate inactive vendors', () => {
		expect(evaluate({ bid: null })).toMatchObject({
			bidStatus: 'missing', catalogMinor: 1250, totalMinor: null, deltaMinor: null
		});
		expect(evaluate({ active: false })).toMatchObject({
			bidStatus: 'inactive', catalogStatus: 'inactive', catalogMinor: null, totalMinor: null
		});
	});

	it('withholds differences for missing, expired and incompatible catalog entries', () => {
		for (const entry of [null, { ...catalog, validThrough: '2026-04-30' }, { ...catalog, unit: 'lb' }]) {
			expect(evaluate({ catalog: entry })).toMatchObject({
				catalogMinor: null, deltaMinor: null, totalMinor: 11990, bidStatus: 'current'
			});
		}
	});

	it('rejects malformed requests and ambiguous vendor IDs', () => {
		for (const change of [
			{ quantity: 0 }, { quantity: 0.5 }, { revision: -1 }, { currency: 'ZZZ' },
			{ asOf: '2026-04-31' }, { rfqId: ' ' }, { vendors: [vendor(), vendor()] }
		]) {
			expect(validateVendorRfq(scope, { ...snapshot(), ...change })).toBeNull();
		}
	});

	it('requires the active tenant and company before returning metadata or vendor rows', () => {
		expect(validateVendorRfq(undefined, snapshot())).toBeNull();
		expect(validateVendorRfq(scope, undefined)).toBeNull();
		for (const other of [{ tenantId: 'tenant-b' }, { companyId: 'company-b' }]) {
			expect(validateVendorRfq({ ...scope, ...other }, snapshot())).toBeNull();
			expect(validateVendorRfq(scope, snapshot([vendor(other)]))?.rows).toEqual([]);
		}
	});
});
