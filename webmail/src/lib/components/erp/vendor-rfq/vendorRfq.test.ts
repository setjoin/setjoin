import { describe, expect, it } from 'vitest';
import { validateVendorRfq, type Bid, type BidStatus, type Vendor } from './vendorRfq';
import { bid, catalog, scope, snapshot, vendor } from './vendorRfq.fixtures';

function evaluate(overrides: Partial<Vendor>) {
	const result = validateVendorRfq(scope, snapshot([vendor(overrides)]));
	if (!result || result.revoked) throw new Error('Expected a visible RFQ');
	return result.rows[0];
}

describe('vendor RFQ projection', () => {
	it('compares integer minor units on the inclusive UTC expiry day without changing input order', () => {
		const request = snapshot([
			vendor({ bid: { ...bid, unitPriceMinor: 1300n } }),
			vendor({ id: 'V-2', name: 'Elm', bid: { ...bid, leadDays: 0 } }),
			vendor({ id: 'V-3', name: 'Lime' })
		]);
		const before = structuredClone(request);
		const result = validateVendorRfq(scope, request);
		expect(result).toMatchObject({ rows: [
			{ id: 'V-1', bidStatus: 'current', deltaMinor: 50n, totalMinor: 13000n },
			{ id: 'V-2', bidStatus: 'current', leadDays: 0, deltaMinor: -51n, totalMinor: 11990n },
			{ id: 'V-3', bidStatus: 'current', deltaMinor: -51n, totalMinor: 11990n }
		] });
		expect(request).toEqual(before);
		expect(validateVendorRfq(scope, request)).toEqual(result);
	});

	it('keeps large unit prices, signed differences and totals exact', () => {
		expect(evaluate({
			catalog: { ...catalog, unitPriceMinor: 9_007_199_254_740_993n },
			bid: { ...bid, unitPriceMinor: 9_007_199_254_740_991n }
		})).toMatchObject({
			bidStatus: 'current', deltaMinor: -2n, totalMinor: 90_071_992_547_409_910n
		});
	});

	it('rejects numeric prices that arrive outside the bigint contract', () => {
		for (const value of [Number.NaN, Number.POSITIVE_INFINITY, 1.25, 1199]) {
			const malformed = { ...bid };
			Reflect.set(malformed, 'unitPriceMinor', value);
			expect(evaluate({ bid: malformed })).toMatchObject({ bidStatus: 'incomplete', totalMinor: null });
		}
	});

	const blocked: [Bid, BidStatus][] = [
		[{ validThrough: '2026-04-30' }, 'expired'],
		[{ validFrom: '2026-05-02', validThrough: '2026-05-31' }, 'future'],
		[{ revision: 2 }, 'superseded'],
		[{ revision: 4 }, 'mismatch'],
		[{ validFrom: '0000-01-01' }, 'incomplete'],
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
		[{ unitPriceMinor: 0n }, 'incomplete'],
		[{ unitPriceMinor: -5n }, 'incomplete'],
		[{ rfqId: 'RFQ-41' }, 'mismatch'],
		[{ sku: 'P-13' }, 'mismatch'],
		[{ unit: 'g' }, 'mismatch'],
		[{ quantity: 9 }, 'mismatch'],
		[{ currency: 'USD' }, 'mismatch']
	];

	it.each(blocked)('case %# excludes %o from comparison (%s)', (change, reason) => {
		expect(evaluate({ bid: { ...bid, ...change } })).toMatchObject({
			bidStatus: reason, bidMinor: null, totalMinor: null, deltaMinor: null, catalogMinor: 1250n
		});
	});

	it('does not substitute catalog prices for absent bids or evaluate inactive vendors', () => {
		expect(evaluate({ bid: null })).toMatchObject({
			bidStatus: 'missing', catalogMinor: 1250n, totalMinor: null, deltaMinor: null
		});
		expect(evaluate({ active: false })).toMatchObject({
			bidStatus: 'inactive', catalogStatus: 'inactive', catalogMinor: null, totalMinor: null
		});
	});

	it('withholds differences for missing, expired and incompatible catalog entries', () => {
		for (const entry of [null, { ...catalog, validThrough: '2026-04-30' }, { ...catalog, unit: 'lb' }]) {
			expect(evaluate({ catalog: entry })).toMatchObject({
				catalogMinor: null, deltaMinor: null, totalMinor: 11990n, bidStatus: 'current'
			});
		}
	});

	it('rejects malformed requests and ambiguous vendor IDs', () => {
		for (const change of [
			{ quantity: 0 }, { quantity: 0.5 }, { revision: -1 }, { currency: 'ZZZ' },
			{ asOf: '0000-01-01' }, { asOf: '2026-04-31' }, { rfqId: ' ' }, { vendors: [vendor(), vendor()] }
		]) {
			expect(validateVendorRfq(scope, { ...snapshot(), ...change })).toBeNull();
		}
	});

	it('requires matching access at the session, RFQ and vendor boundaries', () => {
		expect(validateVendorRfq(undefined, snapshot())).toBeNull();
		expect(validateVendorRfq(scope, undefined)).toBeNull();
		for (const other of [
			{ tenantId: 'tenant-b' }, { companyId: 'company-b' }, { identityId: 'buyer-b' },
			{ capabilityId: 'review-b' }, { canReview: false }
		]) {
			expect(validateVendorRfq({ ...scope, ...other }, snapshot())).toBeNull();
			expect(validateVendorRfq(scope, { ...snapshot(), ...other })).toBeNull();
			expect(validateVendorRfq(scope, snapshot([vendor(other)]))).toMatchObject({ rows: [] });
		}
	});

	it('fails closed when even matching inputs lack an explicit access field', () => {
		for (const key of ['tenantId', 'companyId', 'identityId', 'capabilityId', 'canReview', 'revoked']) {
			const session = { ...scope };
			const request = snapshot();
			Reflect.deleteProperty(session, key);
			Reflect.deleteProperty(request, key);
			expect(validateVendorRfq(session, request)).toBeNull();
			expect(validateVendorRfq(scope, request)).toBeNull();
			const entry = vendor();
			Reflect.deleteProperty(entry, key);
			expect(validateVendorRfq(scope, snapshot([entry]))).toMatchObject({ rows: [] });
		}
	});

	it('strips all revoked details and ignores foreign tombstones', () => {
		const revoked = { ...scope, revoked: true } as const;
		expect(validateVendorRfq(revoked, snapshot())).toEqual({ revoked: true });
		expect(validateVendorRfq(scope, { ...snapshot(), revoked: true })).toEqual({ revoked: true });
		expect(validateVendorRfq(scope, revoked)).toEqual({ revoked: true });
		const result = validateVendorRfq(scope, snapshot([vendor({ revoked: true })]));
		expect(result).toEqual(validateVendorRfq(scope, snapshot([revoked])));
		expect(result).toMatchObject({ rows: [], hasRevokedVendors: true });
		expect(validateVendorRfq(scope, snapshot([{ ...revoked, companyId: 'company-b' }])))
			.toEqual(validateVendorRfq(scope, snapshot([])));
	});

	it('rejects stale copies of a revoked or denied vendor in either order', () => {
		for (const denied of [vendor({ revoked: true }), vendor({ canReview: false })]) {
			expect(validateVendorRfq(scope, snapshot([denied, vendor()]))).toBeNull();
			expect(validateVendorRfq(scope, snapshot([vendor(), denied]))).toBeNull();
		}
	});
});
