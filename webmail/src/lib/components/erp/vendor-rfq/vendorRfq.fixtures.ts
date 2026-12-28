import type { Bid, CatalogPrice, CompanyScope, Vendor, VendorRfqSnapshot } from './vendorRfq';

export const scope: CompanyScope = {
	tenantId: 'tenant-a', companyId: 'company-a', identityId: 'buyer-a',
	capabilityId: 'review-a', canReview: true, revoked: false
};

export const catalog: CatalogPrice = {
	sku: 'P-12', currency: 'EUR', unit: 'kg', unitPriceMinor: 1250n,
	validFrom: '2026-04-01', validThrough: '2026-06-30'
};

export const bid: Bid = {
	...catalog, unitPriceMinor: 1199n, quantity: 10, leadDays: 4,
	rfqId: 'RFQ-42', revision: 3, complete: true, validThrough: '2026-05-01'
};

export function vendor(overrides: Partial<Vendor> = {}): Vendor {
	return {
		...scope, id: 'V-1', name: 'Atlas', contact: 'Lee', active: true, catalog, bid,
		...overrides
	};
}

export function snapshot(vendors: VendorRfqSnapshot['vendors'] = [vendor()]): VendorRfqSnapshot {
	return {
		...scope, rfqId: 'RFQ-42', revision: 3, asOf: '2026-05-01',
		sku: 'P-12', unit: 'kg', quantity: 10, currency: 'EUR', vendors
	};
}
