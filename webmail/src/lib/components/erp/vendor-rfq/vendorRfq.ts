/** Read-only projection of one RFQ line. The host supplies an authorized
 * company snapshot and the UTC evaluation day. Scope checks only fence display. */
export type CompanyScope = {
	tenantId: string;
	companyId: string;
};

export type CatalogPrice = {
	sku: string;
	unit: string;
	currency: string;
	unitPriceMinor: number;
	validFrom: string;
	validThrough: string;
};

export type Bid = Partial<CatalogPrice> & {
	rfqId?: string;
	revision?: number;
	quantity?: number;
	leadDays?: number;
	complete?: boolean;
};

/** The catalog entry and current response belong to this vendor and company. */
export type Vendor = CompanyScope & {
	id: string;
	name: string;
	contact?: string;
	active: boolean;
	catalog?: CatalogPrice | null;
	bid?: Bid | null;
};

export type VendorRfqSnapshot = CompanyScope & {
	rfqId: string;
	revision: number;
	asOf: string;
	sku: string;
	unit: string;
	quantity: number;
	currency: string;
	vendors: readonly Vendor[];
};

type PriceStatus = 'current' | 'missing' | 'inactive' | 'incomplete' | 'mismatch' | 'future' | 'expired';
export type BidStatus = PriceStatus | 'superseded';

function filled(value: unknown): value is string {
	return typeof value === 'string' && value.length > 0 && value.trim() === value;
}

function positive(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

// A date-only ISO value represents a UTC day. Reject rollover dates such as February 30.
function day(value: unknown): value is string {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const ms = Date.parse(value);
	return Number.isFinite(ms) && new Date(ms).toISOString().slice(0, 10) === value;
}

function sameCompany(scope: CompanyScope, record: CompanyScope) {
	return scope.tenantId === record.tenantId && scope.companyId === record.companyId;
}

function checkPrice(
	request: VendorRfqSnapshot,
	price: Partial<CatalogPrice> | null | undefined,
	active: boolean
): PriceStatus {
	if (active !== true) return 'inactive';
	if (!price) return 'missing';
	if (!filled(price.sku) || !filled(price.unit) || !filled(price.currency)
		|| !positive(price.unitPriceMinor) || !Number.isSafeInteger(price.unitPriceMinor * request.quantity)
		|| !day(price.validFrom) || !day(price.validThrough) || price.validFrom > price.validThrough) {
		return 'incomplete';
	}
	if (price.sku !== request.sku || price.unit !== request.unit || price.currency !== request.currency) {
		return 'mismatch';
	}
	if (price.validFrom > request.asOf) return 'future';
	if (price.validThrough < request.asOf) return 'expired';
	return 'current';
}

function checkBid(request: VendorRfqSnapshot, vendor: Vendor): BidStatus {
	const { bid } = vendor;
	const status = checkPrice(request, bid, vendor.active);
	if (!bid || status !== 'current') return status;
	if (bid.complete !== true || !filled(bid.rfqId) || !positive(bid.revision)
		|| !positive(bid.quantity) || (bid.leadDays !== 0 && !positive(bid.leadDays))) {
		return 'incomplete';
	}
	if (bid.rfqId !== request.rfqId || bid.quantity !== request.quantity) return 'mismatch';
	return bid.revision === request.revision ? 'current' : 'superseded';
}

function evaluate(request: VendorRfqSnapshot, vendor: Vendor) {
	const { bid, catalog } = vendor;
	const catalogStatus = checkPrice(request, catalog, vendor.active);
	const bidStatus = checkBid(request, vendor);
	const catalogMinor = catalogStatus === 'current' ? catalog?.unitPriceMinor ?? null : null;
	const bidMinor = bidStatus === 'current' ? bid?.unitPriceMinor ?? null : null;
	return {
		id: vendor.id,
		name: vendor.name,
		contact: typeof vendor.contact === 'string' ? vendor.contact.trim() || null : null,
		catalogStatus,
		catalogMinor,
		catalogThrough: day(catalog?.validThrough) ? catalog.validThrough : null,
		bidStatus,
		bidMinor,
		bidThrough: day(bid?.validThrough) ? bid.validThrough : null,
		leadDays: bidStatus === 'current' ? bid?.leadDays ?? null : null,
		totalMinor: bidMinor === null ? null : bidMinor * request.quantity,
		deltaMinor: bidMinor === null || catalogMinor === null ? null : bidMinor - catalogMinor
	};
}

export type EvaluationRow = ReturnType<typeof evaluate>;

/** Preserve directory order, including ties. No ranking, award or write command. */
export function validateVendorRfq(
	scope: CompanyScope | undefined,
	request: VendorRfqSnapshot | undefined
) {
	if (!scope || !filled(scope.tenantId) || !filled(scope.companyId)
		|| !request || !sameCompany(scope, request) || !filled(request.rfqId)
		|| !positive(request.revision) || !day(request.asOf) || !filled(request.sku)
		|| !filled(request.unit) || !positive(request.quantity)
		|| !Intl.supportedValuesOf('currency').includes(request.currency)
		|| !Array.isArray(request.vendors)) return null;

	const seen = new Set<string>();
	const rows: EvaluationRow[] = [];
	for (const vendor of request.vendors) {
		if (!vendor || !sameCompany(scope, vendor)) continue;
		if (!filled(vendor.id) || !filled(vendor.name) || seen.has(vendor.id)) return null;
		seen.add(vendor.id);
		rows.push(evaluate(request, vendor));
	}
	return {
		rows, currency: request.currency, asOf: request.asOf, rfqId: request.rfqId,
		sku: request.sku, quantity: request.quantity, unit: request.unit
	};
}
