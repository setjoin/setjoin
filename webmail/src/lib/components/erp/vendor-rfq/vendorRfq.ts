import { SvelteDate, SvelteSet } from 'svelte/reactivity';

/** Read-only projection of one RFQ line. The host supplies an authorized
 * company snapshot and the UTC evaluation day. Scope checks only fence display. */
export type CompanyScope = {
	tenantId: string;
	companyId: string;
	identityId: string;
	capabilityId: string;
	canReview: boolean;
	revoked: boolean;
};

/** The host can revoke an RFQ or vendor without supplying any record details. */
export type RevokedRecord = CompanyScope & { revoked: true };

export type CatalogPrice = {
	sku: string;
	unit: string;
	currency: string;
	unitPriceMinor: bigint;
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
	vendors: readonly (Vendor | RevokedRecord)[];
};

type PriceStatus = 'current' | 'missing' | 'inactive' | 'incomplete' | 'mismatch' | 'future' | 'expired';
export type BidStatus = PriceStatus | 'superseded';

function filled(value: unknown): value is string {
	return typeof value === 'string' && value.length > 0 && value.trim() === value;
}

function positive(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

// HTML time requires a positive year. Reject rollover dates such as February 30.
function day(value: unknown): value is string {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value) || value.startsWith('0000')) return false;
	const ms = Date.parse(value);
	return Number.isFinite(ms) && new SvelteDate(ms).toISOString().slice(0, 10) === value;
}

function sameScope(scope: CompanyScope, record: CompanyScope) {
	return scope.tenantId === record.tenantId && scope.companyId === record.companyId
		&& scope.identityId === record.identityId && scope.capabilityId === record.capabilityId;
}

function checkPrice(
	request: VendorRfqSnapshot,
	price: Partial<CatalogPrice> | null | undefined,
	active: boolean
): PriceStatus {
	if (active !== true) return 'inactive';
	if (!price) return 'missing';
	if (!filled(price.sku) || !filled(price.unit) || !filled(price.currency)
		|| typeof price.unitPriceMinor !== 'bigint' || price.unitPriceMinor <= 0n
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
	if (bid.rfqId !== request.rfqId || bid.quantity !== request.quantity
		|| bid.revision > request.revision) return 'mismatch';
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
		totalMinor: bidMinor === null ? null : bidMinor * BigInt(request.quantity),
		deltaMinor: bidMinor === null || catalogMinor === null ? null : bidMinor - catalogMinor
	};
}

export type EvaluationRow = ReturnType<typeof evaluate>;

const tombstone = Object.freeze({ revoked: true } as const);

/** Preserve directory order, including ties. No ranking, award or write command. */
export function validateVendorRfq(
	scope: CompanyScope | undefined,
	request: VendorRfqSnapshot | RevokedRecord | undefined
) {
	if (!scope || !filled(scope.tenantId) || !filled(scope.companyId)
		|| !filled(scope.identityId) || !filled(scope.capabilityId)) return null;
	if (scope.revoked === true) return tombstone;
	if (scope.revoked !== false || scope.canReview !== true
		|| !request || !sameScope(scope, request)) return null;
	if (request.revoked === true) return tombstone;
	if (request.revoked !== false || request.canReview !== true || !filled(request.rfqId)
		|| !positive(request.revision) || !day(request.asOf) || !filled(request.sku)
		|| !filled(request.unit) || !positive(request.quantity)
		|| !Intl.supportedValuesOf('currency').includes(request.currency)
		|| !Array.isArray(request.vendors)) return null;

	const ids: string[] = [];
	const rows: EvaluationRow[] = [];
	let hasRevokedVendors = false;
	for (const vendor of request.vendors) {
		if (!vendor || !sameScope(scope, vendor)) continue;
		// An identified revocation or denial must also fence a stale copy in this snapshot.
		if ('id' in vendor && filled(vendor.id)) ids.push(vendor.id);
		if (vendor.revoked === true) {
			hasRevokedVendors = true;
			continue;
		}
		if (vendor.revoked !== false || vendor.canReview !== true) continue;
		if (!filled(vendor.id) || !filled(vendor.name)) return null;
		rows.push(evaluate(request, vendor));
	}
	if (new SvelteSet(ids).size !== ids.length) return null;
	return {
		revoked: false as const, hasRevokedVendors,
		rows, currency: request.currency, asOf: request.asOf, rfqId: request.rfqId,
		sku: request.sku, quantity: request.quantity, unit: request.unit
	};
}
