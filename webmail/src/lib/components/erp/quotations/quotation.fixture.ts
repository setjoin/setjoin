import type { PriceList, Quotation, QuotationAccess } from './quotation';

export const access: QuotationAccess = {
	activeCompanyId: 'north', actorUserId: 17, canQuote: true, revoked: false
};

export const standard: PriceList = {
	id: 'standard', name: 'Standard', companyId: 'north', currency: 'CNY',
	validFrom: '2026-01-01', validUntil: '2026-12-31', taxMode: 'exclusive',
	products: [
		{
			sku: 'A', name: 'A4', taxBps: 1300,
			prices: [{ minQuantity: 1n, unitMinor: 10_000n }, { minQuantity: 10n, unitMinor: 9_000n }]
		},
		{ sku: 'B', name: 'B5', taxBps: 0, prices: [{ minQuantity: 1n, unitMinor: 125n }] }
	]
};

export const retail: PriceList = {
	...standard, id: 'retail', name: 'Retail', taxMode: 'inclusive',
	products: [{ ...standard.products[0], prices: [{ minQuantity: 1n, unitMinor: 11_300n }] }]
};

export const quote: Quotation = {
	companyId: 'north', actorUserId: 17, quotationId: 'Q-17', revision: 2, customerId: 'customer-a',
	asOf: '2026-12-01', validUntil: '2026-12-31', currency: 'CNY',
	maxDiscountBps: 1000, priceLists: [standard, retail]
};
