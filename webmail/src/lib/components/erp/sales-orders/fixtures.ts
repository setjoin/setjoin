import type { FulfillmentLink, SalesAccess, SalesOrder } from './salesOrder';

const scope = { tenantId: 'tenant-a', companyId: 'company-a', revoked: false };

export const access: SalesAccess = {
	...scope, identityKey: 'user:a', sessionGeneration: 1, canConfirm: true
};

export const order: SalesOrder = {
	...scope,
	orderId: 'SO-42',
	status: 'draft',
	currency: 'USD',
	lines: [
		{ lineId: 'L-1', quantity: 3, unitPriceMinor: 1200, unitCostMinor: 800 },
		{ lineId: 'L-2', quantity: 2, unitPriceMinor: 500, unitCostMinor: 500 }
	]
};

export const fulfillment: FulfillmentLink = {
	...scope,
	orderId: order.orderId,
	deliveryId: 'DL-12',
	deliveryDate: '2028-02-29',
	invoiceId: 'INV-5'
};

export const draft = { enabled: true, access, order, fulfillment };
export const discounted = {
	...order,
	lines: [order.lines[0], { ...order.lines[1], unitPriceMinor: 499 }]
};
