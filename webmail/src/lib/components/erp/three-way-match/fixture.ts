import type { ThreeWayMatchInput } from './threeWayMatch';

export const companyId = 'C-17';

/** Fresh synthetic documents for the validator and DOM tests. */
export function documents() {
	const vendorId = 'V-31';
	const orderId = 'PO-104';
	const currency = 'EUR';
	const lines = [
		{ lineId: 'A', quantity: 12, unitPriceMinor: 10_000 },
		{ lineId: 'B', quantity: 7, unitPriceMinor: 825 }
	];
	return {
		companyId,
		revoked: false,
		purchaseOrder: { id: orderId, vendorId, currency, lines },
		receipt: {
			id: 'GR-8', orderId, vendorId,
			lines: lines.map(({ lineId, quantity }) => ({ lineId, quantity }))
		},
		vendorBill: {
			id: 'B-37', orderId, vendorId, currency, issuedOn: '2026-01-02',
			lines: lines.map(line => ({ ...line }))
		},
		toleranceBps: 125
	} satisfies ThreeWayMatchInput;
}
