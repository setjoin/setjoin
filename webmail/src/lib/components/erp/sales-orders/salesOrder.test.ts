import { describe, expect, it } from 'vitest';
import { access, discounted, draft, fulfillment, order } from './fixtures';
import { validateSalesOrder } from './salesOrder';

describe('sales order confirmation', () => {
	it('requires explicit enablement even when the entire order is present', () => {
		for (const enabled of [undefined, false]) {
			expect(validateSalesOrder({ ...draft, enabled })).toEqual({
				state: 'off', review: null, request: null
			});
		}
	});

	it('accepts break-even lines, extends quantities and emits only linked references', () => {
		const result = validateSalesOrder(draft);
		expect(result.state).toBe('ready');
		expect(result.review).toMatchObject({
			revenueMinor: 4600, costMinor: 3400, marginMinor: 1200, belowCostLines: []
		});
		expect(result.request).toEqual({ orderId: 'SO-42', deliveryId: 'DL-12', invoiceId: 'INV-5' });
	});

	it('allows delivery before invoicing without fabricating an invoice', () => {
		const link = { ...fulfillment, invoiceId: undefined };
		expect(validateSalesOrder({ ...draft, fulfillment: link }).request)
			.toStrictEqual({ orderId: 'SO-42', deliveryId: 'DL-12' });
	});

	it('blocks even a one-unit shortfall on a profitable order and ignores draft permissions', () => {
		const forged = { ...discounted, canConfirmBelowCost: true };
		const result = validateSalesOrder({ ...draft, order: forged });
		expect(result).toMatchObject({
			state: 'belowCost', request: null,
			review: { belowCostLines: ['L-2'], marginMinor: 1198 }
		});
	});

	it('requires both confirmation and below-cost authority for a loss', () => {
		const input = {
			...draft,
			order: { ...discounted, lines: [discounted.lines[1]] },
			access: { ...access, canConfirmBelowCost: true }
		};
		expect(validateSalesOrder(input)).toMatchObject({
			state: 'override', review: { marginMinor: -2 }, request: { deliveryId: 'DL-12' }
		});
		expect(validateSalesOrder({
			...input, access: { ...input.access, canConfirm: false }
		})).toEqual({ state: 'unavailable', review: null, request: null });
	});

	it.each([
		{ access: undefined },
		{ access: { ...access, companyId: '' } },
		{ access: { ...access, tenantId: 'other' } },
		{ order: { ...order, companyId: 'other' } },
		{ order: { ...order, orderId: ' ' } },
		{ order: undefined }
	])('withholds references outside the active scope (%#)', change => {
		expect(validateSalesOrder({ ...draft, ...change })).toEqual({
			state: 'unavailable', review: null, request: null
		});
	});

	it.each(['confirmed', 'cancelled'] as const)('blocks a %s order', status => {
		expect(validateSalesOrder({ ...draft, order: { ...order, status } })).toEqual({
			state: 'notDraft', review: null, request: null
		});
	});

	it.each([
		undefined,
		{ ...fulfillment, tenantId: 'other' },
		{ ...fulfillment, companyId: 'other' },
		{ ...fulfillment, orderId: 'SO-43' },
		{ ...fulfillment, deliveryId: ' ' },
		{ ...fulfillment, invoiceId: '' },
		{ ...fulfillment, deliveryDate: '2027-02-29' },
		{ ...fulfillment, deliveryDate: '2028-02-29T00:00:00' }
	])('rejects absent, mismatched or malformed fulfillment (%#)', link => {
		expect(validateSalesOrder({ ...draft, fulfillment: link })).toEqual({
			state: 'unlinked', review: null, request: null
		});
	});

	it.each([
		{ currency: 'US' },
		{ lines: [] },
		{ lines: [order.lines[0], order.lines[0]] },
		...[
			{ quantity: 0 }, { quantity: -1 }, { quantity: 1.5 },
			{ lineId: '' }, { unitPriceMinor: -1 }, { unitCostMinor: -1 },
			{ unitPriceMinor: 0.5 }, { unitCostMinor: NaN }, { unitPriceMinor: Infinity },
			{ unitCostMinor: Number.MAX_SAFE_INTEGER }
		].map(change => ({ lines: [{ ...order.lines[0], ...change }] })),
		{ lines: [{ ...order.lines[0], quantity: 1, unitPriceMinor: Number.MAX_SAFE_INTEGER }, order.lines[1]] }
	])('never overrides malformed lines, currency or unsafe totals (%#)', change => {
		expect(validateSalesOrder({
			...draft,
			access: { ...access, canConfirmBelowCost: true },
			order: { ...order, ...change }
		})).toEqual({ state: 'invalid', review: null, request: null });
	});
});
