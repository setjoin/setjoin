import { describe, expect, it } from 'vitest';
import { access, discounted, draft, fulfillment, order } from './fixtures';
import { reviewSalesOrder, validateSalesOrder } from './salesOrder';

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
			revenueMinor: 4600n, costMinor: 3400n, marginMinor: 1200n, belowCostLines: []
		});
		expect(result.request).toEqual({ orderId: 'SO-42', deliveryId: 'DL-12', invoiceId: 'INV-5' });
	});

	it('keeps a two-cent loss exact when both totals exceed the safe integer range', () => {
		const line = {
			...order.lines[0], unitPriceMinor: Number.MAX_SAFE_INTEGER, unitCostMinor: Number.MAX_SAFE_INTEGER
		};
		const result = validateSalesOrder({ ...draft, order: { ...order, lines: [line, discounted.lines[1]] } });
		expect(result).toMatchObject({
			state: 'belowCost', request: null,
			review: {
				revenueMinor: 27_021_597_764_223_971n, costMinor: 27_021_597_764_223_973n,
				marginMinor: -2n, belowCostLines: ['L-2']
			}
		});
	});

	it('allows delivery before invoicing without fabricating an invoice', () => {
		const link = { ...fulfillment, invoiceId: undefined };
		expect(validateSalesOrder({ ...draft, fulfillment: link }).request)
			.toStrictEqual({ orderId: 'SO-42', deliveryId: 'DL-12' });
	});

	it.each(['tenantId', 'companyId'] as const)('checks both records against the same %s', field => {
		let reads = 0;
		const grant = { ...access, get [field]() { return ++reads <= 2 ? access[field] : 'other'; } };
		const link = { ...fulfillment, [field]: 'other' };
		expect(validateSalesOrder({ ...draft, access: grant, fulfillment: link })).toEqual({
			state: 'unlinked', review: null, request: null
		});
	});

	it('uses only the fulfillment references checked during validation', () => {
		let orderReads = 0;
		let invoiceReads = 0;
		const link = {
			...fulfillment,
			get orderId() { return ++orderReads === 1 ? order.orderId : 'SO-99'; },
			get invoiceId() { return ++invoiceReads === 1 ? undefined : ' '; }
		};
		const result = validateSalesOrder({ ...draft, fulfillment: link });
		expect(result.review).toMatchObject({ orderId: 'SO-42', invoiceId: undefined });
		expect(result.request).toStrictEqual({ orderId: 'SO-42', deliveryId: 'DL-12' });
	});

	it('preserves a valid surrogate pair in a delivery reference', () => {
		const deliveryId = 'DL-\u{20000}';
		const result = validateSalesOrder({ ...draft, fulfillment: { ...fulfillment, deliveryId } });
		expect(result.request?.deliveryId).toBe(deliveryId);
	});

	it('blocks even a one-unit shortfall on a profitable order and ignores draft permissions', () => {
		const forged = { ...discounted, canConfirmBelowCost: true };
		const result = validateSalesOrder({ ...draft, order: forged });
		expect(result).toMatchObject({
			state: 'belowCost', request: null,
			review: { belowCostLines: ['L-2'], marginMinor: 1198n }
		});
	});

	it('checks a below-cost line even when the array iterator skips it', () => {
		const lines = discounted.lines.slice();
		lines[Symbol.iterator] = () => lines.slice(0, 1).values();
		expect(reviewSalesOrder({ ...draft, order: { ...order, lines } })).toMatchObject({
			result: {
				state: 'belowCost', request: null,
				review: { belowCostLines: ['L-2'], marginMinor: 1198n }
			},
			confirmationKey: null
		});
	});

	it.each([0, 1])('rejects a line count change while reading line index %i', index => {
		const lines = discounted.lines.slice();
		const line = lines[index];
		lines[index] = {
			...line,
			get quantity() { lines.pop(); return line.quantity; }
		};
		expect(reviewSalesOrder({ ...draft, order: { ...order, lines } })).toEqual({
			result: { state: 'invalid', review: null, request: null },
			confirmationKey: null
		});
	});

	it('rejects a same-length replacement of an already reviewed line below cost', () => {
		const lines = order.lines.map(line => ({ ...line }));
		const [first, second] = lines;
		lines[1] = {
			...second,
			get unitPriceMinor() {
				lines[0] = { ...first, unitPriceMinor: first.unitCostMinor - 1 };
				return second.unitPriceMinor;
			}
		};
		expect(reviewSalesOrder({ ...draft, order: { ...order, lines } })).toEqual({
			result: { state: 'invalid', review: null, request: null },
			confirmationKey: null
		});
	});

	it('checks the cost floor against the same price it validated', () => {
		let reads = 0;
		const line = {
			...order.lines[0],
			get unitPriceMinor() { return ++reads === 1 ? 799 : 1200; }
		};
		expect(validateSalesOrder({ ...draft, order: { ...order, lines: [line] } })).toMatchObject({
			state: 'belowCost', request: null, review: { marginMinor: -3n, belowCostLines: ['L-1'] }
		});
		reads = 0;
		const granted = { ...draft, access: { ...access, canConfirmBelowCost: true } };
		const reviewed = reviewSalesOrder({ ...granted, order: { ...order, lines: [line] } });
		const expected = reviewSalesOrder({
			...granted, order: { ...order, lines: [{ ...order.lines[0], unitPriceMinor: 799 }] }
		});
		expect(reviewed).toStrictEqual(expected);
	});

	it('requires both confirmation and below-cost authority for a loss', () => {
		const input = {
			...draft,
			order: { ...discounted, lines: [discounted.lines[1]] },
			access: { ...access, canConfirmBelowCost: true }
		};
		expect(validateSalesOrder(input)).toMatchObject({
			state: 'override', review: { marginMinor: -2n }, request: { deliveryId: 'DL-12' }
		});
		expect(validateSalesOrder({
			...input, access: { ...input.access, canConfirm: false }
		})).toEqual({ state: 'unavailable', review: null, request: null });
	});

	it.each([
		{ access: undefined },
		{ access: { ...access, identityKey: ' ' } },
		{ access: { ...access, sessionGeneration: -1 } },
		{ access: { ...access, sessionGeneration: NaN } },
		{ access: { ...access, revoked: true } },
		{ order: { ...order, revoked: true } },
		{ fulfillment: { ...fulfillment, revoked: true } },
		{ access: { ...access, companyId: '' } },
		{ access: { ...access, identityKey: 'user:\u0000a' } },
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
		{ ...fulfillment, tenantId: 'other', revoked: true },
		{ ...fulfillment, companyId: 'other' },
		{ ...fulfillment, companyId: 'other', revoked: true },
		{ ...fulfillment, orderId: 'SO-43' },
		{ ...fulfillment, orderId: 'SO-43', revoked: true },
		{ ...fulfillment, deliveryId: ' ' },
		{ ...fulfillment, deliveryId: '\u200b' },
		{ ...fulfillment, deliveryId: 'DL-\r\n12' },
		{ ...fulfillment, deliveryId: 'DL\u2028-12' },
		{ ...fulfillment, deliveryId: 'DL-\ud84012' },
		{ ...fulfillment, invoiceId: '' },
		{ ...fulfillment, invoiceId: 'INV\u2029-5' },
		{ ...fulfillment, invoiceId: 'INV-\udc005' },
		{ ...fulfillment, invoiceId: 'INV-\u202e51' },
		{ ...fulfillment, deliveryDate: '0000-01-01' },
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
		{ lines: [{ ...discounted.lines[1], lineId: '\u200b \u2060' }] },
		...[
			{ quantity: 0 }, { quantity: -1 }, { quantity: 1.5 },
			{ lineId: '' }, { lineId: 'L-\u202e21' },
			{ unitPriceMinor: -1 }, { unitCostMinor: -1 },
			{ unitPriceMinor: 0.5 }, { unitCostMinor: NaN }, { unitPriceMinor: Infinity },
			{ unitCostMinor: Number.MAX_SAFE_INTEGER + 1 },
			{ unitPriceMinor: Number.MAX_SAFE_INTEGER + 1 },
			{ quantity: Number.MAX_SAFE_INTEGER + 1 }
		].map(change => ({ lines: [{ ...order.lines[0], ...change }] }))
	])('never overrides malformed lines, currency or out-of-range inputs (%#)', change => {
		expect(validateSalesOrder({
			...draft,
			access: { ...access, canConfirmBelowCost: true },
			order: { ...order, ...change }
		})).toEqual({ state: 'invalid', review: null, request: null });
	});
});
