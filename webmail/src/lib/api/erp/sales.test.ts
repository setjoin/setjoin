import { beforeEach, describe, expect, it, vi } from 'vitest';
import { httpRequest, problemFromResponse } from '$lib/http';
import {
	cancelSalesOrder, confirmSalesOrder, createSalesOrder, createSalesOrderFromQuotation,
	deleteSalesOrder, ErpDisabledError, getSalesOrder, listSalesOrders, SalesRequestError,
	updateSalesOrder, type SalesContext, type SalesOrder, type SalesOrderDraft
} from './sales';

vi.mock('$lib/http', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/http')>();
	return { ...actual, httpRequest: vi.fn(), problemFromResponse: vi.fn(actual.problemFromResponse) };
});

const send = vi.mocked(httpRequest);
const context = { companyId: 17, tenantId: 'tenant-a', erpEnabled: true };
const draft: SalesOrderDraft = {
	customerId: 'C-1', currency: 'USD', lines: [{ sku: 'A', quantity: 3, unitPriceMinor: 1200 }]
};
const order: SalesOrder = {
	...draft, companyId: '17', tenantId: context.tenantId, revoked: false,
	orderId: 'SO-42', status: 'draft',
	lines: [{ ...draft.lines[0], lineId: 'L-1', unitCostMinor: 800 }]
};
const page = { companyId: '17', items: [order], total: 1 };
const quote = { companyId: '17', quotationId: 'Q-4', revision: 2 };
const confirmation = { orderId: order.orderId, deliveryId: 'DL-12', invoiceId: 'INV-5' };
const orders = '/api/erp/sales/orders';

beforeEach(() => {
	send.mockReset();
	vi.mocked(problemFromResponse).mockClear();
});

describe('sales request admission', () => {
	it('keeps every operation off by default, even before validating input', async () => {
		const off = { companyId: 0 };
		await expect(listSalesOrders(off)).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(getSalesOrder(off, '')).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(createSalesOrder(off, draft)).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(updateSalesOrder(off, '', draft)).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(deleteSalesOrder(off, '')).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(createSalesOrderFromQuotation(off, quote)).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(confirmSalesOrder(off, confirmation)).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(cancelSalesOrder(off, '')).rejects.toBeInstanceOf(ErpDisabledError);
		expect(send).not.toHaveBeenCalled();
	});

	it.each([undefined, false, 1, 'true'])('requires literal enablement, received %j', async value => {
		const options = { ...context, erpEnabled: value } as SalesContext;
		await expect(listSalesOrders(options)).rejects.toBeInstanceOf(ErpDisabledError);
		expect(send).not.toHaveBeenCalled();
	});

	it.each([0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '17', null])(
		'rejects company %s without dispatch', async companyId => {
			const options = { ...context, companyId } as SalesContext;
			await expect(getSalesOrder(options, order.orderId)).rejects.toBeInstanceOf(RangeError);
			await expect(confirmSalesOrder(options, confirmation)).rejects.toBeInstanceOf(RangeError);
			expect(send).not.toHaveBeenCalled();
		}
	);

	it.each(['', '  ', ' SO', '.', '..', 'a'.repeat(129), 'S\nO', 'S\u0000O', 'S\u007fO', 'S\u0085O'])(
		'rejects invalid path and body references %j', async value => {
			await expect(deleteSalesOrder(context, value)).rejects.toBeInstanceOf(TypeError);
			await expect(confirmSalesOrder(context, { ...confirmation, deliveryId: value })).rejects.toThrow();
			await expect(confirmSalesOrder(context, { ...confirmation, invoiceId: value })).rejects.toThrow();
			await expect(createSalesOrder(context, { ...draft, customerId: value })).rejects.toThrow();
			await expect(createSalesOrderFromQuotation(context, { ...quote, quotationId: value })).rejects.toThrow();
			expect(send).not.toHaveBeenCalled();
		}
	);

	it.each([
		{ limit: 0 }, { limit: 101 }, { limit: 1.5 }, { limit: NaN },
		{ offset: -1 }, { offset: 1_000_001 }, { offset: 0.5 }, { offset: Infinity }
	])('rejects invalid pagination %j', async query => {
		await expect(listSalesOrders(context, query)).rejects.toBeInstanceOf(RangeError);
		expect(send).not.toHaveBeenCalled();
	});

	it('rejects invalid lines, stale company references and invalid revisions before writing', async () => {
		for (const line of [{ sku: '' }, { quantity: 0 }, { quantity: 1.5 }, { unitPriceMinor: -1 }]) {
			await expect(createSalesOrder(context, {
				...draft, lines: [{ ...draft.lines[0], ...line }]
			})).rejects.toThrow();
		}
		const other = { ...context, companyId: 18 };
		await expect(updateSalesOrder(other, order.orderId, order)).rejects.toThrow();
		await expect(updateSalesOrder(context, 'SO-43', order)).rejects.toThrow();
		const fulfillment = { ...confirmation, companyId: '17', tenantId: 'tenant-b' };
		await expect(confirmSalesOrder(context, fulfillment)).rejects.toThrow();
		const revoked = { ...confirmation, revoked: true };
		await expect(confirmSalesOrder(context, revoked)).rejects.toThrow();
		await expect(createSalesOrderFromQuotation(other, quote)).rejects.toThrow();
		await expect(createSalesOrderFromQuotation(context, { ...quote, revision: 0 })).rejects.toThrow();
		expect(send).not.toHaveBeenCalled();
	});
});

describe('sales order transport', () => {
	it('lists scoped pages, validates the filter and forwards cancellation', async () => {
		const signal = new AbortController().signal;
		send.mockResolvedValueOnce(Response.json({ ...page, total: 51 }));
		await expect(listSalesOrders({ ...context, signal }, { offset: 50, limit: 100, status: 'draft' }))
			.resolves.toEqual({ ...page, total: 51 });
		expect(send).toHaveBeenCalledWith(orders + '?offset=50&limit=100&status=draft', expect.objectContaining({
			method: 'GET', headers: { 'X-Company-Id': '17' }, cache: 'no-store', signal,
			onError: problemFromResponse
		}));
	});

	it('encodes one ID segment and projects a fresh, company-bound preview', async () => {
		const orderId = 'SO/42 ?#';
		const companyId = Number.MAX_SAFE_INTEGER;
		send.mockResolvedValueOnce(Response.json({ ...order, orderId, companyId, extra: 'hidden' }));
		await expect(getSalesOrder({ ...context, companyId }, orderId))
			.resolves.toEqual({ ...order, orderId, companyId: String(companyId) });
		expect(send).toHaveBeenCalledWith(orders + '/SO%2F42%20%3F%23', expect.objectContaining({
			method: 'GET', headers: { 'X-Company-Id': String(companyId) }
		}));
	});

	it('sends only editable draft fields and requires a completed deletion', async () => {
		send.mockResolvedValueOnce(Response.json(order, { status: 201 }))
			.mockResolvedValueOnce(Response.json(order))
			.mockResolvedValueOnce(new Response(null, { status: 204 }));
		await expect(createSalesOrder(context, draft)).resolves.toEqual(order);
		await expect(updateSalesOrder(context, order.orderId, order)).resolves.toEqual(order);
		await expect(deleteSalesOrder(context, order.orderId)).resolves.toBeUndefined();
		const headers = { 'X-Company-Id': '17', 'content-type': 'application/json' };
		expect(send).toHaveBeenNthCalledWith(1, orders, expect.objectContaining({
			method: 'POST', headers, body: JSON.stringify(draft)
		}));
		expect(send).toHaveBeenNthCalledWith(2, orders + '/SO-42', expect.objectContaining({
			method: 'PUT', headers, body: JSON.stringify(draft)
		}));
		expect(send).toHaveBeenNthCalledWith(3, orders + '/SO-42', expect.objectContaining({
			method: 'DELETE', headers: { 'X-Company-Id': '17' }, body: undefined
		}));
	});

	it('converts a saved revision, confirms by reference and cancels with scoped POSTs', async () => {
		const confirmed = { ...order, status: 'confirmed' };
		const cancelled = { ...order, status: 'cancelled' };
		send.mockResolvedValueOnce(Response.json(order, { status: 201 }))
			.mockResolvedValueOnce(Response.json(confirmed))
			.mockResolvedValueOnce(Response.json(cancelled));
		await expect(createSalesOrderFromQuotation(context, quote)).resolves.toEqual(order);
		await expect(confirmSalesOrder(context, confirmation)).resolves.toEqual(confirmed);
		await expect(cancelSalesOrder(context, order.orderId)).resolves.toEqual(cancelled);
		const headers = { 'X-Company-Id': '17', 'content-type': 'application/json' };
		expect(send).toHaveBeenNthCalledWith(1, '/api/erp/sales/quotations/Q-4/convert', expect.objectContaining({
			method: 'POST', headers, body: JSON.stringify({ revision: 2 })
		}));
		expect(send).toHaveBeenNthCalledWith(2, orders + '/SO-42/confirm', expect.objectContaining({
			method: 'POST', headers, body: JSON.stringify({ deliveryId: 'DL-12', invoiceId: 'INV-5' })
		}));
		expect(send).toHaveBeenNthCalledWith(3, orders + '/SO-42/cancel', expect.objectContaining({
			method: 'POST', headers: { 'X-Company-Id': '17' }
		}));
	});
});

describe('sales refusals and receipts', () => {
	it.each([403, 404, 409])('rejects a %i problem without exposing its record or retrying', async status => {
		const response = Response.json({ detail: 'hidden record', code: 'refused', order }, { status });
		send.mockImplementationOnce(async (_, options) => {
			throw await options?.onError?.(response);
		});
		const result = confirmSalesOrder(context, confirmation);
		await expect(result).rejects.toBeInstanceOf(SalesRequestError);
		await expect(result).rejects.toMatchObject({ status, message: `Sales request failed (${status})` });
		await expect(result).rejects.not.toHaveProperty('extensions');
		expect(problemFromResponse).toHaveBeenCalledWith(response);
		expect(send).toHaveBeenCalledOnce();
	});

	it('propagates a session refusal and never substitutes a previous list or an empty page', async () => {
		send.mockResolvedValueOnce(Response.json(page))
			.mockRejectedValueOnce(Object.assign(new Error('Session expired'), { status: 401 }))
			.mockResolvedValueOnce(Response.json({}, { status: 404 }));
		await expect(listSalesOrders(context)).resolves.toEqual(page);
		await expect(listSalesOrders(context)).rejects.toMatchObject({ status: 401 });
		await expect(listSalesOrders(context)).rejects.toMatchObject({ status: 404 });
		expect(send).toHaveBeenCalledTimes(3);
	});

	it('rejects a mismatched envelope, mixed page, revoked order or malformed line in full', async () => {
		for (const invalid of [
			{ ...page, companyId: '18' },
			{ ...page, items: [order, { ...order, companyId: '18' }], total: 2 },
			{ ...page, items: [{ ...order, tenantId: 'tenant-b' }] },
			{ ...page, items: [{ ...order, revoked: true }] },
			{ ...page, items: [{ ...order, lines: [order.lines[0], order.lines[0]] }] },
			{ ...page, items: [{ ...order, lines: [{ ...order.lines[0], unitCostMinor: -1 }] }] },
			{ ...page, items: null }, { ...page, total: 0 }
		]) {
			send.mockResolvedValueOnce(Response.json(invalid));
			await expect(listSalesOrders(context)).rejects.toThrow();
		}
	});

	it('requires matching order, company and resulting state on successful HTTP responses', async () => {
		send.mockResolvedValueOnce(Response.json({ ...order, orderId: 'SO-43' }))
			.mockResolvedValueOnce(Response.json({ ...order, companyId: '18' }))
			.mockResolvedValueOnce(Response.json(order))
			.mockResolvedValueOnce(Response.json({ ...order, status: 'cancelled' }, { status: 202 }))
			.mockResolvedValueOnce(new Response(null, { status: 202 }))
			.mockResolvedValueOnce(new Response('invalid'));
		await expect(getSalesOrder(context, order.orderId)).rejects.toThrow();
		await expect(updateSalesOrder(context, order.orderId, draft)).rejects.toThrow();
		await expect(confirmSalesOrder(context, confirmation)).rejects.toThrow();
		await expect(cancelSalesOrder(context, order.orderId)).rejects.toThrow();
		await expect(deleteSalesOrder(context, order.orderId)).rejects.toThrow();
		await expect(createSalesOrder(context, draft)).rejects.toThrow();
	});

	it('discards a response if the company or session changes during the request', async () => {
		const active = { ...context };
		send.mockResolvedValueOnce(Response.json(order));
		const pending = getSalesOrder(active, order.orderId);
		active.companyId = 18;
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
		const stillCurrent = () => false;
		await expect(listSalesOrders({ ...context, stillCurrent })).rejects.toMatchObject({ name: 'AbortError' });
		expect(send).toHaveBeenCalledOnce();
	});

	it('checks the active grant again after decoding and preserves transport failures', async () => {
		let current = true;
		const response = Response.json(order);
		vi.spyOn(response, 'json').mockImplementationOnce(async () => {
			current = false;
			return order;
		});
		const lost = new TypeError('Connection lost');
		send.mockResolvedValueOnce(response).mockRejectedValueOnce(lost);
		await expect(getSalesOrder({ ...context, stillCurrent: () => current }, order.orderId))
			.rejects.toMatchObject({ name: 'AbortError' });
		await expect(deleteSalesOrder(context, order.orderId)).rejects.toBe(lost);
	});
});
