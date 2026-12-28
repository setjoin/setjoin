import { beforeEach, describe, expect, it, vi } from 'vitest';
import { httpRequest, problemFromResponse } from '$lib/http';
import {
	approvePurchaseOrder, createPurchaseOrder, deletePurchaseOrder, ErpDisabledError,
	getPurchaseOrder, listPurchaseOrders, matchVendorBill, PurchasingHttpError, updatePurchaseOrder,
	type PurchaseOrder, type PurchaseOrderDraft, type PurchasingContext, type VendorBillMatch
} from './purchasing';

vi.mock('$lib/http', () => ({
	httpRequest: vi.fn(),
	problemFromResponse: vi.fn(async (res: Response) => Object.assign(new Error('Other company'), {
		status: res.status, detail: 'Other company', extensions: await res.json()
	}))
}));

const request = vi.mocked(httpRequest);
const path = '/api/erp/purchasing/purchase-orders';
const context = { erpEnabled: true, companyId: 17 };
const draft: PurchaseOrderDraft = {
	poNumber: 'PO-104', vendorId: 'V-31', currency: 'EUR', totalMinor: '9007199254740993'
};
const order: PurchaseOrder = { ...draft, id: '104', companyId: '17', state: 'draft' };
const bill: VendorBillMatch = {
	invoiceNumber: 'INV-37', vendorId: draft.vendorId, currency: draft.currency,
	totalMinor: draft.totalMinor, quantityMilli: 12500
};

beforeEach(() => {
	request.mockReset();
	vi.mocked(problemFromResponse).mockClear();
});

describe('purchasing request admission', () => {
	it('defaults every operation to OFF before reading identifiers, pagination or drafts', async () => {
		const off = { companyId: 0 };
		const operations = [
			() => listPurchaseOrders(off, { limit: 0 }),
			() => getPurchaseOrder(off, ''),
			() => createPurchaseOrder(off, { ...draft, vendorId: '' }),
			() => updatePurchaseOrder(off, '', draft),
			() => deletePurchaseOrder(off, ''),
			() => approvePurchaseOrder(off, ''),
			() => matchVendorBill(off, '', bill)
		];
		for (const run of operations) await expect(run()).rejects.toBeInstanceOf(ErpDisabledError);
		expect(request).not.toHaveBeenCalled();
	});

	it.each([false, 1, 'true', null])('requires literal true for erpEnabled, got %j', async value => {
		const scope = { ...context, erpEnabled: value } as PurchasingContext;
		await expect(listPurchaseOrders(scope)).rejects.toBeInstanceOf(ErpDisabledError);
		expect(request).not.toHaveBeenCalled();
	});

	it.each([0, -1, 0.1, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '17', null])(
		'rejects invalid companyId %s before reads and writes', async companyId => {
			const scope = { ...context, companyId } as PurchasingContext;
			await expect(listPurchaseOrders(scope)).rejects.toThrow('companyId');
			await expect(createPurchaseOrder(scope, draft)).rejects.toThrow('companyId');
			expect(request).not.toHaveBeenCalled();
		}
	);

	it.each(['', ' ', ' padded', '.', '..', 'x'.repeat(129), 'v\u0000', 'v\r\nx', 'v\u007f', 'v\u0085x'])(
		'rejects invalid IDs %j in paths, filters and bodies', async id => {
			await expect(getPurchaseOrder(context, id)).rejects.toBeInstanceOf(TypeError);
			await expect(listPurchaseOrders(context, { vendorId: id })).rejects.toBeInstanceOf(TypeError);
			await expect(createPurchaseOrder(context, { ...draft, vendorId: id })).rejects.toBeInstanceOf(TypeError);
			await expect(matchVendorBill(context, order.id, { ...bill, invoiceNumber: id }))
				.rejects.toBeInstanceOf(TypeError);
			expect(request).not.toHaveBeenCalled();
		}
	);

	it.each([
		{ offset: -1 }, { offset: 1.5 }, { offset: Number.MAX_SAFE_INTEGER }, { offset: NaN },
		{ limit: 0 }, { limit: -1 }, { limit: 1.5 }, { limit: 101 }, { limit: Infinity }
	])('rejects invalid pagination %j', async query => {
		await expect(listPurchaseOrders(context, query)).rejects.toBeInstanceOf(RangeError);
		expect(request).not.toHaveBeenCalled();
	});

	it.each(['0', '-1', '1.5', '01', '9223372036854775808'])('rejects invalid minor units %s', async totalMinor => {
		await expect(createPurchaseOrder(context, { ...draft, totalMinor })).rejects.toBeInstanceOf(TypeError);
		expect(request).not.toHaveBeenCalled();
	});

	it('requires a currency and a positive integral quantity for bill matching', async () => {
		for (const change of [{ currency: 'eur' }, { quantityMilli: 0 }, { quantityMilli: 0.5 }]) {
			await expect(matchVendorBill(context, order.id, { ...bill, ...change })).rejects.toBeInstanceOf(TypeError);
		}
		expect(request).not.toHaveBeenCalled();
	});

	it('refuses to resubmit a revoked, foreign or unrelated snapshot as a draft', async () => {
		const foreign = { ...order, companyId: '99' };
		const revoked = { ...order, revoked: true };
		const foreignBill = { ...bill, companyId: 99 };
		await expect(createPurchaseOrder(context, foreign)).rejects.toThrow('Unavailable');
		await expect(updatePurchaseOrder(context, order.id, revoked)).rejects.toThrow('Unavailable');
		await expect(updatePurchaseOrder(context, '105', order)).rejects.toThrow('Mismatched');
		await expect(matchVendorBill(context, order.id, foreignBill)).rejects.toThrow('Unavailable');
		expect(request).not.toHaveBeenCalled();
	});
});

describe('company-scoped purchase orders', () => {
	it('requests a bounded filtered page, retaining exact minor units and the caller signal', async () => {
		const { signal } = new AbortController();
		const row = { ...order, vendorId: 'V & 1' };
		request.mockResolvedValueOnce(Response.json({ companyId: 17, items: [row], total: 101 }));
		await expect(listPurchaseOrders({ ...context, signal }, {
			offset: 100, limit: 100, state: 'draft', vendorId: row.vendorId
		})).resolves.toEqual({ companyId: '17', items: [row], total: 101 });
		expect(request).toHaveBeenCalledWith(path + '?offset=100&limit=100&vendorId=V+%26+1&state=draft',
			expect.objectContaining({
				method: 'GET', cache: 'no-store', signal, onError: problemFromResponse,
				headers: { 'X-Company-Id': '17' }
			}));
	});

	it('accepts a confirmed empty list and sends bounded defaults', async () => {
		const empty = { companyId: '17', items: [], total: 0 };
		request.mockResolvedValueOnce(Response.json(empty));
		await expect(listPurchaseOrders(context)).resolves.toEqual(empty);
		expect(request.mock.calls[0][0]).toBe(path + '?offset=0&limit=50');
	});

	it('encodes a single path segment and returns only the requested company fields', async () => {
		const id = 'A/B?#%';
		request.mockResolvedValueOnce(Response.json({ ...order, id, companyId: 17, extra: 'ignored' }));
		await expect(getPurchaseOrder(context, id)).resolves.toEqual({ ...order, id });
		expect(request).toHaveBeenCalledWith(path + '/A%2FB%3F%23%25', expect.objectContaining({
			method: 'GET', headers: { 'X-Company-Id': '17' }
		}));
	});

	it('sends only draft fields for create and replacement, and requires confirmed deletion', async () => {
		const input = { ...draft, companyId: '17', state: 'approved', approvedBy: 31 };
		const updated = { ...order, totalMinor: '12000' };
		request.mockResolvedValueOnce(Response.json(order, { status: 201 }))
			.mockResolvedValueOnce(Response.json(updated))
			.mockResolvedValueOnce(new Response(null, { status: 204 }));
		await expect(createPurchaseOrder(context, input)).resolves.toEqual(order);
		await expect(updatePurchaseOrder(context, order.id, updated)).resolves.toEqual(updated);
		await expect(deletePurchaseOrder(context, order.id)).resolves.toBeUndefined();
		const headers = { 'X-Company-Id': '17', 'content-type': 'application/json' };
		expect(request).toHaveBeenNthCalledWith(1, path, expect.objectContaining({
			method: 'POST', headers, body: JSON.stringify(draft)
		}));
		expect(request).toHaveBeenNthCalledWith(2, path + '/104', expect.objectContaining({
			method: 'PUT', headers, body: JSON.stringify({ ...draft, totalMinor: '12000' })
		}));
		expect(request).toHaveBeenNthCalledWith(3, path + '/104', expect.objectContaining({
			method: 'DELETE', headers: { 'X-Company-Id': '17' }
		}));
	});

	it('uses distinct server actions for approval and matching a draft vendor bill', async () => {
		const approved = { ...order, state: 'approved' };
		const receipt = { companyId: '17', orderId: order.id, id: 'B-37', state: 'draft' };
		request.mockResolvedValueOnce(Response.json(approved)).mockResolvedValueOnce(Response.json(receipt));
		await expect(approvePurchaseOrder(context, order.id)).resolves.toEqual(approved);
		await expect(matchVendorBill(context, order.id, bill)).resolves.toEqual(receipt);
		expect(request).toHaveBeenNthCalledWith(1, path + '/104/approve', expect.objectContaining({
			method: 'POST', headers: { 'X-Company-Id': '17' }
		}));
		expect(request).toHaveBeenNthCalledWith(2, path + '/104/three-way-match', expect.objectContaining({
			method: 'POST', headers: { 'X-Company-Id': '17', 'content-type': 'application/json' },
			body: JSON.stringify(bill)
		}));
	});
});

describe('purchasing refusals and stale responses', () => {
	it.each([403, 404, 409])('preserves HTTP %i without returning problem data or retrying', async status => {
		const response = Response.json({ companyId: 99, order }, { status });
		request.mockImplementationOnce(async (_path, options) => {
			throw await options?.onError?.(response);
		});
		const result = updatePurchaseOrder(context, order.id, draft);
		await expect(result).rejects.toBeInstanceOf(PurchasingHttpError);
		await expect(result).rejects.toMatchObject({ status, message: `Purchasing request failed (${status})` });
		await expect(result).rejects.not.toHaveProperty('extensions');
		await expect(result).rejects.not.toHaveProperty('detail');
		expect(problemFromResponse).toHaveBeenCalledWith(response);
		expect(request).toHaveBeenCalledOnce();
	});

	it('propagates a session refusal and never turns a missing list into an empty page', async () => {
		request.mockRejectedValueOnce(Object.assign(new Error('Session expired'), { status: 401 }))
			.mockResolvedValueOnce(Response.json({}, { status: 404 }));
		await expect(getPurchaseOrder(context, order.id)).rejects.toMatchObject({ status: 401 });
		await expect(listPurchaseOrders(context)).rejects.toMatchObject({ status: 404 });
		expect(request).toHaveBeenCalledTimes(2);
	});

	it.each([
		{ companyId: '99', items: [], total: 0 },
		{ companyId: '17', items: [order, { ...order, companyId: '99' }], total: 2 },
		{ companyId: '17', items: [{ ...order, revoked: true }], total: 1 },
		{ companyId: '17', items: [{ ...order, totalMinor: 123 }], total: 1 },
		{ companyId: '17', items: [order], total: 0 },
		{ companyId: '17', items: null, total: 0 }
	])('rejects an entire malformed or out-of-scope page %#', async page => {
		request.mockResolvedValueOnce(Response.json(page));
		await expect(listPurchaseOrders(context)).rejects.toThrow('Unexpected purchasing response');
	});

	it('rejects mismatched records, unchanged approvals and unrelated bill receipts', async () => {
		request.mockResolvedValueOnce(Response.json({ ...order, id: '105' }))
			.mockResolvedValueOnce(Response.json({ ...order, companyId: 99 }))
			.mockResolvedValueOnce(Response.json({ ...order, vendorId: 'V-32' }))
			.mockResolvedValueOnce(Response.json(order))
			.mockResolvedValueOnce(Response.json({ ...order, orderId: '105' }));
		await expect(getPurchaseOrder(context, order.id)).rejects.toThrow('Unexpected');
		await expect(createPurchaseOrder(context, draft)).rejects.toThrow('Unexpected');
		await expect(updatePurchaseOrder(context, order.id, draft)).rejects.toThrow('Unexpected');
		await expect(approvePurchaseOrder(context, order.id)).rejects.toThrow('Unexpected');
		await expect(matchVendorBill(context, order.id, bill)).rejects.toThrow('Unexpected');
	});

	it('never confirms pending requests, malformed JSON or a lost response', async () => {
		const lost = new TypeError('Connection lost');
		request.mockResolvedValueOnce(Response.json(order, { status: 202 }))
			.mockResolvedValueOnce(new Response(null, { status: 202 }))
			.mockResolvedValueOnce(new Response('invalid JSON'))
			.mockRejectedValueOnce(lost);
		await expect(createPurchaseOrder(context, draft)).rejects.toThrow('Unexpected');
		await expect(deletePurchaseOrder(context, order.id)).rejects.toThrow('Unexpected');
		await expect(updatePurchaseOrder(context, order.id, draft)).rejects.toThrow('Unexpected');
		await expect(deletePurchaseOrder(context, order.id)).rejects.toBe(lost);
	});

	it('discards a response after a grant change and blocks further requests for that scope', async () => {
		let current = true;
		const scope = { ...context, stillCurrent: () => current };
		request.mockResolvedValueOnce(Response.json(order));
		const pending = getPurchaseOrder(scope, order.id);
		current = false;
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
		await expect(approvePurchaseOrder(scope, order.id)).rejects.toMatchObject({ name: 'AbortError' });
		expect(request).toHaveBeenCalledOnce();
	});
});
