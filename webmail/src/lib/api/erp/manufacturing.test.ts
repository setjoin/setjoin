import { beforeEach, describe, expect, it, vi } from 'vitest';
import { httpRequest, problemFromResponse } from '$lib/http';
import {
	createManufacturingOrder, deleteManufacturingOrder, ErpDisabledError, getManufacturingOrder,
	listManufacturingOrders, recordConsumption, transitionManufacturingOrder, updateManufacturingOrder,
	type ManufacturingContext, type ManufacturingOrder, type WorkOrder
} from './manufacturing';

vi.mock('$lib/http', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/http')>();
	return { ...actual, httpRequest: vi.fn(), problemFromResponse: vi.fn(actual.problemFromResponse) };
});

const request = vi.mocked(httpRequest);
const base = '/api/erp/manufacturing/orders';
const scope = { tenantId: 1, companyId: 2 };
const context = { ...scope, erpEnabled: true };
const fields = { reference: 'WO-42', productId: 'Cart', quantity: 3, dueAt: Date.UTC(2028, 2, 1) };
const edge = { parentId: 'Cart', componentId: 'Wheel', quantity: 4 };
const draft: WorkOrder = { ...fields, edges: [edge] };
const summary = { ...scope, ...fields, orderId: 'MO-42', state: 'released' } as const;
const material = {
	...scope, materialId: 'Wheel', unit: 'pc', currency: 'USD', available: '20', unitCostMinor: '9007199254740993'
};
const wire = { ...summary, edges: [edge], asOf: '2028-02-29', currency: 'USD', materials: [material] };
const order: ManufacturingOrder = {
	...wire, materials: [{ ...material, available: 20n, unitCostMinor: 9007199254740993n }]
};
const line = { materialId: 'Wheel', consumed: '12', scrap: '1', reason: 'Damaged' };

beforeEach(() => {
	request.mockReset();
	vi.mocked(problemFromResponse).mockClear();
});

function expectRequest(method: string, path: string, body?: object) {
	const [url, options] = request.mock.calls[request.mock.calls.length - 1];
	expect(url).toBe(base + path);
	expect(options).toMatchObject({
		method, cache: 'no-store', headers: { 'X-Company-Id': '2' }, onError: expect.any(Function)
	});
	expect(options?.allowStatuses).toBeUndefined();
	if (body === undefined) {
		expect(options?.body).toBeUndefined();
	} else {
		expect(new Headers(options?.headers).get('content-type')).toBe('application/json');
		expect(JSON.parse(String(options?.body))).toEqual(body);
	}
}

describe('manufacturing admission', () => {
	it('defaults every operation to off before inspecting company, identifiers or input', async () => {
		const off = { companyId: 0 };
		await expect(listManufacturingOrders(off, { limit: 0 })).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(getManufacturingOrder(off, '')).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(createManufacturingOrder(off, draft)).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(updateManufacturingOrder(off, '', draft)).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(deleteManufacturingOrder(off, '')).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(recordConsumption(off, '', '', [])).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(transitionManufacturingOrder(off, '', 'cancel')).rejects.toBeInstanceOf(ErpDisabledError);
		expect(request).not.toHaveBeenCalled();
	});

	it.each([false, 'true', 1, null])('refuses an enablement value of %j', async erpEnabled => {
		const ctx = { ...scope, erpEnabled } as ManufacturingContext;
		await expect(listManufacturingOrders(ctx)).rejects.toBeInstanceOf(ErpDisabledError);
		expect(request).not.toHaveBeenCalled();
	});

	it.each([0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '2', null])(
		'refuses companyId %s before dispatch', async companyId => {
			const ctx = { ...context, companyId } as ManufacturingContext;
			await expect(deleteManufacturingOrder(ctx, 'MO-42')).rejects.toThrow('companyId');
			expect(request).not.toHaveBeenCalled();
		}
	);

	it.each(['', ' ', ' padded', '.', '..', 'a\nb', 'a\u0000b', 'a\u007fb', 'a\u0085b', 'x'.repeat(129)])(
		'checks order, component and material identifiers %j', async value => {
			await expect(getManufacturingOrder(context, value)).rejects.toThrow(TypeError);
			await expect(createManufacturingOrder(context, {
				...draft, edges: [{ ...edge, componentId: value }]
			})).rejects.toThrow(TypeError);
			await expect(recordConsumption(context, 'MO-42', wire.asOf, [
				{ ...line, materialId: value }
			])).rejects.toThrow(TypeError);
			expect(request).not.toHaveBeenCalled();
		}
	);

	it.each([
		{ limit: 0 }, { limit: -1 }, { limit: 101 }, { limit: 1.5 }, { limit: NaN },
		{ offset: -1 }, { offset: 0.1 }, { offset: 1_000_001 }, { offset: Infinity }
	])('rejects pagination %j', async options => {
		await expect(listManufacturingOrders(context, options)).rejects.toThrow(RangeError);
		expect(request).not.toHaveBeenCalled();
	});
});

describe('manufacturing requests and receipts', () => {
	it('lists bounded summaries with the current company and caller signal', async () => {
		const { signal } = new AbortController();
		request.mockResolvedValueOnce(Response.json({ items: [wire], total: 21 }));
		await expect(listManufacturingOrders({ ...context, signal }, { offset: 20, limit: 100 }))
			.resolves.toEqual({ items: [summary], total: 21 });
		expectRequest('GET', '?offset=20&limit=100');
		expect(request.mock.calls[0][1]?.signal).toBe(signal);
	});

	it('encodes one path segment and decodes exact material amounts', async () => {
		const orderId = 'MO/42 ?#';
		request.mockResolvedValueOnce(Response.json({ ...wire, orderId }));
		await expect(getManufacturingOrder(context, orderId)).resolves.toEqual({ ...order, orderId });
		expectRequest('GET', '/MO%2F42%20%3F%23');
	});

	it('sends only work order fields on create and replacement, then requires a confirmed deletion', async () => {
		request.mockResolvedValueOnce(Response.json(wire, { status: 201 }))
			.mockResolvedValueOnce(Response.json({ ...wire, quantity: 5 }))
			.mockResolvedValueOnce(new Response(null, { status: 204 }));
		await expect(createManufacturingOrder(context, order)).resolves.toEqual(order);
		expectRequest('POST', '', draft);
		await expect(updateManufacturingOrder(context, 'MO-42', { ...order, quantity: 5 }))
			.resolves.toEqual({ ...order, quantity: 5 });
		expectRequest('PUT', '/MO-42', { ...draft, quantity: 5 });
		await expect(deleteManufacturingOrder(context, 'MO-42')).resolves.toBeUndefined();
		expectRequest('DELETE', '/MO-42');
		expect(request).toHaveBeenCalledTimes(3);
	});

	it('posts only gross issues and scrap reasons and uses the returned stock', async () => {
		const issue = { ...line, reason: ' Damaged ', companyId: 7, totalMinor: 42n };
		request.mockResolvedValueOnce(Response.json({ ...wire, materials: [{ ...material, available: '8' }] }));
		const result = await recordConsumption(context, 'MO-42', wire.asOf, [
			issue, { materialId: 'Pin', consumed: '0', scrap: '0', reason: '' }
		]);
		expect(result.materials[0].available).toBe(8n);
		expectRequest('POST', '/MO-42/consumption', { asOf: wire.asOf, lines: [line] });
	});

	it.each([
		{ consumed: '-1' }, { consumed: '1.5' }, { scrap: '13' }, { reason: ' ' },
		{ consumed: '0', scrap: '0' }
	])('rejects invalid or empty issues %j', async change => {
		await expect(recordConsumption(context, 'MO-42', wire.asOf, [{ ...line, ...change }]))
			.rejects.toThrow(TypeError);
		expect(request).not.toHaveBeenCalled();
	});

	it('requires the returned state to confirm each transition', async () => {
		for (const [action, state] of [['complete', 'completed'], ['cancel', 'cancelled']] as const) {
			request.mockResolvedValueOnce(Response.json({ ...wire, state }));
			await expect(transitionManufacturingOrder(context, 'MO-42', action)).resolves.toEqual({ ...order, state });
			expectRequest('POST', '/MO-42/' + action);
		}
		request.mockResolvedValueOnce(Response.json(wire));
		await expect(transitionManufacturingOrder(context, 'MO-42', 'complete')).rejects.toThrow(TypeError);
	});
});

describe('manufacturing failures and isolation', () => {
	it.each([403, 404, 409])('propagates a %i problem without exposing its snapshot', async status => {
		const response = Response.json({ code: 'refused', detail: 'Private reference', order: wire }, {
			status, headers: { 'x-request-id': 'request-42' }
		});
		request.mockImplementationOnce(async (_path, options) => {
			if (!options?.onError) throw new Error('Missing problem handler');
			throw await options.onError(response);
		});
		await expect(updateManufacturingOrder(context, 'MO-42', draft)).rejects.toMatchObject({
			name: 'ProblemError', status, code: 'refused', requestId: 'request-42',
			detail: `Manufacturing request failed (${status})`, extensions: {}
		});
		expect(problemFromResponse).toHaveBeenCalledWith(response);
		expect(request).toHaveBeenCalledTimes(1);
	});

	it('keeps the transport 401 and never substitutes an empty list for 404', async () => {
		const expired = Object.assign(new Error('Session expired'), { status: 401 });
		request.mockRejectedValueOnce(expired).mockResolvedValueOnce(new Response(null, { status: 404 }));
		await expect(listManufacturingOrders(context)).rejects.toBe(expired);
		await expect(listManufacturingOrders(context)).rejects.toMatchObject({ status: 404 });
		expectRequest('GET', '?offset=0&limit=50');
		expect(request).toHaveBeenCalledTimes(2);
	});

	it('rejects the entire page on a mismatched company or tenant', async () => {
		for (const foreign of [{ companyId: 4 }, { tenantId: 5 }]) {
			request.mockResolvedValueOnce(Response.json({ items: [summary, { ...summary, ...foreign }], total: 2 }));
			await expect(listManufacturingOrders(context)).rejects.toThrow(TypeError);
		}
	});

	it('cannot write a loaded snapshot into another company, tenant or order', async () => {
		await expect(createManufacturingOrder({ ...context, companyId: 3 }, order)).rejects.toThrow(TypeError);
		await expect(updateManufacturingOrder({ ...context, tenantId: 3 }, 'MO-42', order)).rejects.toThrow(TypeError);
		await expect(updateManufacturingOrder(context, 'MO-43', order)).rejects.toThrow(TypeError);
		expect(request).not.toHaveBeenCalled();
	});

	it('binds concurrent reads to their original company and discards a late result after a switch', async () => {
		const active = { ...context };
		request.mockResolvedValueOnce(Response.json({ items: [summary], total: 1 }))
			.mockResolvedValueOnce(Response.json({ items: [], total: 0 }));
		const first = listManufacturingOrders(active);
		active.companyId = 3;
		const second = listManufacturingOrders(active);
		await expect(first).rejects.toMatchObject({ name: 'AbortError' });
		await expect(second).resolves.toEqual({ items: [], total: 0 });
		expect(request.mock.calls.map(([, options]) => new Headers(options?.headers).get('X-Company-Id')))
			.toEqual(['2', '3']);
	});

	it.each([
		{ orderId: 'MO-43' }, { companyId: 4 }, { tenantId: 5 }, { state: 'unknown' }, { asOf: '2027-02-29' },
		{ materials: [{ ...material, companyId: 4 }] }, { materials: [{ ...material, tenantId: 5 }] },
		{ materials: [{ ...material, unitCostMinor: 99 }] }, { materials: [material, material] }
	])('rejects an invalid or mismatched receipt %j', async change => {
		request.mockResolvedValueOnce(Response.json({ ...wire, ...change }));
		await expect(updateManufacturingOrder(context, 'MO-42', draft)).rejects.toThrow(TypeError);
	});

	it('discards responses and blocks subsequent requests after the host withdraws access', async () => {
		let current = true;
		const ctx = { ...context, stillCurrent: () => current };
		request.mockResolvedValueOnce(Response.json(wire));
		const pending = getManufacturingOrder(ctx, 'MO-42');
		current = false;
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
		await expect(getManufacturingOrder(ctx, 'MO-42')).rejects.toMatchObject({ name: 'AbortError' });
		expect(request).toHaveBeenCalledTimes(1);
	});

	it('never confirms pending writes, malformed JSON or an ambiguous delete', async () => {
		request.mockResolvedValueOnce(Response.json(wire, { status: 202 }))
			.mockResolvedValueOnce(new Response('invalid'))
			.mockResolvedValueOnce(Response.json({}));
		await expect(createManufacturingOrder(context, draft)).rejects.toThrow();
		await expect(updateManufacturingOrder(context, 'MO-42', draft)).rejects.toThrow();
		await expect(deleteManufacturingOrder(context, 'MO-42')).rejects.toThrow();
		expect(request).toHaveBeenCalledTimes(3);
	});
});
