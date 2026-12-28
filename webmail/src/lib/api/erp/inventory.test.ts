import { beforeEach, describe, expect, it, vi } from 'vitest';
import { httpRequest, ProblemError } from '$lib/http';
import {
	createWarehouse, deleteWarehouse, ErpDisabledError, getStockMove, getWarehouse,
	listStockMoves, listWarehouses, postStockMove, updateWarehouse,
	type InventoryContext, type StockMoveInput, type WarehouseInput
} from './inventory';

vi.mock('$lib/http', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/http')>();
	return { ...actual, httpRequest: vi.fn() };
});

const request = vi.mocked(httpRequest);
const active = { companyId: 17, erpEnabled: true };
const site: WarehouseInput = { code: 'N', name: 'North', parentId: null };
const warehouse = {
	...site, id: 'site/1?#', tenantId: 'tenant-a', companyId: '17', revoked: false
};
const transfer: StockMoveInput = {
	reference: 'T-42', kind: 'transfer', sku: 'PART+12', quantity: 4,
	source: 'North', destination: 'Bin 4'
};
const move = { ...transfer, id: 'move-42', companyId: '17', postedAt: Date.UTC(2026, 11, 28) };

beforeEach(() => {
	request.mockReset();
});

describe('inventory access and input checks', () => {
	it('gates every operation before validation or transport when enablement is absent', async () => {
		const off = { companyId: 0 };
		for (const operation of [
			() => listWarehouses(off, { limit: 0 }),
			() => getWarehouse(off, ''),
			() => createWarehouse(off, site),
			() => updateWarehouse(off, warehouse.id, site),
			() => deleteWarehouse(off, warehouse.id),
			() => listStockMoves(off),
			() => getStockMove(off, move.id),
			() => postStockMove(off, transfer)
		]) {
			await expect(operation()).rejects.toBeInstanceOf(ErpDisabledError);
		}
		await expect(listWarehouses({ companyId: 17 })).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(listWarehouses({ ...active, erpEnabled: false })).rejects.toBeInstanceOf(ErpDisabledError);
		expect(request).not.toHaveBeenCalled();
	});

	it.each([0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1])(
		'rejects invalid companyId %s without sending a request', async (companyId) => {
			await expect(postStockMove({ ...active, companyId }, transfer)).rejects.toThrow(RangeError);
			expect(request).not.toHaveBeenCalled();
		}
	);

	it.each(['', ' ', '.', '..', 'x\n', 'a\u0000b', 'x\u007fy', 'a\u0085b', 'x'.repeat(129)])(
		'rejects invalid IDs in paths, filters and payloads (%j)', async (id) => {
			await expect(getWarehouse(active, id)).rejects.toThrow(TypeError);
			await expect(deleteWarehouse(active, id)).rejects.toThrow(TypeError);
			await expect(getStockMove(active, id)).rejects.toThrow(TypeError);
			await expect(createWarehouse(active, { ...site, parentId: id })).rejects.toThrow(TypeError);
			await expect(postStockMove(active, { ...transfer, reference: id })).rejects.toThrow(TypeError);
			await expect(listStockMoves(active, { sku: id })).rejects.toThrow(TypeError);
			await expect(listWarehouses(active, { cursor: id })).rejects.toThrow(TypeError);
			expect(request).not.toHaveBeenCalled();
		}
	);

	it.each([0, -1, 101, 1.5, NaN, Infinity])('rejects limit %s', async (limit) => {
		await expect(listStockMoves(active, { limit })).rejects.toThrow(RangeError);
		await expect(listWarehouses(active, { limit })).rejects.toThrow(RangeError);
		expect(request).not.toHaveBeenCalled();
	});

	it('rejects invalid whole units and missing or identical transfer endpoints', async () => {
		for (const quantity of [0, -2, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
			await expect(postStockMove(active, { ...transfer, quantity })).rejects.toThrow(TypeError);
		}
		for (const source of ['', transfer.destination]) {
			await expect(postStockMove(active, { ...transfer, source })).rejects.toThrow(TypeError);
		}
		expect(request).not.toHaveBeenCalled();
	});
});

describe('company-scoped warehouse and stock requests', () => {
	it('lists, reads, creates, replaces and deletes warehouses with scoped headers and exact bodies', async () => {
		const page = { companyId: '17', items: [warehouse], nextCursor: 'more' };
		const renamed = { ...warehouse, name: 'New North' };
		request.mockResolvedValueOnce(Response.json(page))
			.mockResolvedValueOnce(Response.json(warehouse))
			.mockResolvedValueOnce(Response.json(warehouse, { status: 201 }))
			.mockResolvedValueOnce(Response.json(renamed))
			.mockResolvedValueOnce(new Response(null, { status: 204 }));

		await expect(listWarehouses(active, { limit: 1, cursor: 'a/b&c' })).resolves.toEqual(page);
		await expect(getWarehouse(active, warehouse.id)).resolves.toEqual(warehouse);
		const draft = { ...site, companyId: '99', actorId: 'other' };
		await expect(createWarehouse(active, draft)).resolves.toEqual(warehouse);
		await expect(updateWarehouse(active, warehouse.id, renamed)).resolves.toEqual(renamed);
		await expect(deleteWarehouse(active, warehouse.id)).resolves.toBeUndefined();

		const path = '/api/erp/inventory/warehouses';
		const item = path + '/site%2F1%3F%23';
		expect(request.mock.calls.map(([url, options]) => [url, options?.method, options?.body])).toEqual([
			[path + '?limit=1&cursor=a%2Fb%26c', 'GET', undefined],
			[item, 'GET', undefined],
			[path, 'POST', JSON.stringify(site)],
			[item, 'PUT', JSON.stringify({ ...site, name: renamed.name })],
			[item, 'DELETE', undefined]
		]);
		for (const [, options] of request.mock.calls) {
			expect(options?.headers).toMatchObject({ 'X-Company-Id': '17' });
			expect(options?.cache).toBe('no-store');
			if (options?.body) expect(options.headers).toMatchObject({ 'content-type': 'application/json' });
		}
	});

	it('posts and reads a ledger entry and encodes its SKU filter', async () => {
		const page = { companyId: '17', items: [move], nextCursor: null };
		request.mockResolvedValueOnce(Response.json(move, { status: 201 }))
			.mockResolvedValueOnce(Response.json(move))
			.mockResolvedValueOnce(Response.json(page));
		const draft = { ...transfer, companyId: '99', postedAt: 0 };
		await expect(postStockMove(active, draft)).resolves.toEqual(move);
		await expect(getStockMove(active, move.id)).resolves.toEqual(move);
		await expect(listStockMoves(active, { limit: 100, sku: move.sku })).resolves.toEqual(page);
		const path = '/api/erp/inventory/stock-moves';
		expect(request.mock.calls.map(([url, options]) => [url, options?.method, options?.body])).toEqual([
			[path, 'POST', JSON.stringify(transfer)],
			[path + '/move-42', 'GET', undefined],
			[path + '?limit=100&sku=PART%2B12', 'GET', undefined]
		]);
		for (const [, options] of request.mock.calls) {
			expect(options?.headers).toMatchObject({ 'X-Company-Id': '17' });
		}
	});

	it('accepts one-sided receipts and deliveries only with the correct endpoint', async () => {
		const receipt: StockMoveInput = { ...transfer, kind: 'receipt', reference: 'R-42', source: '' };
		const delivery: StockMoveInput = { ...transfer, kind: 'delivery', reference: 'D-42', destination: '' };
		for (const draft of [receipt, delivery]) {
			const posted = { ...move, ...draft, id: draft.reference };
			request.mockResolvedValueOnce(Response.json(posted));
			await expect(postStockMove(active, draft)).resolves.toEqual(posted);
			await expect(postStockMove(active, { ...transfer, kind: draft.kind })).rejects.toThrow(TypeError);
		}
		expect(request).toHaveBeenCalledTimes(2);
	});

	it('uses the company selected for each call and keeps no shared results', async () => {
		const other = { ...warehouse, companyId: '23', name: 'South' };
		request.mockResolvedValueOnce(Response.json(warehouse)).mockResolvedValueOnce(Response.json(other));
		await expect(getWarehouse(active, warehouse.id)).resolves.toEqual(warehouse);
		await expect(getWarehouse({ ...active, companyId: 23 }, warehouse.id)).resolves.toEqual(other);
		expect(request.mock.calls.map(([, opts]) => new Headers(opts?.headers).get('X-Company-Id')))
			.toEqual(['17', '23']);
	});
});

describe('inventory refusals and unconfirmed responses', () => {
	it('preserves the shared session failure without retrying a post', async () => {
		const expired = Object.assign(new Error('Session expired'), { status: 401 });
		request.mockRejectedValueOnce(expired);
		await expect(postStockMove(active, transfer)).rejects.toBe(expired);
		expect(request).toHaveBeenCalledOnce();
	});

	it.each([403, 404, 409])('reports a %i problem without disclosing conflicting records', async (status) => {
		request.mockImplementationOnce(async (_url, options) => {
			const response = Response.json({
				code: 'inventory_refused', detail: 'Other company', record: { ...move, companyId: '23' }
			}, { status, headers: { 'x-request-id': 'r1' } });
			if (!options?.onError) throw new Error('Missing problem handler');
			throw await options.onError(response);
		});
		const result = postStockMove(active, transfer);
		await expect(result).rejects.toBeInstanceOf(ProblemError);
		await expect(result).rejects.toMatchObject({
			status, code: 'inventory_refused', requestId: 'r1',
			detail: `Inventory request failed (${status})`, extensions: {}
		});
		expect(request).toHaveBeenCalledOnce();
	});

	it('never converts a refused list into an empty page or a missing delete into success', async () => {
		request.mockResolvedValueOnce(new Response(null, { status: 403 }))
			.mockResolvedValueOnce(new Response(null, { status: 404 }));
		await expect(listWarehouses(active)).rejects.toMatchObject({ status: 403 });
		await expect(deleteWarehouse(active, warehouse.id)).rejects.toMatchObject({ status: 404 });
	});

	it('rejects an entire page on a scope mismatch, revoked row or invalid pagination', async () => {
		const page = { companyId: '17', items: [warehouse], nextCursor: null };
		for (const body of [
			{ ...page, companyId: '23' },
			{ ...page, items: [warehouse, { ...warehouse, companyId: '23' }] },
			{ ...page, items: [{ ...warehouse, revoked: true }] },
			{ ...page, nextCursor: '' },
			{ ...page, items: null }
		]) {
			request.mockResolvedValueOnce(Response.json(body));
			await expect(listWarehouses(active)).rejects.toThrow('Unconfirmed');
		}
		request.mockResolvedValueOnce(Response.json({ ...page, items: [warehouse, warehouse] }));
		await expect(listWarehouses(active, { limit: 1 })).rejects.toThrow('Unconfirmed');
	});

	it('rejects wrong IDs, foreign records, mismatched writes and premature acknowledgements', async () => {
		request.mockResolvedValueOnce(Response.json({ ...warehouse, id: 'other' }))
			.mockResolvedValueOnce(Response.json({ ...move, companyId: '23' }))
			.mockResolvedValueOnce(Response.json({ ...warehouse, name: 'Different' }))
			.mockResolvedValueOnce(Response.json({ ...move, quantity: 9 }))
			.mockResolvedValueOnce(Response.json(move, { status: 202 }))
			.mockResolvedValueOnce(new Response(null, { status: 202 }))
			.mockResolvedValueOnce(new Response('invalid JSON'));
		await expect(getWarehouse(active, warehouse.id)).rejects.toThrow('Unconfirmed');
		await expect(getStockMove(active, move.id)).rejects.toThrow('Unconfirmed');
		await expect(updateWarehouse(active, warehouse.id, site)).rejects.toThrow('Unconfirmed');
		await expect(postStockMove(active, transfer)).rejects.toThrow('Unconfirmed');
		await expect(postStockMove(active, transfer)).rejects.toThrow('Unconfirmed');
		await expect(deleteWarehouse(active, warehouse.id)).rejects.toThrow('Unconfirmed');
		await expect(createWarehouse(active, site)).rejects.toThrow('Unconfirmed');
	});

	it('discards a completed read after the current grant changes', async () => {
		let current = true;
		const signal = new AbortController().signal;
		const context: InventoryContext = { ...active, signal, stillCurrent: () => current };
		request.mockResolvedValueOnce(Response.json(move));
		const read = getStockMove(context, move.id);
		current = false;
		expect(request.mock.calls[0][1]?.signal).toBe(signal);
		expect(request.mock.calls[0][1]?.stillCurrent?.()).toBe(false);
		await expect(read).rejects.toMatchObject({ name: 'AbortError' });
	});
});
