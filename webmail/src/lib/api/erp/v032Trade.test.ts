import { beforeEach, describe, expect, it, vi } from 'vitest';
import { httpRequest, ProblemError } from '$lib/http';
import { expectGatewayPathGap } from './gatewayPaths.test-support';
import {
	createV032TradeClient,
	TradeError,
	type StockMovePostRequest,
	type V032TradeRoutes
} from './v032Trade';

vi.mock('$lib/http', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/http')>(),
	httpRequest: vi.fn()
}));

// Fixture paths only. The Edge catalog identifies reducers, not HTTP endpoints.
const routes = {
	erp_warehouse_create: '/api/fixtures/warehouse',
	erp_product_create: '/api/fixtures/product',
	erp_lot_create: '/api/fixtures/lot',
	erp_sales_order_create: '/api/fixtures/sale',
	erp_sales_order_confirm: '/api/fixtures/confirm',
	erp_purchase_order_create: '/api/fixtures/purchase',
	erp_purchase_order_approve: '/api/fixtures/approve',
	erp_stock_move_post: '/api/fixtures/move',
	erp_vendor_bill_three_way_match: '/api/fixtures/match'
} satisfies V032TradeRoutes;

const trade = createV032TradeClient(routes);
const send = vi.mocked(httpRequest);
const scope = { tenantId: '9007199254740992', companyId: '9007199254740993' };
const maxId = '9223372036854775807';
const options = {
	enabled: true,
	idempotencyKey: 'Trade-A!7',
	signal: new AbortController().signal,
	stillCurrent: () => true
};
const warehouse = { ...scope, code: 'WH', name: 'North "A"' };
const product = {
	...scope, sku: 'P-01', name: 'Part', uom: 'each', costMethod: 'fifo', unitCostMinor: 50
};
const sale = {
	...scope, orderNumber: 'SO-1', partyId: '7', currencyCode: 'CNY', totalMinor: 125, marginMinor: -5
};
const movement = {
	...scope, productId: '3', warehouseId: '4', lotId: null, moveKind: 'receipt',
	qtyMilli: 1000, unitCostMinor: 50, referenceKey: 'receipt-A'
} satisfies StockMovePostRequest;

beforeEach(() => {
	send.mockReset();
});

function expectPost(reducer: keyof V032TradeRoutes, payload: object) {
	expect(send).toHaveBeenCalledTimes(1);
	expect(send).toHaveBeenCalledWith(routes[reducer], {
		method: 'POST',
		cache: 'no-store',
		headers: {
			'Content-Type': 'application/json',
			'X-Tenant-Id': scope.tenantId,
			'X-Company-Id': scope.companyId,
			'Idempotency-Key': options.idempotencyKey
		},
		body: JSON.stringify(payload),
		signal: options.signal,
		stillCurrent: options.stillCurrent,
		onError: expect.any(Function)
	});
}

describe('V032 trade and inventory commands', () => {
	it('creates a warehouse and preserves a scalar ID through the signed i64 limit', async () => {
		send.mockResolvedValueOnce(Response.json(maxId));
		await expect(trade.warehouseCreate(warehouse, options)).resolves.toBe(maxId);
		expectPost('erp_warehouse_create', warehouse);
	});

	it.each([{}, { trackLots: false }, { trackLots: true }])(
		'preserves explicit lot tracking and allows the server default with %j', async flags => {
			const request = { ...product, ...flags };
			send.mockResolvedValueOnce(Response.json('3'));
			await expect(trade.productCreate(request, options)).resolves.toBe('3');
			expectPost('erp_product_create', request);
		}
	);

	it.each([{}, { expiresOn: '2028-02-29' }, { expiresOn: null }])(
		'passes the optional lot expiry as supplied with %j', async expiry => {
			const request = { ...scope, productId: maxId, lotCode: 'L-1', ...expiry };
			send.mockResolvedValueOnce(Response.json('8'));
			await expect(trade.lotCreate(request, options)).resolves.toBe('8');
			expectPost('erp_lot_create', request);
		}
	);

	it('leaves authorization of a negative margin to the sales reducer', async () => {
		send.mockResolvedValueOnce(Response.json('11'));
		await expect(trade.salesOrderCreate(sale, options)).resolves.toBe('11');
		expectPost('erp_sales_order_create', sale);
	});

	it('confirms a sales order with a JSON unit result', async () => {
		const request = { ...scope, orderId: maxId };
		send.mockResolvedValueOnce(Response.json(null));
		await expect(trade.salesOrderConfirm(request, options)).resolves.toBeUndefined();
		expectPost('erp_sales_order_confirm', request);
	});

	it('creates a purchase order without sales-only fields', async () => {
		const request = { ...scope, poNumber: 'PO-1', partyId: '9', currencyCode: 'CNY', totalMinor: 50 };
		send.mockResolvedValueOnce(Response.json('5'));
		await expect(trade.purchaseOrderCreate(request, options)).resolves.toBe('5');
		expectPost('erp_purchase_order_create', request);
	});

	it('approves a purchase order without trying to parse an empty response', async () => {
		const request = { ...scope, poId: '5' };
		send.mockResolvedValueOnce(new Response(null, { status: 204 }));
		await expect(trade.purchaseOrderApprove(request, options)).resolves.toBeUndefined();
		expectPost('erp_purchase_order_approve', request);
	});

	it.each([
		movement,
		{ ...movement, poId: '5' },
		{ ...movement, lotId: maxId, moveKind: 'delivery', referenceKey: 'delivery-A', orderId: '11' },
		{ ...movement, moveKind: 'adjustment', poId: null, orderId: null }
	])('posts a stock move with nullable lot and independent order links %j', async request => {
		send.mockResolvedValueOnce(Response.json('12'));
		await expect(trade.stockMovePost(request, options)).resolves.toBe('12');
		expectPost('erp_stock_move_post', request);
	});

	it('matches a vendor bill with both total in minor units and quantity in thousandths', async () => {
		const request = {
			...scope, poId: '5', invoiceNumber: 'INV-01', partyId: '9',
			currencyCode: 'CNY', totalMinor: 50, qtyMilli: 1000
		};
		send.mockResolvedValueOnce(Response.json('13'));
		await expect(trade.vendorBillThreeWayMatch(request, options)).resolves.toBe('13');
		expectPost('erp_vendor_bill_three_way_match', request);
	});

	it('writes both i64 extremes as exact JSON number tokens', async () => {
		send.mockResolvedValueOnce(Response.json('14'));
		await trade.salesOrderCreate({
			...sale, totalMinor: 9223372036854775807n, marginMinor: -9223372036854775808n
		}, options);
		expect(send.mock.calls[0][1]?.body).toBe(
			'{"tenantId":"9007199254740992","companyId":"9007199254740993","orderNumber":"SO-1",' +
			'"partyId":"7","currencyCode":"CNY","totalMinor":9223372036854775807,"marginMinor":-9223372036854775808}'
		);
	});
});

describe('V032 request boundaries', () => {
	it('maps the gateway path gap for V032', async () => {
		await expectGatewayPathGap(32, routes, 'erp_warehouse_create',
			bindings => createV032TradeClient(bindings).warehouseCreate(warehouse, options), send);
	});

	it('uses the selected company and command key for each call on the same client', async () => {
		send.mockResolvedValueOnce(Response.json('11')).mockResolvedValueOnce(Response.json('12'));
		await trade.salesOrderCreate(sale, options);
		const next = { ...sale, companyId: maxId };
		await trade.salesOrderCreate(next, { ...options, idempotencyKey: 'Trade-B!8' });
		const second = send.mock.calls[1][1];
		expect(second?.headers).toMatchObject({
			'X-Company-Id': maxId, 'X-Tenant-Id': scope.tenantId, 'Idempotency-Key': 'Trade-B!8'
		});
		expect(second?.body).toBe(JSON.stringify(next));
	});

	it.each([
		'/fixtures/lot', '/api/', '/api//lot', '/api/lot/', '/api/./lot',
		'/api/../erp/erp_lot_create', '/api/%2e%2e/erp/erp_lot_create',
		'/api/lot?key=1', '/api/lot#fragment', '/api/lot\\other', ['/api/lot']
	].map(path => ({ path })))('refuses an invalid host route $path before dispatch', async ({ path }) => {
		const invalidRoutes = { ...routes };
		Object.assign(invalidRoutes, { erp_lot_create: path });
		const invalid = createV032TradeClient(invalidRoutes);
		await expect(invalid.lotCreate({ ...scope, productId: '3', lotCode: 'A' }, options))
			.rejects.toThrow('Invalid ERP route');
		expect(send).not.toHaveBeenCalled();
	});

	it('defaults to disabled and requires a current boolean capability on every request', async () => {
		for (const enabled of [undefined, false, 'true', 1]) {
			await expect(trade.warehouseCreate(warehouse, { ...options, enabled: enabled as boolean }))
				.rejects.toThrow('ERP is disabled');
		}
		expect(send).not.toHaveBeenCalled();
	});

	it('requires an active scope before dispatch', async () => {
		for (const stillCurrent of [undefined, () => false, () => 'true']) {
			const invalid = { ...options };
			Object.assign(invalid, { stillCurrent });
			await expect(trade.warehouseCreate(warehouse, invalid)).rejects.toMatchObject({ name: 'AbortError' });
		}
		expect(send).not.toHaveBeenCalled();
	});

	it.each(['', 'two words', 'A\r\nB', 'x'.repeat(129)])('rejects invalid command key %j', async idempotencyKey => {
		await expect(trade.warehouseCreate(warehouse, { ...options, idempotencyKey })).rejects.toThrow(TypeError);
		expect(send).not.toHaveBeenCalled();
	});

	it.each([
		{ tenantId: '0' }, { companyId: '01' }, { companyId: 1 }, { tenantId: 2 },
		{ productId: '+1' }, { warehouseId: '9223372036854775808' }, { lotId: undefined },
		{ lotId: 8 }, { poId: 5 }, { poId: '-1' }, { orderId: '01' }, { orderId: '' },
		{ referenceKey: null }, { actorId: '42' }, { defaultEnabled: true }, { qty_milli: 1000 }
	])('refuses malformed or extra stock arguments %j before sending', async patch => {
		const request = { ...movement, ...patch } as StockMovePostRequest;
		await expect(trade.stockMovePost(request, options)).rejects.toThrow(TypeError);
		expect(send).not.toHaveBeenCalled();
	});

	it('requires lotId even when the product is untracked', async () => {
		const request: Partial<StockMovePostRequest> = { ...movement };
		delete request.lotId;
		await expect(trade.stockMovePost(request as StockMovePostRequest, options)).rejects.toThrow(TypeError);
		expect(send).not.toHaveBeenCalled();
	});

	it('does not coerce null to the default lot tracking flag', async () => {
		const request = { ...product };
		Object.assign(request, { trackLots: null });
		await expect(trade.productCreate(request, options)).rejects.toThrow(TypeError);
		expect(send).not.toHaveBeenCalled();
	});

	it('rejects fractional, imprecise, non-finite and out-of-range integers', async () => {
		const invalid = [0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, 9223372036854775808n, -9223372036854775809n];
		for (const qtyMilli of invalid) {
			await expect(trade.stockMovePost({ ...movement, qtyMilli }, options)).rejects.toThrow(TypeError);
		}
		expect(send).not.toHaveBeenCalled();
	});
});

describe('V032 command results and failures', () => {
	it.each([202, 206])('does not confirm a purchase approval on HTTP %i', async status => {
		const response = Response.json(null, { status });
		send.mockResolvedValueOnce(response);
		await expect(trade.purchaseOrderApprove({ ...scope, poId: '5' }, options))
			.rejects.toMatchObject({ name: 'TradeError', cause: new Error('Unconfirmed ERP command') });
		expect(response.bodyUsed).toBe(false);
		expect(send).toHaveBeenCalledOnce();
	});

	it('discards a successful response before reading it after a mid-flight company switch', async () => {
		let companyId = scope.companyId;
		let respond!: (response: Response) => void;
		send.mockReturnValueOnce(new Promise<Response>(resolve => { respond = resolve; }));
		const pending = trade.warehouseCreate(warehouse, {
			...options, stillCurrent: () => companyId === warehouse.companyId
		});
		expect(send).toHaveBeenCalledTimes(1);
		companyId = maxId;
		const response = Response.json('3');
		respond(response);
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
		expect(response.bodyUsed).toBe(false);
	});

	it('discards a 409 without reading its body after a company switch', async () => {
		let companyId = scope.companyId;
		const response = Response.json({ code: 'BZ041' }, { status: 409 });
		send.mockImplementationOnce(async (_, opts) => {
			if (!opts?.onError) throw new Error('Missing error handler');
			companyId = maxId;
			throw await opts.onError(response);
		});
		await expect(trade.warehouseCreate(warehouse, {
			...options, stillCurrent: () => companyId === warehouse.companyId
		})).rejects.toMatchObject({ name: 'AbortError' });
		expect(response.bodyUsed).toBe(false);
	});

	it('discards a JSON parse failure when access is revoked while reading the body', async () => {
		let active = true;
		const response = new Response('{');
		const read = response.json.bind(response);
		vi.spyOn(response, 'json').mockImplementationOnce(() => {
			active = false;
			return read();
		});
		send.mockResolvedValueOnce(response);
		await expect(trade.productCreate(product, { ...options, stillCurrent: () => active }))
			.rejects.toMatchObject({ name: 'AbortError' });
	});

	it('withholds a successful ID when access is revoked while reading the body', async () => {
		let active = true;
		const response = Response.json('3');
		vi.spyOn(response, 'json').mockImplementationOnce(() => {
			active = false;
			return Promise.resolve('3');
		});
		send.mockResolvedValueOnce(response);
		await expect(trade.productCreate(product, { ...options, stillCurrent: () => active }))
			.rejects.toMatchObject({ name: 'AbortError' });
	});

	it('discards a 204 approval if access is revoked before the response arrives', async () => {
		let active = true;
		send.mockResolvedValueOnce(new Response(null, { status: 204 }));
		const pending = trade.purchaseOrderApprove({ ...scope, poId: '5' }, {
			...options, stillCurrent: () => active
		});
		active = false;
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
	});

	it.each([42, '0', '01', '-2', '9223372036854775808', { id: '3' }, null])(
		'rejects an invalid scalar ID result %j', async result => {
			send.mockResolvedValueOnce(Response.json(result));
			await expect(trade.productCreate(product, options)).rejects.toMatchObject({
				name: 'TradeError', cause: expect.any(TypeError)
			});
		}
	);

	it('rejects a scalar ID returned for a unit command', async () => {
		send.mockResolvedValueOnce(Response.json('5'));
		await expect(trade.purchaseOrderApprove({ ...scope, poId: '5' }, options)).rejects.toThrow(TradeError);
	});

	it('preserves the parsing failure for malformed JSON', async () => {
		send.mockResolvedValueOnce(new Response('{'));
		await expect(trade.warehouseCreate(warehouse, options)).rejects.toMatchObject({
			name: 'TradeError', cause: expect.any(SyntaxError)
		});
	});

	it('exposes only validated problem fields and retains the transport cause without replay', async () => {
		const response = Response.json({
			status: 400, code: 'BZ041', retryable: false, detail: 'Bill mismatch', trace: 'private trace'
		}, { status: 409 });
		let cause: unknown;
		send.mockImplementationOnce(async (_, opts) => {
			if (!opts?.onError) throw new Error('Missing error handler');
			cause = await opts.onError(response);
			throw cause;
		});
		const error = await trade.vendorBillThreeWayMatch({
			...scope, poId: '5', invoiceNumber: 'INV-01', partyId: '9', currencyCode: 'CNY',
			totalMinor: 51, qtyMilli: 1000
		}, options).catch((failure: unknown) => failure);
		expect(error).toBeInstanceOf(TradeError);
		expect(cause).toBeInstanceOf(ProblemError);
		expect((error as TradeError).cause).toBe(cause);
		expect((error as TradeError).problem).toStrictEqual({ status: 409, code: 'BZ041', retryable: false });
		expect(JSON.stringify(error)).not.toContain('private trace');
		expect((error as TradeError).message).not.toContain('Bill mismatch');
		expect(send).toHaveBeenCalledTimes(1);
	});

	it('keeps the original network error as cause', async () => {
		const cause = new Error('Connection lost');
		send.mockRejectedValueOnce(cause);
		await expect(trade.salesOrderCreate(sale, options)).rejects.toMatchObject({
			name: 'TradeError', problem: { status: 500 }, cause
		});
	});

	it('propagates cancellation without changing its identity', async () => {
		const cause = new DOMException('Cancelled', 'AbortError');
		send.mockRejectedValueOnce(cause);
		await expect(trade.stockMovePost(movement, options)).rejects.toBe(cause);
	});
});
