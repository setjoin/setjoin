import { httpRequest, ProblemError, problemFromResponse } from '$lib/http';

export interface InventoryContext {
	/** Requests require a safe integer. Inventory records use its decimal string for the UI. */
	readonly companyId: number;
	readonly erpEnabled?: boolean;
	readonly signal?: AbortSignal;
	/** The host can invalidate an in-flight read on session or grant changes. */
	readonly stillCurrent?: () => boolean;
}

export class ErpDisabledError extends Error {
	constructor() {
		super('ERP is disabled');
		this.name = 'ErpDisabledError';
	}
}

export interface InventoryQuery {
	/** 1 to 100 items per page, default 50. */
	limit?: number;
	cursor?: string;
}

export interface InventoryPage<T> {
	companyId: string;
	items: T[];
	nextCursor: string | null;
}

export interface WarehouseInput {
	code: string;
	name: string;
	parentId: string | null;
}

export interface Warehouse extends WarehouseInput {
	id: string;
	companyId: string;
	tenantId: string;
	revoked: false;
}

/** Whole units as in the ledger. The unused endpoint of a receipt or delivery is empty. */
export interface StockMoveInput {
	reference: string;
	kind: 'receipt' | 'delivery' | 'transfer';
	sku: string;
	quantity: number;
	source: string;
	destination: string;
}

export interface StockMove extends StockMoveInput {
	id: string;
	companyId: string;
	postedAt: number;
}

const base = '/api/erp/inventory';

function validId(value: unknown): value is string {
	return typeof value === 'string' && value.length > 0 && value.length <= 128
		&& value === value.trim() && value !== '.' && value !== '..'
		&& !/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(value);
}

function segment(id: string): string {
	if (!validId(id)) throw new TypeError('Invalid inventory ID');
	return encodeURIComponent(id);
}

function pagination({ limit = 50, cursor }: InventoryQuery) {
	if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
		throw new RangeError('Invalid inventory limit');
	}
	const params = new URLSearchParams({ limit: String(limit) });
	if (cursor !== undefined) {
		if (!validId(cursor)) throw new TypeError('Invalid inventory cursor');
		params.set('cursor', cursor);
	}
	return { limit, params };
}

function unconfirmed(): never {
	throw new Error('Unconfirmed inventory response');
}

function scoped(value: unknown, companyId: string): asserts value is Record<string, unknown> {
	if (!value || typeof value !== 'object' || !('companyId' in value)
		|| value.companyId !== companyId || ('revoked' in value && value.revoked !== false)) {
		unconfirmed();
	}
}

async function inventoryProblem(response: Response): Promise<ProblemError> {
	// Keep machine-readable failures without exposing server details or conflicting records.
	const { status, code, requestId } = await problemFromResponse(response);
	return new ProblemError({ status, code, requestId, detail: `Inventory request failed (${status})` });
}

function inventory(context: InventoryContext) {
	if (context?.erpEnabled !== true) throw new ErpDisabledError();
	const { companyId, signal, stillCurrent } = context;
	if (!Number.isSafeInteger(companyId) || companyId <= 0) throw new RangeError('Invalid companyId');
	const company = String(companyId);
	const current = () => context.erpEnabled === true && context.companyId === companyId
		&& !signal?.aborted && (stillCurrent === undefined || stillCurrent());

	async function request(method: 'GET' | 'POST' | 'PUT' | 'DELETE', path: string, body?: object) {
		const headers: Record<string, string> = { 'X-Company-Id': company };
		if (body !== undefined) headers['content-type'] = 'application/json';
		const response = await httpRequest(base + path, {
			method, headers, signal, stillCurrent: current, cache: 'no-store', redirect: 'error',
			body: body === undefined ? undefined : JSON.stringify(body),
			onError: inventoryProblem
		});
		if (!response.ok) throw await inventoryProblem(response);
		if (!current()) throw new DOMException('Inventory request expired', 'AbortError');
		if (method === 'DELETE') {
			if (response.status !== 204) unconfirmed();
			return;
		}
		if (response.status !== 200 && !(method === 'POST' && response.status === 201)) unconfirmed();
		const value: unknown = await response.json().catch(unconfirmed);
		if (!current()) throw new DOMException('Inventory request expired', 'AbortError');
		return value;
	}

	return { company, request };
}

function page<T>(
	value: unknown, company: string, limit: number, parse: (row: unknown, company: string) => T
): InventoryPage<T> {
	scoped(value, company);
	const { items, nextCursor } = value;
	if (!Array.isArray(items) || items.length > limit || (nextCursor !== null && !validId(nextCursor))) {
		unconfirmed();
	}
	return { companyId: company, items: items.map(row => parse(row, company)), nextCursor };
}

function warehouseFields(input: WarehouseInput | Record<string, unknown>): WarehouseInput {
	const { code, name, parentId } = input;
	if (!validId(code) || !validId(name) || (parentId !== null && !validId(parentId))) {
		throw new TypeError('Invalid warehouse');
	}
	return { code, name, parentId };
}

function warehouse(value: unknown, company: string, expectedId?: string, expected?: WarehouseInput): Warehouse {
	scoped(value, company);
	const { id, tenantId, revoked } = value;
	if (!validId(id) || (expectedId !== undefined && id !== expectedId)
		|| !validId(tenantId) || revoked !== false) unconfirmed();
	const fields = warehouseFields(value);
	if (expected && (fields.code !== expected.code || fields.name !== expected.name
		|| fields.parentId !== expected.parentId)) unconfirmed();
	return { id, tenantId, companyId: company, revoked, ...fields };
}

export async function listWarehouses(
	context: InventoryContext, query: InventoryQuery = {}
): Promise<InventoryPage<Warehouse>> {
	const { company, request } = inventory(context);
	const { params, limit } = pagination(query);
	return page(await request('GET', `/warehouses?${params}`), company, limit, warehouse);
}

export async function getWarehouse(context: InventoryContext, id: string): Promise<Warehouse> {
	const { company, request } = inventory(context);
	return warehouse(await request('GET', `/warehouses/${segment(id)}`), company, id);
}

export async function createWarehouse(context: InventoryContext, input: WarehouseInput): Promise<Warehouse> {
	const { company, request } = inventory(context);
	const fields = warehouseFields(input);
	return warehouse(await request('POST', '/warehouses', fields), company, undefined, fields);
}

export async function updateWarehouse(
	context: InventoryContext, id: string, input: WarehouseInput
): Promise<Warehouse> {
	const { company, request } = inventory(context);
	const fields = warehouseFields(input);
	return warehouse(await request('PUT', `/warehouses/${segment(id)}`, fields), company, id, fields);
}

export async function deleteWarehouse(context: InventoryContext, id: string): Promise<void> {
	const { request } = inventory(context);
	await request('DELETE', `/warehouses/${segment(id)}`);
}

function moveFields(input: StockMoveInput | Record<string, unknown>): StockMoveInput {
	const { reference, kind, sku, quantity, source, destination } = input;
	if (!validId(reference) || !validId(sku) || typeof quantity !== 'number'
		|| !Number.isSafeInteger(quantity) || quantity <= 0
		|| (kind !== 'receipt' && kind !== 'delivery' && kind !== 'transfer')
		|| typeof source !== 'string' || typeof destination !== 'string'
		|| (kind === 'receipt' ? source !== '' : !validId(source))
		|| (kind === 'delivery' ? destination !== '' : !validId(destination))
		|| source === destination) throw new TypeError('Invalid stock move');
	return { reference, kind, sku, quantity, source, destination };
}

function stockMove(value: unknown, company: string, expectedId?: string): StockMove {
	scoped(value, company);
	const { id, postedAt } = value;
	if (!validId(id) || (expectedId !== undefined && id !== expectedId) || typeof postedAt !== 'number'
		|| !Number.isSafeInteger(postedAt) || postedAt < 0 || postedAt > 8.64e15) unconfirmed();
	return { id, companyId: company, postedAt, ...moveFields(value) };
}

export async function listStockMoves(
	context: InventoryContext, query: InventoryQuery & { sku?: string } = {}
): Promise<InventoryPage<StockMove>> {
	const { company, request } = inventory(context);
	const { params, limit } = pagination(query);
	if (query.sku !== undefined) {
		if (!validId(query.sku)) throw new TypeError('Invalid SKU');
		params.set('sku', query.sku);
	}
	return page(await request('GET', `/stock-moves?${params}`), company, limit, stockMove);
}

export async function getStockMove(context: InventoryContext, id: string): Promise<StockMove> {
	const { company, request } = inventory(context);
	return stockMove(await request('GET', `/stock-moves/${segment(id)}`), company, id);
}

/** Posted ledger entries are immutable. A repeated reference must confirm the same move. */
export async function postStockMove(context: InventoryContext, input: StockMoveInput): Promise<StockMove> {
	const { company, request } = inventory(context);
	const fields = moveFields(input);
	const posted = stockMove(await request('POST', '/stock-moves', fields), company);
	if (posted.reference !== fields.reference || posted.kind !== fields.kind || posted.sku !== fields.sku
		|| posted.quantity !== fields.quantity || posted.source !== fields.source
		|| posted.destination !== fields.destination) unconfirmed();
	return posted;
}
