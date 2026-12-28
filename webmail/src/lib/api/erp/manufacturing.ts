import { httpRequest, ProblemError, problemFromResponse } from '$lib/http';

const ORDERS = '/api/erp/manufacturing/orders';

export interface ManufacturingContext {
	readonly erpEnabled?: boolean;
	readonly companyId: number;
	/** Optional additional response check. The session determines the tenant. */
	readonly tenantId?: number;
	readonly signal?: AbortSignal;
	/** The host can invalidate outstanding requests on identity or grant changes. */
	readonly stillCurrent?: () => boolean;
}

export class ErpDisabledError extends Error {
	constructor() {
		super('ERP is disabled');
		this.name = 'ErpDisabledError';
	}
}

export interface BomEdge {
	readonly parentId: string;
	readonly componentId: string;
	readonly quantity: number;
}

interface WorkOrderFields {
	readonly reference: string;
	readonly productId: string;
	readonly quantity: number;
	/** Epoch milliseconds. */
	readonly dueAt?: number;
}

export interface WorkOrder extends WorkOrderFields {
	readonly edges: readonly BomEdge[];
}

interface CompanyScope {
	readonly tenantId: number;
	readonly companyId: number;
}

export interface Material extends CompanyScope {
	readonly materialId: string;
	readonly unit: string;
	readonly available: bigint;
	readonly unitCostMinor: bigint;
	readonly currency: string;
}

export interface ManufacturingOrderSummary extends CompanyScope, WorkOrderFields {
	readonly orderId: string;
	readonly state: 'released' | 'completed' | 'cancelled';
}

/** A single detail snapshot supplies both the BOM and consumption previews. */
export interface ManufacturingOrder extends ManufacturingOrderSummary, WorkOrder {
	readonly asOf: string;
	readonly currency: string;
	readonly materials: readonly Material[];
}

export interface ConsumptionDraft {
	readonly materialId: string;
	readonly consumed: string;
	readonly scrap: string;
	readonly reason: string;
}

function positiveId(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

function id(value: unknown): string {
	if (typeof value !== 'string' || !value || value.length > 128 || value.trim() !== value ||
		value === '.' || value === '..' || /[\p{Cc}\p{Cs}]/u.test(value)) {
		throw new TypeError('Invalid manufacturing identifier');
	}
	return value;
}

function orderPath(orderId: string): string {
	return '/' + encodeURIComponent(id(orderId));
}

// Refusals can carry a conflicting snapshot. Expose only the problem code and correlation metadata.
async function manufacturingProblem(response: Response): Promise<ProblemError> {
	const { status, code, requestId } = await problemFromResponse(response);
	return new ProblemError({ status, code, requestId, detail: `Manufacturing request failed (${status})` });
}

/** Bind each call to the active company before inspecting any path or draft. */
function scoped(context: ManufacturingContext) {
	if (context?.erpEnabled !== true) throw new ErpDisabledError();
	const { companyId, tenantId, signal, stillCurrent } = context;
	if (!positiveId(companyId)) throw new RangeError('Invalid companyId');
	if (tenantId !== undefined && !positiveId(tenantId)) throw new RangeError('Invalid tenantId');

	const current = () => context.erpEnabled === true && context.companyId === companyId &&
		context.tenantId === tenantId && !signal?.aborted && (!stillCurrent || stillCurrent());
	function checkCurrent() {
		if (!current()) throw new DOMException('Manufacturing request expired', 'AbortError');
	}

	return async (method: 'GET' | 'POST' | 'PUT' | 'DELETE', path: string, body?: object): Promise<unknown> => {
		checkCurrent();
		const headers: Record<string, string> = { 'X-Company-Id': String(companyId) };
		if (body !== undefined) headers['content-type'] = 'application/json';
		const response = await httpRequest(ORDERS + path, {
			method, headers, signal, stillCurrent: current, cache: 'no-store',
			body: body === undefined ? undefined : JSON.stringify(body),
			onError: manufacturingProblem
		});
		checkCurrent();
		if (!response.ok) throw await manufacturingProblem(response);
		if (method === 'DELETE' && response.status === 204) return;
		const created = method === 'POST' && path === '' && response.status === 201;
		if (method === 'DELETE' || (response.status !== 200 && !created)) {
			throw new Error('Unconfirmed manufacturing request');
		}
		const data: unknown = await response.json().catch((error: unknown) => {
			if (error instanceof SyntaxError) throw new Error('Invalid manufacturing response');
			throw error;
		});
		checkCurrent();
		return data;
	};
}

function check(valid: unknown): asserts valid {
	if (!valid) throw new TypeError('Invalid manufacturing data');
}

function record(value: unknown): Record<string, unknown> {
	check(value !== null && typeof value === 'object' && !Array.isArray(value));
	return value as Record<string, unknown>;
}

function quantity(value: unknown): number {
	check(typeof value === 'number' && Number.isFinite(value) && value > 0);
	return value;
}

function day(value: unknown): string {
	check(typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value));
	const date = new Date(value + 'T00:00:00Z');
	check(Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value);
	return value;
}

// Stock and minor units travel as bounded decimal strings to preserve precision.
function units(value: unknown): bigint {
	check(typeof value === 'string' && /^(0|[1-9]\d{0,37})$/.test(value));
	return BigInt(value);
}

function fields(row: Record<string, unknown>): WorkOrderFields {
	const { dueAt } = row;
	check(dueAt === undefined || (typeof dueAt === 'number' && Number.isSafeInteger(dueAt) &&
		Number.isFinite(new Date(dueAt).getTime())));
	return {
		reference: id(row.reference), productId: id(row.productId), quantity: quantity(row.quantity),
		...(dueAt === undefined ? {} : { dueAt })
	};
}

function bomEdges(value: unknown): BomEdge[] {
	check(Array.isArray(value));
	return Array.from(value, (entry: unknown) => {
		const edge = record(entry);
		return {
			parentId: id(edge.parentId), componentId: id(edge.componentId), quantity: quantity(edge.quantity)
		};
	});
}

// A loaded order can serve as a draft only in its original scope. Never post ownership, state or costs.
function workOrder(context: ManufacturingContext, value: WorkOrder, orderId?: string): WorkOrder {
	const row = record(value);
	check(row.companyId === undefined || row.companyId === context.companyId);
	check(row.tenantId === undefined || context.tenantId === undefined || row.tenantId === context.tenantId);
	check(orderId === undefined || row.orderId === undefined || row.orderId === orderId);
	return { ...fields(row), edges: bomEdges(row.edges) };
}

function summary(context: ManufacturingContext, value: unknown): ManufacturingOrderSummary {
	const row = record(value);
	const { tenantId, companyId, state } = row;
	check(companyId === context.companyId && positiveId(tenantId) &&
		(context.tenantId === undefined || tenantId === context.tenantId));
	check(state === 'released' || state === 'completed' || state === 'cancelled');
	return { tenantId, companyId: context.companyId, orderId: id(row.orderId), state, ...fields(row) };
}

function order(context: ManufacturingContext, value: unknown, expectedId?: string): ManufacturingOrder {
	const row = record(value);
	const header = summary(context, row);
	check(expectedId === undefined || header.orderId === expectedId);
	const { currency } = row;
	check(typeof currency === 'string' && /^[A-Z]{3}$/.test(currency) && Array.isArray(row.materials));
	const seen = new Set<string>();
	const materials = row.materials.map((entry: unknown): Material => {
		const item = record(entry);
		check(item.companyId === header.companyId && item.tenantId === header.tenantId && item.currency === currency);
		const materialId = id(item.materialId);
		check(!seen.has(materialId));
		seen.add(materialId);
		return {
			tenantId: header.tenantId, companyId: header.companyId, materialId, currency,
			unit: id(item.unit), available: units(item.available), unitCostMinor: units(item.unitCostMinor)
		};
	});
	return { ...header, edges: bomEdges(row.edges), asOf: day(row.asOf), currency, materials };
}

export async function listManufacturingOrders(
	context: ManufacturingContext, options: { offset?: number; limit?: number } = {}
): Promise<{ items: ManufacturingOrderSummary[]; total: number }> {
	const request = scoped(context);
	const { offset = 0, limit = 50 } = options;
	if (!Number.isSafeInteger(offset) || offset < 0 || offset > 1_000_000 || !positiveId(limit) || limit > 100) {
		throw new RangeError('Invalid manufacturing pagination');
	}
	const { items, total } = record(await request('GET', `?offset=${offset}&limit=${limit}`));
	check(Array.isArray(items) && items.length <= limit &&
		typeof total === 'number' && Number.isSafeInteger(total) && total >= items.length);
	const rows = items.map((item: unknown) => summary(context, item));
	check(rows.every(row => row.tenantId === rows[0].tenantId));
	return { items: rows, total };
}

export async function getManufacturingOrder(
	context: ManufacturingContext, orderId: string
): Promise<ManufacturingOrder> {
	const request = scoped(context);
	return order(context, await request('GET', orderPath(orderId)), orderId);
}

export async function createManufacturingOrder(
	context: ManufacturingContext, draft: WorkOrder
): Promise<ManufacturingOrder> {
	const request = scoped(context);
	return order(context, await request('POST', '', workOrder(context, draft)));
}

export async function updateManufacturingOrder(
	context: ManufacturingContext, orderId: string, draft: WorkOrder
): Promise<ManufacturingOrder> {
	const request = scoped(context);
	const body = workOrder(context, draft, orderId);
	return order(context, await request('PUT', orderPath(orderId), body), orderId);
}

export async function deleteManufacturingOrder(context: ManufacturingContext, orderId: string): Promise<void> {
	const request = scoped(context);
	await request('DELETE', orderPath(orderId));
}

export async function recordConsumption(
	context: ManufacturingContext, orderId: string, asOf: string, drafts: readonly ConsumptionDraft[]
): Promise<ManufacturingOrder> {
	const request = scoped(context);
	const seen = new Set<string>();
	const lines = drafts.map(draft => {
		const materialId = id(draft.materialId);
		check(!seen.has(materialId));
		seen.add(materialId);
		const consumed = units(draft.consumed);
		const scrap = units(draft.scrap);
		check(scrap <= consumed);
		const reason = scrap > 0n ? draft.reason.trim() : null;
		check(scrap === 0n || reason);
		return { materialId, consumed: draft.consumed, scrap: draft.scrap, reason };
	}).filter(line => line.consumed !== '0');
	check(lines.length > 0);
	const body = { asOf: day(asOf), lines };
	return order(context, await request('POST', orderPath(orderId) + '/consumption', body), orderId);
}

export async function transitionManufacturingOrder(
	context: ManufacturingContext, orderId: string, action: 'complete' | 'cancel'
): Promise<ManufacturingOrder> {
	const request = scoped(context);
	check(action === 'complete' || action === 'cancel');
	const result = order(context, await request('POST', orderPath(orderId) + '/' + action), orderId);
	check(result.state === (action === 'complete' ? 'completed' : 'cancelled'));
	return result;
}
