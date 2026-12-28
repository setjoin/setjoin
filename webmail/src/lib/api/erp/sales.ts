import { httpRequest, problemFromResponse } from '$lib/http';

const base = '/api/erp/sales';

export interface SalesContext {
	readonly erpEnabled?: boolean;
	readonly companyId: number;
	readonly tenantId?: string;
	readonly signal?: AbortSignal;
	/** Bind to the session and capability generation that selected this company. */
	readonly stillCurrent?: () => boolean;
}

export class ErpDisabledError extends Error {
	constructor() {
		super('ERP is disabled');
		this.name = 'ErpDisabledError';
	}
}

export class SalesRequestError extends Error {
	readonly status: number;

	constructor(status: number) {
		super(`Sales request failed (${status})`);
		this.name = 'SalesRequestError';
		this.status = status;
	}
}

export interface SalesOrderDraftLine {
	readonly sku: string;
	readonly quantity: number;
	readonly unitPriceMinor: number;
}

export interface SalesOrderDraft {
	readonly customerId: string;
	readonly currency: string;
	readonly lines: readonly SalesOrderDraftLine[];
}

export interface SalesOrderLine extends SalesOrderDraftLine {
	readonly lineId: string;
	readonly unitCostMinor: number;
}

export interface SalesOrder extends SalesOrderDraft {
	readonly tenantId: string;
	readonly companyId: string;
	readonly revoked: false;
	readonly orderId: string;
	readonly status: 'draft' | 'confirmed' | 'cancelled';
	readonly lines: readonly SalesOrderLine[];
}

export interface ConfirmationRequest {
	readonly orderId: string;
	readonly deliveryId: string;
	readonly invoiceId?: string;
}

export interface QuotationRef {
	readonly companyId: string;
	readonly quotationId: string;
	readonly revision: number;
}

export interface SalesOrderQuery {
	readonly offset?: number;
	readonly limit?: number;
	readonly status?: SalesOrder['status'];
}

export interface SalesOrderPage {
	readonly companyId: string;
	readonly items: readonly SalesOrder[];
	readonly total: number;
}

function id(value: unknown): string {
	if (typeof value !== 'string' || !value || value.length > 128 || value.trim() !== value ||
		value === '.' || value === '..' || /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(value)) {
		throw new TypeError('Invalid sales identifier');
	}
	return value;
}

function integer(value: unknown, min: number, max = Number.MAX_SAFE_INTEGER): number {
	if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < min || value > max) {
		throw new RangeError('Invalid sales integer');
	}
	return value;
}

function scopeFor(context: SalesContext) {
	if (context?.erpEnabled !== true) throw new ErpDisabledError();
	const companyId = integer(context.companyId, 1);
	const { tenantId, signal, stillCurrent } = context;
	if (tenantId !== undefined) id(tenantId);
	return {
		companyId: String(companyId), tenantId, signal,
		stillCurrent: () => !signal?.aborted && context.erpEnabled === true &&
			context.companyId === companyId && context.tenantId === tenantId &&
			(stillCurrent === undefined || stillCurrent() === true)
	};
}

type Scope = ReturnType<typeof scopeFor>;

function requireCurrent(scope: Scope) {
	if (!scope.stillCurrent()) throw new DOMException('Sales request expired', 'AbortError');
}

// Leave authentication and remediation with the shared transport. Problem details
// and extensions may describe a record that is no longer visible to this caller.
async function request(
	scope: Scope, method: 'GET' | 'POST' | 'PUT' | 'DELETE', path: string, body?: object
): Promise<unknown> {
	requireCurrent(scope);
	const headers: Record<string, string> = { 'X-Company-Id': scope.companyId };
	if (body) headers['content-type'] = 'application/json';
	try {
		const response = await httpRequest(base + path, {
			method, headers, body: body && JSON.stringify(body), cache: 'no-store',
			signal: scope.signal, stillCurrent: scope.stillCurrent, onError: problemFromResponse
		});
		requireCurrent(scope);
		if (!response.ok) throw await problemFromResponse(response);
		if (method === 'DELETE') {
			if (response.status !== 204) throw new Error('Unconfirmed sales order deletion');
			return;
		}
		if (response.status !== 200 && !(method === 'POST' && response.status === 201)) {
			throw new Error('Unconfirmed sales response');
		}
		const result: unknown = await response.json().catch((error: unknown) => {
			// A JSON parser message can contain a fragment of the response.
			if (error instanceof SyntaxError) throw new Error('Invalid sales response');
			throw error;
		});
		requireCurrent(scope);
		return result;
	} catch (error) {
		requireCurrent(scope);
		if (error && typeof error === 'object' && 'status' in error && typeof error.status === 'number') {
			throw new SalesRequestError(error.status);
		}
		throw error;
	}
}

function record(value: unknown): Record<string, unknown> {
	if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid sales record');
	return value as Record<string, unknown>;
}

function checkCompany(scope: Scope, companyId: unknown) {
	if (companyId !== scope.companyId && companyId !== Number(scope.companyId)) {
		throw new Error('Sales record unavailable');
	}
}

// A caller may pass a full preview snapshot wherever a narrower write input fits.
function checkSource(scope: Scope, source: object) {
	if ('companyId' in source) checkCompany(scope, source.companyId);
	if (('revoked' in source && source.revoked !== false) ||
		('tenantId' in source && scope.tenantId !== undefined && source.tenantId !== scope.tenantId)) {
		throw new Error('Sales record unavailable');
	}
}

function orderStatus(value: unknown): SalesOrder['status'] {
	if (value !== 'draft' && value !== 'confirmed' && value !== 'cancelled') {
		throw new TypeError('Invalid sales order status');
	}
	return value;
}

function currency(value: unknown): string {
	if (typeof value !== 'string' || !/^[A-Z]{3}$/.test(value)) throw new TypeError('Invalid currency');
	return value;
}

function lines(value: unknown): unknown[] {
	if (!Array.isArray(value) || !value.length) throw new TypeError('Missing sales order lines');
	return value;
}

function draftLine(value: unknown): SalesOrderDraftLine {
	const line = record(value);
	return {
		sku: id(line.sku), quantity: integer(line.quantity, 1), unitPriceMinor: integer(line.unitPriceMinor, 0)
	};
}

function draftBody(scope: Scope, draft: SalesOrderDraft, orderId?: string): SalesOrderDraft {
	checkSource(scope, draft);
	if (orderId !== undefined && 'orderId' in draft && draft.orderId !== orderId) {
		throw new Error('Sales order mismatch');
	}
	return {
		customerId: id(draft.customerId), currency: currency(draft.currency),
		lines: Array.from(lines(draft.lines), draftLine)
	};
}

function readOrder(
	scope: Scope, value: unknown, expectedId?: string, expectedStatus?: SalesOrder['status']
): SalesOrder {
	const order = record(value);
	checkCompany(scope, order.companyId);
	const tenantId = id(order.tenantId);
	const orderId = id(order.orderId);
	const status = orderStatus(order.status);
	if (order.revoked !== false || (scope.tenantId !== undefined && tenantId !== scope.tenantId) ||
		(expectedId !== undefined && orderId !== expectedId) ||
		(expectedStatus !== undefined && status !== expectedStatus)) {
		throw new Error('Unconfirmed sales order');
	}
	const seen = new Set<string>();
	const items = lines(order.lines).map(value => {
		const line = record(value);
		const lineId = id(line.lineId);
		if (seen.has(lineId)) throw new Error('Duplicate sales order line');
		seen.add(lineId);
		return { ...draftLine(line), lineId, unitCostMinor: integer(line.unitCostMinor, 0) };
	});
	return {
		tenantId, companyId: scope.companyId, revoked: false, orderId, status,
		customerId: id(order.customerId), currency: currency(order.currency), lines: items
	};
}

function orderPath(orderId: string): string {
	return '/orders/' + encodeURIComponent(id(orderId));
}

export async function listSalesOrders(
	context: SalesContext, query: SalesOrderQuery = {}
): Promise<SalesOrderPage> {
	const scope = scopeFor(context);
	const { offset = 0, limit = 50, status } = query;
	const params = new URLSearchParams({
		offset: String(integer(offset, 0, 1_000_000)), limit: String(integer(limit, 1, 100))
	});
	if (status !== undefined) params.set('status', orderStatus(status));
	const page = record(await request(scope, 'GET', '/orders?' + params));
	checkCompany(scope, page.companyId);
	const total = integer(page.total, 0);
	if (!Array.isArray(page.items) || page.items.length > limit ||
		(page.items.length && offset + page.items.length > total)) {
		throw new Error('Invalid sales order page');
	}
	const items = page.items.map((item: unknown) => readOrder(scope, item, undefined, status));
	if (items.some(item => item.tenantId !== items[0].tenantId)) throw new Error('Sales record unavailable');
	return { companyId: scope.companyId, items, total };
}

export async function getSalesOrder(context: SalesContext, orderId: string): Promise<SalesOrder> {
	const scope = scopeFor(context);
	return readOrder(scope, await request(scope, 'GET', orderPath(orderId)), orderId);
}

export async function createSalesOrder(context: SalesContext, draft: SalesOrderDraft): Promise<SalesOrder> {
	const scope = scopeFor(context);
	const result = await request(scope, 'POST', '/orders', draftBody(scope, draft));
	return readOrder(scope, result, undefined, 'draft');
}

export async function updateSalesOrder(
	context: SalesContext, orderId: string, draft: SalesOrderDraft
): Promise<SalesOrder> {
	const scope = scopeFor(context);
	const result = await request(scope, 'PUT', orderPath(orderId), draftBody(scope, draft, orderId));
	return readOrder(scope, result, orderId, 'draft');
}

export async function deleteSalesOrder(context: SalesContext, orderId: string): Promise<void> {
	const scope = scopeFor(context);
	await request(scope, 'DELETE', orderPath(orderId));
}

/** The server rechecks the saved quotation revision, prices and approvals. */
export async function createSalesOrderFromQuotation(
	context: SalesContext, quote: QuotationRef
): Promise<SalesOrder> {
	const scope = scopeFor(context);
	checkCompany(scope, quote.companyId);
	const path = '/quotations/' + encodeURIComponent(id(quote.quotationId)) + '/convert';
	const result = await request(scope, 'POST', path, { revision: integer(quote.revision, 1) });
	return readOrder(scope, result, undefined, 'draft');
}

export async function confirmSalesOrder(
	context: SalesContext, confirmation: ConfirmationRequest
): Promise<SalesOrder> {
	const scope = scopeFor(context);
	checkSource(scope, confirmation);
	const { orderId, deliveryId, invoiceId } = confirmation;
	const result = await request(scope, 'POST', orderPath(orderId) + '/confirm', {
		deliveryId: id(deliveryId), invoiceId: invoiceId === undefined ? undefined : id(invoiceId)
	});
	return readOrder(scope, result, orderId, 'confirmed');
}

export async function cancelSalesOrder(context: SalesContext, orderId: string): Promise<SalesOrder> {
	const scope = scopeFor(context);
	const result = await request(scope, 'POST', orderPath(orderId) + '/cancel');
	return readOrder(scope, result, orderId, 'cancelled');
}
