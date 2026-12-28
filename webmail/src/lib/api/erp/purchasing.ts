import { httpRequest, problemFromResponse } from '$lib/http';

const ordersPath = '/api/erp/purchasing/purchase-orders';
const states = ['draft', 'approved', 'received', 'billed', 'cancelled'] as const;
export type PurchaseOrderState = typeof states[number];

export interface PurchasingContext {
	readonly companyId: number;
	readonly erpEnabled?: boolean;
	readonly signal?: AbortSignal;
	/** Bind to the live session and grant generation when switching companies. */
	readonly stillCurrent?: () => boolean;
}

export interface PurchaseOrderDraft {
	poNumber: string;
	vendorId: string;
	currency: string;
	/** Decimal minor units. Never round a ledger amount through a JS number. */
	totalMinor: string;
}

export interface PurchaseOrder extends PurchaseOrderDraft {
	id: string;
	/** The previews compare company identifiers as strings. */
	companyId: string;
	state: PurchaseOrderState;
}

export interface PurchaseOrderQuery {
	offset?: number;
	limit?: number;
	vendorId?: string;
	state?: PurchaseOrderState;
}

export interface PurchaseOrderPage {
	companyId: string;
	items: PurchaseOrder[];
	total: number;
}

export interface VendorBillMatch {
	invoiceNumber: string;
	vendorId: string;
	currency: string;
	totalMinor: string;
	/** Billed quantity in thousandths of the common product unit. */
	quantityMilli: number;
}

export interface MatchedVendorBill {
	companyId: string;
	orderId: string;
	id: string;
	state: 'draft';
}

export class ErpDisabledError extends Error {
	constructor() {
		super('ERP is disabled');
		this.name = 'ErpDisabledError';
	}
}

export class PurchasingHttpError extends Error {
	readonly status: number;

	constructor(status: number) {
		super(`Purchasing request failed (${status})`);
		this.name = 'PurchasingHttpError';
		this.status = status;
	}
}

function record(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function identifier(value: unknown): value is string {
	return typeof value === 'string' && value.length > 0 && value.length <= 128 &&
		value.trim() === value && value !== '.' && value !== '..' &&
		!/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(value);
}

function orderPath(id: string): string {
	if (!identifier(id)) throw new TypeError('Invalid purchase order ID');
	return '/' + encodeURIComponent(id);
}

function validAmount(currency: unknown, total: unknown): boolean {
	return typeof currency === 'string' && /^[A-Z]{3}$/.test(currency) &&
		typeof total === 'string' && /^[1-9]\d{0,18}$/.test(total) &&
		BigInt(total) <= 9223372036854775807n;
}

function isState(value: unknown): value is PurchaseOrderState {
	return states.some(state => state === value);
}

function unexpected(): never {
	throw new Error('Unexpected purchasing response');
}

// Capture the scope before inspecting any request data. The server independently
// verifies membership, draft state and separation of duties on every mutation.
function purchasing(context: PurchasingContext) {
	if (context?.erpEnabled !== true) throw new ErpDisabledError();
	const { companyId, signal, stillCurrent } = context;
	if (!Number.isSafeInteger(companyId) || companyId <= 0) throw new RangeError('Invalid companyId');
	const current = () => context.erpEnabled === true && context.companyId === companyId &&
		!signal?.aborted && (stillCurrent === undefined || stillCurrent() === true);
	function requireCurrent() {
		if (!current()) throw new DOMException('Purchasing request expired', 'AbortError');
	}

	async function request(method: 'GET' | 'POST' | 'PUT' | 'DELETE', path: string, body?: object): Promise<unknown> {
		requireCurrent();
		const headers: Record<string, string> = { 'X-Company-Id': String(companyId) };
		if (body) headers['content-type'] = 'application/json';
		let response: Response;
		try {
			response = await httpRequest(ordersPath + path, {
				method, headers, signal, stillCurrent: current, cache: 'no-store', redirect: 'error',
				body: body ? JSON.stringify(body) : undefined, onError: problemFromResponse
			});
			if (!response.ok) throw await problemFromResponse(response);
		} catch (error) {
			requireCurrent();
			// Retain the wire status, never problem details or extension data from another scope.
			if (record(error) && typeof error.status === 'number') throw new PurchasingHttpError(error.status);
			throw error;
		}
		requireCurrent();
		if (method === 'DELETE') {
			if (response.status !== 204) unexpected();
			return;
		}
		if (response.status !== 200 && !(method === 'POST' && response.status === 201)) unexpected();
		const data: unknown = await response.json().catch((error: unknown) => {
			requireCurrent();
			if (error instanceof DOMException && error.name === 'AbortError') throw error;
			unexpected();
		});
		requireCurrent();
		return data;
	}

	return { companyId: String(companyId), request };
}

function inCompany(value: unknown, companyId: string): value is Record<string, unknown> {
	return record(value) && (value.companyId === companyId || value.companyId === Number(companyId)) &&
		(value.revoked === undefined || value.revoked === false);
}

// A saved snapshot is structurally assignable to a draft. Check its original
// scope before projecting it onto the writable fields.
function checkDraftScope(draft: object, companyId: string) {
	if (('companyId' in draft || 'revoked' in draft) && !inCompany(draft, companyId)) {
		throw new TypeError('Unavailable purchasing draft');
	}
}

function readOrder(value: unknown, companyId: string, expectedId?: string): PurchaseOrder {
	if (!inCompany(value, companyId)) unexpected();
	const { id, poNumber, vendorId, currency, totalMinor, state } = value;
	if (!identifier(id) || (expectedId !== undefined && expectedId !== id) ||
		!identifier(poNumber) || !identifier(vendorId) || !isState(state) ||
		typeof currency !== 'string' || typeof totalMinor !== 'string' ||
		!validAmount(currency, totalMinor)) unexpected();
	return { companyId, id, poNumber, vendorId, currency, totalMinor, state };
}

export async function listPurchaseOrders(
	context: PurchasingContext, query: PurchaseOrderQuery = {}
): Promise<PurchaseOrderPage> {
	const { companyId, request } = purchasing(context);
	const { offset = 0, limit = 50, vendorId, state } = query;
	if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100 ||
		!Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(offset + limit)) {
		throw new RangeError('Invalid purchase order pagination');
	}
	const params = new URLSearchParams({ offset: String(offset), limit: String(limit) });
	if (vendorId !== undefined) {
		if (!identifier(vendorId)) throw new TypeError('Invalid vendor ID');
		params.set('vendorId', vendorId);
	}
	if (state !== undefined) {
		if (!isState(state)) throw new TypeError('Invalid purchase order state');
		params.set('state', state);
	}
	const page = await request('GET', '?' + params);
	if (!inCompany(page, companyId) || !Array.isArray(page.items) || page.items.length > limit ||
		typeof page.total !== 'number' || !Number.isSafeInteger(page.total) || page.total < 0 ||
		(page.items.length > 0 && offset + page.items.length > page.total)) unexpected();
	const items = page.items.map((item: unknown) => readOrder(item, companyId));
	return { companyId, items, total: page.total };
}

export async function getPurchaseOrder(context: PurchasingContext, id: string): Promise<PurchaseOrder> {
	const { companyId, request } = purchasing(context);
	return readOrder(await request('GET', orderPath(id)), companyId, id);
}

async function saveDraft(
	context: PurchasingContext, method: 'POST' | 'PUT', draft: PurchaseOrderDraft, id?: string
): Promise<PurchaseOrder> {
	const { companyId, request } = purchasing(context);
	const path = method === 'POST' ? '' : orderPath(id ?? '');
	checkDraftScope(draft, companyId);
	if (method === 'PUT' && 'id' in draft && draft.id !== id) throw new TypeError('Mismatched purchase order ID');
	const { poNumber, vendorId, currency, totalMinor } = draft;
	if (!identifier(poNumber) || !identifier(vendorId) || !validAmount(currency, totalMinor)) {
		throw new TypeError('Invalid purchase order draft');
	}
	const data = await request(method, path, { poNumber, vendorId, currency, totalMinor });
	const order = readOrder(data, companyId, id);
	if (order.state !== 'draft' || order.poNumber !== poNumber || order.vendorId !== vendorId ||
		order.currency !== currency || order.totalMinor !== totalMinor) unexpected();
	return order;
}

export function createPurchaseOrder(context: PurchasingContext, draft: PurchaseOrderDraft): Promise<PurchaseOrder> {
	return saveDraft(context, 'POST', draft);
}

export function updatePurchaseOrder(
	context: PurchasingContext, id: string, draft: PurchaseOrderDraft
): Promise<PurchaseOrder> {
	return saveDraft(context, 'PUT', draft, id);
}

export async function deletePurchaseOrder(context: PurchasingContext, id: string): Promise<void> {
	const { request } = purchasing(context);
	await request('DELETE', orderPath(id));
}

export async function approvePurchaseOrder(context: PurchasingContext, id: string): Promise<PurchaseOrder> {
	const { companyId, request } = purchasing(context);
	const order = readOrder(await request('POST', orderPath(id) + '/approve'), companyId, id);
	if (order.state !== 'approved') unexpected();
	return order;
}

/** Ask the server to match the PO, posted receipts and bill. This never releases payment. */
export async function matchVendorBill(
	context: PurchasingContext, orderId: string, bill: VendorBillMatch
): Promise<MatchedVendorBill> {
	const { companyId, request } = purchasing(context);
	const path = orderPath(orderId) + '/three-way-match';
	checkDraftScope(bill, companyId);
	if ('orderId' in bill && bill.orderId !== orderId) throw new TypeError('Mismatched purchase order ID');
	const { invoiceNumber, vendorId, currency, totalMinor, quantityMilli } = bill;
	if (!identifier(invoiceNumber) || !identifier(vendorId) || !validAmount(currency, totalMinor) ||
		!Number.isSafeInteger(quantityMilli) || quantityMilli <= 0) throw new TypeError('Invalid vendor bill');
	const data = await request('POST', path, { invoiceNumber, vendorId, currency, totalMinor, quantityMilli });
	if (!inCompany(data, companyId) || data.orderId !== orderId || !identifier(data.id) ||
		data.state !== 'draft') unexpected();
	return { companyId, orderId, id: data.id, state: data.state };
}
