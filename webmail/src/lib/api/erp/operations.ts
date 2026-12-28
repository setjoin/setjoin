import { httpRequest, ProblemError, problemFromResponse } from '$lib/http';

const base = '/api/erp/operations';

export interface OperationsScope {
	readonly companyId: number;
	readonly erpEnabled?: boolean;
	readonly signal?: AbortSignal;
	/** The host can invalidate in-flight work on a session or company change. */
	readonly stillCurrent?: () => boolean;
}

export class ErpDisabledError extends Error {
	constructor() {
		super('ERP operations are disabled');
		this.name = 'ErpDisabledError';
	}
}

export interface TicketDraft {
	subject: string;
	dueUtc: string;
	priority: 'low' | 'normal' | 'high' | 'urgent';
	assigneeUserId: string;
}

export interface Ticket extends TicketDraft {
	id: string;
	companyId: number;
	state: 'open' | 'in_progress' | 'resolved' | 'closed';
}

export interface TicketQuery {
	limit?: number;
	cursor?: string;
	state?: Ticket['state'];
}

export interface TicketPage {
	items: Ticket[];
	nextCursor: string | null;
}

export interface DispatchVisit {
	ticketId: string;
	slotId: string;
	technicianId: string;
	startUtc: string;
	endUtc: string;
}

const suiteApps = ['MailSet', 'DriveSet', 'Calendar', 'PdfSet', 'Approvals', 'Chat'] as const;
export interface BindingChange {
	recordId: string;
	app: (typeof suiteApps)[number];
	itemId: string;
	action: 'link' | 'unlink';
}

// Only committed lifecycle actions are available here. Pricing and payment
// scenarios belong to the local subscription preview.
export type SubscriptionAction = 'pause' | 'resume' | 'cancel';
export interface SubscriptionReceipt {
	id: string;
	companyId: number;
	status: 'paused' | 'active' | 'cancelled';
}

function validId(value: unknown): value is string {
	return typeof value === 'string' && value.length > 0 && value.length <= 128 &&
		value !== '.' && value !== '..' && !/[\s\p{Cc}\p{Cf}\p{Cs}]/u.test(value);
}

function segment(id: string): string {
	if (!validId(id)) throw new TypeError('Invalid ERP identifier');
	return encodeURIComponent(id);
}

function validUtc(value: unknown): value is string {
	if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,3})?Z$/.test(value)) {
		return false;
	}
	const time = Date.parse(value);
	return Number.isFinite(time) && new Date(time).toISOString().slice(0, 19) === value.slice(0, 19);
}

function unexpected(): never {
	throw new Error('Unexpected ERP operations response');
}

type CompanyRow = Record<string, unknown> & { companyId: number };

function companyRow(value: unknown, companyId: number): CompanyRow {
	if (!value || typeof value !== 'object' || !('companyId' in value) || value.companyId !== companyId) {
		unexpected();
	}
	return value as CompanyRow;
}

// Check admission before reading any action inputs. Capture one company per
// request and recheck the host generation after the body has been read.
function requestFor(scope: OperationsScope) {
	const erpEnabled = scope?.erpEnabled ?? false;
	if (erpEnabled !== true) throw new ErpDisabledError();
	const { companyId, signal, stillCurrent } = scope;
	if (!Number.isSafeInteger(companyId) || companyId <= 0) throw new RangeError('Invalid companyId');

	const current = () => scope.companyId === companyId && scope.erpEnabled === true &&
		!signal?.aborted && (stillCurrent?.() ?? true);
	function checkCurrent() {
		if (!current()) throw new DOMException('Operation expired', 'AbortError');
	}
	checkCurrent();

	return async (
		method: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE',
		path: string,
		status: 200 | 201 | 204,
		body?: object
	) => {
		const headers: Record<string, string> = { 'X-Company-Id': String(companyId) };
		if (body) headers['Content-Type'] = 'application/json';
		const response = await httpRequest(base + path, {
			method, headers, signal, cache: 'no-store', stillCurrent: current,
			body: body && JSON.stringify(body),
			onError: problemFromResponse
		}).catch((error: unknown) => {
			checkCurrent();
			// Keep the problem classification without exposing record details or
			// extensions from a denied lookup or conflicting write.
			if (error instanceof ProblemError) {
				throw new ProblemError({
					status: error.status, code: error.code, requestId: error.requestId,
					detail: 'ERP operations request failed'
				});
			}
			throw error;
		});
		checkCurrent();
		if (response.status !== status) unexpected();
		if (status === 204) return;
		const data: unknown = await response.json().catch(() => {
			checkCurrent();
			unexpected();
		});
		checkCurrent();
		return companyRow(data, companyId);
	};
}

function validState(value: unknown): value is Ticket['state'] {
	return value === 'open' || value === 'in_progress' || value === 'resolved' || value === 'closed';
}

function ticketFields(row: TicketDraft | Record<string, unknown>): TicketDraft {
	const { subject, dueUtc, priority, assigneeUserId } = row;
	if (typeof subject !== 'string' || !subject.trim() || !validUtc(dueUtc) || !validId(assigneeUserId) ||
		(priority !== 'low' && priority !== 'normal' && priority !== 'high' && priority !== 'urgent')) {
		throw new TypeError('Invalid ticket fields');
	}
	return { subject, dueUtc, priority, assigneeUserId };
}

function ticket(value: unknown, companyId: number, expectedId?: string): Ticket {
	const row = companyRow(value, companyId);
	const { id, state } = row;
	if (!validId(id) || (expectedId !== undefined && id !== expectedId) || !validState(state)) unexpected();
	return { id, companyId, state, ...ticketFields(row) };
}

export async function listTickets(scope: OperationsScope, query: TicketQuery = {}): Promise<TicketPage> {
	const request = requestFor(scope);
	const { limit = 50, cursor, state } = query;
	if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) throw new RangeError('Invalid ticket limit');
	const params = new URLSearchParams({ limit: String(limit) });
	if (cursor !== undefined) {
		if (!validId(cursor)) throw new TypeError('Invalid ticket cursor');
		params.set('cursor', cursor);
	}
	if (state !== undefined) {
		if (!validState(state)) throw new TypeError('Invalid ticket state');
		params.set('state', state);
	}
	const page = await request('GET', '/tickets?' + params, 200);
	if (!page || !Array.isArray(page.items) || page.items.length > limit ||
		(page.nextCursor !== null && !validId(page.nextCursor))) unexpected();
	const items = page.items.map((row: unknown) => ticket(row, page.companyId));
	if (new Set(items.map((item) => item.id)).size !== items.length) unexpected();
	return { items, nextCursor: page.nextCursor };
}

export async function getTicket(scope: OperationsScope, id: string): Promise<Ticket> {
	const request = requestFor(scope);
	return ticket(await request('GET', '/tickets/' + segment(id), 200), scope.companyId, id);
}

export async function createTicket(scope: OperationsScope, draft: TicketDraft): Promise<Ticket> {
	const request = requestFor(scope);
	const created = ticket(await request('POST', '/tickets', 201, ticketFields(draft)), scope.companyId);
	if (created.state !== 'open') unexpected();
	return created;
}

export async function updateTicketState(
	scope: OperationsScope, id: string, state: Exclude<Ticket['state'], 'open'>
): Promise<Ticket> {
	const request = requestFor(scope);
	if (state !== 'in_progress' && state !== 'resolved' && state !== 'closed') throw new TypeError('Invalid transition');
	const row = await request('PATCH', '/tickets/' + segment(id), 200, { state });
	const updated = ticket(row, scope.companyId, id);
	if (updated.state !== state) unexpected();
	return updated;
}

/** Submit an explicit dispatch. The server resolves the technician and time from the slot. */
export async function dispatchTicket(
	scope: OperationsScope, ticketId: string, slotId: string
): Promise<DispatchVisit> {
	const request = requestFor(scope);
	if (!validId(slotId)) throw new TypeError('Invalid slot ID');
	const visit = await request('POST', '/tickets/' + segment(ticketId) + '/dispatch', 201, { slotId });
	if (!visit || visit.ticketId !== ticketId || visit.slotId !== slotId || !validId(visit.technicianId) ||
		!validUtc(visit.startUtc) || !validUtc(visit.endUtc) || Date.parse(visit.startUtc) >= Date.parse(visit.endUtc)) {
		unexpected();
	}
	return { ticketId, slotId, technicianId: visit.technicianId, startUtc: visit.startUtc, endUtc: visit.endUtc };
}

export async function changeSuiteBinding(scope: OperationsScope, change: BindingChange): Promise<void> {
	const request = requestFor(scope);
	const { recordId, app, itemId, action } = change;
	if (!suiteApps.includes(app) || (action !== 'link' && action !== 'unlink')) {
		throw new TypeError('Invalid suite binding');
	}
	const path = '/records/' + segment(recordId) + '/references/' + app + '/' + segment(itemId);
	await request(action === 'link' ? 'PUT' : 'DELETE', path, 204);
}

export async function transitionSubscription(
	scope: OperationsScope, id: string, action: SubscriptionAction
): Promise<SubscriptionReceipt> {
	const request = requestFor(scope);
	if (action !== 'pause' && action !== 'resume' && action !== 'cancel') throw new TypeError('Invalid subscription action');
	const row = await request('POST', '/subscriptions/' + segment(id) + '/actions', 200, { action });
	const status = { pause: 'paused', resume: 'active', cancel: 'cancelled' } as const;
	if (!row || row.id !== id || row.status !== status[action]) unexpected();
	return { id, companyId: row.companyId, status: status[action] };
}
