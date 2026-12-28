import { httpRequest, problemFromResponse } from '$lib/http';

export interface ComplianceCnContext {
	companyId: number;
	erpEnabled?: boolean;
	signal?: AbortSignal;
	/** Bind to the active session and company when a view can switch mid-request. */
	stillCurrent?: () => boolean;
}

export class ErpDisabledError extends Error {
	constructor() {
		super('ERP is disabled');
		this.name = 'ErpDisabledError';
	}
}

export type VatRate = 13 | 9 | 6 | 0;
export type InvoicePreview =
	| { kind: 'blue'; vatRate: VatRate }
	| {
		kind: 'red';
		vatRate: VatRate;
		originalNumber: string;
		reason: 'return' | 'error' | 'termination' | 'discount';
	};

export interface OriginalInvoice {
	number: string;
	vatRate: VatRate;
	redLetterStatus: 'eligible' | 'pending' | 'confirmed' | 'issued';
}

export type InvoiceSnapshot =
	| { kind: 'revoked' }
	| {
		kind: 'available';
		scope: { tenantId: string; companyId: string; identityId: string };
		originals: OriginalInvoice[];
		bank: {
			status: 'connected' | 'pending' | 'disconnected' | 'error';
			checkedAtMs: number | null;
		};
	};

export type InvoiceDraftInput = InvoicePreview & { invoiceId: string };
export type InvoiceDraft = InvoiceDraftInput & { id: string; companyId: string };
export interface InvoiceDraftPage {
	items: InvoiceDraft[];
	nextCursor: string | null;
}

export interface SealPreview {
	contractId: string;
	sealId: string;
	approvalId: string;
	pdfSetReceiptId: string;
	driveVersionId: string;
	signedSha256: string;
	note: string;
}

export interface SealUsageReceipt {
	id: string;
	companyId: string;
	contractId: string;
	signedSha256: string;
	recordedAt: number;
}

const base = '/api/erp/compliance-cn';
const drafts = '/invoice-drafts';

function isId(value: unknown): value is string {
	return typeof value === 'string' && value.length > 0 && value.length <= 128 &&
		value.trim() === value && value !== '.' && value !== '..' && !/\p{Cc}/u.test(value);
}

function id(value: unknown): string {
	if (!isId(value)) throw new TypeError('Invalid compliance identifier');
	return value;
}

function isObject(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function unexpected(): never {
	throw new Error('Unexpected compliance response');
}

// The header selects a company. CompanyTx authorizes the authenticated caller.
// The previews use string company IDs. Keep one canonical decimal representation.
function forCompany({ companyId, erpEnabled = false, signal, stillCurrent }: ComplianceCnContext) {
	if (erpEnabled !== true) throw new ErpDisabledError();
	if (!Number.isSafeInteger(companyId) || companyId < 1) throw new RangeError('Invalid companyId');
	const company = String(companyId);

	async function request(
		method: 'GET' | 'POST' | 'PUT' | 'DELETE', path: string, status: number, body?: object
	): Promise<unknown> {
		const headers: Record<string, string> = { 'X-Company-Id': company };
		if (body) headers['content-type'] = 'application/json';
		function requireCurrent() {
			if (signal?.aborted || (stillCurrent && !stillCurrent())) {
				throw new DOMException('Company request expired', 'AbortError');
			}
		}
		let data: unknown;
		try {
			const res = await httpRequest(base + path, {
				method, headers, signal, stillCurrent, cache: 'no-store',
				body: body && JSON.stringify(body), onError: problemFromResponse
			});
			if (!res.ok) throw await problemFromResponse(res);
			if (res.status !== status) unexpected();
			if (status !== 204) data = await res.json();
		} catch (error) {
			requireCurrent();
			if (error instanceof SyntaxError) unexpected();
			throw error;
		}
		requireCurrent();
		return data;
	}

	return { company, request };
}

function vat(value: unknown): value is VatRate {
	return value === 13 || value === 9 || value === 6 || value === 0;
}

function invoiceNumber(value: unknown): value is string {
	return typeof value === 'string' && /^\d{20}$/.test(value);
}

function timestamp(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value > 0 && value <= 8.64e15;
}

/** Read bank status and eligible originals together. Never issue an invoice from a preview. */
export async function getInvoiceSnapshot(context: ComplianceCnContext): Promise<InvoiceSnapshot> {
	const { company, request } = forCompany(context);
	const data = await request('GET', '/invoice-snapshot', 200);
	if (!isObject(data)) unexpected();
	if (data.kind === 'revoked') return { kind: 'revoked' };
	const { scope, originals, bank } = data;
	if (data.kind !== 'available' || !isObject(scope) || scope.companyId !== company ||
		!isId(scope.tenantId) || !isId(scope.identityId) || !Array.isArray(originals) || !isObject(bank)) {
		unexpected();
	}
	const { status, checkedAtMs } = bank;
	if ((status !== 'connected' && status !== 'pending' && status !== 'disconnected' && status !== 'error') ||
		(checkedAtMs !== null && !timestamp(checkedAtMs))) unexpected();
	const numbers = new Set<string>();
	const invoices = originals.map((item: unknown): OriginalInvoice => {
		if (!isObject(item)) unexpected();
		const { number, vatRate, redLetterStatus } = item;
		if (!invoiceNumber(number) || numbers.has(number) || !vat(vatRate) ||
			(redLetterStatus !== 'eligible' && redLetterStatus !== 'pending' &&
				redLetterStatus !== 'confirmed' && redLetterStatus !== 'issued')) unexpected();
		numbers.add(number);
		return { number, vatRate, redLetterStatus };
	});
	return {
		kind: 'available', originals: invoices, bank: { status, checkedAtMs },
		scope: { tenantId: scope.tenantId, companyId: company, identityId: scope.identityId }
	};
}

// Only drafts are editable. Construct the wire body explicitly to exclude scope and audit fields.
function draftInput(value: unknown): InvoiceDraftInput {
	if (!isObject(value)) throw new TypeError('Invalid invoice draft');
	const { invoiceId, vatRate, kind, originalNumber, reason } = value;
	if (!isId(invoiceId) || !vat(vatRate)) throw new TypeError('Invalid invoice draft');
	if (kind === 'blue') return { invoiceId, kind, vatRate };
	if (kind === 'red' && invoiceNumber(originalNumber) &&
		(reason === 'return' || reason === 'error' || reason === 'termination' || reason === 'discount')) {
		return { invoiceId, kind, vatRate, originalNumber, reason };
	}
	throw new TypeError('Invalid invoice draft');
}

function draft(value: unknown, company: string, expected: Partial<InvoiceDraft> = {}): InvoiceDraft {
	if (!isObject(value) || value.companyId !== company || !isId(value.id)) unexpected();
	// A stale copy of the same draft cannot confirm a write.
	if (Object.entries(expected).some(([key, field]) => value[key] !== field)) unexpected();
	return { id: value.id, companyId: company, ...draftInput(value) };
}

export async function listInvoiceDrafts(
	context: ComplianceCnContext, { limit = 50, cursor }: { limit?: number; cursor?: string } = {}
): Promise<InvoiceDraftPage> {
	const { company, request } = forCompany(context);
	if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) throw new RangeError('Invalid limit');
	const params = new URLSearchParams({ limit: String(limit) });
	if (cursor !== undefined) params.set('cursor', id(cursor));
	const data = await request('GET', `${drafts}?${params}`, 200);
	if (!isObject(data) || data.companyId !== company || !Array.isArray(data.items) ||
		data.items.length > limit || (data.nextCursor !== null && !isId(data.nextCursor)) ||
		data.nextCursor === cursor) unexpected();
	const items = data.items.map((item: unknown) => draft(item, company));
	return { items, nextCursor: data.nextCursor };
}

export async function getInvoiceDraft(context: ComplianceCnContext, draftId: string): Promise<InvoiceDraft> {
	const { company, request } = forCompany(context);
	const data = await request('GET', `${drafts}/${encodeURIComponent(id(draftId))}`, 200);
	return draft(data, company, { id: draftId });
}

export async function createInvoiceDraft(
	context: ComplianceCnContext, input: InvoiceDraftInput
): Promise<InvoiceDraft> {
	const { company, request } = forCompany(context);
	const body = draftInput(input);
	return draft(await request('POST', drafts, 201, body), company, body);
}

export async function updateInvoiceDraft(
	context: ComplianceCnContext, draftId: string, input: InvoiceDraftInput
): Promise<InvoiceDraft> {
	const { company, request } = forCompany(context);
	const path = `${drafts}/${encodeURIComponent(id(draftId))}`;
	const body = draftInput(input);
	return draft(await request('PUT', path, 200, body), company, { ...body, id: draftId });
}

export async function deleteInvoiceDraft(context: ComplianceCnContext, draftId: string): Promise<void> {
	const { request } = forCompany(context);
	await request('DELETE', `${drafts}/${encodeURIComponent(id(draftId))}`, 204);
}

/** Append an approved usage record. The server rechecks the approval and signed archive. */
export async function recordSealUsage(
	context: ComplianceCnContext, preview: SealPreview
): Promise<SealUsageReceipt> {
	const { company, request } = forCompany(context);
	const { contractId, signedSha256, note } = preview;
	if (typeof signedSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(signedSha256) ||
		typeof note !== 'string' || !note.trim() || note.length > 240) throw new TypeError('Invalid seal usage');
	const path = `/contracts/${encodeURIComponent(id(contractId))}/seal-usages`;
	const data = await request('POST', path, 201, {
		sealId: id(preview.sealId), approvalId: id(preview.approvalId),
		pdfSetReceiptId: id(preview.pdfSetReceiptId), driveVersionId: id(preview.driveVersionId),
		signedSha256, note: note.trim()
	});
	if (!isObject(data) || data.companyId !== company || data.contractId !== contractId ||
		data.signedSha256 !== signedSha256 || !isId(data.id) || !timestamp(data.recordedAt)) unexpected();
	return { id: data.id, companyId: company, contractId, signedSha256, recordedAt: data.recordedAt };
}
