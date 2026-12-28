import { httpRequest, ProblemError, problemFromResponse } from '$lib/http';

const base = '/api/erp/hr-expenses';

export interface ExpenseScope {
	readonly companyId: number;
	readonly erpEnabled?: boolean;
	readonly signal?: AbortSignal;
	/** Recheck the session and active company before dispatch and after reading the response. */
	readonly stillCurrent?: () => boolean;
}

export class ErpDisabledError extends Error {
	constructor() {
		super('ERP is disabled');
		this.name = 'ErpDisabledError';
	}
}

/** Matches the validated expense preview. The session supplies the claimant. */
export interface ExpenseClaimInput {
	purpose: string;
	expenseDate: string;
	amountMinor: bigint;
	currency: 'CNY' | 'EUR' | 'USD';
	receipt: { fileId: string; sha256: string };
	approverId: string;
}

export interface ExpenseClaim extends ExpenseClaimInput {
	id: string;
	companyId: number;
	state: 'draft' | 'submitted' | 'approved' | 'rejected' | 'reimbursed';
}

export interface ExpensePage {
	offset?: number;
	limit?: number;
}

function validId(value: unknown): value is string {
	return typeof value === 'string' && value.length > 0 && value.length <= 128 &&
		value === value.trim() && !/\p{Cc}/u.test(value);
}

function validClaimId(value: unknown): value is string {
	return validId(value) && value !== '.' && value !== '..';
}

function claimPath(id: string): string {
	if (!validClaimId(id)) throw new TypeError('Invalid expense claim ID');
	return '/' + encodeURIComponent(id);
}

function record(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function validDate(value: unknown): value is string {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value) || value.startsWith('0000')) return false;
	const date = new Date(value + 'T00:00:00Z');
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

// Project both directions explicitly. Never forward identity, state or extra receipt fields.
function claimFields(value: unknown, amountMinor: unknown): ExpenseClaimInput {
	if (!record(value)) throw new TypeError('Invalid expense claim');
	const { purpose, expenseDate, currency, receipt, approverId } = value;
	if (typeof purpose !== 'string' || !purpose.trim() || !validDate(expenseDate) ||
		typeof amountMinor !== 'bigint' || amountMinor < 1n || amountMinor > 9223372036854775807n ||
		(currency !== 'CNY' && currency !== 'EUR' && currency !== 'USD') ||
		!record(receipt) || !validId(receipt.fileId) || typeof receipt.sha256 !== 'string' ||
		!/^[a-f0-9]{64}$/i.test(receipt.sha256) || !validId(approverId)) {
		throw new TypeError('Invalid expense claim');
	}
	return {
		purpose: purpose.trim(), expenseDate, currency, amountMinor, approverId,
		receipt: { fileId: receipt.fileId, sha256: receipt.sha256.toLowerCase() }
	};
}

function encodeClaim(input: ExpenseClaimInput): string {
	const fields = claimFields(input, input.amountMinor);
	// JSON numbers cannot preserve the full range of positive signed 64-bit amounts.
	return JSON.stringify({ ...fields, amountMinor: fields.amountMinor.toString() });
}

function readClaim(value: unknown, companyId: number, id?: string, expectedState?: ExpenseClaim['state']): ExpenseClaim {
	if (!record(value) || value.companyId !== companyId || !validClaimId(value.id) ||
		(id !== undefined && value.id !== id) ||
		typeof value.amountMinor !== 'string' || !/^[1-9]\d{0,18}$/.test(value.amountMinor)) {
		throw new Error('Unexpected expense claim response');
	}
	const { state } = value;
	if ((state !== 'draft' && state !== 'submitted' && state !== 'approved' &&
		state !== 'rejected' && state !== 'reimbursed') || (expectedState && state !== expectedState)) {
		throw new Error('Unexpected expense claim state');
	}
	return { ...claimFields(value, BigInt(value.amountMinor)), id: value.id, companyId, state };
}

async function expenseProblem(response: Response): Promise<ProblemError> {
	// A refusal may contain another company's details or extension members.
	const { status, code, requestId } = await problemFromResponse(response);
	return new ProblemError({ status, code, requestId, detail: 'Expense request failed' });
}

function client({ erpEnabled = false, companyId, signal, stillCurrent }: ExpenseScope) {
	if (erpEnabled !== true) throw new ErpDisabledError();
	if (!Number.isSafeInteger(companyId) || companyId <= 0) throw new RangeError('Invalid company ID');

	async function send(method: 'GET' | 'POST' | 'PUT' | 'DELETE', path: string, status: number, body?: string) {
		const headers: Record<string, string> = { 'X-Company-Id': String(companyId) };
		if (body !== undefined) headers['content-type'] = 'application/json';
		const response = await httpRequest(base + path, {
			method, headers, body, signal, stillCurrent, cache: 'no-store', redirect: 'error',
			onError: expenseProblem
		});
		if (response.status !== status) throw new Error('Unconfirmed expense request');
		// JSON syntax errors may quote response content before its company is verified.
		const data: unknown = status === 204 ? undefined : await response.json().catch((error: unknown) => {
			if (error instanceof SyntaxError) throw new Error('Invalid expense response');
			throw error;
		});
		if (signal?.aborted || (stillCurrent && !stillCurrent())) {
			throw new DOMException('Expense request expired', 'AbortError');
		}
		return data;
	}
	return { companyId, send };
}

export async function listExpenseClaims(scope: ExpenseScope, page: ExpensePage = {}): Promise<ExpenseClaim[]> {
	const { companyId, send } = client(scope);
	const { offset = 0, limit = 50 } = page;
	if (!Number.isSafeInteger(offset) || offset < 0 || offset > 2147483647 ||
		!Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
		throw new RangeError('Invalid expense pagination');
	}
	const data = await send('GET', `?offset=${offset}&limit=${limit}`, 200);
	if (!Array.isArray(data) || data.length > limit) throw new Error('Unexpected expense list');
	return data.map(row => readClaim(row, companyId));
}

export async function getExpenseClaim(scope: ExpenseScope, id: string): Promise<ExpenseClaim> {
	const { companyId, send } = client(scope);
	return readClaim(await send('GET', claimPath(id), 200), companyId, id);
}

export async function createExpenseClaim(scope: ExpenseScope, input: ExpenseClaimInput): Promise<ExpenseClaim> {
	const { companyId, send } = client(scope);
	return readClaim(await send('POST', '', 201, encodeClaim(input)), companyId, undefined, 'draft');
}

export async function updateExpenseClaim(scope: ExpenseScope, id: string, input: ExpenseClaimInput): Promise<ExpenseClaim> {
	const { companyId, send } = client(scope);
	return readClaim(await send('PUT', claimPath(id), 200, encodeClaim(input)), companyId, id, 'draft');
}

export async function deleteExpenseClaim(scope: ExpenseScope, id: string): Promise<void> {
	const { send } = client(scope);
	await send('DELETE', claimPath(id), 204);
}

export async function submitExpenseClaim(scope: ExpenseScope, id: string): Promise<ExpenseClaim> {
	const { companyId, send } = client(scope);
	return readClaim(await send('POST', claimPath(id) + '/submit', 200), companyId, id, 'submitted');
}

export async function approveExpenseClaim(scope: ExpenseScope, id: string): Promise<ExpenseClaim> {
	const { companyId, send } = client(scope);
	return readClaim(await send('POST', claimPath(id) + '/approve', 200), companyId, id, 'approved');
}
