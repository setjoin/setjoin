import { httpRequest, problemFromResponse } from '$lib/http';

export interface AccountingScope {
	readonly companyId: number;
	readonly erpEnabled?: boolean;
	readonly signal?: AbortSignal;
	/** Invalidate in-flight reads when the active identity or company changes. */
	readonly stillCurrent?: () => boolean;
}

export interface AccountingPage {
	limit?: number;
	offset?: number;
}

export interface Account {
	readonly companyId: string;
	readonly id: string;
	readonly code: string;
	readonly name: string;
	readonly accountType: 'asset' | 'liability' | 'equity' | 'revenue' | 'expense';
}

/** Amounts are decimal minor-unit strings. The unused side may be empty. */
export interface VoucherLine {
	readonly account: string;
	readonly debit: string;
	readonly credit: string;
}

export interface VoucherDraft {
	readonly reference: string;
	readonly date: string;
	readonly currency: string;
	readonly lines: readonly VoucherLine[];
}

export interface Voucher extends VoucherDraft {
	readonly companyId: string;
	readonly id: string;
	readonly status: 'draft' | 'posted';
}

export interface VoucherPosting {
	journalId: string;
	periodId: string;
}

export interface VoucherReversal {
	method: 'red-storno' | 'credit-note';
	periodId: string;
	date: string;
}

export interface ReversalReceipt {
	readonly companyId: string;
	readonly id: string;
	readonly originalId: string;
	readonly method: VoucherReversal['method'];
}

export interface FiscalPeriod {
	readonly companyId: string;
	readonly id: string;
	readonly start: string;
	readonly end: string;
	readonly state: 'open' | 'closing' | 'closed';
}

export type PeriodTransition = { to: 'closing' | 'closed' } | { to: 'open'; reason: string };

export class ErpDisabledError extends Error {
	constructor() {
		super('ERP is disabled');
		this.name = 'ErpDisabledError';
	}
}

/** Only the HTTP status crosses the company boundary on refusal. */
export class AccountingRequestError extends Error {
	readonly status: number;
	constructor(status: number) {
		super(`Accounting request failed (${status})`);
		this.name = 'AccountingRequestError';
		this.status = status;
	}
}

function check(valid: unknown): asserts valid {
	if (!valid) throw new Error('Invalid accounting data');
}

function id(value: unknown): string {
	if (typeof value !== 'string' || !value || value.length > 128 || value.trim() !== value ||
		value === '.' || value === '..' || /\p{Cc}/u.test(value)) {
		throw new TypeError('Invalid accounting identifier');
	}
	return value;
}

function segment(value: string): string {
	return encodeURIComponent(id(value));
}

function day(value: unknown): string {
	check(typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value) && !value.startsWith('0000'));
	const time = Date.parse(value + 'T00:00:00Z');
	check(Number.isFinite(time) && new Date(time).toISOString().slice(0, 10) === value);
	return value;
}

function record(value: unknown): Record<string, unknown> {
	check(value !== null && typeof value === 'object' && !Array.isArray(value));
	return value as Record<string, unknown>;
}

function scoped(value: unknown, companyId: string): Record<string, unknown> {
	const row = record(value);
	check(row.companyId === companyId);
	return row;
}

// Bind each operation to one company before inspecting any path, query or body.
function accounting(scope: AccountingScope) {
	if (scope?.erpEnabled !== true) throw new ErpDisabledError();
	const { companyId, signal } = scope;
	if (!Number.isSafeInteger(companyId) || companyId <= 0) throw new RangeError('Invalid companyId');
	const company = String(companyId);
	const stillCurrent = () => scope.erpEnabled === true && scope.companyId === companyId &&
		!signal?.aborted && (scope.stillCurrent?.() ?? true);
	function requireCurrent() {
		if (!stillCurrent()) throw new DOMException('Accounting request expired', 'AbortError');
	}

	async function request(
		method: 'GET' | 'POST' | 'PUT' | 'DELETE', path: string, body?: object, created = false
	): Promise<unknown> {
		requireCurrent();
		const headers: Record<string, string> = { 'X-Company-Id': company };
		if (body !== undefined) headers['content-type'] = 'application/json';
		try {
			const res = await httpRequest(`/api/erp/accounting/${path}`, {
				method, headers, signal, stillCurrent, cache: 'no-store',
				body: JSON.stringify(body), onError: problemFromResponse
			});
			requireCurrent();
			if (!res.ok) throw await problemFromResponse(res);
			if (method === 'DELETE') {
				check(res.status === 204);
				return;
			}
			check(res.status === 200 || (created && res.status === 201));
			const data: unknown = await res.json();
			requireCurrent();
			return data;
		} catch (error) {
			requireCurrent();
			if (error instanceof SyntaxError) throw new Error('Invalid accounting response');
			if (error && typeof error === 'object' && 'status' in error && typeof error.status === 'number') {
				throw new AccountingRequestError(error.status);
			}
			throw error;
		}
	}

	async function list<T>(
		path: string, { limit = 50, offset = 0 }: AccountingPage,
		read: (value: unknown, companyId: string) => T
	): Promise<T[]> {
		if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100 ||
			!Number.isSafeInteger(offset) || offset < 0 || offset > 1_000_000) {
			throw new RangeError('Invalid accounting pagination');
		}
		const rows = await request('GET', `${path}?limit=${limit}&offset=${offset}`);
		check(Array.isArray(rows) && rows.length <= limit);
		return rows.map((row: unknown) => read(row, company));
	}

	return { company, request, list };
}

function readAccount(value: unknown, companyId: string): Account {
	const { id: key, code, name, accountType } = scoped(value, companyId);
	check(typeof name === 'string' && name.trim());
	check(accountType === 'asset' || accountType === 'liability' || accountType === 'equity' ||
		accountType === 'revenue' || accountType === 'expense');
	return { companyId, id: id(key), code: id(code), name, accountType };
}

export async function listAccounts(scope: AccountingScope, page: AccountingPage = {}): Promise<Account[]> {
	return accounting(scope).list('accounts', page, readAccount);
}

function draftFields(value: unknown, companyId: string): VoucherDraft {
	const row = record(value);
	if ('companyId' in row) check(row.companyId === companyId);
	const { reference, date, currency, lines } = row;
	check(typeof currency === 'string' && /^[A-Z]{3}$/.test(currency));
	check(Array.isArray(lines) && lines.length >= 2);
	return {
		reference: id(reference), date: day(date), currency,
		lines: lines.map((line: unknown) => {
			const item = record(line);
			if ('companyId' in item) check(item.companyId === companyId);
			const { account, debit, credit } = item;
			check(typeof debit === 'string' && /^\d*$/.test(debit));
			check(typeof credit === 'string' && /^\d*$/.test(credit));
			return { account: id(account), debit, credit };
		})
	};
}

// Permit a retained draft only for the same company and update target.
function draftBody(draft: VoucherDraft, companyId: string, targetId?: string): VoucherDraft {
	if ('status' in draft) check(draft.status === 'draft');
	if ('id' in draft) check(draft.id === targetId);
	return draftFields(draft, companyId);
}

function readVoucher(value: unknown, companyId: string, expectedId?: string, expectedStatus?: Voucher['status']): Voucher {
	const row = scoped(value, companyId);
	const key = id(row.id);
	check(expectedId === undefined || expectedId === key);
	const { status } = row;
	check(status === 'draft' || status === 'posted');
	check(expectedStatus === undefined || expectedStatus === status);
	return { companyId, id: key, status, ...draftFields(row, companyId) };
}

export async function listVouchers(scope: AccountingScope, page: AccountingPage = {}): Promise<Voucher[]> {
	return accounting(scope).list('vouchers', page, readVoucher);
}

export async function getVoucher(scope: AccountingScope, voucherId: string): Promise<Voucher> {
	const { company, request } = accounting(scope);
	return readVoucher(await request('GET', `vouchers/${segment(voucherId)}`), company, voucherId);
}

export async function createVoucher(scope: AccountingScope, draft: VoucherDraft): Promise<Voucher> {
	const { company, request } = accounting(scope);
	const data = await request('POST', 'vouchers', draftBody(draft, company), true);
	return readVoucher(data, company, undefined, 'draft');
}

export async function updateVoucher(scope: AccountingScope, voucherId: string, draft: VoucherDraft): Promise<Voucher> {
	const { company, request } = accounting(scope);
	const data = await request('PUT', `vouchers/${segment(voucherId)}`, draftBody(draft, company, voucherId));
	return readVoucher(data, company, voucherId, 'draft');
}

export async function deleteVoucher(scope: AccountingScope, voucherId: string): Promise<void> {
	await accounting(scope).request('DELETE', `vouchers/${segment(voucherId)}`);
}

export async function postVoucher(scope: AccountingScope, voucherId: string, posting: VoucherPosting): Promise<Voucher> {
	const { company, request } = accounting(scope);
	const data = await request('POST', `vouchers/${segment(voucherId)}/post`, {
		journalId: id(posting.journalId), periodId: id(posting.periodId)
	});
	return readVoucher(data, company, voucherId, 'posted');
}

export async function reverseVoucher(
	scope: AccountingScope, voucherId: string, reversal: VoucherReversal
): Promise<ReversalReceipt> {
	const { company, request } = accounting(scope);
	const { method, periodId, date } = reversal;
	check(method === 'red-storno' || method === 'credit-note');
	const data = await request('POST', `vouchers/${segment(voucherId)}/reverse`, {
		method, periodId: id(periodId), date: day(date)
	}, true);
	const row = scoped(data, company);
	check(row.originalId === voucherId && row.method === method && row.id !== voucherId);
	return { companyId: company, id: id(row.id), originalId: voucherId, method };
}

function readPeriod(value: unknown, companyId: string): FiscalPeriod {
	const row = scoped(value, companyId);
	const { state } = row;
	const start = day(row.start);
	const end = day(row.end);
	check(state === 'open' || state === 'closing' || state === 'closed');
	check(start <= end);
	return { companyId, id: id(row.id), start, end, state };
}

export async function listFiscalPeriods(scope: AccountingScope, page: AccountingPage = {}): Promise<FiscalPeriod[]> {
	return accounting(scope).list('fiscal-periods', page, readPeriod);
}

/** The server owns permissions, FX checks and the audit trail. */
export async function transitionFiscalPeriod(
	scope: AccountingScope, periodId: string, change: PeriodTransition
): Promise<FiscalPeriod> {
	const { company, request } = accounting(scope);
	const { to } = change;
	check(to === 'closing' || to === 'closed' || to === 'open');
	const reason = change.to === 'open' ? change.reason.trim() : undefined;
	check(to !== 'open' || reason);
	const data = await request('POST', `fiscal-periods/${segment(periodId)}/transition`, { to, reason });
	const period = readPeriod(data, company);
	check(period.id === periodId && period.state === to);
	return period;
}
