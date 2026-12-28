import { httpRequest, problemFromResponse } from '$lib/http';

/** The company header selects a company. The server verifies the active grant. */
export interface BankingContext {
	readonly erpEnabled?: boolean;
	readonly companyId: number;
	readonly accountId: string;
	readonly signal?: AbortSignal;
	/** Invalidate outstanding requests when the host replaces the session or grant. */
	readonly stillCurrent?: () => boolean;
}

export interface BankingPage {
	readonly offset?: number;
	readonly limit?: number;
}

export interface BankStatementInput {
	id: string;
	format: 'CSV' | 'OFX' | 'CAMT';
	date: string;
	amountMinor: bigint;
	currency: string;
	reference: string;
	description: string;
}

export type BankStatement = BankStatementInput & {
	companyId: number;
	accountId: string;
} & ({ status: 'open'; ledgerId: null } | { status: 'reconciled'; ledgerId: string });

export interface BankMatch {
	readonly statementId: string;
	readonly ledgerId: string;
}

export interface BankLedgerContext extends BankingContext {
	readonly tenantId: string;
	readonly identityId: string;
	readonly capabilityKey: string;
}

/** The reconciliation panel uses opaque strings for every scope identifier. */
export interface BankLedgerEntry {
	readonly tenantId: string;
	readonly companyId: string;
	readonly accountId: string;
	readonly identityId: string;
	readonly capabilityKey: string;
	readonly id: string;
	readonly date: string;
	readonly amountMinor: bigint;
	readonly currency: string;
	readonly reference: string;
	readonly status: 'open' | 'reconciled';
}

export class ErpDisabledError extends Error {
	constructor() {
		super('ERP is disabled');
		this.name = 'ErpDisabledError';
	}
}

function validId(id: unknown): id is string {
	return typeof id === 'string' && id.length > 0 && id.length <= 128 && id === id.trim()
		&& id !== '.' && id !== '..' && !/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(id);
}

function segment(id: string): string {
	if (!validId(id)) throw new TypeError('Invalid banking identifier');
	return encodeURIComponent(id);
}

function pagination({ offset = 0, limit = 50 }: BankingPage) {
	if (!Number.isSafeInteger(offset) || offset < 0 || offset > 1_000_000 ||
		!Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
		throw new RangeError('Invalid banking pagination');
	}
	return { query: `?offset=${offset}&limit=${limit}`, limit };
}

function unexpected(): never {
	throw new Error('Unexpected banking response');
}

function banking(context: BankingContext) {
	if (context?.erpEnabled !== true) throw new ErpDisabledError();
	const { companyId, accountId, signal, stillCurrent } = context;
	if (!Number.isSafeInteger(companyId) || companyId <= 0) {
		throw new TypeError('Invalid company ID');
	}
	const base = `/api/erp/banking/accounts/${segment(accountId)}`;
	const current = () => context.erpEnabled === true && context.companyId === companyId &&
		context.accountId === accountId && (stillCurrent === undefined || stillCurrent());

	function checkCurrent() {
		if (signal?.aborted || !current()) throw new DOMException('Banking request expired', 'AbortError');
	}

	async function request(
		method: 'GET' | 'POST' | 'PATCH' | 'DELETE', path: string, body?: object, status = 200
	): Promise<unknown> {
		checkCurrent();
		const headers: Record<string, string> = { 'X-Company-Id': String(companyId) };
		if (body !== undefined) headers['content-type'] = 'application/json';
		try {
			const res = await httpRequest(base + path, {
				method, headers, signal, stillCurrent: current, cache: 'no-store',
				body: JSON.stringify(body), onError: problemFromResponse
			});
			if (res.status !== status) unexpected();
			if (status === 204) return;
			return await res.json();
		} catch (error) {
			// Response.json() can reject with a SyntaxError from another realm.
			if (error && typeof error === 'object' && 'name' in error && error.name === 'SyntaxError') unexpected();
			throw error;
		} finally {
			// A company switch also invalidates late problem details and JSON reads.
			checkCurrent();
		}
	}

	return { companyId, accountId, request };
}

type Scope = ReturnType<typeof banking>;

function scopedRow(value: unknown, scope: Scope): Record<string, unknown> {
	if (!value || typeof value !== 'object' || Array.isArray(value)) unexpected();
	const row = value as Record<string, unknown>;
	if (row.companyId !== scope.companyId || row.accountId !== scope.accountId ||
		(row.revoked !== undefined && row.revoked !== false)) unexpected();
	return row;
}

function validDate(date: unknown): date is string {
	if (typeof date !== 'string' || !/^[1-9]\d{3}-\d{2}-\d{2}$/.test(date)) return false;
	const time = Date.parse(date);
	return Number.isFinite(time) && new Date(time).toISOString().slice(0, 10) === date;
}

const currencies = new Set(Intl.supportedValuesOf('currency'));
// Keep the statement preview's nonzero, 15-digit minor-unit bound on both sides of JSON.
const minorUnits = /^-?[1-9]\d{0,14}$/;

function validText(value: unknown, max: number): value is string {
	return typeof value === 'string' && value.length <= max;
}

function validFormat(value: unknown): value is BankStatementInput['format'] {
	return value === 'CSV' || value === 'OFX' || value === 'CAMT';
}

function readMovement(row: Record<string, unknown>) {
	const { id, date, amountMinor, currency, reference, status } = row;
	if (!validId(id) || !validDate(date) || typeof amountMinor !== 'string' ||
		!minorUnits.test(amountMinor) || typeof currency !== 'string' ||
		!currencies.has(currency) || !validText(reference, 256) ||
		(status !== 'open' && status !== 'reconciled')) unexpected();
	return { id, date, amountMinor: BigInt(amountMinor), currency, reference, status } as const;
}

function statement(value: unknown, scope: Scope, expectedId?: string): BankStatement {
	const row = scopedRow(value, scope);
	const { format, description, ledgerId } = row;
	const movement = readMovement(row);
	if ((expectedId !== undefined && movement.id !== expectedId) ||
		!validFormat(format) || !validText(description, 1024)) unexpected();
	const line = { ...movement, format, description, companyId: scope.companyId, accountId: scope.accountId };
	if (movement.status === 'open' && ledgerId === null) return { ...line, status: 'open', ledgerId };
	if (movement.status === 'reconciled' && validId(ledgerId)) return { ...line, status: 'reconciled', ledgerId };
	return unexpected();
}

function pageRows<T extends { id: string }>(value: unknown, limit: number, parse: (row: unknown) => T): T[] {
	if (!Array.isArray(value) || value.length > limit) unexpected();
	const rows = value.map(parse);
	if (new Set(rows.map(row => row.id)).size !== rows.length) unexpected();
	return rows;
}

export async function listBankLedger(
	context: BankLedgerContext, page: BankingPage = {}
): Promise<BankLedgerEntry[]> {
	const scope = banking(context);
	const { tenantId, identityId, capabilityKey } = context;
	if (!validId(tenantId) || !validId(identityId) || !validId(capabilityKey)) {
		throw new TypeError('Invalid ledger scope');
	}
	const { query, limit } = pagination(page);
	const rows = await scope.request('GET', '/ledger' + query);
	return pageRows(rows, limit, value => {
		const row = scopedRow(value, scope);
		if (row.tenantId !== tenantId || row.identityId !== identityId || row.capabilityKey !== capabilityKey) unexpected();
		return {
			tenantId, identityId, capabilityKey, companyId: String(scope.companyId),
			accountId: scope.accountId, ...readMovement(row)
		};
	});
}

export async function listBankStatements(context: BankingContext, page: BankingPage = {}): Promise<BankStatement[]> {
	const scope = banking(context);
	const { query, limit } = pagination(page);
	const rows = await scope.request('GET', '/statements' + query);
	return pageRows(rows, limit, row => statement(row, scope));
}

export async function getBankStatement(context: BankingContext, id: string): Promise<BankStatement> {
	const scope = banking(context);
	return statement(await scope.request('GET', '/statements/' + segment(id)), scope, id);
}

/** Each imported movement keeps its external statement ID and exact minor units. */
export async function createBankStatement(context: BankingContext, input: BankStatementInput): Promise<BankStatement> {
	const scope = banking(context);
	const { id, format, date, amountMinor, currency, reference, description } = input;
	if (!validId(id) || !validFormat(format) || !validDate(date) || typeof amountMinor !== 'bigint' ||
		!minorUnits.test(amountMinor.toString()) ||
		!currencies.has(currency) || !validText(reference, 256) || !validText(description, 1024)) {
		throw new TypeError('Invalid bank statement');
	}
	const body = { id, format, date, amountMinor: amountMinor.toString(), currency, reference, description };
	const saved = statement(await scope.request('POST', '/statements', body, 201), scope, id);
	if (saved.amountMinor !== amountMinor || saved.currency !== currency || saved.date !== date ||
		saved.format !== format || saved.reference !== reference || saved.description !== description) unexpected();
	return saved;
}

/** Only annotations can be corrected. Amounts and reconciliation are separate from edits. */
export async function updateBankStatement(
	context: BankingContext, id: string, annotations: Pick<BankStatementInput, 'reference' | 'description'>
): Promise<BankStatement> {
	const scope = banking(context);
	const { reference, description } = annotations;
	if (!validText(reference, 256) || !validText(description, 1024)) throw new TypeError('Invalid annotations');
	const result = await scope.request('PATCH', '/statements/' + segment(id), { reference, description });
	const saved = statement(result, scope, id);
	if (saved.reference !== reference || saved.description !== description) unexpected();
	return saved;
}

export async function deleteBankStatement(context: BankingContext, id: string): Promise<void> {
	const scope = banking(context);
	await scope.request('DELETE', '/statements/' + segment(id), undefined, 204);
}

/** Accept a preview pair. The server must independently verify the match and authorize posting. */
export async function reconcileBankStatement(context: BankingContext, match: BankMatch): Promise<BankStatement> {
	const scope = banking(context);
	const { statementId, ledgerId } = match;
	if (!validId(ledgerId)) throw new TypeError('Invalid ledger ID');
	const result = await scope.request('POST', '/statements/' + segment(statementId) + '/reconcile', { ledgerId });
	const saved = statement(result, scope, statementId);
	if (saved.ledgerId !== ledgerId) unexpected();
	return saved;
}
