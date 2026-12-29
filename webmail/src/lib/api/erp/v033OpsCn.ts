import { httpRequest, ProblemError, problemFromResponse, type HttpOptions } from '$lib/http';
import {
	assertErpEnabled,
	buildCompanyHeaders,
	isErpApiPath,
	redactProblemDetails,
	validateCompanyId,
	validateIdempotencyKey,
	validateTenantId,
	type ErpApiPath,
	type ErpProblemDetails
} from './shared-types';

interface CompanyRequest {
	tenantId: string;
	companyId: string;
}

export interface BomEdgeAddRequest extends CompanyRequest {
	parentProductId: string;
	componentProductId: string;
	qtyMilli: number | bigint;
}

export interface ExpenseClaimSubmitRequest extends CompanyRequest {
	totalMinor: number | bigint;
	currencyCode: string;
	receiptSha256: string;
}

export interface ExpenseClaimApproveRequest extends CompanyRequest {
	claimId: string;
}

export interface TimesheetLogRequest extends CompanyRequest {
	employeeUserId: string;
	workDate: string;
	minutes: number;
	billable?: boolean;
	noteRefId?: string | null;
}

export interface JurisdictionPackActivateRequest extends CompanyRequest {
	packCode: string;
	packVersion: string;
}

export interface BankStatementImportRequest extends CompanyRequest {
	externalRef: string;
	statementDate: string;
	amountMinor: number | bigint;
	currencyCode: string;
	formatKind: string;
	reconciledInvoiceId?: string | null;
}

export interface SubscriptionTransitionRequest extends CompanyRequest {
	subId: string;
	state: string;
}

export interface CnEinvoiceIssueRequest extends CompanyRequest {
	invoiceId: string;
	fapiaoCode: string;
	fapiaoNumber: string;
	vatRateBp: number;
	isRedLetter?: boolean;
}

export interface CnSealRecordRequest extends CompanyRequest {
	sealKind: string;
	contractDigestSha256: string;
	requestedBy: string;
}

export interface V033Options extends Pick<HttpOptions, 'signal' | 'stillCurrent'> {
	enabled?: boolean;
	idempotencyKey?: string;
}

// The Edge catalog identifies SQL functions but publishes no HTTP routes.
// Bind each function to a host-provided API path independently of the DTO.
export type V033Routes = Readonly<Record<
	| 'erp_bom_edge_add'
	| 'erp_expense_claim_submit'
	| 'erp_expense_claim_approve'
	| 'erp_timesheet_log'
	| 'erp_jurisdiction_pack_activate'
	| 'erp_bank_statement_import'
	| 'erp_subscription_transition'
	| 'erp_cn_einvoice_issue'
	| 'erp_cn_seal_record',
	ErpApiPath
>>;

export class V033ProblemError extends Error {
	readonly problem: ErpProblemDetails;

	constructor(cause: ProblemError) {
		super('ERP command failed', { cause });
		this.name = 'V033ProblemError';
		this.problem = redactProblemDetails({
			status: cause.status, code: cause.code, retryable: cause.extensions.retryable
		});
	}
}

function text(value: unknown): string {
	if (typeof value !== 'string') throw new TypeError('Expected ERP text');
	return value;
}

function id(value: unknown): string {
	// All decimal_id fields share the CompanyTx range. JSON numbers are invalid.
	try {
		return String(validateCompanyId(text(value)));
	} catch (cause) {
		throw new TypeError('Invalid ERP ID', { cause });
	}
}

function int64(value: unknown): number | bigint {
	if (typeof value === 'number' && Number.isSafeInteger(value)) return value;
	if (typeof value === 'bigint' && BigInt.asIntN(64, value) === value) return value;
	throw new TypeError('Expected exact ERP i64');
}

function int32(value: unknown): number {
	if (typeof value === 'number' && Number.isInteger(value) && value >= -2147483648 && value <= 2147483647) {
		return value;
	}
	throw new TypeError('Expected ERP i32');
}

function cnVatRateBp(value: unknown): number {
	const rate = int32(value);
	if (![0, 600, 900, 1300].includes(rate)) throw new TypeError('Invalid CN VAT rate');
	return rate;
}

function contractDigest(value: unknown): string {
	const digest = text(value);
	if (!/^[0-9a-f]{64}$/.test(digest)) throw new TypeError('Invalid contract digest');
	return digest;
}

function flag(value: unknown = false): boolean {
	if (typeof value !== 'boolean') throw new TypeError('Expected ERP boolean');
	return value;
}

function unit(value: unknown): null {
	if (value !== null) throw new TypeError('Expected ERP unit result');
	return null;
}

type Fields<T> = {
	[K in Exclude<keyof T, keyof CompanyRequest>]-?: (value: unknown) => T[K]
};

function encode<T extends CompanyRequest>(request: T, fields: Fields<T>) {
	for (const key of Object.keys(request)) {
		if (key !== 'tenantId' && key !== 'companyId' && !Object.hasOwn(fields, key)) {
			throw new TypeError('Unexpected ERP request field');
		}
	}
	const tenantId = String(validateTenantId(text(request.tenantId)));
	const companyId = text(request.companyId);
	const headers = { 'X-Tenant-Id': tenantId, ...buildCompanyHeaders(companyId) };

	// V033 DTOs are flat. Only validated bigints need a raw JSON integer
	// token, since converting them to JS numbers can round monetary values.
	const parts = [`"tenantId":${JSON.stringify(tenantId)}`, `"companyId":${JSON.stringify(companyId)}`];
	for (const key of Object.keys(fields) as Array<keyof Fields<T>>) {
		const value = fields[key](request[key]);
		if (value === undefined) continue;
		const encoded = typeof value === 'bigint' ? String(value) : JSON.stringify(value);
		parts.push(`${JSON.stringify(key)}:${encoded}`);
	}
	return { headers, body: `{${parts.join(',')}}` };
}

async function readResult(response: Response): Promise<unknown> {
	if (response.status === 204) return null;
	if (response.status !== 200 && response.status !== 201) throw new Error('Unconfirmed ERP command');
	try {
		return await response.json();
	} catch (cause) {
		if (cause instanceof SyntaxError) throw new Error('Invalid ERP response', { cause });
		throw cause;
	}
}

function bind<T extends CompanyRequest, R>(
	path: string, fields: Fields<T>, result: (value: unknown) => R
) {
	return async (request: T, options: V033Options = {}): Promise<R> => {
		assertErpEnabled(options.enabled);
		if (!isErpApiPath(path)) throw new TypeError('Invalid ERP route');
		const dto = encode(request, fields);
		const headers: Record<string, string> = { 'Content-Type': 'application/json', ...dto.headers };
		if (options.idempotencyKey !== undefined) {
			headers['Idempotency-Key'] = validateIdempotencyKey(options.idempotencyKey);
		}

		const { signal, stillCurrent } = options;
		const requireCurrent = () => {
			if (signal?.aborted || (stillCurrent !== undefined && stillCurrent() !== true)) {
				throw new DOMException('Operation expired', 'AbortError');
			}
		};
		requireCurrent();
		let data: unknown;
		try {
			const response = await httpRequest(path, {
				method: 'POST', cache: 'no-store', headers, body: dto.body,
				signal, stillCurrent,
				onError: res => {
					requireCurrent();
					return problemFromResponse(res);
				}
			});
			requireCurrent();
			data = await readResult(response);
		} catch (cause) {
			if (cause instanceof DOMException && cause.name === 'AbortError') throw cause;
			requireCurrent();
			if (cause instanceof ProblemError) throw new V033ProblemError(cause);
			throw cause;
		}
		requireCurrent();
		return result(data);
	};
}

export function createV033OpsCnClient(routes: V033Routes) {
	return {
		bomEdgeAdd: bind<BomEdgeAddRequest, null>(routes.erp_bom_edge_add, {
			parentProductId: id, componentProductId: id, qtyMilli: int64
		}, unit),
		expenseClaimSubmit: bind<ExpenseClaimSubmitRequest, string>(routes.erp_expense_claim_submit, {
			totalMinor: int64, currencyCode: text, receiptSha256: text
		}, id),
		expenseClaimApprove: bind<ExpenseClaimApproveRequest, null>(routes.erp_expense_claim_approve, {
			claimId: id
		}, unit),
		timesheetLog: bind<TimesheetLogRequest, string>(routes.erp_timesheet_log, {
			employeeUserId: id, workDate: text, minutes: int32, billable: flag,
			noteRefId: value => value == null ? undefined : text(value)
		}, id),
		jurisdictionPackActivate: bind<JurisdictionPackActivateRequest, null>(routes.erp_jurisdiction_pack_activate, {
			packCode: text, packVersion: text
		}, unit),
		bankStatementImport: bind<BankStatementImportRequest, string>(routes.erp_bank_statement_import, {
			externalRef: text, statementDate: text, amountMinor: int64, currencyCode: text,
			formatKind: text, reconciledInvoiceId: value => value == null ? undefined : id(value)
		}, id),
		subscriptionTransition: bind<SubscriptionTransitionRequest, null>(routes.erp_subscription_transition, {
			subId: id, state: text
		}, unit),
		cnEinvoiceIssue: bind<CnEinvoiceIssueRequest, string>(routes.erp_cn_einvoice_issue, {
			invoiceId: id, fapiaoCode: text, fapiaoNumber: text, vatRateBp: cnVatRateBp, isRedLetter: flag
		}, id),
		cnSealRecord: bind<CnSealRecordRequest, string>(routes.erp_cn_seal_record, {
			sealKind: text, contractDigestSha256: contractDigest, requestedBy: id
		}, id)
	};
}
