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

// V031 in edge-contract/src/erp_api_contract.rs. IDs are decimal strings even
// when small. Only the host binds the actor and enters CompanyTx.
interface CompanyRequest {
	tenantId: string;
	companyId: string;
}

export interface AccountCreateRequest extends CompanyRequest {
	code: string;
	name: string;
	accountType: string;
}

export interface JournalCreateRequest extends CompanyRequest {
	code: string;
	name: string;
	journalKind: string;
}

export interface PartyCreateRequest extends CompanyRequest {
	code: string;
	legalName: string;
	taxId: string | null;
	isCustomer: boolean;
	isVendor: boolean;
	currencyCode: string;
}

export interface SequenceNextRequest extends CompanyRequest {
	seriesKey: string;
}

export interface FiscalPeriodTransitionRequest extends CompanyRequest {
	periodId: string;
	state: string;
	reason?: string | null;
}

// These keys go directly to jsonb_to_recordset.
export interface JournalLine {
	account_id: string;
	party_id?: string | null;
	debit_minor?: number | bigint | null;
	credit_minor?: number | bigint | null;
}

export interface JournalEntryPostRequest extends CompanyRequest {
	journalId: string;
	periodId: string;
	postingDate: string;
	currencyCode: string;
	lines: readonly JournalLine[];
}

export interface JournalEntryReverseRequest extends CompanyRequest {
	entryId: string;
	periodId: string;
	postingDate: string;
}

type Reducer =
	| 'erp_account_create'
	| 'erp_journal_create'
	| 'erp_party_create'
	| 'erp_sequence_next'
	| 'erp_fiscal_period_transition'
	| 'erp_journal_entry_post'
	| 'erp_journal_entry_reverse';

/** The reducer catalog defines no HTTP paths. Supply the host's registered routes. */
export type V031AccountingRoutes = Readonly<Record<Reducer, ErpApiPath>>;

export interface AccountingOptions extends Pick<HttpOptions, 'signal' | 'stillCurrent'> {
	enabled?: boolean;
	idempotencyKey?: string;
}

export class AccountingError extends Error {
	readonly problem: ErpProblemDetails;

	constructor(cause: unknown) {
		super('Accounting request failed', { cause });
		this.name = 'AccountingError';
		this.problem = redactProblemDetails(cause instanceof ProblemError
			? { status: cause.status, code: cause.code, retryable: cause.extensions.retryable }
			: cause);
	}
}

function text(value: unknown): string {
	if (typeof value !== 'string') throw new TypeError('Expected accounting text');
	return value;
}

function flag(value: unknown): boolean {
	if (typeof value !== 'boolean') throw new TypeError('Expected accounting flag');
	return value;
}

function id(value: unknown): string {
	if (typeof value !== 'string') throw new TypeError('Expected a decimal accounting ID');
	// All V031 IDs share CompanyTx's positive signed bigint range.
	try {
		validateCompanyId(value);
	} catch (cause) {
		throw new TypeError('Invalid accounting ID', { cause });
	}
	return value;
}

function minor(value: JournalLine['debit_minor']): number | bigint | undefined {
	if (value == null) return undefined;
	if (typeof value === 'bigint' ? BigInt.asIntN(64, value) === value : Number.isSafeInteger(value)) {
		return value;
	}
	throw new TypeError('Expected exact signed 64-bit minor units');
}

function exact<T extends object>(input: object, output: T): T {
	if (Object.keys(input).some(key => !Object.hasOwn(output, key))) {
		throw new TypeError('Unexpected accounting field');
	}
	return output;
}

function journalLines(lines: readonly JournalLine[]): JournalLine[] {
	if (!Array.isArray(lines)) throw new TypeError('Expected journal lines');
	return Array.from(lines, (line: JournalLine) => exact(line, {
		account_id: id(line.account_id),
		party_id: line.party_id == null ? undefined : id(line.party_id),
		debit_minor: minor(line.debit_minor),
		credit_minor: minor(line.credit_minor)
	}));
}

// Only projected fields reach this encoder. The only array is journal lines.
// Emit checked bigint amounts as JSON integers without rounding or quoting.
function encodeRecord(record: object): string {
	const fields: string[] = [];
	for (const [key, value] of Object.entries(record)) {
		if (value === undefined) continue;
		const json = Array.isArray(value) ? '[' + value.map(encodeRecord).join(',') + ']'
			: typeof value === 'bigint' ? value.toString() : JSON.stringify(value);
		fields.push(JSON.stringify(key) + ':' + json);
	}
	return '{' + fields.join(',') + '}';
}

function unit(value: unknown): null {
	if (value !== null) throw new TypeError('Expected a null fiscal transition result');
	return null;
}

export function createV031AccountingClient(routes: V031AccountingRoutes) {
	function command<T extends CompanyRequest, R>(
		reducer: Reducer,
		fields: (input: T) => Omit<T, keyof CompanyRequest>,
		result: (value: unknown) => R
	) {
		return async (input: T, options: AccountingOptions = {}): Promise<R> => {
			assertErpEnabled(options.enabled);
			const path = routes[reducer];
			if (!isErpApiPath(path)) throw new TypeError('Invalid accounting route');
			const tenantId = text(input.tenantId);
			validateTenantId(tenantId);
			const companyId = text(input.companyId);
			const headers = {
				'content-type': 'application/json',
				'X-Tenant-Id': tenantId,
				...buildCompanyHeaders(companyId),
				...(options.idempotencyKey === undefined ? {} : {
					'Idempotency-Key': validateIdempotencyKey(options.idempotencyKey)
				})
			};
			const body = encodeRecord(exact(input, { tenantId, companyId, ...fields(input) }));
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
					method: 'POST', headers, body, onError: problemFromResponse,
					signal, stillCurrent
				});
				requireCurrent();
				if (response.status !== 204) {
					if (response.status !== 200 && response.status !== 201) throw new Error('Unconfirmed ERP command');
					data = await response.json();
				}
			} catch (cause) {
				if (cause instanceof DOMException && cause.name === 'AbortError') throw cause;
				requireCurrent();
				throw new AccountingError(cause);
			}
			requireCurrent();
			return result(data);
		};
	}

	return {
		accountCreate: command('erp_account_create', (r: AccountCreateRequest) => ({
			code: text(r.code), name: text(r.name), accountType: text(r.accountType)
		}), id),
		journalCreate: command('erp_journal_create', (r: JournalCreateRequest) => ({
			code: text(r.code), name: text(r.name), journalKind: text(r.journalKind)
		}), id),
		partyCreate: command('erp_party_create', (r: PartyCreateRequest) => ({
			code: text(r.code), legalName: text(r.legalName),
			taxId: r.taxId === null ? null : text(r.taxId),
			isCustomer: flag(r.isCustomer), isVendor: flag(r.isVendor),
			currencyCode: text(r.currencyCode)
		}), id),
		sequenceNext: command('erp_sequence_next', (r: SequenceNextRequest) => ({
			seriesKey: text(r.seriesKey)
		}), text),
		fiscalPeriodTransition: command('erp_fiscal_period_transition', (r: FiscalPeriodTransitionRequest) => ({
			periodId: id(r.periodId), state: text(r.state),
			reason: r.reason == null ? undefined : text(r.reason)
		}), unit),
		journalEntryPost: command('erp_journal_entry_post', (r: JournalEntryPostRequest) => ({
			journalId: id(r.journalId), periodId: id(r.periodId),
			postingDate: text(r.postingDate), currencyCode: text(r.currencyCode),
			lines: journalLines(r.lines)
		}), id),
		journalEntryReverse: command('erp_journal_entry_reverse', (r: JournalEntryReverseRequest) => ({
			entryId: id(r.entryId), periodId: id(r.periodId), postingDate: text(r.postingDate)
		}), id)
	};
}
