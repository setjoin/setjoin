import { httpRequest, problemFromResponse } from '$lib/http';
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

function text(value: unknown): string {
	if (typeof value !== 'string') throw new TypeError('Expected ERP text');
	return value;
}

// All decimal_id fields use the same positive bigint range as CompanyTx.
function id(value: unknown): string {
	const decimal = text(value);
	validateCompanyId(decimal);
	return decimal;
}

// Callers can use bigint across the full i64 range. Never accept a rounded number.
function minor(value: unknown): number | bigint {
	if (typeof value === 'number' && Number.isSafeInteger(value)) return value;
	if (typeof value === 'bigint' && BigInt.asIntN(64, value) === value) return value;
	throw new TypeError('Expected exact integer minor units');
}

// Depreciation is the sole bare i64 response. Read its token before JSON parsing
// can round it. The minor decoder checks the signed range in both directions.
function depreciation(token: string): number | bigint {
	const decimal = /^[ \t\r\n]*(-?(?:0|[1-9][0-9]{0,18}))[ \t\r\n]*$/.exec(token)?.[1];
	if (!decimal) throw new TypeError('Invalid depreciation');
	const amount = Number(decimal);
	return Number.isSafeInteger(amount) ? amount : BigInt(decimal);
}

function int32(value: unknown): number {
	if (typeof value !== 'number' || !Number.isInteger(value) || value < -2147483648 || value > 2147483647) {
		throw new TypeError('Expected a signed 32-bit integer');
	}
	return value;
}

function unit(value: unknown): null {
	if (value !== null) throw new TypeError('Expected a null ERP result');
	return null;
}

export interface ConsolidationTotal {
	currencyCode: string;
	debitMinor: string;
	creditMinor: string;
}

// SUM(bigint) is integral but can exceed the signed 64-bit range.
function sum(value: unknown): string {
	if (typeof value !== 'string' || !/^-?\d+$/.test(value)) throw new TypeError('Invalid consolidation sum');
	return value;
}

function totals(value: unknown): ConsolidationTotal[] {
	if (!Array.isArray(value)) throw new TypeError('Expected consolidation totals');
	return value.map((row: unknown) => {
		if (!row || typeof row !== 'object' || Array.isArray(row) || Object.keys(row).length !== 3 ||
			!('currencyCode' in row) || !('debitMinor' in row) || !('creditMinor' in row)) {
			throw new TypeError('Invalid consolidation total');
		}
		return {
			currencyCode: text(row.currencyCode),
			debitMinor: sum(row.debitMinor),
			creditMinor: sum(row.creditMinor)
		};
	});
}

// Field order and wire types follow edge-contract's company_request! declarations.
// In particular, legacyId is opaque text. SQL owns business validation.
const fields = {
	erp_migration_batch_create: { sourceRef: text },
	erp_migration_mapping_add: { batchId: id, entityKind: text, legacyId: text, targetId: id },
	erp_migration_batch_transition: { batchId: id, state: text },
	erp_consolidation_group_create: { groupCode: text, currencyCode: text },
	erp_intercompany_elimination_post: {
		groupId: id, counterpartyCompanyId: id, referenceKey: text, debitMinor: minor, creditMinor: minor
	},
	erp_group_consolidation_totals: { groupId: id },
	erp_fixed_asset_register: {
		assetCode: text, acquisitionCostMinor: minor, salvageValueMinor: minor,
		usefulLifeMonths: int32, depreciationMethod: text
	},
	erp_fixed_asset_depreciate: { assetId: id, month: int32 },
	erp_payroll_run_prepare: {
		periodStart: text, periodEnd: text, grossMinor: minor, socialMinor: minor, taxMinor: minor, netMinor: minor
	},
	erp_payroll_run_approve: { runId: id },
	erp_helpdesk_ticket_create: { subject: text, priority: text, dueAt: text, assigneeUserId: id },
	erp_helpdesk_ticket_transition: { ticketId: id, state: text },
	erp_custom_field_define: { entityKind: text, fieldKey: text, fieldType: text }
};

export type V034Reducer = keyof typeof fields;
export type V034Routes = Readonly<Record<V034Reducer, ErpApiPath>>;

interface CompanyRequest {
	tenantId: string;
	companyId: string;
}

type Scalar = string | number | bigint;
type FieldParsers = Record<string, (value: unknown) => Scalar>;
type RequestFields<T extends FieldParsers> = {
	[K in keyof T]: ReturnType<T[K]>;
};

export type V034Request<R extends V034Reducer> = CompanyRequest & RequestFields<(typeof fields)[R]>;

export interface V034Options {
	enabled?: boolean;
	idempotencyKey?: string;
	signal?: AbortSignal;
	stillCurrent?: () => boolean;
}

export class V034RequestError extends Error {
	readonly problem: ErpProblemDetails;

	constructor({ cause }: ErrorOptions) {
		super('ERP request failed', { cause });
		this.name = 'V034RequestError';
		// problemFromResponse places non-standard problem fields in extensions.
		const problem = redactProblemDetails(cause);
		if (cause && typeof cause === 'object' && 'extensions' in cause) {
			const { retryable } = redactProblemDetails(cause.extensions);
			if (retryable !== undefined) problem.retryable = retryable;
		}
		this.problem = problem;
	}
}

function encode(reducer: V034Reducer, request: CompanyRequest) {
	const input: Record<string, unknown> = { ...request };
	const tenantId = String(validateTenantId(text(input.tenantId)));
	const headers = { 'X-Tenant-Id': tenantId, ...buildCompanyHeaders(text(input.companyId)) };
	const body: Record<string, Scalar> = { tenantId, companyId: headers['X-Company-Id'] };
	const parsers: FieldParsers = fields[reducer];
	for (const [key, parse] of Object.entries(parsers)) {
		body[key] = parse(input[key]);
	}
	if (Object.keys(input).some((key) => !Object.hasOwn(body, key))) {
		throw new TypeError('Unexpected ERP request field');
	}
	// V034 requests are flat. Only validated bigint tokens bypass JSON.stringify,
	// which cannot encode them as the unquoted integers expected by serde.
	const entries = Object.entries(body).map(([key, value]) =>
		JSON.stringify(key) + ':' + (typeof value === 'bigint' ? value.toString() : JSON.stringify(value))
	);
	return { headers, body: '{' + entries.join(',') + '}' };
}

/**
 * V034 declares DTOs only. The host supplies its approved same-origin JSON POST
 * paths and passes the effective session capability on every call.
 */
export function createV034Phase2Client(routes: V034Routes) {
	function bind<R extends V034Reducer, T>(reducer: R, decode: (value: unknown) => T) {
		return async (request: V034Request<R>, options: V034Options = {}): Promise<T> => {
			assertErpEnabled(options.enabled);
			const path = routes[reducer];
			if (!isErpApiPath(path)) throw new TypeError('Invalid ERP route');
			const { headers: company, body } = encode(reducer, request);
			const headers: Record<string, string> = { ...company, 'content-type': 'application/json' };
			if (reducer !== 'erp_group_consolidation_totals' && options.idempotencyKey !== undefined) {
				headers['Idempotency-Key'] = validateIdempotencyKey(options.idempotencyKey);
			}
			const { signal, stillCurrent } = options;
			const requireCurrent = () => {
				if (signal?.aborted || (stillCurrent !== undefined && stillCurrent() !== true)) {
					throw new DOMException('Operation expired', 'AbortError');
				}
			};
			requireCurrent();
			try {
				const response = await httpRequest(path, {
					method: 'POST',
					cache: 'no-store',
					headers,
					body,
					signal,
					stillCurrent,
					onError: problemFromResponse
				});
				requireCurrent();
				if (response.status !== 200 && response.status !== 201) throw new Error('Unconfirmed ERP command');
				if (reducer === 'erp_fixed_asset_depreciate') {
					const token = await response.text();
					requireCurrent();
					return decode(depreciation(token));
				}
				const result: unknown = await response.json();
				requireCurrent();
				return decode(result);
			} catch (cause) {
				if (cause instanceof DOMException && cause.name === 'AbortError') throw cause;
				requireCurrent();
				throw new V034RequestError({ cause });
			}
		};
	}

	return {
		migrationBatchCreate: bind('erp_migration_batch_create', id),
		migrationMappingAdd: bind('erp_migration_mapping_add', id),
		migrationBatchTransition: bind('erp_migration_batch_transition', unit),
		consolidationGroupCreate: bind('erp_consolidation_group_create', id),
		intercompanyEliminationPost: bind('erp_intercompany_elimination_post', id),
		groupConsolidationTotals: bind('erp_group_consolidation_totals', totals),
		fixedAssetRegister: bind('erp_fixed_asset_register', id),
		fixedAssetDepreciate: bind('erp_fixed_asset_depreciate', minor),
		payrollRunPrepare: bind('erp_payroll_run_prepare', id),
		payrollRunApprove: bind('erp_payroll_run_approve', unit),
		helpdeskTicketCreate: bind('erp_helpdesk_ticket_create', id),
		helpdeskTicketTransition: bind('erp_helpdesk_ticket_transition', unit),
		customFieldDefine: bind('erp_custom_field_define', id)
	};
}
