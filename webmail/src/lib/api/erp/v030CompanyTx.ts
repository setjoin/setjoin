import { httpRequest } from '$lib/http';
import {
	assertErpEnabled,
	buildCompanyHeaders,
	redactProblemDetails,
	validateCompanyId,
	validateTenantId,
	type ErpProblemDetails
} from './shared-types';

export type CurrentCompanyRolesRequest = Record<string, never>;

export interface CompanyTxEnterRequest {
	tenantId: string;
	companyId: string;
}

export interface CompanyCreateRequest {
	tenantId: string;
	code: string;
	name: string;
	currencyCode: string;
	adminUserId: string;
	jurisdictionCode?: string;
}

export interface CompanyGrantMembershipRequest extends CompanyTxEnterRequest {
	userId: string;
	roleKey: string;
}

export type CompanyRevokeMembershipRequest = CompanyGrantMembershipRequest;

export interface GroupConsolidationAssertReadonlyRequest {
	tenantId: string;
}

const membershipFields = ['tenantId', 'companyId', 'userId', 'roleKey'];
const fields = {
	erp_current_company_roles: [],
	erp_company_tx_enter: ['tenantId', 'companyId'],
	erp_company_create: ['tenantId', 'code', 'name', 'currencyCode', 'adminUserId', 'jurisdictionCode'],
	erp_company_grant_membership: membershipFields,
	erp_company_revoke_membership: membershipFields,
	erp_group_consolidation_assert_readonly: ['tenantId']
};

// The Edge catalog names reducers but defines no HTTP routes. The host supplies
// the approved same-origin POST paths independently of all request data.
type Reducer = keyof typeof fields;
export type V030Routes = Readonly<Record<Reducer, `/api/${string}`>>;

export interface V030Session {
	enabled?: boolean;
	tenantId: string;
	companyId?: string;
	signal?: AbortSignal;
	stillCurrent?: () => boolean;
}

export class V030RequestError extends Error {
	readonly problem: ErpProblemDetails;

	constructor(problem: ErpProblemDetails, options?: ErrorOptions) {
		super('ERP request failed', options);
		this.name = 'V030RequestError';
		this.problem = problem;
	}
}

async function readProblem(response: Response): Promise<ErpProblemDetails> {
	const body: unknown = await response.json().catch(() => null);
	return { ...redactProblemDetails(body), ...redactProblemDetails({ status: response.status }) };
}

// Match deny_unknown_fields and the string-only bigint codec. Build a fresh
// object so caller-supplied serialization hooks cannot alter the checked data.
function requestBody(reducer: Reducer, request: object, tenantId: string, companyId?: string) {
	const keys: readonly string[] = fields[reducer];
	if (!request || typeof request !== 'object' || Array.isArray(request)
		|| Object.keys(request).some(key => !keys.includes(key))) {
		throw new TypeError('Invalid ERP request fields');
	}
	const body: Record<string, string> = {};
	for (const key of keys) {
		const value = Object.hasOwn(request, key) ? (request as Record<string, unknown>)[key] : undefined;
		if (key === 'jurisdictionCode' && value === undefined) continue; // Server defaults to CN.
		if (typeof value !== 'string') throw new TypeError('Invalid ' + key);
		if ((key === 'tenantId' && value !== tenantId) || (key === 'companyId' && value !== companyId)) {
			throw new TypeError('ERP scope mismatch');
		}
		if (key === 'userId' || key === 'adminUserId') {
			// All four ID fields share the same positive signed bigint range.
			try {
				validateCompanyId(value);
			} catch (cause) {
				throw new TypeError('Invalid ' + key, { cause });
			}
		}
		body[key] = value;
	}
	return JSON.stringify(body);
}

function roles(value: unknown): string[] {
	if (!Array.isArray(value) || !value.every(role => typeof role === 'string')) {
		throw new TypeError('Invalid ERP roles');
	}
	return value;
}

function unit(value: unknown): void {
	if (value !== null && value !== undefined) throw new TypeError('Invalid ERP unit result');
}

/** Each call stands alone. Only the host binds the actor and enters CompanyTx. */
export function v030CompanyTx(routes: V030Routes, session: V030Session) {
	async function post(reducer: Reducer, request: object): Promise<unknown> {
		assertErpEnabled(session.enabled);
		const path = routes[reducer];
		if (typeof path !== 'string' || !/^\/api\/[a-zA-Z0-9_-]+(?:\/[a-zA-Z0-9_-]+)*$/.test(path)) {
			throw new TypeError('Invalid ERP route');
		}
		const tenantId = String(validateTenantId(session.tenantId));
		// Bootstrap precedes CompanyTx. Roles and consolidation still require
		// the active company header even though their DTOs omit companyId.
		const company = reducer === 'erp_company_create' ? undefined : buildCompanyHeaders(session.companyId);
		const body = requestBody(reducer, request, tenantId, company?.['X-Company-Id']);
		let problem: ErpProblemDetails | undefined;
		let response: Response;
		try {
			response = await httpRequest(path, {
				method: 'POST',
				cache: 'no-store',
				signal: session.signal,
				stillCurrent: session.stillCurrent,
				headers: { 'Content-Type': 'application/json', 'X-Tenant-Id': tenantId, ...company },
				body,
				onError: async res => {
					problem = await readProblem(res);
					return 'ERP request failed';
				}
			});
		} catch (cause) {
			if (cause instanceof DOMException && cause.name === 'AbortError') throw cause;
			throw new V030RequestError(problem ?? redactProblemDetails(cause), { cause });
		}
		if (!response.ok) throw new V030RequestError(await readProblem(response));
		if (response.status === 204) return undefined;
		// A pending or partial response cannot confirm a reducer result.
		if (response.status !== 200 && !(reducer === 'erp_company_create' && response.status === 201)) {
			throw new TypeError('Unconfirmed ERP result');
		}
		try {
			return await response.json();
		} catch (cause) {
			if (cause instanceof DOMException && cause.name === 'AbortError') throw cause;
			throw new TypeError('Invalid ERP response', { cause });
		}
	}

	return {
		async currentCompanyRoles(request: CurrentCompanyRolesRequest = {}): Promise<string[] | null> {
			const value = await post('erp_current_company_roles', request);
			return value === null ? null : roles(value);
		},
		async companyTxEnter(request: CompanyTxEnterRequest): Promise<string[]> {
			return roles(await post('erp_company_tx_enter', request));
		},
		async companyCreate(request: CompanyCreateRequest): Promise<string> {
			const id = await post('erp_company_create', request);
			if (typeof id !== 'string') throw new TypeError('Invalid companyId');
			validateCompanyId(id);
			return id;
		},
		async companyGrantMembership(request: CompanyGrantMembershipRequest): Promise<void> {
			unit(await post('erp_company_grant_membership', request));
		},
		async companyRevokeMembership(request: CompanyRevokeMembershipRequest): Promise<void> {
			unit(await post('erp_company_revoke_membership', request));
		},
		async groupConsolidationAssertReadonly(request: GroupConsolidationAssertReadonlyRequest): Promise<void> {
			unit(await post('erp_group_consolidation_assert_readonly', request));
		}
	};
}
