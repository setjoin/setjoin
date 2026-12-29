import type { EdgeProblemDetails } from '$lib/edge/client';

// Keep CompanyTx IDs above the safe integer limit as exact decimal strings.
function positiveId(value: unknown, field: 'companyId' | 'tenantId'): number | string {
	if (typeof value === 'number' && Number.isSafeInteger(value) && value > 0) return value;
	if (typeof value === 'string' && /^[1-9][0-9]{0,18}$/.test(value)) {
		const id = BigInt(value);
		if (id <= BigInt(Number.MAX_SAFE_INTEGER)) return Number(id);
		if (id <= 9223372036854775807n) return value;
	}
	throw new TypeError('Invalid ' + field);
}

export function validateCompanyId(value: unknown): number | string {
	return positiveId(value, 'companyId');
}

export function validateTenantId(value: unknown): number | string {
	return positiveId(value, 'tenantId');
}

export function buildCompanyHeaders(companyId: unknown): { 'X-Company-Id': string } {
	return { 'X-Company-Id': String(validateCompanyId(companyId)) };
}

/** Pass the session's effective capability. The server still authorizes every request. */
export function assertErpEnabled(enabled: unknown = false): asserts enabled is true {
	if (enabled !== true) throw new Error('ERP is disabled');
}

export type ErpApiPath = `/api/${string}`;

// Validate the original host binding before the browser can normalize dot segments.
// A valid web API path alone does not imply a mounted gateway reducer.
export function isErpApiPath(path: unknown): path is ErpApiPath {
	return typeof path === 'string' && /^\/api\/[\w-]+(?:\/[\w-]+)*$/.test(path);
}

export type ErpProblemDetails = Pick<EdgeProblemDetails, 'status' | 'code' | 'retryable'>;

/**
 * Keep only machine-readable fields. Traces and connection strings can occur in
 * any free text, URI or extension, including title and detail.
 */
export function redactProblemDetails(value: unknown): ErpProblemDetails {
	if (!value || typeof value !== 'object' || Array.isArray(value)) return { status: 500 };
	const { status, code, retryable } = value as Record<string, unknown>;
	const problem: ErpProblemDetails = {
		status: typeof status === 'number' && Number.isInteger(status) && status >= 400 && status < 600
			? status
			: 500
	};
	if (typeof code === 'string' && /^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(code)) {
		problem.code = code;
	}
	if (typeof retryable === 'boolean') problem.retryable = retryable;
	return problem;
}

export interface ErpPagination {
	limit: number;
	offset: number;
}

function boundedInteger(value: number | undefined, fallback: number, min: number, max: number): number {
	if (value === undefined || !Number.isFinite(value)) return fallback;
	return Math.max(min, Math.min(max, Math.trunc(value)));
}

/** Leave room for the next offset to be computed without losing precision. */
export function clampPagination({ limit, offset }: Partial<ErpPagination> = {}): ErpPagination {
	const size = boundedInteger(limit, 50, 1, 100);
	return { limit: size, offset: boundedInteger(offset, 0, 0, Number.MAX_SAFE_INTEGER - size) };
}

/** Match the case-sensitive, 1–128 visible ASCII bytes in the command envelope. */
export function validateIdempotencyKey(value: unknown): string {
	if (typeof value !== 'string' || !/^[!-~]{1,128}$/.test(value)) {
		throw new TypeError('Invalid idempotency key');
	}
	return value;
}

/** The caller selects the export format independently of the suggested filename. */
export function sanitizeExportFilename(name: unknown, format: 'csv' | 'xlsx' | 'pdf' = 'csv'): string {
	const extension = format === 'xlsx' || format === 'pdf' ? format : 'csv';
	const basename = typeof name === 'string' ? name.normalize('NFKC').split(/[/\\]/).pop() : '';
	const cleaned = (basename ?? '')
		.trim()
		.replace(/\.(csv|xlsx|pdf)$/i, '')
		.replace(/[^\p{L}\p{N}\p{M}_ -]+/gu, '_')
		.replace(/^[^\p{L}\p{N}]+/u, '');
	// At most 240 UTF-8 bytes before the extension, without splitting a code point.
	const stem = Array.from(cleaned).slice(0, 60).join('').replace(/[ _-]+$/, '');
	if (!stem || /^(con|prn|aux|nul|com[0-9]|lpt[0-9])$/i.test(stem)) {
		return 'export.' + extension;
	}
	return stem + '.' + extension;
}
