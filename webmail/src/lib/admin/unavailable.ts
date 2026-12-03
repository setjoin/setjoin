export type AdminUnavailableKind = 'feature-off' | 'service-unavailable';

const RAW_REQUEST_FAILED_RE = /^Request failed \((404|503)\)$/;

/**
 * Read a numeric HTTP status code from a TransportError, ProblemError,
 * EdgeProblemError, or raw `Request failed (404|503)` message.
 */
export function getUnavailableStatus(err: unknown): number | undefined {
	if (err && typeof err === 'object') {
		const record = err as Record<string, unknown>;
		if (
			typeof record.status === 'number' &&
			Number.isInteger(record.status) &&
			record.status >= 100 &&
			record.status <= 599
		) {
			return record.status;
		}
	}
	if (err instanceof Error) {
		const match = RAW_REQUEST_FAILED_RE.exec(err.message.trim());
		if (match) return Number(match[1]);
	}
	return undefined;
}

/**
 * Map a 404 or 503 failure onto an actionable admin unavailable state kind, or
 * return null for ordinary validation / non-404/503 errors.
 */
export function classifyAdminUnavailable(err: unknown): AdminUnavailableKind | null {
	const status = getUnavailableStatus(err);
	if (status === 404) return 'feature-off';
	if (status === 503) return 'service-unavailable';
	return null;
}

/** True when an error represents an admin 404 (feature OFF) or 503 (degraded). */
export function isUnavailableError(err: unknown): boolean {
	return classifyAdminUnavailable(err) !== null;
}

/**
 * Build a TransportError-compatible Error from a raw fetch Response whose
 * `!res.ok` branch did not pass through `httpRequest`.
 */
export function createResponseStatusError(res: {
	status: number;
	headers?: Pick<Headers, 'get'> | null;
}): Error & { status: number; requestId?: string } {
	const err = new Error(`Request failed (${res.status})`) as Error & {
		status: number;
		requestId?: string;
	};
	err.status = res.status;
	const requestId = res.headers?.get?.('x-request-id')?.trim();
	if (requestId) err.requestId = requestId;
	return err;
}
