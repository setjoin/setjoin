import { adminFetch } from './transport';
import { createResponseStatusError } from './unavailable';

export interface HealthCheck {
	check_name: string;
	status: string;
	value?: number;
	threshold?: number;
	details: string;
	checked_at: string;
}

export interface HealthResponse {
	status: string;
	checks: HealthCheck[];
}

function isHealthResponse(value: unknown): value is HealthResponse {
	if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
	const record = value as Record<string, unknown>;
	if (typeof record.status !== 'string' || !Array.isArray(record.checks)) return false;
	return record.checks.every((check) => {
		if (!check || typeof check !== 'object' || Array.isArray(check)) return false;
		const entry = check as Record<string, unknown>;
		return typeof entry.check_name === 'string' && typeof entry.status === 'string';
	});
}

export async function adminHealth(): Promise<HealthResponse> {
	// A degraded/error health verdict is still a 503 with the full `{status, checks}`
	// body (server platform/src/health.rs); let it through instead of throwing away
	// the checks. The page decides how to present the error verdict.
	const response = await adminFetch('/admin/health', { allowStatuses: [503] });
	let data: unknown;
	try {
		data = await response.json();
	} catch {
		if (!response.ok) throw createResponseStatusError(response);
		throw new Error('Malformed health response');
	}
	if (!isHealthResponse(data)) {
		if (!response.ok) throw createResponseStatusError(response);
		throw new Error('Malformed health response');
	}
	return data;
}
