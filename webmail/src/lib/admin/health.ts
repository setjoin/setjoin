import { t } from '$lib/i18n';
import { adminFetch } from './transport';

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

const HEALTH_STATUSES = new Set(['ok', 'warn', 'error']);
const RESPONSE_KEYS = new Set(['status', 'checks']);
const CHECK_KEYS = new Set([
	'check_name',
	'status',
	'value',
	'threshold',
	'details',
	'checked_at',
]);

function failHealth(): never {
	throw new Error(t('admin.health_view.invalid_health'));
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasOnlyKeys(record: Record<string, unknown>, allowed: Set<string>): boolean {
	return Object.keys(record).every((key) => allowed.has(key));
}

function isNonEmptyString(value: unknown): value is string {
	return typeof value === 'string' && value.trim().length > 0;
}

function isUsableTimestamp(value: unknown): value is string {
	return isNonEmptyString(value) && Number.isFinite(Date.parse(value));
}

function isFiniteNumber(value: unknown): value is number {
	return typeof value === 'number' && Number.isFinite(value);
}

function isValidCheck(value: unknown): value is HealthCheck {
	if (!isRecord(value) || !hasOnlyKeys(value, CHECK_KEYS)) return false;
	if (!isNonEmptyString(value.check_name) || !isNonEmptyString(value.status)) return false;
	if (typeof value.details !== 'string' || !isUsableTimestamp(value.checked_at)) return false;
	if ('value' in value && !isFiniteNumber(value.value)) return false;
	if ('threshold' in value && !isFiniteNumber(value.threshold)) return false;
	return true;
}

function isCompatibleStatus(status: string, httpStatus: number): boolean {
	if (!HEALTH_STATUSES.has(status)) return false;
	if (httpStatus === 503) return status === 'error';
	return httpStatus === 200 && status !== 'error';
}

function parseHealth(value: unknown, httpStatus: number): HealthResponse {
	if (!isRecord(value) || !hasOnlyKeys(value, RESPONSE_KEYS)) return failHealth();
	if (typeof value.status !== 'string' || !isCompatibleStatus(value.status, httpStatus)) {
		return failHealth();
	}
	if (!Array.isArray(value.checks)) return failHealth();
	const checks: HealthCheck[] = [];
	for (let index = 0; index < value.checks.length; index += 1) {
		const check: unknown = value.checks[index];
		if (!isValidCheck(check)) return failHealth();
		checks.push(check);
	}
	return { status: value.status, checks };
}

export async function adminHealth(): Promise<HealthResponse> {
	const response = await adminFetch('/admin/health', { allowStatuses: [503] });
	let body: unknown;
	try {
		body = await response.json();
	} catch {
		return failHealth();
	}
	return parseHealth(body, response.status);
}
