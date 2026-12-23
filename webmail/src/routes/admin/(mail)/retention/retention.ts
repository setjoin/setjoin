import type { ConfigItem, LogRetentionSettings, RetentionPolicy } from '$lib/admin/client';

export const purgeKeys = ['deleted_items_purge_days', 'spam_purge_days'] as const;
export type PurgeKey = (typeof purgeKeys)[number];
export const logFields = ['messageTraceDays', 'mailboxAuditLogDays', 'authEventDays'] as const;
export type EditableLogs = Record<(typeof logFields)[number], string>;
export type PolicyValues = Omit<RetentionPolicy, 'id' | 'createdAt'>;
export type PolicyForm = {
	name: string;
	description: string;
	duration: string;
	forever: boolean;
	action: RetentionPolicy['action'];
	isDefault: boolean;
	domain: string;
};
export type FieldErrors = Partial<Record<'name' | 'duration' | 'domain', string>>;

export function integer(value: unknown, min = 0, max = 2147483647): number | undefined {
	if (typeof value !== 'number' && (typeof value !== 'string' || !/^\d+$/.test(value))) return;
	const n = Number(value);
	return Number.isSafeInteger(n) && n >= min && n <= max ? n : undefined;
}

export function purgeValue(key: PurgeKey, item: ConfigItem) {
	const days = integer(item?.value);
	if (item?.key !== key || item.encrypted !== false || days === undefined) throw new Error('Invalid purge setting');
	return days;
}

export function checkedLogs(value: LogRetentionSettings): LogRetentionSettings {
	const result = {} as LogRetentionSettings;
	// PUT replaces all four fields. Missing differs from an explicit null.
	for (const key of [...logFields, 'webhookDeliveryDays'] as const) {
		const days = value?.[key];
		if (days !== null && (typeof days !== 'number' || integer(days, 1, Number.MAX_SAFE_INTEGER) === undefined)) {
			throw new Error('Missing or invalid log retention');
		}
		result[key] = days;
	}
	return result;
}

export function sameLogs(a: LogRetentionSettings, b: LogRetentionSettings) {
	return logFields.every((key) => a[key] === b[key]) && a.webhookDeliveryDays === b.webhookDeliveryDays;
}

export function checkedPolicies(value: RetentionPolicy[]) {
	if (!Array.isArray(value)) throw new Error('Missing retention policies');
	const seen = new Set<number>();
	for (const row of value) {
		if (!Number.isSafeInteger(row?.id) || row.id <= 0 || seen.has(row.id) ||
			typeof row.name !== 'string' || !row.name.trim() || typeof row.isDefault !== 'boolean' ||
			(row.description !== undefined && typeof row.description !== 'string') ||
			!['delete', 'hold', 'archive'].includes(row.action) ||
			(row.retainDays !== null && (typeof row.retainDays !== 'number' || integer(row.retainDays, 1) === undefined)) ||
			(row.domainId !== undefined && (!Number.isSafeInteger(row.domainId) || row.domainId <= 0))) {
			throw new Error('Invalid retention policy');
		}
		seen.add(row.id);
	}
	return value;
}

export function checkedCounts(value: { table: string; deleted: number }[]) {
	if (!Array.isArray(value) || !value.length || value.some((row) => typeof row?.table !== 'string' ||
		!row.table.trim() || !Number.isSafeInteger(row.deleted) || row.deleted < 0) ||
		new Set(value.map((row) => row.table)).size !== value.length) throw new Error('Invalid prune result');
	return value;
}

export function policyDraft(item?: Partial<PolicyValues>): PolicyForm {
	return {
		name: item?.name ?? '', description: item?.description ?? '', duration: String(item?.retainDays ?? ''),
		forever: item?.retainDays === null, action: item?.action ?? 'delete', isDefault: item?.isDefault ?? false,
		domain: String(item?.domainId ?? '')
	};
}

export function validatePolicy(form: PolicyForm, editing: RetentionPolicy | null) {
	const errors: FieldErrors = {};
	if (!form.name.trim()) errors.name = 'nameRequired';
	if (!form.forever && integer(form.duration, 1) === undefined) errors.duration = 'finiteRange';
	// The existing update API discards null patches, including explicit nulls.
	if (form.forever && editing && editing.retainDays !== null) errors.duration = 'cannotKeep';
	if (editing?.domainId && !form.domain) errors.domain = 'cannotClear';
	else if (form.domain && integer(form.domain, 1, Number.MAX_SAFE_INTEGER) === undefined) errors.domain = 'domainRange';
	return errors;
}

export function matchesPolicy(value: RetentionPolicy, expected: PolicyValues) {
	return value.name === expected.name && (value.description ?? '') === (expected.description ?? '') &&
		value.action === expected.action && value.retainDays === expected.retainDays &&
		value.isDefault === expected.isDefault && value.domainId === expected.domainId;
}

export function refused(error: unknown) {
	return !!error && typeof error === 'object' && 'status' in error && typeof error.status === 'number' &&
		[400, 401, 403, 404, 409, 422].includes(error.status);
}
