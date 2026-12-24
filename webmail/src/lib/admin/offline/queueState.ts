import type { OfflinePendingDevice, OfflinePolicy } from '../client';

const PLATFORMS = ['desktop', 'ios', 'android'] as const;
const SCOPES = ['global', 'group', 'user'] as const;
const NETWORKS = ['never', 'unmetered', 'any'] as const;
const ATTACHMENTS = ['never', 'unmetered', 'always'] as const;
const WIPES = ['always', 'admin_default', 'never'] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function isId(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}
function isNumber(value: unknown): value is number {
	return typeof value === 'number' && Number.isFinite(value);
}
function oneOf<T extends string>(value: unknown, allowed: readonly T[]): value is T {
	return typeof value === 'string' && allowed.some((entry) => entry === value);
}
function fail(message: string): never {
	throw new Error(message);
}
function textOrEmpty(value: unknown): string {
	return typeof value === 'string' && value.trim() !== '' ? value : '';
}
function timestampOrEmpty(value: unknown): string {
	if (typeof value !== 'string' || value.trim() === '') return '';
	return Number.isNaN(Date.parse(value)) ? '' : value;
}

export function decodePending(raw: unknown): OfflinePendingDevice[] {
	if (!Array.isArray(raw)) fail('Invalid pending devices payload');
	const seen = new Set<number>();
	const rows: OfflinePendingDevice[] = [];
	for (const item of raw) {
		if (!isRecord(item)) fail('Invalid pending devices payload');
		const id = item.id;
		const userId = item.user_id;
		const platform = item.platform;
		if (!isId(id) || !isId(userId) || seen.has(id) || !oneOf(platform, PLATFORMS)) {
			fail('Invalid pending devices payload');
		}
		if (item.offline_approval !== 'pending') fail('Invalid pending devices payload');
		const rawName = item.device_name;
		if (rawName !== undefined && rawName !== null && typeof rawName !== 'string') {
			fail('Invalid pending devices payload');
		}
		const rawEmail = item.user_email;
		if (rawEmail !== undefined && rawEmail !== null && typeof rawEmail !== 'string') {
			fail('Invalid pending devices payload');
		}
		const row: OfflinePendingDevice = {
			id,
			user_id: userId,
			platform,
			device_name: textOrEmpty(rawName),
			offline_approval: 'pending',
			last_seen_at: timestampOrEmpty(item.last_seen_at),
		};
		const email = textOrEmpty(rawEmail);
		if (email !== '') row.user_email = email;
		seen.add(id);
		rows.push(row);
	}
	return rows;
}

export function decodePolicies(raw: unknown): OfflinePolicy[] {
	if (!Array.isArray(raw)) fail('Invalid policies payload');
	const seen = new Set<number>();
	const policies: OfflinePolicy[] = [];
	for (const item of raw) {
		if (!isRecord(item)) fail('Invalid policies payload');
		const id = item.id;
		if (!isId(id) || seen.has(id)) fail('Invalid policies payload');
		const scopeType = item.scope_type;
		if (!oneOf(scopeType, SCOPES)) fail('Invalid policies payload');
		const rawScopeId = item.scope_id;
		let scopeId: number | null;
		if (scopeType === 'global') {
			if (rawScopeId !== null) fail('Invalid policies payload');
			scopeId = null;
		} else {
			if (!isId(rawScopeId)) fail('Invalid policies payload');
			scopeId = rawScopeId;
		}
		const name = item.name;
		const enabled = item.enabled;
		const maxOfflineDays = item.max_offline_days;
		const requireApproval = item.require_approval;
		const backgroundSyncAllowed = item.background_sync_allowed;
		const automaticNetworkMax = item.automatic_network_max;
		const attachmentPrefetchMax = item.attachment_prefetch_max;
		const wipeOnLogout = item.wipe_on_logout;
		const priority = item.priority;
		const updatedAt = item.updated_at;
		if (
			typeof name !== 'string' ||
			typeof enabled !== 'boolean' ||
			typeof requireApproval !== 'boolean' ||
			typeof backgroundSyncAllowed !== 'boolean' ||
			!isNumber(maxOfflineDays) ||
			!isNumber(priority) ||
			!oneOf(automaticNetworkMax, NETWORKS) ||
			!oneOf(attachmentPrefetchMax, ATTACHMENTS) ||
			!oneOf(wipeOnLogout, WIPES)
		) {
			fail('Invalid policies payload');
		}
		if (updatedAt !== undefined && typeof updatedAt !== 'string') {
			fail('Invalid policies payload');
		}
		const policy: OfflinePolicy = {
			id,
			name,
			scope_type: scopeType,
			scope_id: scopeId,
			enabled,
			max_offline_days: maxOfflineDays,
			require_approval: requireApproval,
			background_sync_allowed: backgroundSyncAllowed,
			automatic_network_max: automaticNetworkMax,
			attachment_prefetch_max: attachmentPrefetchMax,
			wipe_on_logout: wipeOnLogout,
			priority,
		};
		if (updatedAt !== undefined) policy.updated_at = updatedAt;
		seen.add(id);
		policies.push(policy);
	}
	return policies;
}
