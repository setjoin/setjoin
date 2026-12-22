// Public fields from the account-security GETs. Only verified envelopes
// can support an empty state, a session count or a proof-method choice.
export interface Device {
	device_fingerprint?: string;
	device_name?: string;
	platform?: string;
	last_seen?: string;
	trust_tier?: string;
	is_current_device?: boolean;
}

export interface SecurityScore {
	score: number;
	checks: { name: string; pass: boolean; points: number }[];
}

export interface Session {
	id: string;
	current?: boolean;
	device?: string;
	location?: string;
	last_used_at?: string;
}

export interface SignInEvent {
	id: number | string;
	success: boolean;
	current?: boolean;
	cluster?: boolean;
	new_geo?: boolean;
	device_name?: string;
	location?: string;
	occurred_at?: string;
	client?: string;
	auth_method?: string;
}

export interface FailedDistinct {
	count: number;
	locations: number;
	since: string;
}

export interface SignInsResponse {
	items: SignInEvent[];
	total: number;
	failed_distinct: FailedDistinct;
}

function record(value: unknown): value is Record<string, unknown> {
	return !!value && typeof value === 'object' && !Array.isArray(value);
}

function optionalText(value: unknown) {
	return value == null || typeof value === 'string';
}

function count(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

export function validScore(value: unknown): value is SecurityScore {
	return record(value) && count(value.score) && value.score <= 100 && Array.isArray(value.checks) &&
		value.checks.every(item => record(item) && typeof item.name === 'string' && !!item.name.trim() &&
			typeof item.pass === 'boolean' && count(item.points));
}

export function validDevices(value: unknown): value is Device[] {
	return Array.isArray(value) && value.every(item =>
		record(item) && [item.device_name, item.device_fingerprint, item.platform, item.last_seen, item.trust_tier].every(optionalText) &&
		(item.is_current_device === undefined || typeof item.is_current_device === 'boolean'));
}

export function validSessions(value: unknown): value is Session[] {
	if (!Array.isArray(value)) return false;
	const ids = new Set<string>();
	let current = 0;
	for (const row of value) {
		if (!record(row) || typeof row.id !== 'string' || !row.id.trim() || ids.has(row.id) ||
			typeof row.current !== 'boolean' || ![row.device, row.location, row.last_used_at].every(optionalText)) return false;
		if (row.current && ++current > 1) return false;
		ids.add(row.id);
	}
	return true;
}

export function validHistory(value: unknown): value is SignInsResponse {
	if (!record(value) || !Array.isArray(value.items) || !count(value.total) || value.total < value.items.length) return false;
	const summary = value.failed_distinct;
	return record(summary) && count(summary.count) && count(summary.locations) && typeof summary.since === 'string' &&
		value.items.every(item => record(item) && (count(item.id) || (typeof item.id === 'string' && !!item.id.trim())) &&
			typeof item.success === 'boolean' && [item.device_name, item.location, item.occurred_at, item.client, item.auth_method].every(optionalText) &&
			[item.current, item.cluster, item.new_geo].every(flag => flag === undefined || typeof flag === 'boolean'));
}

// Do not render a registry fingerprint as a user-supplied device label.
export function deviceName(device: Device) {
	const name = device.device_name?.trim();
	return name && name !== device.device_fingerprint ? name : '';
}

export function trustLabel(tier?: string) {
	switch (tier) {
		case 'managed': case 'known': case 'risky': case 'trusted': case 'quarantined':
			return 'security.devices.' + tier;
		default: return 'security.devices.unknown';
	}
}

export function scoreSection(name: string) {
	switch (name) {
		case 'TOTP enabled': return 'authenticator';
		case 'Backup codes': return 'recovery';
		case 'No recent failed logins': return 'history';
		case 'Device count <= 5': return 'devices';
		default: return null;
	}
}
