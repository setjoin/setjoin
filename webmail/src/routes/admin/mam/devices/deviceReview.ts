import type { MAMDevice, MAMDeviceEvent } from '$lib/admin/client';

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function fail(message: string): never {
	throw new Error(message);
}
function text(value: unknown): string {
	return typeof value === 'string' ? value : fail('Malformed text');
}
function nullableText(value: unknown): string | null {
	return value === null || typeof value === 'string' ? value : fail('Malformed text');
}
function idOf(value: unknown): number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value > 0
		? value
		: fail('Malformed id');
}
function boolOf(value: unknown): boolean {
	return typeof value === 'boolean' ? value : fail('Malformed boolean');
}
function envelope(raw: unknown, key: 'devices' | 'events'): unknown[] {
	if (!isRecord(raw)) fail('Unreadable response');
	const items = raw[key];
	if (!Array.isArray(items) || raw.total !== items.length) fail('Unreadable response');
	return items;
}

export function registryNumber(param: unknown): number | null {
	if (typeof param !== 'string' || !/^[1-9][0-9]*$/.test(param)) return null;
	const value = Number(param);
	return Number.isSafeInteger(value) ? value : null;
}

export function readRegistry(raw: unknown): MAMDevice[] {
	const seen = new Set<number>();
	return envelope(raw, 'devices').map((item) => {
		if (!isRecord(item)) fail('Malformed device');
		const id = idOf(item.id);
		if (seen.has(id)) fail('Duplicate device');
		seen.add(id);
		return {
			id,
			user_id: idOf(item.user_id),
			platform: text(item.platform),
			device_name: text(item.device_name),
			os_version: text(item.os_version),
			app_version: text(item.app_version),
			compliance_status: text(item.compliance_status),
			last_checkin_at: nullableText(item.last_checkin_at),
			wipe_requested: boolOf(item.wipe_requested),
			created_at: nullableText(item.created_at),
		};
	});
}

function detailsOf(value: unknown): Record<string, unknown> | null {
	if (value === null || isRecord(value)) return value;
	return fail('Malformed details');
}

export function readHistory(raw: unknown): MAMDeviceEvent[] {
	const seen = new Set<number>();
	return envelope(raw, 'events').map((item) => {
		if (!isRecord(item)) fail('Malformed event');
		const event: MAMDeviceEvent = {
			device_id: idOf(item.device_id),
			event_type: text(item.event_type),
			severity: text(item.severity),
			occurred_at: text(item.occurred_at),
		};
		if (item.id !== undefined) {
			const id = idOf(item.id);
			if (seen.has(id)) fail('Duplicate event');
			seen.add(id);
			event.id = id;
		}
		if (item.details !== undefined) event.details = detailsOf(item.details);
		return event;
	});
}

export function acknowledged(raw: unknown, id: number, action: 'lock' | 'unlock' | 'policy'): boolean {
	if (!isRecord(raw) || !Number.isSafeInteger(id) || id <= 0) return false;
	const expected =
		action === 'lock' ? 'locked' : action === 'unlock' ? 'unlocked' : action === 'policy' ? 'ok' : null;
	return expected !== null && raw.status === expected && raw.device_id === String(id);
}

export function commandFailure(raw: unknown): 'denied' | 'unavailable' | 'rejected' | 'unconfirmed' {
	const status = isRecord(raw) ? raw.status : undefined;
	if (status === 401 || status === 403) return 'denied';
	if (status === 404) return 'unavailable';
	if (status === 400 || status === 409 || status === 422 || status === 429) return 'rejected';
	return 'unconfirmed';
}
