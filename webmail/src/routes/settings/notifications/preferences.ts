import { t } from '$lib/i18n';
import type { PushStatus } from '$lib/push/subscribe';

interface NotificationPrefs {
	device_fingerprint?: string;
	push_enabled: boolean;
	push_sound: string;
	stop_push_when_desktop_online: boolean;
	dnd_start?: string | null;
	dnd_end?: string | null;
	dnd_days: number;
	mail_notifications: string;
	calendar_reminders: boolean;
	task_reminders: boolean;
}

export interface NotificationEdit {
	push_enabled: boolean;
	push_sound: string;
	stop_push_when_desktop_online: boolean;
	dnd_start: string;
	dnd_end: string;
	dnd_days: number;
	mail_notifications: string;
	calendar_reminders: boolean;
	task_reminders: boolean;
}

function validTime(value: unknown) {
	return value == null || (typeof value === 'string' &&
		/^(?:[01]\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.\d{1,6})?)?$/.test(value));
}

export function validQuietHours(row: Record<string, unknown>) {
	return validTime(row.dnd_start) && validTime(row.dnd_end) &&
		typeof row.dnd_days === 'number' && Number.isInteger(row.dnd_days) &&
		row.dnd_days >= 0 && row.dnd_days <= 127;
}

function normalizeTime(value: string | null | undefined): string {
	if (!value) return '';
	const match = /^(\d{2}):(\d{2})/.exec(value);
	return match ? `${match[1]}:${match[2]}` : value;
}

function isNotificationPrefs(value: unknown): value is NotificationPrefs {
	if (typeof value !== 'object' || value === null) return false;
	const row = value as Record<string, unknown>;
	return (
		(row.device_fingerprint === undefined ||
			(typeof row.device_fingerprint === 'string' &&
				row.device_fingerprint.trim().length > 0)) &&
		typeof row.push_enabled === 'boolean' &&
		typeof row.push_sound === 'string' &&
		typeof row.stop_push_when_desktop_online === 'boolean' &&
		validQuietHours(row) &&
		(row.mail_notifications === 'all' || row.mail_notifications === 'important' || row.mail_notifications === 'off') &&
		typeof row.calendar_reminders === 'boolean' &&
		typeof row.task_reminders === 'boolean'
	);
}

export function isNotificationPrefsResponse(
	data: unknown
): data is { preferences: NotificationPrefs[] } {
	if (typeof data !== 'object' || data === null) return false;
	const response = data as { preferences?: unknown };
	return (
		Array.isArray(response.preferences) &&
		response.preferences.every(isNotificationPrefs) &&
		unambiguousPreferences(response.preferences)
	);
}

function unambiguousPreferences(rows: NotificationPrefs[]) {
	const globals = rows.filter(row => !row.device_fingerprint);
	if (globals.length) return globals.length === 1;
	// The API orders devices by fingerprint and omits IDs. Never guess between conflicting rows.
	const first = rows[0];
	return rows.every(row => row.push_enabled === first.push_enabled &&
		row.mail_notifications === first.mail_notifications && row.push_sound === first.push_sound &&
		row.stop_push_when_desktop_online === first.stop_push_when_desktop_online &&
		row.dnd_start === first.dnd_start && row.dnd_end === first.dnd_end && row.dnd_days === first.dnd_days &&
		row.calendar_reminders === first.calendar_reminders && row.task_reminders === first.task_reminders);
}

// Defaults a first-time user sees. They are also the cancel baseline until a
// preference has actually been loaded or saved.
export const DEFAULT_EDIT: NotificationEdit = {
	push_enabled: true,
	push_sound: 'default',
	stop_push_when_desktop_online: false,
	dnd_start: '',
	dnd_end: '',
	dnd_days: 127,
	mail_notifications: 'all',
	calendar_reminders: true,
	task_reminders: true,
};

// push_should_notify prefers the global row, then the lowest device row ID.
export function toEdit(rows: NotificationPrefs[]): NotificationEdit {
	const p = rows.find(row => !row.device_fingerprint) ?? rows[0];
	if (!p) return { ...DEFAULT_EDIT };
	return {
		push_enabled: p.push_enabled,
		push_sound: p.push_sound || 'default',
		stop_push_when_desktop_online: p.stop_push_when_desktop_online,
		dnd_start: normalizeTime(p.dnd_start),
		dnd_end: normalizeTime(p.dnd_end),
		dnd_days: p.dnd_days ?? 127,
		mail_notifications: p.mail_notifications,
		calendar_reminders: p.calendar_reminders ?? true,
		task_reminders: p.task_reminders ?? true,
	};
}

export function deviceMessage({ permission, subscribed, registered }: PushStatus, loading: boolean) {
	if (permission === 'unsupported') return t('settings.push_subscribe_unsupported');
	if (permission === 'denied') return t('settings.push_subscribe_denied');
	if (loading) return t('common.loading');
	if (permission === 'granted') {
		if (subscribed && !registered) return t('settings.push_registration_unconfirmed');
		return subscribed
			? t('settings.push_subscribe_granted')
			: t('settings.push_status_not_subscribed');
	}
	return t('settings.push_status_not_asked');
}

export function mailDeliveryMessage(account: NotificationEdit, { permission, subscribed, registered }: PushStatus) {
	if (!account.push_enabled || (account.mail_notifications !== 'all' && account.mail_notifications !== 'important')
		|| permission !== 'granted' || !subscribed) return t('settings.push_status_cannot_receive');
	// The device message already explains an unconfirmed registration.
	return registered ? t('settings.push_status_can_receive') : '';
}
