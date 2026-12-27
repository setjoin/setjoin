import { t } from '$lib/i18n';
import type { PushPermissionState } from '$lib/push/subscribe';

interface NotificationPrefs {
	device_fingerprint?: string;
	push_enabled: boolean;
	push_sound: string;
	stop_push_when_desktop_online: boolean;
	dnd_start?: string;
	dnd_end?: string;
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
		(row.dnd_start === undefined ||
			row.dnd_start === null ||
			typeof row.dnd_start === 'string') &&
		(row.dnd_end === undefined || row.dnd_end === null || typeof row.dnd_end === 'string') &&
		Number.isInteger(row.dnd_days) &&
		typeof row.mail_notifications === 'string' &&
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
		response.preferences.filter((row) => !row.device_fingerprint).length <= 1
	);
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

export function toEdit(p: NotificationPrefs | null): NotificationEdit {
	if (!p) return { ...DEFAULT_EDIT };
	return {
		push_enabled: p.push_enabled,
		push_sound: p.push_sound || 'default',
		stop_push_when_desktop_online: p.stop_push_when_desktop_online,
		dnd_start: normalizeTime(p.dnd_start),
		dnd_end: normalizeTime(p.dnd_end),
		dnd_days: p.dnd_days ?? 127,
		mail_notifications: p.mail_notifications || 'all',
		calendar_reminders: p.calendar_reminders ?? true,
		task_reminders: p.task_reminders ?? true,
	};
}

export function deviceMessage(pushState: PushPermissionState, pushSubscribed: boolean, pushStatusLoading: boolean) {
	if (pushState === 'unsupported') return t('settings.push_subscribe_unsupported');
	if (pushState === 'denied') return t('settings.push_subscribe_denied');
	if (pushStatusLoading) return t('common.loading');
	if (pushState === 'granted') {
		return pushSubscribed
			? t('settings.push_subscribe_granted')
			: t('settings.push_status_not_subscribed');
	}
	return t('settings.push_status_not_asked');
}

export function canReceiveMail(account: NotificationEdit, permission: PushPermissionState, subscribed: boolean) {
	return account.push_enabled && account.mail_notifications !== 'off' && permission === 'granted' && subscribed;
}
