import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import { user, authenticated, authInitializing } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { setLocale, t } from '$lib/i18n';
import { readPushStatus } from '$lib/push/subscribe';
import type { JmapSession } from '$lib/types/jmap';
import NotificationSummary from './NotificationSummary.svelte';
import { DEFAULT_EDIT, mailDeliveryMessage, isNotificationPrefsResponse } from './notifications/preferences';
import Page from './+page.svelte';

vi.mock('$lib/push/subscribe', () => ({ readPushStatus: vi.fn() }));

describe('effective preferences on the settings home page', () => {
	afterEach(() => {
		user.set(null);
		authenticated.set(false);
		authInitializing.set(true);
		jmapSession.set(null);
		sessionResolved.set(false);
		setLocale('en');
		localStorage.clear();
		vi.unstubAllGlobals();
	});

	it('uses the disabled device preference when no global row exists', async () => {
		vi.mocked(readPushStatus).mockResolvedValue({ permission: 'granted', subscribed: true });
		const device = { ...DEFAULT_EDIT, device_fingerprint: 'phone', push_enabled: false,
			dnd_start: null, dnd_end: null };
		vi.stubGlobal('fetch', vi.fn(async () => Response.json({ preferences: [device] })));
		render(NotificationSummary);
		expect(await screen.findByText(/This device can't receive mail notifications/))
			.toHaveTextContent(t('settings.push_account_off'));
		expect(isNotificationPrefsResponse({ preferences: [
			device, { ...device, device_fingerprint: 'tablet', push_enabled: true }
		] })).toBe(false);
	});

	it('never claims delivery for an unknown mail scope', () => {
		expect(mailDeliveryMessage({ ...DEFAULT_EDIT, mail_notifications: 'unknown' },
			{ permission: 'granted', subscribed: true, registered: true })).toBe(t('settings.push_status_cannot_receive'));
	});

	it.each(['zh', 'de'] as const)('uses the active %s locale even with stale local settings', lang => {
		localStorage.setItem('sj-lang', 'en');
		setLocale(lang);
		render(Page);
		expect(screen.getByLabelText(t('settings.language'))).toHaveValue(lang);
	});

	it('shows the confirmed mail scope independently of the device and respects member access', async () => {
		localStorage.setItem('sj-desktop-notifications', 'true');
		vi.mocked(readPushStatus).mockResolvedValue({ permission: 'granted', subscribed: false });
		vi.stubGlobal('fetch', vi.fn(async (url: string) => Response.json(url.includes('notification-preferences')
			? { preferences: [{ push_enabled: true, push_sound: 'default', stop_push_when_desktop_online: false,
				dnd_days: 127, mail_notifications: 'important', calendar_reminders: true, task_reminders: true }] }
			: { credentials: [] })));
		user.set({ email: 'member@example.test', isAdmin: false, hasMailbox: true });
		authenticated.set(true);
		authInitializing.set(false);
		jmapSession.set({ effectiveCapabilities: { apps: { mail: true } } } as JmapSession);
		render(Page);
		expect(screen.queryByRole('link', { name: 'Migration settings' })).toBeNull();
		sessionResolved.set(true);
		expect(await screen.findByRole('link', { name: 'Migration settings' })).toHaveAttribute('href', '/settings/migration');
		expect(await screen.findByText(/Important only/)).toHaveTextContent("This device can't receive mail notifications.");
		vi.mocked(readPushStatus).mockResolvedValue({ permission: 'granted', subscribed: true });
		await fireEvent.focus(window);
		expect(await screen.findByText(/server registration is unconfirmed/)).toBeVisible();
		expect(screen.queryByText(/This device can receive mail notifications/)).toBeNull();
		vi.mocked(readPushStatus).mockResolvedValue({ permission: 'granted', subscribed: true, registered: true });
		await fireEvent.focus(window);
		expect(await screen.findByText(/This device can receive mail notifications/)).toBeVisible();
	});
});
