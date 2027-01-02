import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, within } from '@testing-library/svelte/svelte5';
import SettingsPage from './+page.svelte';
import type { OfflineCaps } from '$lib/offline/caps';
import { user } from '$lib/stores/auth';
import { jmapSession } from '$lib/stores/session';
import type { JmapSession } from '$lib/types/jmap';
import { get } from 'svelte/store';
import * as client from '$lib/admin/client';

vi.mock('$lib/api/offline', () => ({
	getOfflineWindow: vi.fn().mockResolvedValue('30d'),
	saveOfflineWindow: vi.fn().mockResolvedValue(undefined)
}));

function deviceCaps(allowed: boolean, optIn: boolean) {
	return {
		...caps({ allowed, approvalState: 'approved', requireApproval: false }),
		syncQoS: { schemaVersion: 1, backgroundAllowed: allowed,
			requested: { optIn, backgroundSyncEnabled: true, automaticNetwork: 'any', attachmentPrefetch: 'never' },
			effective: { automaticNetwork: allowed ? 'unmetered' : 'never', attachmentPrefetch: 'never' }, sources: {} }
	};
}

// Minimal stubs so the settings page's other onMount calls don't throw
beforeEach(() => {
	user.set({ email: 'alice@example.com', userId: 42, isAdmin: false, hasMailbox: true, totp_enabled: false });
	jmapSession.set({ username: 'alice@example.com', effectiveCapabilities: { offline: deviceCaps(true, true) } } as unknown as JmapSession);
	Object.defineProperty(window, 'setjoinNative', { configurable: true, value: {
		version: 2, capabilities: ['secureStore'], secureStore: { get: async () => '4242' }
	} });
	vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
		if (url === '/auth/webauthn/credentials' && (init?.method ?? 'GET') === 'GET') {
			return Response.json({ credentials: [] });
		}
		return Response.json({}, { status: 404 });
	}));
	vi.stubGlobal('localStorage', {
		getItem: vi.fn().mockReturnValue(null),
		setItem: vi.fn(),
		removeItem: vi.fn(),
	});
});

afterEach(() => {
	user.set(null);
	jmapSession.set(null);
	Reflect.deleteProperty(window, 'setjoinNative');
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
});

// Test helper: build an OfflineCaps with sensible defaults
const caps = (o: Partial<OfflineCaps> = {}): OfflineCaps => ({
	allowed: false, approvalState: 'pending', maxOfflineDays: 7,
	wipeOnLogout: 'admin_default', requireApproval: true, ...o,
});

describe('settings offline storage card', () => {
	it('ALLOWED (native+approved+optin): success badge + policy limit', async () => {
		const { getByText, findByText } = render(SettingsPage, {
			__offlineCaps: caps({ allowed: true, approvalState: 'approved' }),
			__bridgePresent: true,
		} as never);
		expect(getByText(/offline mail on/i)).toBeTruthy();
		expect(await findByText(/up to 7 days/i)).toBeTruthy();
	});

	it('loads the saved stop below the policy cap and restores it until retry succeeds', async () => {
		jmapSession.set(null); // Pre-E5 editor, with the injected policy below.
		const offline = await import('$lib/api/offline');
		vi.mocked(offline.saveOfflineWindow).mockRejectedValueOnce(new Error('offline'));
		const page = render(SettingsPage, {
			__offlineCaps: caps({ allowed: true, approvalState: 'approved', maxOfflineDays: 90 }),
			__bridgePresent: true
		} as never);
		const control = await page.findByLabelText('Preferred offline window');
		expect(control).toHaveValue('30d');
		await fireEvent.change(control, { target: { value: '90d' } });
		expect(await page.findByRole('alert')).toHaveTextContent('Saved window: 1mo');
		expect(control).toHaveValue('30d');
		expect(page.getByText(/up to 90 days/i)).toBeVisible();
		await fireEvent.click(page.getByRole('button', { name: 'Retry' }));
		await vi.waitFor(() => expect(page.queryByRole('alert')).toBeNull());
		expect(page.getByText(/up to 90 days/i)).toBeVisible();
		expect(control).toHaveValue('90d');
	});

	it('keeps the pending window and its retry across equivalent policy refreshes', async () => {
		jmapSession.set(null);
		const offline = await import('$lib/api/offline');
		const pending = Promise.withResolvers<never>();
		vi.mocked(offline.saveOfflineWindow).mockReturnValueOnce(pending.promise);
		const policy = caps({ allowed: true, approvalState: 'approved', maxOfflineDays: 90 });
		const page = render(SettingsPage, { __offlineCaps: policy, __bridgePresent: true } as never);
		const control = await page.findByLabelText('Preferred offline window');
		await fireEvent.change(control, { target: { value: '90d' } });
		await page.rerender({ __offlineCaps: { ...policy }, __bridgePresent: true });
		expect(page.getByLabelText('Preferred offline window')).toHaveValue('90d');
		pending.reject(new Error('offline'));
		expect(await page.findByRole('alert')).toHaveTextContent('Saved window: 1mo');
		await page.rerender({ __offlineCaps: { ...policy }, __bridgePresent: true });
		await fireEvent.click(page.getByRole('button', { name: 'Retry' }));
		await vi.waitFor(() => expect(page.queryByRole('alert')).toBeNull());
		expect(page.getByLabelText('Preferred offline window')).toHaveValue('90d');
	});

	it('shows the cache controls when the policy allows access without approval', async () => {
		const { getByRole } = render(SettingsPage, {
			__offlineCaps: caps({ allowed: true, approvalState: 'pending', requireApproval: false }),
			__bridgePresent: true
		} as never);
		await vi.waitFor(() => expect(getByRole('switch', { name: /cache mail on this device/i })).toBeEnabled());
	});

	it('PENDING: shows the reason + a "Request approval" action (not an error)', () => {
		const { getByText, getByRole } = render(SettingsPage, {
			__offlineCaps: caps({ approvalState: 'pending' }),
			__bridgePresent: true,
		} as never);
		expect(getByText(/awaiting administrator approval/i)).toBeTruthy();
		expect(getByRole('button', { name: /request approval/i })).toBeTruthy();
	});

	it('PENDING: requesting approval toasts + announces, never red', async () => {
		vi.spyOn(client, 'offlineOptIn').mockResolvedValue({ effectiveCapabilities: { apps: {}, features: {}, offline: deviceCaps(false, true) } });
		const { getByRole, queryByRole } = render(SettingsPage, {
			__offlineCaps: caps({ approvalState: 'pending' }),
			__bridgePresent: true,
		} as never);
		await vi.waitFor(() => expect(getByRole('button', { name: /request approval/i })).toBeEnabled());
		await fireEvent.click(getByRole('button', { name: /request approval/i }));
		expect(queryByRole('alert')).toBeNull(); // pending is hopeful, not an error
	});

	it('shows a failed approval request inline until retry', async () => {
		const request = vi.spyOn(client, 'offlineOptIn')
			.mockRejectedValueOnce(new Error('conflict'))
			.mockResolvedValueOnce({ effectiveCapabilities: { apps: {}, features: {}, offline: deviceCaps(false, true) } });
		const page = render(SettingsPage, {
			__offlineCaps: caps({ approvalState: 'pending' }),
			__bridgePresent: true,
		} as never);
		const button = page.getByRole('button', { name: /request approval/i });
		await vi.waitFor(() => expect(button).toBeEnabled());
		await fireEvent.click(button);
		expect(await page.findByRole('alert')).toBeVisible();
		await fireEvent.click(button);
		await vi.waitFor(() => expect(request).toHaveBeenCalledTimes(2));
		await vi.waitFor(() => expect(button).toBeEnabled());
		expect(page.queryByRole('alert')).toBeNull();
	});

	it('keeps opt-in and sync preference writes mutually exclusive and retains a failed draft', async () => {
		const optIn = Promise.withResolvers<never>();
		const sync = Promise.withResolvers<Response>();
		const request = vi.spyOn(client, 'offlineOptIn').mockReturnValueOnce(optIn.promise);
		const write = vi.fn(() => sync.promise);
		vi.stubGlobal('fetch', vi.fn(async (url: string) => {
			if (url === '/api/user/offline/sync-preferences') return write();
			return Response.json({ credentials: [] });
		}));
		const page = render(SettingsPage, { __bridgePresent: true } as never);
		const prefs = await page.findByTestId('e5-network-prefs');
		const toggle = page.getByRole('switch', { name: /cache mail on this device/i });
		const save = page.getByTestId('e5-save-prefs');
		await fireEvent.click(within(prefs).getByRole('switch'));
		expect(save).toBeEnabled();
		await fireEvent.click(toggle);
		await vi.waitFor(() => expect(request).toHaveBeenCalledOnce());
		expect(save).toBeDisabled();
		expect(write).not.toHaveBeenCalled();
		optIn.reject(new Error('conflict'));
		await vi.waitFor(() => expect(save).toBeEnabled());
		expect(toggle).toBeChecked();
		await fireEvent.click(save);
		await vi.waitFor(() => expect(write).toHaveBeenCalledOnce());
		expect(toggle).toBeDisabled();
		sync.resolve(new Response(null, { status: 409 }));
		expect(await page.findByTestId('e5-save-remedy')).toBeVisible();
		expect(toggle).toBeEnabled();
		expect(save).toBeEnabled();
	});

	it('keeps a passkey read failure visible independently of pending offline approval', async () => {
		vi.stubGlobal('fetch', vi.fn(async () => Response.json({}, { status: 404 })));
		const page = render(SettingsPage, {
			__offlineCaps: caps({ approvalState: 'pending' }),
			__bridgePresent: true,
		} as never);
		expect(await page.findByRole('alert')).toHaveTextContent(/could not load passkeys/i);
		expect(page.getByText(/awaiting administrator approval/i)).toBeVisible();
		expect(page.queryByText(/no passkeys/i)).toBeNull();
	});

	it('DENIED: neutral "Not available" + ask-admin helper, no danger styling', () => {
		const { getByText } = render(SettingsPage, {
			__offlineCaps: caps({ approvalState: 'denied' }),
			__bridgePresent: true,
		} as never);
		expect(getByText(/not available/i)).toBeTruthy();
		expect(getByText(/ask your administrator/i)).toBeTruthy();
	});

	it("REVOKED: reassure-don't-alarm — \"your mail is safe and fully available online\"", () => {
		const { getByText } = render(SettingsPage, {
			__offlineCaps: caps({ approvalState: 'revoked' }),
			__bridgePresent: true,
		} as never);
		expect(getByText(/your mail is safe and fully available online/i)).toBeTruthy();
	});

	it('PLAIN BROWSER: honest capability statement + get-app link (not an error)', () => {
		// Both the reason text and the get-app link contain "desktop or mobile app";
		// use getAllByText since there are legitimately two matching elements.
		Reflect.deleteProperty(window, 'setjoinNative');
		const { getAllByText, queryByRole } = render(SettingsPage);
		expect(queryByRole('switch', { name: /cache mail on this device/i })).toBeNull();
		expect(getAllByText(/desktop or mobile app/i).length).toBeGreaterThan(0);
		expect(queryByRole('alert')).toBeNull();
	});

	it('turns on a registered opted-out device and publishes the allowed policy immediately', async () => {
		jmapSession.set({ username: 'alice@example.com', effectiveCapabilities: { offline: deviceCaps(false, false) } } as unknown as JmapSession);
		const writes: unknown[] = [];
		vi.stubGlobal('fetch', vi.fn(async (url: string, init: RequestInit) => {
			if (url === '/auth/webauthn/credentials' && (init?.method ?? 'GET') === 'GET') {
				return Response.json({ credentials: [] });
			}
			if (url === '/api/user/offline/sync-preferences') {
				writes.push(JSON.parse(String(init.body)));
				return Response.json({ effectiveCapabilities: { offline: deviceCaps(true, true) } });
			}
			return Response.json({});
		}));
		const page = render(SettingsPage, { __bridgePresent: true } as never);
		const toggle = await page.findByRole('switch', { name: /cache mail on this device/i });
		expect(toggle).not.toBeChecked();
		await fireEvent.click(toggle);
		await vi.waitFor(() => expect(writes).toEqual([{ optIn: true }]));
		await vi.waitFor(() => expect(get(jmapSession)?.effectiveCapabilities?.offline).toEqual(deviceCaps(true, true)));
		expect(page.getByText(/offline mail on/i)).toBeVisible();
	});
	it.each(['before', 'during'])('reverts the switch if the device changes %s the opt-in write', async (when) => {
		let deviceId = '4242';
		Object.defineProperty(window, 'setjoinNative', { configurable: true, value: {
			version: 2, capabilities: ['secureStore'], secureStore: { get: async () => deviceId }
		} });
		const write = vi.spyOn(client, 'offlineOptIn').mockImplementation(async () => {
			deviceId = '4243';
			return { effectiveCapabilities: { apps: {}, features: {}, offline: deviceCaps(false, false) } };
		});
		const session = get(jmapSession);
		const page = render(SettingsPage, { __bridgePresent: true } as never);
		const toggle = page.getByRole('switch', { name: /cache mail on this device/i });
		await vi.waitFor(() => expect(toggle).toBeEnabled());
		expect(toggle).toBeChecked();
		if (when === 'before') deviceId = '4243';
		await fireEvent.click(toggle);

		expect(await page.findByRole('alert')).toBeVisible();
		expect(toggle).toBeChecked();
		expect(toggle).toBeEnabled();
		expect(write).toHaveBeenCalledTimes(when === 'before' ? 0 : 1);
		expect(get(jmapSession)).toBe(session);
	});

	it('ALLOWED: BZ100/409 opt-in error surfaces inline alert + reverts switch', async () => {
		vi.spyOn(client, 'offlineOptIn').mockRejectedValue(new Error('conflict'));
		const { getByRole, findByRole } = render(SettingsPage, {
			__offlineCaps: caps({ allowed: true, approvalState: 'approved' }),
			__bridgePresent: true,
		} as never);
		const sw = getByRole('switch', { name: /cache mail on this device/i });
		// Switch starts checked (offlineOptedIn = true); click to opt-out triggers error
		await vi.waitFor(() => expect(sw).toBeEnabled());
		await fireEvent.click(sw);
		// Inline role="alert" must appear with the error message
		const alert = await findByRole('alert');
		expect(alert.textContent).toBeTruthy();
		// Switch should be reverted — still present (not removed from DOM)
		expect(getByRole('switch', { name: /cache mail on this device/i })).toBeChecked();
	});
});
