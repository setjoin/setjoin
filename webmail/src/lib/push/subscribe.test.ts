import { describe, it, expect, vi, afterEach } from 'vitest';
import { getOrCreateDpopKey, resetDpopKey } from '$lib/auth/dpop';
import { DEFAULT_TIMEOUT_MS } from '$lib/http';
import * as mailLogin from '$lib/offline/mailLogin';
import {
	isPushSupported,
	permissionState,
	readPushStatus,
	enablePushNotifications,
	registerNativePush,
} from './subscribe';
import type { SetjoinNativeBridge } from '$lib/native/types';

afterEach(async () => {
	vi.useRealTimers();
	vi.restoreAllMocks();
	await resetDpopKey();
	vi.unstubAllGlobals();
	delete (window as { setjoinNative?: unknown }).setjoinNative;
});

function nativeShell(overrides: Partial<SetjoinNativeBridge> = {}, ua = 'ArkWeb/OpenHarmony') {
	window.setjoinNative = {
		version: 2,
		capabilities: ['push'],
		pushRegister: vi.fn().mockResolvedValue('os-push-token'),
		pushDevicePublicKey: vi.fn().mockResolvedValue('04deadbeef'),
		...overrides,
	} as unknown as SetjoinNativeBridge;
	vi.stubGlobal('navigator', { ...navigator, userAgent: ua });
}

describe('registerNativePush (native shell push-MFA)', () => {
	it('no-ops on web (no native bridge)', async () => {
		const fetchMock = vi.fn();
		vi.stubGlobal('fetch', fetchMock);
		expect(await registerNativePush()).toBe(false);
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('no-ops when the shell lacks the push capability', async () => {
		const fetchMock = vi.fn();
		vi.stubGlobal('fetch', fetchMock);
		nativeShell({ capabilities: ['secureStore'] as SetjoinNativeBridge['capabilities'] });
		expect(await registerNativePush()).toBe(false);
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('skips registration when the push token is not available yet', async () => {
		const fetchMock = vi.fn();
		vi.stubGlobal('fetch', fetchMock);
		nativeShell({ pushRegister: vi.fn().mockResolvedValue(null) });
		expect(await registerNativePush()).toBe(false);
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('does not upload native credentials if the login ends during the key read', async () => {
		const login = new AbortController();
		vi.spyOn(mailLogin, 'mailLoginSignal').mockReturnValue(login.signal);
		const fetchMock = vi.fn().mockResolvedValue({ ok: true });
		vi.stubGlobal('fetch', fetchMock);
		const pushDevicePublicKey = vi.fn(async () => {
			login.abort();
			return '04deadbeef';
		});
		nativeShell({ pushDevicePublicKey });

		await expect(registerNativePush()).resolves.toBe(false);
		expect(pushDevicePublicKey).toHaveBeenCalledOnce();
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('registers the native token and public key with the bound session proof', async () => {
		await getOrCreateDpopKey();
		const fetchMock = vi.fn().mockResolvedValue({ ok: true });
		vi.stubGlobal('fetch', fetchMock);
		nativeShell();

		expect(await registerNativePush()).toBe(true);

		const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
		expect(url).toBe('/auth/device/register');
		expect(init.credentials).toBe('include');
		expect(new Headers(init.headers).get('DPoP')).toBeTruthy();
		const body = JSON.parse(init.body as string);
		expect(body.provider).toBe('hms'); // OpenHarmony UA
		expect(body.push_token).toBe('os-push-token');
		expect(body.device_public_key).toBe('04deadbeef');
	});

	it('cancels a pending native upload and ignores a late success on logout', async () => {
		const login = new AbortController();
		vi.spyOn(mailLogin, 'mailLoginSignal').mockReturnValue(login.signal);
		nativeShell();
		const fetchMock = vi.fn(async (_url: string, _init: RequestInit) => {
			login.abort();
			return new Response(null, { status: 200 });
		});
		vi.stubGlobal('fetch', fetchMock);

		await expect(registerNativePush()).resolves.toBe(false);
		expect(fetchMock).toHaveBeenCalledOnce();
		expect(fetchMock.mock.calls[0][1].signal?.aborted).toBe(true);
	});

	it('reports a refused native registration without redirecting the shell', async () => {
		nativeShell();
		const location = { href: '/inbox' };
		vi.stubGlobal('window', { ...window, location });
		const fetch = vi.fn().mockResolvedValue(new Response(null, { status: 401 }));
		vi.stubGlobal('fetch', fetch);

		await expect(registerNativePush()).resolves.toBe(false);
		expect(fetch).toHaveBeenCalledOnce();
		expect(location.href).toBe('/inbox');
	});

	it('returns false instead of rejecting when a native bridge read throws', async () => {
		const fetchMock = vi.fn();
		vi.stubGlobal('fetch', fetchMock);
		nativeShell({ pushRegister: vi.fn().mockRejectedValue(new Error('bridge failed')) });
		expect(await registerNativePush()).toBe(false);
		expect(fetchMock).not.toHaveBeenCalled();
	});
});

describe('permissionState (H5 binding: must never prompt)', () => {
	it('reports unsupported when Notification/PushManager/serviceWorker are absent', () => {
		expect(isPushSupported()).toBe(false);
		expect(permissionState()).toBe('unsupported');
	});

	it('maps Notification.permission to the 3 states without calling requestPermission', () => {
		const requestPermission = vi.fn();
		vi.stubGlobal('Notification', { permission: 'granted', requestPermission });
		vi.stubGlobal('window', { ...window, PushManager: class {} });
		vi.stubGlobal('navigator', { ...navigator, serviceWorker: {} });

		expect(permissionState()).toBe('granted');
		expect(requestPermission).not.toHaveBeenCalled();
	});

	it('maps denied', () => {
		vi.stubGlobal('Notification', { permission: 'denied', requestPermission: vi.fn() });
		vi.stubGlobal('window', { ...window, PushManager: class {} });
		vi.stubGlobal('navigator', { ...navigator, serviceWorker: {} });
		expect(permissionState()).toBe('denied');
	});

	it('maps the browser default to not-asked', () => {
		vi.stubGlobal('Notification', { permission: 'default', requestPermission: vi.fn() });
		vi.stubGlobal('window', { ...window, PushManager: class {} });
		vi.stubGlobal('navigator', { ...navigator, serviceWorker: {} });
		expect(permissionState()).toBe('not-asked');
	});
});

describe('readPushStatus (read-only permission + subscription status)', () => {
	function stubPush(opts: {
		permission: NotificationPermission;
		runningSubscription?: unknown;
		getRegistration?: () => Promise<unknown>;
	}) {
		const requestPermission = vi.fn();
		vi.stubGlobal('Notification', {
			permission: opts.permission,
			requestPermission
		});
		vi.stubGlobal('window', { ...window, PushManager: class {} });
		vi.stubGlobal('navigator', {
			...navigator,
			serviceWorker: {
				getRegistration:
					opts.getRegistration ??
					(async () => ({
						pushManager: {
							getSubscription: async () => opts.runningSubscription ?? null
						}
					}))
			}
		});
		return requestPermission;
	}

	it('reports unsupported and denied without reading a subscription or prompting', async () => {
		expect(await readPushStatus()).toEqual({ permission: 'unsupported', subscribed: false });

		const requestPermission = stubPush({ permission: 'denied' });
		expect(await readPushStatus()).toEqual({ permission: 'denied', subscribed: false });
		expect(requestPermission).not.toHaveBeenCalled();
	});

	it('distinguishes granted with and without a subscription without prompting', async () => {
		const requestPermission = stubPush({ permission: 'granted', runningSubscription: null });
		expect(await readPushStatus()).toEqual({ permission: 'granted', subscribed: false });
		expect(requestPermission).not.toHaveBeenCalled();

		const withSub = stubPush({
			permission: 'granted',
			runningSubscription: { endpoint: 'https://push.example/sub' }
		});
		expect(await readPushStatus()).toEqual({ permission: 'granted', subscribed: true, registered: false });
		expect(withSub).not.toHaveBeenCalled();
	});

	it('fails closed to not subscribed when the registration or subscription read throws', async () => {
		stubPush({
			permission: 'granted',
			getRegistration: async () => {
				throw new Error('sw unavailable');
			}
		});
		expect(await readPushStatus()).toEqual({ permission: 'granted', subscribed: false });
	});
});

describe('enablePushNotifications (only ever called from a user click)', () => {
	it('returns unsupported without touching any push API when unsupported', async () => {
		expect(await enablePushNotifications()).toBe('unsupported');
	});

	it('stops before VAPID discovery if the login ends during the permission prompt', async () => {
		const login = new AbortController();
		vi.spyOn(mailLogin, 'mailLoginSignal').mockReturnValue(login.signal);
		const requestPermission = vi.fn().mockResolvedValue('granted');
		const fetchMock = vi.fn();
		vi.stubGlobal('Notification', { permission: 'default', requestPermission });
		vi.stubGlobal('PushManager', class {});
		vi.stubGlobal('navigator', { serviceWorker: {} });
		vi.stubGlobal('fetch', fetchMock);

		const pending = enablePushNotifications();
		login.abort();
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
		expect(requestPermission).toHaveBeenCalledOnce();
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('does not subscribe or upload after logout during the subscription lookup', async () => {
		const login = new AbortController();
		vi.spyOn(mailLogin, 'mailLoginSignal').mockReturnValue(login.signal);
		const getSubscription = vi.fn(async () => {
			login.abort();
			return null;
		});
		const subscribe = vi.fn();
		const fetchMock = vi.fn().mockResolvedValue(Response.json({ vapid_public_key: 'abcd' }));
		vi.stubGlobal('Notification', { permission: 'granted' });
		vi.stubGlobal('PushManager', class {});
		vi.stubGlobal('navigator', {
			serviceWorker: { ready: Promise.resolve({ pushManager: { getSubscription, subscribe } }) },
		});
		vi.stubGlobal('fetch', fetchMock);

		await expect(enablePushNotifications()).rejects.toMatchObject({ name: 'AbortError' });
		expect(getSubscription).toHaveBeenCalledOnce();
		expect(subscribe).not.toHaveBeenCalled();
		expect(fetchMock).toHaveBeenCalledOnce();
	});

	it('prompts, subscribes, and authenticates both push requests', async () => {
		await getOrCreateDpopKey();
		const requestPermission = vi.fn().mockResolvedValue('granted');
		const subscription = { endpoint: 'https://push.example/x', keys: { p256dh: 'a', auth: 'b' } };
		const subscribe = vi.fn().mockResolvedValue(subscription);
		const getSubscription = vi.fn().mockResolvedValue(null);

		vi.stubGlobal('Notification', { permission: 'default', requestPermission });
		vi.stubGlobal('PushManager', class {});
		vi.stubGlobal('navigator', {
			...navigator,
			serviceWorker: { ready: Promise.resolve({ pushManager: { getSubscription, subscribe } }) },
			userAgent: 'vitest',
		});
		vi.stubGlobal('atob', (s: string) => Buffer.from(s, 'base64').toString('binary'));

		const fetchMock = vi.fn((url: string, _init?: RequestInit) => {
			if (url === '/auth/push/vapid-key') {
				return Promise.resolve({ ok: true, json: async () => ({ vapid_public_key: 'abcd' }) });
			}
			if (url === '/auth/device/register') {
				return Promise.resolve({ ok: true });
			}
			throw new Error('unexpected fetch ' + url);
		});
		vi.stubGlobal('fetch', fetchMock);

		const result = await enablePushNotifications();

		expect(result).toBe('granted');
		expect(requestPermission).toHaveBeenCalledOnce();
		expect(subscribe).toHaveBeenCalledOnce();
		expect(fetchMock.mock.calls.map(([url]) => url)).toEqual(['/auth/push/vapid-key', '/auth/device/register']);
		for (const [, init] of fetchMock.mock.calls) {
			expect(init?.credentials).toBe('include');
			expect(new Headers(init?.headers).get('DPoP')).toBeTruthy();
		}
		const registerCall = fetchMock.mock.calls.find(([url]) => url === '/auth/device/register')!;
		const body = JSON.parse((registerCall[1] as RequestInit).body as string);
		expect(body.provider).toBe('webpush');
		expect(JSON.parse(body.push_token)).toEqual(subscription);
	});

	it.each([
		['/auth/push/vapid-key', 'push not configured on this server'],
		['/auth/device/register', 'failed to register push subscription'],
	])('reports a failure from %s with the request ID', async (endpoint, message) => {
		vi.stubGlobal('Notification', { permission: 'granted' });
		vi.stubGlobal('PushManager', class {});
		vi.stubGlobal('navigator', {
			userAgent: 'vitest',
			serviceWorker: { ready: Promise.resolve({ pushManager: { getSubscription: async () => ({}) } }) },
		});
		vi.stubGlobal('fetch', vi.fn(async (url: string) => url === endpoint
			? new Response(null, { status: 503, headers: { 'x-request-id': 'push-17' } })
			: Response.json({ vapid_public_key: 'abcd' })));

		await expect(enablePushNotifications()).rejects.toMatchObject({ message, status: 503, requestId: 'push-17' });
	});

	it('aborts a stalled VAPID lookup at the request deadline', async () => {
		vi.useFakeTimers();
		vi.stubGlobal('Notification', { permission: 'granted' });
		vi.stubGlobal('PushManager', class {});
		vi.stubGlobal('navigator', { serviceWorker: {} });
		vi.stubGlobal('fetch', (_url: string, init: RequestInit) =>
			new Promise((_resolve, reject) => {
				init.signal?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
			}));

		const result = expect(enablePushNotifications()).rejects.toMatchObject({ name: 'AbortError' });
		await vi.advanceTimersByTimeAsync(DEFAULT_TIMEOUT_MS);
		await result;
	});

	it('returns denied (not throw) when the user dismisses the native prompt', async () => {
		vi.stubGlobal('Notification', { permission: 'default', requestPermission: vi.fn().mockResolvedValue('denied') });
		vi.stubGlobal('window', { ...window, PushManager: class {} });
		vi.stubGlobal('navigator', { ...navigator, serviceWorker: {} });

		expect(await enablePushNotifications()).toBe('denied');
	});

	it('reuses an existing subscription instead of creating a duplicate', async () => {
		const existing = { endpoint: 'https://push.example/existing' };
		const subscribe = vi.fn();
		const getSubscription = vi.fn().mockResolvedValue(existing);

		vi.stubGlobal('Notification', { permission: 'granted', requestPermission: vi.fn() });
		vi.stubGlobal('window', { ...window, PushManager: class {} });
		vi.stubGlobal('navigator', {
			...navigator,
			serviceWorker: { ready: Promise.resolve({ pushManager: { getSubscription, subscribe } }) },
			userAgent: 'vitest',
		});
		vi.stubGlobal('atob', (s: string) => Buffer.from(s, 'base64').toString('binary'));
		vi.stubGlobal('fetch', vi.fn((url: string) => {
			if (url === '/auth/push/vapid-key') return Promise.resolve({ ok: true, json: async () => ({ vapid_public_key: 'abcd' }) });
			return Promise.resolve({ ok: true });
		}));

		expect(await enablePushNotifications()).toBe('granted');
		expect(subscribe).not.toHaveBeenCalled();
		expect(await readPushStatus()).toMatchObject({ subscribed: true, registered: true });

		vi.stubGlobal('fetch', vi.fn(async (url: string) => url === '/auth/device/register'
			? new Response(null, { status: 503 })
			: Response.json({ vapid_public_key: 'abcd' })));
		await expect(enablePushNotifications()).rejects.toThrow('failed to register push subscription');
		expect(await readPushStatus()).toEqual({ permission: 'granted', subscribed: true, registered: false });
	});
});
