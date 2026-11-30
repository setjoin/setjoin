import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { get } from 'svelte/store';
import {
	isPushSupported,
	permissionState,
	enablePushNotifications,
	registerNativePush,
} from './subscribe';
import { DEFAULT_TIMEOUT_MS } from '$lib/http';
import { peekDpopKey, peekDpopKeySync, accessTokenForProofs, recoverAccessTokenForProofs } from '$lib/auth/dpop';
import { touRemediation } from '$lib/stores/touRemediation';
import type { SetjoinNativeBridge } from '$lib/native/types';

vi.mock('$lib/auth/dpop', () => ({
	peekDpopKey: vi.fn(),
	peekDpopKeySync: vi.fn(),
	accessTokenForProofs: vi.fn(() => null),
	recoverAccessTokenForProofs: vi.fn(),
}));

beforeEach(() => {
	vi.mocked(peekDpopKey).mockReset().mockResolvedValue(null);
	vi.mocked(peekDpopKeySync).mockReset().mockReturnValue(undefined);
	vi.mocked(accessTokenForProofs).mockReset().mockReturnValue(null);
	vi.mocked(recoverAccessTokenForProofs).mockReset();
	touRemediation.set({ pending: false });
});

afterEach(() => {
	vi.useRealTimers();
	vi.unstubAllGlobals();
	delete (window as { setjoinNative?: unknown }).setjoinNative;
});

function nativeShell(overrides: Partial<SetjoinNativeBridge> = {}, ua = 'ArkWeb/OpenHarmony') {
	window.setjoinNative = {
		version: 1,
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

	it('POSTs provider+token+device_public_key to /auth/device/register', async () => {
		const fetchMock = vi.fn().mockResolvedValue({ ok: true });
		vi.stubGlobal('fetch', fetchMock);
		nativeShell();

		expect(await registerNativePush()).toBe(true);

		const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
		expect(url).toBe('/auth/device/register');
		const body = JSON.parse(init.body as string);
		expect(body.provider).toBe('hms'); // OpenHarmony UA
		expect(body.push_token).toBe('os-push-token');
		expect(body.device_public_key).toBe('04deadbeef');
	});

	it('recovers from a DPoP admission 401 and replays with the recovered token', async () => {
		const sign = vi.fn().mockResolvedValue('signed-proof');
		vi.mocked(peekDpopKey).mockResolvedValue({ jwk: { kty: 'EC' } as JsonWebKey, sign });
		vi.mocked(accessTokenForProofs)
			.mockReturnValueOnce(null)
			.mockReturnValueOnce('recovered-tok');
		vi.mocked(recoverAccessTokenForProofs).mockResolvedValueOnce('recovered-tok');
		const fetchMock = vi.fn()
			.mockResolvedValueOnce(
				new Response(JSON.stringify({ code: 'dpop_admission', detail: 'Token binding failed' }), {
					status: 401,
					headers: { 'content-type': 'application/problem+json' },
				})
			)
			.mockResolvedValueOnce({ ok: true, status: 200 });
		vi.stubGlobal('fetch', fetchMock);
		nativeShell();

		expect(await registerNativePush()).toBe(true);
		expect(recoverAccessTokenForProofs).toHaveBeenCalledTimes(1);
		expect(sign).toHaveBeenCalledTimes(2);
		expect(fetchMock).toHaveBeenCalledTimes(2);
	});

	it('returns false without throwing or redirecting on 401/403/500 responses', async () => {
		const redirects: string[] = [];
		const loc = {
			host: 'localhost:5173',
			get href() { return 'http://localhost:5173/'; },
			set href(v: string) { redirects.push(v); },
		};
		vi.stubGlobal('window', { ...window, location: loc });
		vi.stubGlobal('location', loc);

		for (const status of [401, 403, 500]) {
			vi.stubGlobal(
				'fetch',
				vi.fn().mockResolvedValue(new Response(JSON.stringify({ detail: 'denied' }), { status }))
			);
			nativeShell();
			await expect(registerNativePush()).resolves.toBe(false);
		}
		expect(redirects).toEqual([]);
	});

	it('aborts on timeout and returns false without throwing', async () => {
		vi.useFakeTimers();
		vi.stubGlobal(
			'fetch',
			vi.fn((_url: string, init?: RequestInit) =>
				new Promise((_resolve, reject) => {
					init?.signal?.addEventListener(
						'abort',
						() => reject(new DOMException('The operation was aborted.', 'AbortError')),
						{ once: true }
					);
				})
			)
		);
		nativeShell();

		const pending = registerNativePush();
		await vi.advanceTimersByTimeAsync(DEFAULT_TIMEOUT_MS);

		await expect(pending).resolves.toBe(false);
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

describe('enablePushNotifications (only ever called from a user click)', () => {
	it('returns unsupported without touching any push API when unsupported', async () => {
		expect(await enablePushNotifications()).toBe('unsupported');
	});

	it('prompts, subscribes, and registers the device on success', async () => {
		const requestPermission = vi.fn().mockResolvedValue('granted');
		const subscription = { endpoint: 'https://push.example/x', keys: { p256dh: 'a', auth: 'b' } };
		const subscribe = vi.fn().mockResolvedValue(subscription);
		const getSubscription = vi.fn().mockResolvedValue(null);

		vi.stubGlobal('Notification', { permission: 'default', requestPermission });
		vi.stubGlobal('window', { ...window, PushManager: class {} });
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
		const registerCall = fetchMock.mock.calls.find(([url]) => url === '/auth/device/register')!;
		const body = JSON.parse((registerCall[1] as RequestInit).body as string);
		expect(body.provider).toBe('webpush');
		expect(JSON.parse(body.push_token)).toEqual(subscription);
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
	});

	function stubGrantedPushBrowser(redirects?: string[]) {
		const subscription = { endpoint: 'https://push.example/x', keys: { p256dh: 'a', auth: 'b' } };
		const loc = redirects
			? {
				host: 'localhost:5173',
				get href() { return 'http://localhost:5173/'; },
				set href(v: string) { redirects.push(v); },
			}
			: window.location;
		vi.stubGlobal('Notification', { permission: 'granted', requestPermission: vi.fn() });
		vi.stubGlobal('window', { ...window, location: loc, PushManager: class {} });
		if (redirects) vi.stubGlobal('location', loc);
		vi.stubGlobal('navigator', {
			...navigator,
			serviceWorker: {
				ready: Promise.resolve({
					pushManager: {
						getSubscription: vi.fn().mockResolvedValue(subscription),
						subscribe: vi.fn(),
					},
				}),
			},
			userAgent: 'vitest',
		});
		vi.stubGlobal('atob', (s: string) => Buffer.from(s, 'base64').toString('binary'));
	}

	it('recovers from DPoP admission 401 on vapid-key and device/register without redirecting', async () => {
		const redirects: string[] = [];
		stubGrantedPushBrowser(redirects);

		const sign = vi.fn().mockResolvedValue('dpop-proof');
		vi.mocked(peekDpopKey).mockResolvedValue({ jwk: { kty: 'EC' } as JsonWebKey, sign });
		vi.mocked(accessTokenForProofs).mockReturnValue('recovered-tok');
		vi.mocked(recoverAccessTokenForProofs).mockResolvedValue('recovered-tok');

		let vapidCalls = 0;
		let registerCalls = 0;
		vi.stubGlobal('fetch', vi.fn((url: string) => {
			if (url === '/auth/push/vapid-key') {
				vapidCalls += 1;
				if (vapidCalls === 1) {
					return Promise.resolve(
						new Response(JSON.stringify({ code: 'dpop_admission' }), {
							status: 401,
							headers: { 'content-type': 'application/problem+json' },
						})
					);
				}
				return Promise.resolve({ ok: true, status: 200, json: async () => ({ vapid_public_key: 'abcd' }) });
			}
			if (url === '/auth/device/register') {
				registerCalls += 1;
				if (registerCalls === 1) {
					return Promise.resolve(
						new Response(JSON.stringify({ code: 'dpop_admission' }), {
							status: 401,
							headers: { 'content-type': 'application/problem+json' },
						})
					);
				}
				return Promise.resolve({ ok: true, status: 200 });
			}
			throw new Error('unexpected fetch ' + url);
		}));

		await expect(enablePushNotifications()).resolves.toBe('granted');
		expect(vapidCalls).toBe(2);
		expect(registerCalls).toBe(2);
		expect(recoverAccessTokenForProofs).toHaveBeenCalledTimes(2);
		expect(redirects).toEqual([]);
	});

	it('does not redirect on unrecoverable 401 and routes 403 terms remediation', async () => {
		const redirects: string[] = [];
		stubGrantedPushBrowser(redirects);

		vi.stubGlobal(
			'fetch',
			vi.fn().mockResolvedValue(
				new Response(JSON.stringify({ detail: 'unauthorized' }), { status: 401 })
			)
		);
		await expect(enablePushNotifications()).rejects.toThrow('Session expired');
		expect(redirects).toEqual([]);

		vi.stubGlobal(
			'fetch',
			vi.fn().mockResolvedValue(
				new Response(JSON.stringify({ remediation: 'terms', remediation_tou_id: 9 }), {
					status: 403,
					headers: { 'content-type': 'application/json' },
				})
			)
		);
		await expect(enablePushNotifications()).rejects.toThrow('Terms of use acceptance required');
		expect(get(touRemediation)).toEqual({ pending: true, touId: 9 });
		expect(redirects).toEqual([]);
	});

	it('preserves exact error messages on vapid-key and device/register server failures', async () => {
		stubGrantedPushBrowser();

		vi.stubGlobal(
			'fetch',
			vi.fn().mockResolvedValue(new Response('not configured', { status: 503 }))
		);
		await expect(enablePushNotifications()).rejects.toThrow('push not configured on this server');

		vi.stubGlobal('fetch', vi.fn((url: string) => {
			if (url === '/auth/push/vapid-key') {
				return Promise.resolve({ ok: true, status: 200, json: async () => ({ vapid_public_key: 'abcd' }) });
			}
			return Promise.resolve(new Response('bad gateway', { status: 502 }));
		}));
		await expect(enablePushNotifications()).rejects.toThrow('failed to register push subscription');
	});

	it('aborts and rejects when vapid-key request times out', async () => {
		vi.useFakeTimers();
		stubGrantedPushBrowser();

		vi.stubGlobal(
			'fetch',
			vi.fn((_url: string, init?: RequestInit) =>
				new Promise((_resolve, reject) => {
					init?.signal?.addEventListener(
						'abort',
						() => reject(new DOMException('The operation was aborted.', 'AbortError')),
						{ once: true }
					);
				})
			)
		);

		const pending = enablePushNotifications();
		const settled = pending.then(() => null, (err: unknown) => err);
		await vi.advanceTimersByTimeAsync(DEFAULT_TIMEOUT_MS);
		const caught = await settled;

		expect(caught).toBeInstanceOf(DOMException);
		expect((caught as Error).name).toBe('AbortError');
	});
});
