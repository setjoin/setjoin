import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { stubFetchRoutes } from '$lib/test-utils';
import { DEFAULT_TIMEOUT_MS } from '$lib/http';
import { peekDpopKey, peekDpopKeySync, accessTokenForProofs, recoverAccessTokenForProofs } from '$lib/auth/dpop';
import { installWipeHandler, installCapsHandler } from './wipe';
import { __handleRawMessage } from '../jmap/websocket';
import { offline } from './state.svelte';

vi.mock('$lib/auth/dpop', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/auth/dpop')>();
	return {
		...actual,
		peekDpopKey: vi.fn(),
		peekDpopKeySync: vi.fn(),
		accessTokenForProofs: vi.fn(() => null),
		recoverAccessTokenForProofs: vi.fn(),
	};
});

beforeEach(() => {
	vi.mocked(peekDpopKey).mockReset().mockResolvedValue(null);
	vi.mocked(peekDpopKeySync).mockReset().mockReturnValue(undefined);
	vi.mocked(accessTokenForProofs).mockReset().mockReturnValue(null);
	vi.mocked(recoverAccessTokenForProofs).mockReset();
	delete (window as { setjoinNative?: unknown }).setjoinNative;
	offline.capsAllowed = false;
	offline.watermarkEnabled = false;
	// The default postAck fires a keepalive POST /api/offline/wipe-ack.
	stubFetchRoutes([['/api/offline/wipe-ack', {}]]);
});

afterEach(() => {
	vi.useRealTimers();
	vi.restoreAllMocks();
});

// Build a native bridge mock that reports a given device_id from secureStore
// and a spyable db.wipe. deviceId undefined → secureStore has no device_id (a
// device that cannot identify itself, e.g. mid-enrollment).
function nativeBridge(deviceId: number | undefined, wipe = vi.fn().mockResolvedValue(undefined)) {
	window.setjoinNative = {
		// version: BRIDGE_VERSION — the native facade asserts the whole-bridge
		// version contract, so the fixture declares the compiled-against version.
		version: 1, capabilities: ['mailDb', 'secureStore'],
		secureStore: {
			get: async (k: string) => (k === 'device_id' && deviceId != null ? String(deviceId) : null),
			set: async () => {}, remove: async () => {},
		},
		db: { open: async () => {}, exec: async () => 0, query: async () => [], wipe, sizeBytes: async () => 0, freeBytes: async () => 0 },
	} as unknown as import('../native/types').SetjoinNativeBridge;
	return wipe;
}

// A few microtask flushes: the handler now awaits secureStore.get before deciding.
async function flush() {
	for (let i = 0; i < 4; i++) await Promise.resolve();
}

describe('offline.wipe self-wipe (offline-core mail store target)', () => {
	it('wipes + logs out when the push targets THIS device (deviceId matches own device_id)', async () => {
		const wipe = nativeBridge(1);
		const logout = vi.fn();
		const off = installWipeHandler({ logout });
		__handleRawMessage(JSON.stringify({ type: 'offline.wipe', deviceId: 1 }));
		await flush();
		expect(wipe).toHaveBeenCalledWith('mail');
		expect(logout).toHaveBeenCalledOnce();
		off();
	});

	it('does NOT wipe/ack/logout on a SIBLING device (push targets a different deviceId)', async () => {
		const wipe = nativeBridge(2); // this device is #2
		const postAck = vi.fn().mockResolvedValue(undefined);
		const logout = vi.fn();
		const off = installWipeHandler({ logout, postAck });
		__handleRawMessage(JSON.stringify({ type: 'offline.wipe', deviceId: 1 })); // admin targeted #1
		await flush();
		expect(wipe).not.toHaveBeenCalled();
		expect(postAck).not.toHaveBeenCalled();
		expect(logout).not.toHaveBeenCalled();
		off();
	});

	it('all-devices wipe (no deviceId in payload) fires everywhere, regardless of own id', async () => {
		const wipe = nativeBridge(7);
		const logout = vi.fn();
		const off = installWipeHandler({ logout });
		__handleRawMessage(JSON.stringify({ type: 'offline.wipe' })); // no deviceId = wipe all
		await flush();
		expect(wipe).toHaveBeenCalledWith('mail');
		expect(logout).toHaveBeenCalledOnce();
		off();
	});

	it('targeted wipe on a device that cannot read its own id: no-op (fail closed against over-wipe)', async () => {
		const wipe = nativeBridge(undefined); // no device_id in secureStore
		const logout = vi.fn();
		const off = installWipeHandler({ logout });
		__handleRawMessage(JSON.stringify({ type: 'offline.wipe', deviceId: 1 }));
		await flush();
		expect(wipe).not.toHaveBeenCalled();
		expect(logout).not.toHaveBeenCalled();
		off();
	});

	it('plain browser (no bridge): all-devices wipe still logs out', async () => {
		const logout = vi.fn();
		const off = installWipeHandler({ logout });
		__handleRawMessage(JSON.stringify({ type: 'offline.wipe' })); // wipe-all reaches browser sessions too
		await flush();
		expect(logout).toHaveBeenCalledOnce();
		off();
	});

	it('logs out even if the native wipe rejects (best-effort; durable deny is server-side)', async () => {
		const wipe = vi.fn().mockRejectedValue(new Error('bridge error'));
		nativeBridge(1, wipe);
		const logout = vi.fn();
		const off = installWipeHandler({ logout });
		__handleRawMessage(JSON.stringify({ type: 'offline.wipe', deviceId: 1 }));
		await flush();
		expect(logout).toHaveBeenCalledOnce();
		off();
	});

	it('fires postAck with deviceId from push payload (server wipe_acked_at telemetry)', async () => {
		nativeBridge(42);
		const postAck = vi.fn().mockResolvedValue(undefined);
		const logout = vi.fn();
		const off = installWipeHandler({ logout, postAck });
		__handleRawMessage(JSON.stringify({ type: 'offline.wipe', deviceId: 42 }));
		await flush();
		expect(postAck).toHaveBeenCalledWith(42);
		expect(logout).toHaveBeenCalledOnce();
		off();
	});

	it('default postAck sends keepalive POST with DPoP proof and recovers from dpop_admission 401', async () => {
		nativeBridge(42);
		const sign = vi.fn().mockResolvedValue('wipe-dpop-proof');
		vi.mocked(peekDpopKey).mockResolvedValue({ jwk: { kty: 'EC' } as JsonWebKey, sign });
		vi.mocked(accessTokenForProofs)
			.mockReturnValueOnce(null)
			.mockReturnValueOnce('recovered-tok');
		vi.mocked(recoverAccessTokenForProofs).mockResolvedValueOnce('recovered-tok');

		const fetchMock = vi.fn()
			.mockResolvedValueOnce(
				new Response(JSON.stringify({ code: 'dpop_admission' }), {
					status: 401,
					headers: { 'content-type': 'application/problem+json' },
				})
			)
			.mockResolvedValueOnce({ ok: true, status: 200 });
		vi.stubGlobal('fetch', fetchMock);

		const logout = vi.fn();
		const off = installWipeHandler({ logout });
		__handleRawMessage(JSON.stringify({ type: 'offline.wipe', deviceId: 42 }));
		await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));

		expect(logout).toHaveBeenCalledOnce();
		expect(recoverAccessTokenForProofs).toHaveBeenCalledTimes(1);
		const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
		expect(url).toBe('/api/offline/wipe-ack');
		expect(init.method).toBe('POST');
		expect(init.keepalive).toBe(true);
		expect(init.credentials).toBe('include');
		expect(new Headers(init.headers).get('DPoP')).toBe('wipe-dpop-proof');
		off();
	});

	it('default postAck logs and still logs out without redirecting on 401/500 or timeout', async () => {
		nativeBridge(42);
		const redirects: string[] = [];
		const originalLoc = window.location;
		Object.defineProperty(window, 'location', {
			value: {
				host: 'localhost:5173',
				get href() { return 'http://localhost:5173/'; },
				set href(v: string) { redirects.push(v); },
			},
			configurable: true,
		});
		const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

		try {
			vi.stubGlobal(
				'fetch',
				vi.fn().mockResolvedValue(new Response(JSON.stringify({ detail: 'denied' }), { status: 401 }))
			);
			const logout1 = vi.fn();
			const off1 = installWipeHandler({ logout: logout1 });
			__handleRawMessage(JSON.stringify({ type: 'offline.wipe', deviceId: 42 }));
			await vi.waitFor(() => expect(errSpy).toHaveBeenCalledTimes(1));
			expect(logout1).toHaveBeenCalledOnce();
			expect(redirects).toEqual([]);
			off1();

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
			const logout2 = vi.fn();
			const off2 = installWipeHandler({ logout: logout2 });
			__handleRawMessage(JSON.stringify({ type: 'offline.wipe', deviceId: 42 }));
			await vi.advanceTimersByTimeAsync(DEFAULT_TIMEOUT_MS);
			expect(logout2).toHaveBeenCalledOnce();
			expect(errSpy).toHaveBeenCalledTimes(2);
			expect(redirects).toEqual([]);
			off2();
		} finally {
			Object.defineProperty(window, 'location', { value: originalLoc, configurable: true });
		}
	});
});

describe('installCapsHandler: capsChanged → offline state', () => {
	it('does not probe caps in a plain browser without the native offline store', async () => {
		const mockFetch = vi.fn();
		const off = installCapsHandler({ fetch: mockFetch as unknown as typeof fetch });
		await Promise.resolve();
		expect(mockFetch).not.toHaveBeenCalled();
		off();
	});

	it('bootstraps watermark + allowed from initial caps fetch on mount (not just on push)', async () => {
		const mockFetch = vi.fn().mockResolvedValue({
			ok: true,
			json: async () => ({
				allowed: true, watermark: true, approvalState: 'approved',
				maxOfflineDays: 30, wipeOnLogout: 'admin_default', requireApproval: false,
			}),
		});
		const off = installCapsHandler({
			fetch: mockFetch as unknown as typeof fetch,
			available: () => true,
		});
		// No push fired — bootstrap fetch should have applied caps immediately.
		await Promise.resolve(); await Promise.resolve(); await Promise.resolve();
		expect(offline.watermarkEnabled).toBe(true);
		expect(offline.capsAllowed).toBe(true);
		expect(mockFetch).toHaveBeenCalledOnce(); // one call on mount, before any push
		expect(mockFetch).toHaveBeenCalledWith('/api/user/offline/caps', { credentials: 'include' });
		off();
	});

	it('applies allowed + watermark from caps payload on capsChanged', async () => {
		const mockFetch = vi.fn().mockResolvedValue({
			ok: true,
			json: async () => ({
				allowed: true, watermark: true, approvalState: 'approved',
				maxOfflineDays: 30, wipeOnLogout: 'admin_default', requireApproval: false,
			}),
		});
		const off = installCapsHandler({
			fetch: mockFetch as unknown as typeof fetch,
			available: () => true,
		});
		__handleRawMessage(JSON.stringify({ type: 'capsChanged' }));
		// flush the async subscribeControl handler
		await Promise.resolve(); await Promise.resolve(); await Promise.resolve();
		expect(offline.capsAllowed).toBe(true);
		expect(offline.watermarkEnabled).toBe(true);
		off();
	});

	it('sets watermarkEnabled false when watermark field absent', async () => {
		const mockFetch = vi.fn().mockResolvedValue({
			ok: true,
			json: async () => ({
				allowed: true, approvalState: 'approved',
				maxOfflineDays: 7, wipeOnLogout: 'never', requireApproval: false,
			}),
		});
		const off = installCapsHandler({
			fetch: mockFetch as unknown as typeof fetch,
			available: () => true,
		});
		__handleRawMessage(JSON.stringify({ type: 'capsChanged' }));
		await Promise.resolve(); await Promise.resolve(); await Promise.resolve();
		expect(offline.watermarkEnabled).toBe(false);
		off();
	});

	it('ignores a non-ok response (best-effort, state unchanged)', async () => {
		const mockFetch = vi.fn().mockResolvedValue({ ok: false });
		const off = installCapsHandler({
			fetch: mockFetch as unknown as typeof fetch,
			available: () => true,
		});
		__handleRawMessage(JSON.stringify({ type: 'capsChanged' }));
		await Promise.resolve(); await Promise.resolve(); await Promise.resolve();
		expect(offline.capsAllowed).toBe(false);
		expect(offline.watermarkEnabled).toBe(false);
		off();
	});

	it('default fetcher attaches DPoP proof, recovers from dpop_admission 401, and applies caps', async () => {
		const sign = vi.fn().mockResolvedValue('caps-dpop-proof');
		vi.mocked(peekDpopKey).mockResolvedValue({ jwk: { kty: 'EC' } as JsonWebKey, sign });
		vi.mocked(accessTokenForProofs)
			.mockReturnValueOnce(null)
			.mockReturnValueOnce('recovered-tok');
		vi.mocked(recoverAccessTokenForProofs).mockResolvedValueOnce('recovered-tok');

		const fetchMock = vi.fn()
			.mockResolvedValueOnce(
				new Response(JSON.stringify({ code: 'dpop_admission' }), {
					status: 401,
					headers: { 'content-type': 'application/problem+json' },
				})
			)
			.mockResolvedValueOnce({
				ok: true,
				status: 200,
				json: async () => ({
					allowed: true,
					watermark: true,
					approvalState: 'approved',
					maxOfflineDays: 30,
					wipeOnLogout: 'admin_default',
					requireApproval: false,
				}),
			});
		vi.stubGlobal('fetch', fetchMock);

		const off = installCapsHandler({ available: () => true });
		await vi.waitFor(() => expect(offline.capsAllowed).toBe(true));

		expect(offline.watermarkEnabled).toBe(true);
		expect(recoverAccessTokenForProofs).toHaveBeenCalledTimes(1);
		expect(fetchMock).toHaveBeenCalledTimes(2);
		const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
		expect(url).toBe('/api/user/offline/caps');
		expect(new Headers(init.headers).get('DPoP')).toBe('caps-dpop-proof');
		off();
	});

	it('default fetcher keeps state unchanged without redirecting on 401/500 or timeout', async () => {
		const redirects: string[] = [];
		const originalLoc = window.location;
		Object.defineProperty(window, 'location', {
			value: {
				host: 'localhost:5173',
				get href() { return 'http://localhost:5173/'; },
				set href(v: string) { redirects.push(v); },
			},
			configurable: true,
		});

		try {
			for (const status of [401, 403, 500]) {
				const fetchMock = vi.fn().mockResolvedValue(
					new Response(JSON.stringify({ detail: 'error' }), { status })
				);
				vi.stubGlobal('fetch', fetchMock);
				const off = installCapsHandler({ available: () => true });
				await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
				await flush();
				expect(offline.capsAllowed).toBe(false);
				expect(offline.watermarkEnabled).toBe(false);
				off();
			}
			expect(redirects).toEqual([]);

			vi.useFakeTimers();
			let aborted = false;
			const slowFetch = vi.fn((_url: string, init?: RequestInit) =>
				new Promise((_resolve, reject) => {
					init?.signal?.addEventListener(
						'abort',
						() => {
							aborted = true;
							reject(new DOMException('The operation was aborted.', 'AbortError'));
						},
						{ once: true }
					);
				})
			);
			vi.stubGlobal('fetch', slowFetch);
			const offTimeout = installCapsHandler({ available: () => true });
			await vi.advanceTimersByTimeAsync(DEFAULT_TIMEOUT_MS);
			expect(aborted).toBe(true);
			expect(offline.capsAllowed).toBe(false);
			expect(offline.watermarkEnabled).toBe(false);
			offTimeout();
		} finally {
			Object.defineProperty(window, 'location', { value: originalLoc, configurable: true });
		}
	});
});
