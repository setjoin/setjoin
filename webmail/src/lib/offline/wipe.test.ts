import { describe, it, expect, vi, beforeEach, onTestFinished } from 'vitest';
import { stubFetchRoutes } from '$lib/test-utils';
import { getOrCreateDpopKey, resetDpopKey } from '$lib/auth/dpop';
import { DEFAULT_TIMEOUT_MS } from '$lib/http';
import { installWipeHandler, installCapsHandler } from './wipe';
import { __handleRawMessage } from '../jmap/websocket';
import { offline } from './state.svelte';
import { jmapSession } from '../stores/session';
import type { JmapSession } from '../types/jmap';
import { endMailLogin, rotateMailCredentials, updateMailIdentity } from './personalSession';

beforeEach(() => {
	delete (window as { setjoinNative?: unknown }).setjoinNative;
	offline.capsAllowed = false;
	offline.watermarkEnabled = false;
	// The default postAck fires a keepalive POST /api/offline/wipe-ack.
	stubFetchRoutes([['/api/offline/wipe-ack', {}]]);
});

// Build a native bridge mock that reports a given device_id from secureStore
// and a spyable db.wipe. deviceId undefined → secureStore has no device_id (a
// device that cannot identify itself, e.g. mid-enrollment).
function nativeBridge(deviceId: number | undefined, wipe = vi.fn().mockResolvedValue(undefined)) {
	window.setjoinNative = {
		// version: BRIDGE_VERSION — the native facade asserts the whole-bridge
		// version contract, so the fixture declares the compiled-against version.
		version: 2, capabilities: ['mailDb', 'secureStore'],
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
	it('rejects a stale handler after a member switch and accepts the next login’s targeted wipe', async () => {
		const wipe = nativeBridge(1);
		const oldLogout = vi.fn();
		const newLogout = vi.fn();
		const payload = JSON.stringify({ type: 'offline.wipe', deviceId: 1 });
		const removeOld = installWipeHandler({ logout: oldLogout });
		__handleRawMessage(payload);
		endMailLogin();
		await flush();
		expect(wipe).not.toHaveBeenCalled();
		expect(oldLogout).not.toHaveBeenCalled();
		removeOld();
		const removeNew = installWipeHandler({ logout: newLogout });
		__handleRawMessage(payload);
		await vi.waitFor(() => expect(newLogout).toHaveBeenCalledOnce());
		expect(wipe).toHaveBeenCalledOnce();
		removeNew();
	});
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

	it('sends a signed keepalive acknowledgement for the wiped device', async () => {
		await getOrCreateDpopKey();
		onTestFinished(resetDpopKey);
		nativeBridge(42);
		const fetch = stubFetchRoutes([['/api/offline/wipe-ack', {}]]);
		const logout = vi.fn();
		onTestFinished(installWipeHandler({ logout }));

		__handleRawMessage(JSON.stringify({ type: 'offline.wipe', deviceId: 42 }));
		await vi.waitFor(() => expect(fetch).toHaveBeenCalledOnce());
		const [url, init] = fetch.mock.calls[0];
		expect(url).toBe('/api/offline/wipe-ack');
		expect(init).toMatchObject({ method: 'POST', credentials: 'include', keepalive: true });
		expect(JSON.parse(String(init?.body))).toEqual({ device_id: 42 });
		expect(new Headers(init?.headers).get('DPoP')).toBeTruthy();
		expect(logout).toHaveBeenCalledOnce();
	});

	it('keeps the security-event destination when the server refuses the acknowledgement', async () => {
		nativeBridge(42);
		const location = { href: '/inbox' };
		vi.stubGlobal('window', { ...window, location });
		onTestFinished(() => { vi.unstubAllGlobals(); });
		vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(null, { status: 401 })));
		const error = vi.spyOn(console, 'error').mockImplementation(() => {});
		onTestFinished(() => { error.mockRestore(); });
		onTestFinished(installWipeHandler({ logout: () => { location.href = '/security-event?reason=remote-wipe'; } }));

		__handleRawMessage(JSON.stringify({ type: 'offline.wipe', deviceId: 42 }));
		await vi.waitFor(() => expect(error).toHaveBeenCalledWith(
			'offline wipe: server ack failed (wipe_acked_at not set)',
			expect.objectContaining({ status: 401 }),
		));
		expect(location.href).toBe('/security-event?reason=remote-wipe');
	});

	it('logs out immediately and reports a stalled acknowledgement at its deadline', async () => {
		vi.useFakeTimers();
		onTestFinished(() => { vi.useRealTimers(); });
		nativeBridge(42);
		const error = vi.spyOn(console, 'error').mockImplementation(() => {});
		onTestFinished(() => { error.mockRestore(); });
		vi.stubGlobal('fetch', (_url: string, init: RequestInit) =>
			new Promise((_resolve, reject) => {
				init.signal?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
			}));
		const logout = vi.fn();
		onTestFinished(installWipeHandler({ logout }));

		__handleRawMessage(JSON.stringify({ type: 'offline.wipe', deviceId: 42 }));
		await vi.advanceTimersByTimeAsync(0);
		expect(logout).toHaveBeenCalledOnce();
		expect(error).not.toHaveBeenCalled();
		await vi.advanceTimersByTimeAsync(DEFAULT_TIMEOUT_MS);
		expect(error).toHaveBeenCalledWith(
			'offline wipe: server ack failed (wipe_acked_at not set)',
			expect.objectContaining({ name: 'AbortError' }),
		);
	});

	it('logs unexpected rejections inside the wipe handler instead of leaving unhandled rejections', async () => {
		const err = vi.spyOn(console, 'error').mockImplementation(() => {});
		nativeBridge(42);
		const logout = vi.fn(() => {
			throw new Error('logout failed');
		});
		const off = installWipeHandler({ logout });
		__handleRawMessage(JSON.stringify({ type: 'offline.wipe', deviceId: 42 }));
		await vi.waitFor(() => {
			expect(logout).toHaveBeenCalledOnce();
			expect(err).toHaveBeenCalledWith('offline wipe: handler failed', expect.any(Error));
		});
		err.mockRestore();
		off();
	});
});

describe('installCapsHandler: capsChanged → offline state', () => {
	const origin = 'https://paired.example.test';
	const profile = { userId: 11, email: 'personal@example.test', accountType: 'member', hasMailbox: true } as const;
	const prefs = { automaticNetwork: 'unmetered', attachmentPrefetch: 'never' };
	function discovery(watermark?: boolean): JmapSession {
		return {
			state: 'synthetic', username: profile.email, apiUrl: origin + '/jmap',
			downloadUrl: '', uploadUrl: '', eventSourceUrl: '', capabilities: {},
			primaryAccounts: { 'urn:ietf:params:jmap:mail': '41' },
			accounts: { '41': { name: profile.email, isPersonal: true, accountCapabilities: {} } },
			effectiveCapabilities: { apps: { mail: true }, features: {}, offline: {
				allowed: true, watermark, approvalState: 'approved', maxOfflineDays: 30,
				wipeOnLogout: 'admin_default', requireApproval: false,
				syncQoS: { schemaVersion: 1, backgroundAllowed: true,
					requested: { ...prefs, backgroundSyncEnabled: true }, effective: prefs }
			} }
		};
	}
	function admit() {
		vi.stubGlobal('location', new URL(origin));
		vi.stubGlobal('setjoinNative', {
			version: 2, capabilities: ['mailDb', 'vault', 'attachmentCache'],
			vault: { version: 2 }, db: { transactionBatch: vi.fn(), migrateStore: vi.fn() },
			attachmentTransfer: { context: async () => ({ origin }) }
		});
		updateMailIdentity(profile, true, false);
		jmapSession.set(discovery());
		onTestFinished(() => { endMailLogin(); vi.unstubAllGlobals(); });
	}

	it('does not apply delayed caps or a watermark to a replacement user', async () => {
		admit();
		const pending = Promise.withResolvers<Response>();
		const load = vi.fn(() => pending.promise);
		const dispose = installCapsHandler({ fetch: load });
		await vi.waitFor(() => expect(load).toHaveBeenCalledOnce());
		updateMailIdentity({ ...profile, userId: 22 }, true, false);
		pending.resolve(Response.json(discovery(true)));
		await pending.promise;
		await new Promise<void>(resolve => queueMicrotask(resolve));
		expect(offline.capsAllowed).toBe(false);
		expect(offline.watermarkEnabled).toBe(false);
		dispose();
	});

	it('keeps a mismatched primary closed even when the response advertises an allowed policy', async () => {
		admit();
		const wrong = discovery(true);
		wrong.primaryAccounts['urn:ietf:params:jmap:mail'] = '42';
		const load = vi.fn(async () => Response.json(wrong));
		const dispose = installCapsHandler({ fetch: load });
		await vi.waitFor(() => expect(load).toHaveBeenCalledOnce());
		expect(offline.capsAllowed).toBe(false);
		expect(offline.watermarkEnabled).toBe(false);
		dispose();
	});

	it('replaces an interrupted discovery once on same-login credential rotation', async () => {
		admit();
		const pending = Promise.withResolvers<Response>();
		const load = vi.fn(async () => Response.json(discovery(false))).mockReturnValueOnce(pending.promise);
		const dispose = installCapsHandler({ fetch: load });
		await vi.waitFor(() => expect(load).toHaveBeenCalledOnce());
		rotateMailCredentials();
		pending.resolve(Response.json(discovery(true)));
		await vi.waitFor(() => expect(offline.capsAllowed).toBe(true));
		expect(load).toHaveBeenCalledTimes(2);
		expect(offline.watermarkEnabled).toBe(false);
		dispose();
	});

	it('does not probe caps in a plain browser without the native offline store', async () => {
		const mockFetch = vi.fn();
		const off = installCapsHandler({ fetch: mockFetch as unknown as typeof fetch });
		await Promise.resolve();
		expect(mockFetch).not.toHaveBeenCalled();
		off();
	});

	it('bootstraps watermark + allowed from initial caps fetch on mount (not just on push)', async () => {
		admit();
		const mockFetch = vi.fn().mockResolvedValue(Response.json(discovery(true)));
		const off = installCapsHandler({
			fetch: mockFetch as unknown as typeof fetch,
			available: () => true,
		});
		// No push fired — bootstrap fetch should have applied caps immediately.
		await vi.waitFor(() => expect(offline.capsAllowed).toBe(true));
		expect(offline.watermarkEnabled).toBe(true);
		expect(offline.capsAllowed).toBe(true);
		expect(mockFetch).toHaveBeenCalledOnce(); // one call on mount, before any push
		expect(mockFetch).toHaveBeenCalledWith('/.well-known/jmap', { credentials: 'include' });
		off();
	});

	it('applies allowed + watermark from caps payload on capsChanged', async () => {
		admit();
		const mockFetch = vi.fn().mockResolvedValue(Response.json(discovery(true)));
		const off = installCapsHandler({
			fetch: mockFetch as unknown as typeof fetch,
			available: () => true,
		});
		__handleRawMessage(JSON.stringify({ type: 'capsChanged' }));
		// flush the async subscribeControl handler
		await vi.waitFor(() => expect(offline.capsAllowed).toBe(true));
		expect(offline.capsAllowed).toBe(true);
		expect(offline.watermarkEnabled).toBe(true);
		off();
	});

	it('sets watermarkEnabled false when watermark field absent', async () => {
		admit();
		const mockFetch = vi.fn().mockResolvedValue(Response.json(discovery()));
		const off = installCapsHandler({
			fetch: mockFetch as unknown as typeof fetch,
			available: () => true,
		});
		__handleRawMessage(JSON.stringify({ type: 'capsChanged' }));
		await vi.waitFor(() => expect(offline.capsAllowed).toBe(true));
		expect(offline.watermarkEnabled).toBe(false);
		off();
	});

	it('ignores a non-ok response (best-effort, state unchanged)', async () => {
		admit();
		const mockFetch = vi.fn().mockResolvedValue({ ok: false });
		const off = installCapsHandler({
			fetch: mockFetch as unknown as typeof fetch,
			available: () => true,
		});
		__handleRawMessage(JSON.stringify({ type: 'capsChanged' }));
		await vi.waitFor(() => expect(mockFetch).toHaveBeenCalled());
		expect(offline.capsAllowed).toBe(false);
		expect(offline.watermarkEnabled).toBe(false);
		off();
	});
});
