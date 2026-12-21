import { describe, it, expect, vi, beforeEach, onTestFinished } from 'vitest';
import { setImmediate as drainMicrotasks } from 'node:timers/promises';
import { stubFetchRoutes } from '$lib/test-utils';
import { getOrCreateDpopKey, resetDpopKey } from '$lib/auth/dpop';
import { get } from 'svelte/store';
import { touRemediation } from '$lib/stores/touRemediation';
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

	it('replaces a valid paired preflight interrupted by rotation before the first request', async () => {
		admit();
		const first = Promise.withResolvers<{ origin: string }>();
		const context = vi.fn(async () => ({ origin })).mockReturnValueOnce(first.promise);
		Object.assign(window.setjoinNative!.attachmentTransfer!, { context });
		const load = vi.fn(async () => Response.json(discovery(true)));
		onTestFinished(installCapsHandler({ fetch: load }));
		expect(context).toHaveBeenCalledOnce();
		expect(load).not.toHaveBeenCalled();
		rotateMailCredentials();
		first.resolve({ origin });
		await vi.waitFor(() => expect(offline.capsAllowed).toBe(true));
		expect(load).toHaveBeenCalledOnce();
		expect(context).toHaveBeenCalledTimes(3);
		expect(offline.watermarkEnabled).toBe(true);
	});

	it.each([200, 403])('does not replay a %s response after dispatch and credential rotation', async status => {
		admit();
		const pending = Promise.withResolvers<Response>();
		const load = vi.fn(async () => Response.json(discovery(false))).mockReturnValueOnce(pending.promise);
		onTestFinished(installCapsHandler({ fetch: load }));
		await vi.waitFor(() => expect(load).toHaveBeenCalledOnce());
		rotateMailCredentials();
		const response = Response.json(discovery(true), { status });
		const read = vi.spyOn(response, 'json');
		pending.resolve(response);
		await drainMicrotasks();
		expect(load).toHaveBeenCalledOnce();
		expect(read).not.toHaveBeenCalled();
		expect(offline.capsAllowed || offline.watermarkEnabled).toBe(false);
		__handleRawMessage(JSON.stringify({ type: 'capsChanged' }));
		await vi.waitFor(() => expect(offline.capsAllowed).toBe(true));
		expect(load).toHaveBeenCalledTimes(2);
		expect(offline.watermarkEnabled).toBe(false);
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

// #756. Only an explicit, verified target may reach native cleanup. Once
// matched, teardown can retire credentials without releasing the wipe fence.
describe('verified wipe ownership', () => {
	const profile = { email: 'one@example.test', userId: 7, accountType: 'member', hasMailbox: true } as const;
	const emit = (deviceId: unknown = 7) => __handleRawMessage(JSON.stringify({ type: 'offline.wipe', deviceId }));
	beforeEach(() => {
		updateMailIdentity(profile, true, false);
		onTestFinished(endMailLogin);
	});

	it.each(['7', null, 0, -7, 7.5, Number.MAX_SAFE_INTEGER + 1, {}, []].map(id => ({ id })))(
		'does not expand an invalid target into an account wipe, case %#', async ({ id }) => {
			const wipe = nativeBridge(typeof id === 'number' ? id : 7);
			const logout = vi.fn();
			const beforeWipe = vi.fn();
			onTestFinished(installWipeHandler({ logout, beforeWipe }));
			emit(id);
			await drainMicrotasks();
			expect(beforeWipe).not.toHaveBeenCalled();
			expect(wipe).not.toHaveBeenCalled();
			expect(logout).not.toHaveBeenCalled();
		}
	);

	it.each(['07', '+7', '7 ', ' 7', '0x7', '7.0', '7e0'])('rejects noncanonical device identity %s', async raw => {
		const wipe = nativeBridge(7);
		vi.spyOn(window.setjoinNative!.secureStore, 'get').mockResolvedValue(raw);
		const logout = vi.fn();
		onTestFinished(installWipeHandler({ logout }));
		emit();
		await drainMicrotasks();
		expect(wipe).not.toHaveBeenCalled();
		expect(logout).not.toHaveBeenCalled();
	});

	it('rejects a disposed listener during secure-store matching, without invalidating its replacement', async () => {
		const wipe = nativeBridge(7);
		const pending = Promise.withResolvers<string>();
		vi.spyOn(window.setjoinNative!.secureStore, 'get').mockReturnValueOnce(pending.promise);
		const logout = vi.fn();
		const off = installWipeHandler({ logout });
		emit();
		off();
		const replacement = vi.fn();
		onTestFinished(installWipeHandler({ logout: replacement }));
		pending.resolve('7');
		await drainMicrotasks();
		expect(logout).not.toHaveBeenCalled();
		expect(wipe).not.toHaveBeenCalled();
		emit();
		await vi.waitFor(() => expect(replacement).toHaveBeenCalledOnce());
		expect(wipe).toHaveBeenCalledExactlyOnceWith('mail');
	});

	it.each(['disposed', 'logout', 'same member', 'guest', 'impersonation', 'offline', 'no mailbox',
		'bridge', 'device', 'method', 'capability'])('retains only the verified target after %s', async reason => {
		const gate = Promise.withResolvers<void>();
		const release = vi.fn();
		const beforeWipe = vi.fn(async () => { await gate.promise; return release; });
		const logout = vi.fn();
		const postAck = vi.fn(async () => {});
		const wipe = nativeBridge(7);
		const initial = window.setjoinNative!;
		const off = installWipeHandler({ logout, postAck, beforeWipe });
		onTestFinished(off);
		emit();
		await vi.waitFor(() => expect(beforeWipe).toHaveBeenCalledOnce());
		expect(wipe).not.toHaveBeenCalled();
		expect(release).not.toHaveBeenCalled();
		off();
		const other = vi.fn();
		if (reason === 'logout') {
			endMailLogin();
			endMailLogin();
		} else if (reason === 'same member') updateMailIdentity(profile, true, false);
		else if (reason === 'guest') updateMailIdentity({ ...profile, accountType: 'guest' }, true, false);
		else if (reason === 'impersonation') updateMailIdentity(profile, true, true);
		else if (reason === 'offline') updateMailIdentity(profile, false, false);
		else if (reason === 'no mailbox') updateMailIdentity({ ...profile, hasMailbox: false }, true, false);
		else if (reason === 'bridge') nativeBridge(7, other);
		else if (reason === 'device') vi.spyOn(initial.secureStore, 'get').mockResolvedValue('8');
		else if (reason === 'method') initial.db!.wipe = other;
		else if (reason === 'capability') Object.assign(initial, { capabilities: ['secureStore'] });
		const replacementLogout = vi.fn();
		onTestFinished(installWipeHandler({ logout: replacementLogout }));
		gate.resolve();
		await vi.waitFor(() => expect(release).toHaveBeenCalledOnce());
		expect(other).not.toHaveBeenCalled();
		expect(replacementLogout).not.toHaveBeenCalled();
		const matched = reason === 'disposed' || reason === 'logout';
		expect(wipe).toHaveBeenCalledTimes(matched ? 1 : 0);
		if (matched) expect(wipe.mock.invocationCallOrder[0]).toBeLessThan(release.mock.invocationCallOrder[0]);
		expect(postAck).toHaveBeenCalledTimes(reason === 'disposed' ? 1 : 0);
		if (reason === 'disposed') expect(postAck).toHaveBeenCalledWith(7);
		expect(logout).toHaveBeenCalledTimes(['disposed', 'bridge', 'device', 'method', 'capability'].includes(reason) ? 1 : 0);
	});

	it.each(['failed', 'no database', 'capability'])('does not acknowledge a clear with %s', async mode => {
		const wipe = nativeBridge(7);
		if (mode === 'failed') wipe.mockRejectedValueOnce(new Error('refused'));
		if (mode === 'no database') delete window.setjoinNative!.db;
		if (mode === 'capability') Object.assign(window.setjoinNative!, { capabilities: ['secureStore'] });
		const logout = vi.fn();
		const postAck = vi.fn(async () => {});
		onTestFinished(installWipeHandler({ logout, postAck }));
		emit();
		await vi.waitFor(() => expect(logout).toHaveBeenCalledOnce());
		expect(wipe).toHaveBeenCalledTimes(mode === 'failed' ? 1 : 0);
		expect(postAck).not.toHaveBeenCalled();
	});

	it.each([false, true])('binds delayed keepalive signing across teardown, successor = %s', async successor => {
		const key = await getOrCreateDpopKey();
		onTestFinished(resetDpopKey);
		const signing = Promise.withResolvers<string>();
		const signer = vi.spyOn(key, 'sign').mockReturnValueOnce(signing.promise);
		onTestFinished(() => signer.mockRestore());
		const request = stubFetchRoutes([['/api/offline/wipe-ack', {}]]);
		const wipe = nativeBridge(7);
		const logout = vi.fn(endMailLogin);
		onTestFinished(installWipeHandler({ logout }));
		emit();
		await vi.waitFor(() => expect(signer).toHaveBeenCalledOnce());
		expect(logout).toHaveBeenCalledOnce();
		expect(wipe).toHaveBeenCalledOnce();
		if (successor) updateMailIdentity(profile, true, false);
		signing.resolve('fixture-proof');
		await drainMicrotasks();
		expect(request).toHaveBeenCalledTimes(successor ? 0 : 1);
		if (!successor) expect(new Headers(request.mock.calls[0][1]?.headers).get('DPoP')).toBe('fixture-proof');
	});

	it.each([401, 403])('never recovers credentials or presents remediation on a terminal %s', async status => {
		await getOrCreateDpopKey();
		onTestFinished(resetDpopKey);
		nativeBridge(7);
		const request = vi.fn(async () => Response.json(status === 401
			? { code: 'dpop_admission' } : { remediation: 'terms', remediation_tou_id: 42 }, { status }));
		vi.stubGlobal('fetch', request);
		touRemediation.set({ pending: false });
		onTestFinished(() => touRemediation.set({ pending: false }));
		const error = vi.spyOn(console, 'error').mockImplementation(() => {});
		onTestFinished(() => error.mockRestore());
		const logout = vi.fn(endMailLogin);
		onTestFinished(installWipeHandler({ logout }));
		emit();
		await vi.waitFor(() => expect(error).toHaveBeenCalledWith(
			'offline wipe: server ack failed (wipe_acked_at not set)', expect.objectContaining({ status })
		));
		expect(logout).toHaveBeenCalledOnce();
		expect(request).toHaveBeenCalledOnce();
		expect(get(touRemediation)).toEqual({ pending: false });
	});
});
