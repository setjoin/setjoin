// #756, ARCH-003/016. A server-authenticated online presentation is not
// enrollment. Exercise the public session path with isolated synthetic inputs.
import { get } from 'svelte/store';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { JmapSession } from '$lib/types/jmap';
import type { HttpOptions } from '$lib/http';

const request = vi.hoisted(() => vi.fn<(path: string, options: HttpOptions) => Promise<Response>>());
vi.mock('$lib/http', () => ({ httpRequest: request, typedFetch: vi.fn() }));

const origin = 'https://mail.example.test';
const path = '/.well-known/jmap';
const primary = 'urn:ietf:params:jmap:mail';
const member = { userId: 17, email: 'member@example.test', accountType: 'member', hasMailbox: true } as const;
const userinfo = new URL(origin);
userinfo.username = 'fixture';

function discovery(): JmapSession {
	const prefs = { automaticNetwork: 'unmetered', attachmentPrefetch: 'never' };
	return {
		username: member.email, apiUrl: origin + '/jmap', state: 'synthetic',
		downloadUrl: '', uploadUrl: '', eventSourceUrl: '', capabilities: {},
		primaryAccounts: { [primary]: '42' },
		accounts: {
			'1': { name: 'Shared', isPersonal: false, accountCapabilities: {} },
			'42': { name: 'Personal', isPersonal: true, accountCapabilities: {} }
		},
		effectiveCapabilities: { apps: { mail: true, contacts: false, tasks: true }, features: {}, offline: {
			allowed: true, approvalState: 'approved', maxOfflineDays: 30,
			wipeOnLogout: 'never', watermark: true, requireApproval: false,
			syncQoS: { schemaVersion: 1, backgroundAllowed: true,
				requested: { ...prefs, backgroundSyncEnabled: true }, effective: prefs }
		} }
	};
}

function reply(data = discovery(), url = location.origin + path, redirected = false, status = 200) {
	const response = Response.json(data, { status });
	Object.defineProperties(response, { url: { value: url }, redirected: { value: redirected } });
	return response;
}

function desktop() {
	return {
		version: 2, capabilities: ['mailDb', 'vault', 'attachmentCache'],
		vault: { version: 2, open: vi.fn(), isUnlocked: vi.fn(), unlockBiometric: vi.fn() },
		db: {
			open: vi.fn(), isOpen: vi.fn(), query: vi.fn(), exec: vi.fn(), transactionBatch: vi.fn(),
			migrateStore: vi.fn(), wipe: vi.fn()
		},
		attachmentTransfer: {
			context: vi.fn<() => Promise<unknown>>().mockRejectedValue(new Error('unavailable')),
			read: vi.fn(), mailRead: vi.fn(), cancel: vi.fn()
		},
		attachmentCache: { stage: vi.fn(), commit: vi.fn() },
		networkCost: vi.fn()
	};
}

async function start(url = origin, bridge = desktop()) {
	vi.stubGlobal('location', new URL(url));
	vi.stubGlobal('setjoinNative', bridge);
	const auth = await import('$lib/offline/personalSession');
	const session = await import('./session');
	const { offline } = await import('$lib/offline/state.svelte');
	auth.updateMailIdentity(member, true, false);
	function expectNoOfflineAccess() {
		expect(get(auth.personalLease)).toBeNull();
		expect(get(session.metadataSession)).toBeNull();
		expect(offline.capsAllowed).toBe(false);
		expect(offline.watermarkEnabled).toBe(false);
		expect(offline.controlsActive).toBe(false);
		expect(offline.syncIssueCount).toBe(0);
		for (const effect of [
			...Object.values(bridge.db), ...Object.values(bridge.vault),
			bridge.networkCost, bridge.attachmentTransfer.read, bridge.attachmentTransfer.mailRead,
			bridge.attachmentCache.stage, bridge.attachmentCache.commit
		]) {
			if (typeof effect === 'function') expect(effect).not.toHaveBeenCalled();
		}
	}
	return { ...session, auth, bridge, expectNoOfflineAccess };
}

beforeEach(() => {
	vi.resetModules();
	request.mockReset();
});

afterEach(() => { vi.unstubAllGlobals(); });

describe('full desktop with unavailable initial pairing context', () => {
	it.each([origin, 'http://localhost:4187', 'http://127.0.0.1:4187', 'http://[::1]:4187'])(
		'publishes only the authenticated online representation at %s', async pageOrigin => {
			const app = await start(pageOrigin);
			const before = get(app.discoveryRevision);
			const login = app.auth.captureMailLogin();
			const source = discovery();
			const response = reply(source);
			vi.spyOn(response, 'json').mockResolvedValue(source);
			let currentAtDispatch = false;
			request.mockImplementationOnce(async (_, options) => {
				currentAtDispatch = options.stillCurrent?.() === true;
				return response;
			});
			await app.loadSessionStore();
			expect(get(app.discoveryRevision)).toBeGreaterThan(before);
			expect(currentAtDispatch).toBe(true);
			expect(request).toHaveBeenCalledOnce();
			expect(request).toHaveBeenCalledWith(path, expect.objectContaining({
				cache: 'no-store', mode: 'same-origin', redirect: 'error', loginRedirect: null,
				stillCurrent: expect.any(Function)
			}));
			expect(app.bridge.attachmentTransfer.context).toHaveBeenCalledOnce();
			expect(login()).toBe(true);
			expect(get(app.sessionResolved)).toBe(true);
			const view = get(app.jmapSession)!;
			expect(view).not.toBe(source);
			expect(view.effectiveCapabilities).not.toHaveProperty('offline');
			expect(source.effectiveCapabilities?.offline).toMatchObject({ allowed: true, watermark: true });
			expect(get(app.effectiveCaps).enabledApps).toEqual(['mail', 'tasks']);
			expect(get(app.firstEnabledApp)).toBe('/inbox');
			expect(app.auth.isDisplayOnlySession(view)).toBe(true);
			expect(app.auth.publishMailPolicy(view, view)).toBe(false);
			app.expectNoOfflineAccess();
		}
	);

	it('honors a server-disabled Mail app without inventing a primary or removing Tasks', async () => {
		const app = await start();
		const data = discovery();
		data.effectiveCapabilities!.apps.mail = false;
		data.accounts = {};
		data.primaryAccounts = {};
		request.mockResolvedValueOnce(reply(data));
		await app.loadSessionStore();
		expect(get(app.effectiveCaps).enabledApps).toEqual(['tasks']);
		expect(get(app.firstEnabledApp)).toBe('/tasks');
		expect(request).toHaveBeenCalledOnce();
		app.expectNoOfflineAccess();
	});

	it.each([
		['guest', (s: JmapSession) => { s.isGuest = true; }],
		['absent username', (s: JmapSession) => { Reflect.deleteProperty(s, 'username'); }],
		['wrong principal', (s: JmapSession) => { s.username = 'unrelated@example.test'; }],
		['missing primary', (s: JmapSession) => { s.primaryAccounts = {}; }],
		['delegate', (s: JmapSession) => { s.primaryAccounts[primary] = '1'; }],
		['missing personal account', (s: JmapSession) => { delete s.accounts['42']; }],
		['noncanonical primary', (s: JmapSession) => { s.primaryAccounts[primary] = '042'; }],
		['primary overflow', (s: JmapSession) => { s.primaryAccounts[primary] = '9223372036854775808'; }]
	] as const)('rejects %s without a second load', async (_, mutate) => {
		const app = await start();
		const data = discovery();
		mutate(data);
		request.mockResolvedValue(reply(data));
		await app.loadSessionStore();
		expect(request).toHaveBeenCalledOnce();
		expect(get(app.jmapSession)).toBeNull();
		app.expectNoOfflineAccess();
	});

	it.each([
		['not OK', origin + path, false, 403],
		['redirected', origin + path, true, 200],
		['missing response URL', '', false, 200],
		['different origin', 'https://other.example.test' + path, false, 200],
		['different path', origin + '/jmap', false, 200],
		['added query', origin + path + '?v=1', false, 200]
	] as const)('refuses a %s response', async (_, url, redirected, status) => {
		const app = await start();
		request.mockResolvedValue(reply(discovery(), url, redirected, status));
		await app.loadSessionStore();
		expect(request).toHaveBeenCalledOnce();
		expect(get(app.jmapSession)).toBeNull();
		app.expectNoOfflineAccess();
	});
});

describe('an unavailable context is distinct from failed validation', () => {
	it.each(['file:///application/index.html', 'http://mail.example.test', 'http://localhost.example.test'])(
		'does not start an unpaired discovery from %s', async url => {
			const app = await start(url);
			await app.loadSessionStore();
			expect(request).not.toHaveBeenCalled();
			expect(get(app.jmapSession)).toBeNull();
			app.expectNoOfflineAccess();
		}
	);

	it.each([
		['null', null], ['undefined', undefined], ['empty object', {}], ['bare string', origin],
		['non-URL', { origin: 'invalid' }], ['HTTP', { origin: 'http://mail.example.test' }],
		['userinfo', { origin: userinfo.href.slice(0, -1) }],
		['noncanonical port', { origin: origin + ':443' }], ['path', { origin: origin + '/' }],
		['query', { origin: origin + '?view' }], ['fragment', { origin: origin + '#top' }],
		['foreign', { origin: 'https://other.example.test' }],
		['throwing origin getter', { get origin(): never { throw new Error('invalid result'); } }]
	] as const)('rejects a resolved %s and never downgrades on a later rejection', async (_, invalid) => {
		const app = await start();
		app.bridge.attachmentTransfer.context.mockResolvedValueOnce(invalid);
		request.mockResolvedValue(reply());
		await app.loadSessionStore();
		await app.loadSessionStore();
		expect(request).not.toHaveBeenCalled();
		expect(get(app.jmapSession)).toBeNull();
		app.expectNoOfflineAccess();
	});

	it.each(['vault', 'attachmentCache', 'isUnlocked', 'isOpen', 'query', 'transactionBatch', 'migrateStore', 'context getter'])(
		'does not treat missing or inaccessible %s as a rejected context call', async missing => {
			const host = desktop();
			if (missing === 'context getter') {
				Object.defineProperty(host.attachmentTransfer, 'context', {
					get() { throw new Error('method lookup failed'); }
				});
			} else if (missing === 'vault' || missing === 'attachmentCache') {
				host.capabilities = host.capabilities.filter(name => name !== missing);
			} else if (missing === 'isUnlocked') {
				Reflect.deleteProperty(host.vault, missing);
			} else {
				Reflect.deleteProperty(host.db, missing);
			}
			const app = await start(origin, host);
			await app.loadSessionStore();
			expect(request).not.toHaveBeenCalled();
			expect(get(app.jmapSession)).toBeNull();
			app.expectNoOfflineAccess();
		}
	);

	it.each(['bridge', 'db', 'vault', 'transfer', 'context method', 'capabilities', 'version', 'window'])(
		'rejects %s drift during preflight', async field => {
			const app = await start();
			const host = app.bridge;
			host.attachmentTransfer.context.mockImplementationOnce(async () => {
				switch (field) {
					case 'bridge': vi.stubGlobal('setjoinNative', { ...host }); break;
					case 'db': host.db = { ...host.db }; break;
					case 'vault': host.vault = { ...host.vault }; break;
					case 'transfer': host.attachmentTransfer = { ...host.attachmentTransfer }; break;
					case 'context method': host.attachmentTransfer.context = vi.fn(); break;
					case 'capabilities': host.capabilities.push('notify'); break;
					case 'version': host.version++; break;
					case 'window': vi.stubGlobal('location', new URL('https://other.example.test')); break;
				}
				throw new Error('unavailable');
			});
			await app.loadSessionStore();
			expect(request).not.toHaveBeenCalled();
			expect(get(app.jmapSession)).toBeNull();
			app.expectNoOfflineAccess();
		}
	);

	it.each(['logout', 'member replacement', 'database replacement'])(
		'discards the delayed online body after %s', async change => {
			const app = await start();
			const body = Promise.withResolvers<JmapSession>();
			const response = reply();
			const reading = vi.spyOn(response, 'json').mockReturnValueOnce(body.promise);
			request.mockResolvedValueOnce(response);
			const loading = app.loadSessionStore();
			await vi.waitFor(() => expect(reading).toHaveBeenCalledOnce());
			if (change === 'logout') app.auth.endMailLogin();
			if (change === 'member replacement') app.auth.updateMailIdentity({ ...member, userId: 18 }, true, false);
			if (change === 'database replacement') app.bridge.db = { ...app.bridge.db };
			expect(request.mock.calls[0][1].stillCurrent?.()).toBe(false);
			body.resolve(discovery());
			await loading;
			expect(request).toHaveBeenCalledOnce();
			expect(get(app.jmapSession)).toBeNull();
			app.expectNoOfflineAccess();
		}
	);

	it.each(['wire', 'decode'])('never repeats an attempted online discovery after a %s error', async stage => {
		const app = await start();
		if (stage === 'wire') request.mockRejectedValueOnce(new Error('unavailable'));
		else {
			const response = reply();
			vi.spyOn(response, 'json').mockRejectedValueOnce(new SyntaxError('invalid body'));
			request.mockResolvedValueOnce(response);
		}
		await app.loadSessionStore();
		expect(request).toHaveBeenCalledOnce();
		expect(get(app.jmapSession)).toBeNull();
		app.expectNoOfflineAccess();
	});

	it('does not downgrade after explicit revocation or a failed post-discovery check', async () => {
		const app = await start();
		app.bridge.attachmentTransfer.context.mockResolvedValueOnce({ origin });
		request.mockResolvedValue(reply());
		await app.loadSessionStore();
		expect(request).toHaveBeenCalledOnce();
		expect(get(app.jmapSession)).toBeNull();
		app.auth.revokeMailPolicy();
		await app.loadSessionStore();
		expect(request).toHaveBeenCalledOnce();
		expect(get(app.jmapSession)).toBeNull();
		app.expectNoOfflineAccess();
	});

	it('preserves a verified paired discovery and never downgrades that login', async () => {
		const app = await start();
		app.bridge.attachmentTransfer.context.mockResolvedValue({ origin });
		request.mockResolvedValue(reply());
		await app.loadSessionStore();
		const verified = get(app.jmapSession)!;
		expect(verified.effectiveCapabilities?.offline).toMatchObject({ allowed: true });
		expect(app.auth.isDisplayOnlySession(verified)).toBe(false);
		expect(app.auth.publishMailPolicy(verified, verified)).toBe(true);
		app.auth.suspendMailPolicy();
		app.bridge.attachmentTransfer.context.mockRejectedValue(new Error('unavailable'));
		await app.loadSessionStore();
		expect(request).toHaveBeenCalledOnce();
		expect(app.auth.isDisplayOnlySession(get(app.jmapSession))).toBe(false);
		app.expectNoOfflineAccess();
	});

	it('requires paired UI publication before any display copy can be replaced by paired authority', async () => {
		const app = await start();
		request.mockImplementation(async () => reply());
		await app.loadSessionStore();
		const display = get(app.jmapSession)!;
		expect(app.auth.isDisplayOnlySession(display)).toBe(true);
		app.bridge.attachmentTransfer.context.mockResolvedValue({ origin });
		const caps = await app.auth.pairedDiscovery(async () => discovery(), app.auth.captureMailRequest());
		expect(caps).not.toBeNull();
		const copy = { ...display };
		app.jmapSession.set(copy);
		expect(app.auth.isDisplayOnlySession(copy)).toBe(true);
		expect(app.auth.publishMailPolicy(caps!, copy)).toBe(false);
		app.jmapSession.set(null);
		expect(app.auth.isDisplayOnlySession(null)).toBe(true);
		await app.loadSessionStore();
		const paired = get(app.jmapSession)!;
		expect(app.auth.isDisplayOnlySession(paired)).toBe(false);
		expect(paired.effectiveCapabilities?.offline).toMatchObject({ allowed: true });
		expect(request).toHaveBeenCalledTimes(2);
		app.auth.endMailLogin();
		expect(app.auth.isDisplayOnlySession(null)).toBe(false);
	});
});
