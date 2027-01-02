// #756. Exercise the real auth and WebSocket consumers. Only the native
// device, clock-independent HTTP outcomes and credentials are synthetic.
import { get } from 'svelte/store';
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import { setImmediate as drainMicrotasks } from 'node:timers/promises';

const proof = vi.hoisted(() => vi.fn<() => import('$lib/auth/dpop').DpopKey | null>(() => null));
vi.mock('$lib/auth/dpop', async importOriginal => ({
	...await importOriginal<typeof import('$lib/auth/dpop')>(),
	getOrCreateDpopKey: async () => ({ jwk: {} }),
	peekDpopKeySync: proof
}));

const member = {
	email: 'member@example.test', user_id: 18, has_mailbox: true,
	account_type: 'member', is_admin: false, impersonating: false
};

const admin = { ...member, user_id: 31, email: 'admin@example.test', is_admin: true };
const successor = { ...member, user_id: 22, email: 'next@example.test' };

function discovery(user: typeof member) {
	const accountId = user === member ? '42' : String(user.user_id);
	return {
		apiUrl: '/jmap', username: user.email, primaryAccounts: { 'urn:ietf:params:jmap:mail': accountId },
		accounts: { [accountId]: { isPersonal: true } },
		capabilities: user.is_admin ? {
			'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail', 'auth'], permissions: ['domains.read', 'users.read', 'users.impersonate'] } }
		} : {},
		effectiveCapabilities: {
			apps: { mail: true }, features: {},
			offline: {
				allowed: true, approvalState: 'approved', maxOfflineDays: 30,
				syncQoS: {
					schemaVersion: 1, backgroundAllowed: true,
					requested: { backgroundSyncEnabled: true, automaticNetwork: 'any', attachmentPrefetch: 'never' },
					effective: { automaticNetwork: 'unmetered', attachmentPrefetch: 'never' }
				}
			}
		}
	};
}

async function signedIn(metadataOnly = false) {
	let user = member;
	const probe = vi.fn(async () => Response.json(user));
	const caps = vi.fn(async () => Response.json(discovery(user)));
	const impersonate = vi.fn();
	const leave = vi.fn(async () => new Response(null, { status: 204 }));
	const refresh = vi.fn(async () => Response.json({}));
	const change = vi.fn(async () => Response.json({ ok: true }));
	vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
		const url = input instanceof Request ? input.url : String(input);
		if (url.endsWith('/auth/me')) return probe();
		if (url.endsWith('/auth/logout')) return leave();
		if (url.endsWith('/auth/refresh')) return refresh();
		if (url.endsWith('/auth/change-password')) return change();
		if (url.endsWith('/.well-known/jmap')) return caps();
		if (url.endsWith('/auth/login')) {
			const { email } = JSON.parse(String(init?.body));
			if (email !== admin.email && email !== successor.email) throw new Error('Unexpected fixture login');
			user = email === admin.email ? admin : successor;
			return Response.json({});
		}
		if (url.endsWith('/impersonate')) {
			impersonate(init?.method, url);
			user = { ...successor, impersonating: true };
			return Response.json({ expires_in: 900, impersonating: true, target_email: user.email });
		}
		throw new Error('Unexpected fixture request');
	});
	const wipe = vi.fn(async () => {});
	vi.stubGlobal('location', new URL('https://mail.example.test/inbox'));
	vi.stubGlobal('setjoinNative', {
		version: 2, capabilities: metadataOnly ? ['mailDb', 'secureStore'] : ['secureStore'],
		secureStore: { get: async () => '7' }, networkCost: async () => 'unmetered',
		db: { wipe, isOpen: vi.fn(), query: vi.fn(), migrateStore: vi.fn(), transactionBatch: vi.fn() }
	});
	const auth = await import('$lib/stores/auth');
	const ui = await import('$lib/stores/session');
	const account = await import('./personalSession');
	const { installWipeHandler } = await import('./wipe');
	const { __handleRawMessage } = await import('$lib/jmap/websocket');
	await expect(auth.checkAuth()).resolves.toBe(true);
	await vi.waitFor(() => expect(get(ui.jmapSession)).not.toBeNull());
	const before = Promise.withResolvers<void>();
	const release = vi.fn();
	const beforeWipe = vi.fn(async () => { await before.promise; return release; });
	const postAck = vi.fn(async () => {});
	const logout = vi.fn();
	const dispose = installWipeHandler({ beforeWipe, logout, postAck, clearOfflineCache: wipe });
	onTestFinished(() => {
		dispose();
		before.resolve();
		auth.reset();
	});
	const match = async () => {
		__handleRawMessage(JSON.stringify({ type: 'offline.wipe', deviceId: 7 }));
		await vi.waitFor(() => expect(beforeWipe).toHaveBeenCalledOnce());
	};
	return { auth, ui, account, probe, caps, impersonate, leave, refresh, change, wipe, release, logout, postAck, match, before };
}

beforeEach(() => { vi.resetModules(); proof.mockReset(); });
afterEach(() => { vi.unstubAllGlobals(); });

describe('authenticated device wipe', () => {
	it.each(['success', '401', 'network failure'])('rejects a pre-wipe probe completing with %s', async mode => {
		const f = await signedIn();
		const delayed = Promise.withResolvers<Response>();
		f.probe.mockReturnValueOnce(delayed.promise);
		const pending = f.auth.checkAuth();
		await vi.waitFor(() => expect(f.probe).toHaveBeenCalledTimes(2));
		await f.match();
		if (mode === 'network failure') delayed.reject(new Error('unavailable'));
		else delayed.resolve(mode === '401' ? new Response(null, { status: 401 }) : Response.json(member));
		await expect(pending).resolves.toBe(false);
		expect(f.account.hasMailMember()).toBe(false);
		expect(get(f.ui.jmapSession)).toBeNull();
		await expect(f.auth.checkAuth()).resolves.toBe(false);
		await f.auth.refreshSession();
		expect(f.refresh).not.toHaveBeenCalled();
		expect(f.probe).toHaveBeenCalledTimes(2);
		expect(f.caps).toHaveBeenCalledOnce();
		f.before.resolve();
		await vi.waitFor(() => expect(f.release).toHaveBeenCalledOnce());
		expect(f.wipe).toHaveBeenCalledExactlyOnceWith('mail');
		expect(f.postAck).toHaveBeenCalledExactlyOnceWith(7);
		expect(f.logout).toHaveBeenCalledOnce();
	});

	it('finishes a matched clear across an independent logout without trying to sign back in', async () => {
		const f = await signedIn();
		await f.match();
		await f.auth.logout();
		expect(get(f.auth.authenticated)).toBe(false);
		await expect(f.auth.checkAuth()).resolves.toBe(false);
		expect(f.probe).toHaveBeenCalledOnce();
		f.before.resolve();
		await vi.waitFor(() => expect(f.release).toHaveBeenCalledOnce());
		expect(f.wipe).toHaveBeenCalledExactlyOnceWith('mail');
		expect(f.postAck).not.toHaveBeenCalled();
		expect(f.logout).not.toHaveBeenCalled();
		await expect(f.auth.checkAuth()).resolves.toBe(true);
		expect(f.probe).toHaveBeenCalledTimes(2);
	});

	it.each([
		['sign-in', 'hook'], ['impersonation', 'hook'],
		['sign-in', 'IPC'], ['impersonation', 'IPC']
	])('admits a new %s independently of the former user’s delayed %s', async (action, step) => {
		const f = await signedIn();
		const impersonating = action === 'impersonation';
		const oldLogin = f.account.captureMailLogin();
		const clear = Promise.withResolvers<void>();
		if (step === 'IPC') f.wipe.mockReturnValueOnce(clear.promise);
		await f.match();
		if (step === 'IPC') {
			f.before.resolve();
			await vi.waitFor(() => expect(f.wipe).toHaveBeenCalledExactlyOnceWith('mail'));
		}
		expect(oldLogin()).toBe(false);
		expect(f.account.hasMailMember()).toBe(false);
		if (impersonating) {
			expect(get(f.auth.authenticated)).toBe(true);
			await expect(f.auth.impersonateUser(22)).rejects.toMatchObject({ name: 'AbortError' });
			expect(f.impersonate).not.toHaveBeenCalled();
		}
		await f.auth.logout();
		expect(get(f.auth.authenticated)).toBe(false);
		expect(f.account.mailTeardownPending()).toBe(true);
		if (impersonating) {
			await expect(f.auth.impersonateUser(22)).rejects.toMatchObject({ name: 'AbortError' });
			expect(f.impersonate).not.toHaveBeenCalled();
			expect(f.probe).toHaveBeenCalledOnce();

			await f.auth.login(admin.email, 'fixture');
			expect(get(f.auth.authenticated)).toBe(true);
			expect(get(f.auth.user)).toMatchObject({ userId: 31, email: admin.email, isAdmin: true });
			await vi.waitFor(() => expect(get(f.ui.jmapSession)?.username).toBe(admin.email));
			expect(get(f.auth.adminPermissions)).toContain('users.impersonate');
			expect(f.impersonate).not.toHaveBeenCalled();
			await expect(f.auth.impersonateUser(22)).resolves.toBe(successor.email);
		} else {
			await f.auth.login(successor.email, 'fixture');
		}
		const admitted = get(f.auth.user);
		const same = f.account.captureMailLogin();
		expect(f.release).not.toHaveBeenCalled();
		f.before.resolve();
		clear.resolve();
		await vi.waitFor(() => expect(f.release).toHaveBeenCalledOnce());
		expect(admitted?.userId).toBe(22);
		expect(get(f.auth.authenticated)).toBe(true);
		expect(get(f.auth.user)).toBe(admitted);
		expect(get(f.auth.impersonating)).toBe(impersonating);
		expect(same()).toBe(true);
		await vi.waitFor(() => expect(get(f.ui.jmapSession)?.username).toBe(successor.email));
		expect(get(f.auth.adminPermissions)).not.toContain('users.impersonate');
		expect(f.account.hasMailMember()).toBe(!impersonating);
		expect(f.probe).toHaveBeenCalledTimes(impersonating ? 3 : 2);
		expect(f.impersonate.mock.calls).toEqual(impersonating ? [['POST', '/auth/admin/users/22/impersonate']] : []);
		expect(f.leave).toHaveBeenCalledOnce();
		expect(f.wipe).toHaveBeenCalledTimes(step === 'IPC' ? 1 : 0);
		expect(f.postAck).not.toHaveBeenCalled();
		expect(f.logout).not.toHaveBeenCalled();
	});

	it.each(['logout', 'refresh'])('does not dispatch an old %s whose proof finishes after a new login', async action => {
		const f = await signedIn();
		const started = Promise.withResolvers<void>();
		const signing = Promise.withResolvers<string>();
		const sign = vi.fn(async (_method: string, target: string) => {
			if (!target.endsWith('/auth/' + action)) return 'current-proof';
			started.resolve();
			return signing.promise;
		});
		proof.mockReturnValue({ jwk: {}, sign });
		const pending = action === 'logout' ? f.auth.logout() : f.auth.refreshSession();
		await started.promise;
		await f.auth.login('next@example.test', 'fixture');
		signing.resolve('retired-proof');
		await pending;
		expect(f.leave).not.toHaveBeenCalled();
		expect(f.refresh).not.toHaveBeenCalled();
		expect(f.probe).toHaveBeenCalledTimes(2);
		expect(get(f.auth.user)?.userId).toBe(22);
		expect(get(f.auth.authenticated)).toBe(true);
	});

	// A retired request's caller must not infer success from another attempt
	// or from the shell that intentionally stays visible until logout finishes.
	it.each([
		['pending logout', 'reply'], ['pending logout', 'error'],
		['successor', 'reply'], ['successor', 'error']
	])('returns false for the old probe during %s on a late %s', async (phase, completion) => {
		const f = await signedIn();
		const response = Promise.withResolvers<Response>();
		const logout = Promise.withResolvers<Response>();
		f.probe.mockReturnValueOnce(response.promise);
		f.leave.mockReturnValueOnce(logout.promise);
		const checking = f.auth.checkAuth();
		await vi.waitFor(() => expect(f.probe).toHaveBeenCalledTimes(2));
		const leaving = f.auth.logout();
		await vi.waitFor(() => expect(f.leave).toHaveBeenCalledOnce());
		if (phase === 'successor') await f.auth.login('next@example.test', 'fixture');
		const actor = get(f.auth.user);
		const state = get(f.auth.authResolution);
		const stillAuthenticated = get(f.auth.authenticated);
		const discoveries = f.caps.mock.calls.length;
		if (completion === 'reply') response.resolve(Response.json(member));
		else response.reject(new Error('late failure'));
		const ok = await checking;
		const untouched = get(f.auth.user) === actor && get(f.auth.authResolution) === state;
		logout.resolve(new Response(null, { status: 204 }));
		await leaving;
		expect(stillAuthenticated).toBe(true);
		expect(ok).toBe(false);
		expect(untouched).toBe(true);
		expect(f.caps).toHaveBeenCalledTimes(discoveries);
		expect(get(f.auth.authenticated)).toBe(phase === 'successor');
		expect(get(f.auth.user)?.userId).toBe(phase === 'successor' ? 22 : undefined);
	});

	it('keeps the result of a newer check in the same uninterrupted login', async () => {
		const f = await signedIn();
		const first = Promise.withResolvers<Response>();
		f.probe.mockReturnValueOnce(first.promise);
		const old = f.auth.checkAuth();
		await vi.waitFor(() => expect(f.probe).toHaveBeenCalledTimes(2));
		await expect(f.auth.checkAuth()).resolves.toBe(true);
		first.resolve(new Response(null, { status: 401 }));
		await expect(old).resolves.toBe(true);
		expect(get(f.auth.user)?.userId).toBe(18);
	});

	it('retires metadata before notifying synchronous control subscribers', async () => {
		const f = await signedIn(true);
		expect(f.account.captureMetadataMember()?.()).toBe(true);
		expect(get(f.account.metadataAdmission)).not.toBeNull();
		const events: boolean[] = [];
		const stop = f.account.controlLogin.subscribe(value => {
			if (value !== null) return;
			events.push(f.account.captureMetadataMember() === null &&
				get(f.account.metadataAdmission) === null && get(f.ui.metadataSession) === null);
		});
		f.account.endMailLogin();
		stop();
		expect(events).toEqual([true]);
	});

	it('does not let an older logout reset a successful foreground sign-in', async () => {
		const f = await signedIn();
		const late = Promise.withResolvers<Response>();
		f.leave.mockReturnValueOnce(late.promise);
		const pending = f.auth.logout();
		await vi.waitFor(() => expect(f.leave).toHaveBeenCalledOnce());
		await f.auth.login('next@example.test', 'fixture');
		const actor = get(f.auth.user);
		late.resolve(new Response(null, { status: 204 }));
		await pending;
		expect(actor?.userId).toBe(22);
		expect(get(f.auth.user)).toBe(actor);
		expect(get(f.auth.authenticated)).toBe(true);
		expect(get(f.auth.authResolution).state).toBe('authenticated');
		expect(f.account.hasMailMember()).toBe(true);
	});

	it('ignores a credential-change callback that outlived the initiating login', async () => {
		const f = await signedIn();
		const late = Promise.withResolvers<Response>();
		f.change.mockReturnValueOnce(late.promise);
		const pending = f.auth.changePassword('prior-fixture', 'new-fixture');
		await vi.waitFor(() => expect(f.change).toHaveBeenCalledOnce());
		await f.auth.logout();
		late.resolve(Response.json({ ok: true }));
		await pending;
		expect(f.probe).toHaveBeenCalledOnce();
		expect(get(f.auth.authenticated)).toBe(false);
	});

	it('preserves the control session and a pending auth check when metadata policy retires', async () => {
		const f = await signedIn(true);
		const stillHere = f.account.captureMailLogin();
		const proof = get(f.ui.metadataSession)!;
		expect(proof.current()).toBe(true);
		const delayed = Promise.withResolvers<Response>();
		f.probe.mockReturnValueOnce(delayed.promise);
		const next = f.auth.checkAuth();
		await vi.waitFor(() => expect(f.probe).toHaveBeenCalledTimes(2));
		f.account.revokeMailPolicy();
		expect(get(f.ui.metadataSession)).toBeNull();
		expect(f.account.captureMetadataMember()).toBeNull();
		expect(proof.current()).toBe(false);
		const valid = stillHere();
		delayed.resolve(Response.json(member));
		await expect(next).resolves.toBe(true);
		await drainMicrotasks();
		expect(valid).toBe(true);
		expect(stillHere()).toBe(true);
		expect(get(f.auth.authResolution).state).toBe('authenticated');
		expect(get(f.auth.authInitializing)).toBe(false);
		expect(f.caps).toHaveBeenCalledTimes(2);
		expect(get(f.ui.metadataSession)?.current()).toBe(true);
		expect(get(f.ui.metadataSession)).not.toBe(proof);
		await f.match();
		f.before.resolve();
		await vi.waitFor(() => expect(f.logout).toHaveBeenCalledOnce());
		expect(f.wipe).toHaveBeenCalledOnce();
	});
});
