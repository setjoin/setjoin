// #756 metadata cursor compatibility, ARCH-003/032. Authority comes from the
// latest authenticated discovery on the original cache-only host. A public
// writable session, an old response and this fixture grant no personal work.
import { get } from 'svelte/store';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { JmapSession } from '$lib/types/jmap';

const request = vi.hoisted(() => vi.fn<(path: string, options?: { stillCurrent?: () => boolean }) => Promise<Response>>());
vi.mock('$lib/http', () => ({ httpRequest: request, typedFetch: vi.fn() }));

const origin = 'https://mail.example.test';
const primary = 'urn:ietf:params:jmap:mail';
const profile = { userId: 7, email: 'sync@example.test', hasMailbox: true };

function bridge() {
	return {
		version: 2,
		capabilities: ['mailDb'],
		networkCost: vi.fn(async () => 'unmetered'),
		secureStore: { get: vi.fn(async () => null) },
		deviceProof: vi.fn(async () => null),
		db: {
			isOpen: vi.fn(async () => true),
			migrateStore: vi.fn(async () => ({ version: 3 })),
			query: vi.fn(async () => []),
			transactionBatch: vi.fn(async () => 1)
		}
	};
}

function discovery() {
	return {
		apiUrl: '/jmap', primaryAccounts: { [primary]: '42' },
		accounts: { '42': { isPersonal: true, name: 'Mailbox' } },
		effectiveCapabilities: {
			apps: { mail: true }, features: {}, offline: {
				allowed: true, approvalState: 'approved', maxOfflineDays: 30,
				syncQoS: {
					schemaVersion: 1, backgroundAllowed: true,
					requested: { backgroundSyncEnabled: true, automaticNetwork: 'any', attachmentPrefetch: 'never' },
					effective: { automaticNetwork: 'unmetered', attachmentPrefetch: 'never' },
					sources: { automaticNetwork: { scope: 'member' } }
				}
			}
		}
	};
}

function reply(data: unknown): Response {
	return { ok: true, json: async () => data } as Response;
}

async function start(host = bridge(), url = origin, explicitMember = false) {
	vi.stubGlobal('location', new URL(url));
	vi.stubGlobal('setjoinNative', host);
	const auth = await import('$lib/offline/personalSession');
	const session = await import('./session');
	auth.updateMailIdentity(explicitMember ? { ...profile, accountType: 'member' } : profile, true, false);
	return { auth, ...session };
}

beforeEach(() => {
	vi.resetModules();
	request.mockReset();
});

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('same-origin cursor discovery', () => {
	it.each([false, true])('admits only a fresh response with explicit member type = %s', async explicit => {
		const host = bridge();
		const { auth, loadSessionStore, metadataSession, jmapSession, discoveryRevision } = await start(host, origin, explicit);
		const data = discovery();
		jmapSession.set(data as unknown as JmapSession);
		expect(get(metadataSession)).toBeNull();
		const before = get(discoveryRevision);
		request.mockResolvedValueOnce(reply(data));
		await loadSessionStore();
		expect(get(discoveryRevision)).toBeGreaterThan(before);
		const proof = get(metadataSession)!;
		expect(request).toHaveBeenCalledWith('/.well-known/jmap', {
			cache: 'no-store', loginRedirect: null, signal: expect.any(AbortSignal), stillCurrent: expect.any(Function)
		});
		expect(proof.current()).toBe(true);
		expect(proof.session).toBe(data);
		expect(proof.mailboxId).toBe('42');
		expect(proof.policy.effective.automaticNetwork).toBe('unmetered');
		expect(Object.isFrozen(proof.policy.effective)).toBe(true);
		expect(Object.isFrozen(proof.policy.sources.automaticNetwork)).toBe(true);
		expect(auth.hasMailMember()).toBe(false);
		expect(get(auth.personalLease)).toBeNull();
		expect(host.db.transactionBatch).not.toHaveBeenCalled();
		expect(host.networkCost).not.toHaveBeenCalled();
		jmapSession.set({ ...proof.session });
		expect(proof.current()).toBe(false);
		expect(get(metadataSession)).toBeNull();
		jmapSession.set(proof.session);
		expect(get(metadataSession)).toBeNull();
	});

	it.each([
		['mail entitlement', (d: ReturnType<typeof discovery>) => { d.effectiveCapabilities.apps.mail = false; }],
		['primary', (d: ReturnType<typeof discovery>) => { d.primaryAccounts[primary] = '43'; }],
		['ownership', (d: ReturnType<typeof discovery>) => { d.accounts['42'].isPersonal = false; }],
		['identity', (d: ReturnType<typeof discovery>) => { Object.assign(d, { username: 'other@example.test' }); }],
		['policy', (d: ReturnType<typeof discovery>) => { d.effectiveCapabilities.offline.syncQoS.backgroundAllowed = false; }],
		['source', (d: ReturnType<typeof discovery>) => { d.effectiveCapabilities.offline.syncQoS.sources.automaticNetwork.scope = 'other'; }],
		['endpoint', (d: ReturnType<typeof discovery>) => { d.apiUrl = '/unrelated'; }]
	] as const)('invalidates an in-place change of %s', async (_, mutate) => {
		const { metadataSession, loadSessionStore } = await start();
		const data = discovery();
		request.mockResolvedValueOnce(reply(data));
		await loadSessionStore();
		const original = get(metadataSession)!;
		mutate(data);
		expect(original.current()).toBe(false);
		expect(get(metadataSession)).toBeNull();
		expect(original.policy.backgroundAllowed).toBe(true);
		expect(original.policy.sources.automaticNetwork?.scope).toBe('member');
	});

	it('requires a current bridge even if capabilities subsequently revert', async () => {
		const host = bridge();
		const { auth, loadSessionStore, metadataSession } = await start(host);
		request.mockResolvedValue(reply(discovery()));
		await loadSessionStore();
		const proof = get(metadataSession)!;
		host.capabilities.push('vault');
		expect(proof.current()).toBe(false);
		host.capabilities.pop();
		await loadSessionStore();
		expect(proof.current()).toBe(false);
		expect(get(metadataSession)).toBeNull();
		expect(auth.hasMailMember()).toBe(false);
	});

	it('accepts the paired HTTPS endpoint or relative loopback path with matching optional username', async () => {
		for (const [host, apiUrl] of [[origin, origin + '/jmap'], ['http://localhost:4187', '/jmap']]) {
			vi.resetModules();
			const { loadSessionStore, metadataSession } = await start(bridge(), host);
			request.mockResolvedValueOnce(reply({ ...discovery(), apiUrl, username: profile.email }));
			await loadSessionStore();
			expect(get(metadataSession)?.current()).toBe(true);
		}
	});

	it.each([
		'//mail.example.test/jmap', '/\\mail.example.test/jmap', ' /jmap', '/jmap ', '/jmap/../jmap',
		'/jmap?x=1', '/jmap#', '/jmap?', '/%6amap', '/other', origin + ':444/jmap',
		origin + ':443/jmap', origin + '/jmap/', 'https://other.example.test/jmap',
		Object.assign(new URL('https://mail.example.test/jmap'), { username: 'name' }).href, 'http://mail.example.test/jmap'
	])('rejects a noncanonical API address %s', async apiUrl => {
		const { loadSessionStore, metadataSession } = await start();
		request.mockResolvedValueOnce(reply({ ...discovery(), apiUrl }));
		await loadSessionStore();
		expect(get(metadataSession)).toBeNull();
	});

	it.each(['file:///application/index.html', 'http://public.example.test'])('denies host %s', async host => {
		const { loadSessionStore, metadataSession } = await start(bridge(), host);
		request.mockResolvedValueOnce(reply(discovery()));
		await loadSessionStore();
		expect(get(metadataSession)).toBeNull();
	});

	it('denies invalid identities, malformed projections and unapproved grants', async () => {
		const { loadSessionStore, metadataSession } = await start();
		const policy = discovery().effectiveCapabilities.offline;
		const invalid = [
			{ username: 'other' }, { isGuest: true }, { accounts: {} }, { accounts: { '42': { isPersonal: false } } },
			{ accounts: { '42': Object.create({ isPersonal: true }) } },
			{ primaryAccounts: {} }, { primaryAccounts: Object.create({ [primary]: '42' }) },
			...[42, ' 42', '0', '042', '9223372036854775808'].map(value => ({ primaryAccounts: { [primary]: value } })),
			{ effectiveCapabilities: { apps: { contacts: true }, offline: policy } },
			...[
				{ allowed: false }, { approvalState: 'pending' }, { syncQoS: {} },
				...[0, -1, Number.NaN, Infinity, 2.5, 100_000_001].map(maxOfflineDays => ({ maxOfflineDays }))
			].map(fields => ({ effectiveCapabilities: { apps: { mail: true }, offline: { ...policy, ...fields } } }))
		];
		for (const input of invalid) {
			request.mockResolvedValueOnce(reply({ ...discovery(), ...input }));
			await loadSessionStore();
			expect(get(metadataSession)).toBeNull();
		}
	});

	it('keeps the full supported day count but refuses an unrepresentable resulting cutoff', async () => {
		const { metadataSession, loadSessionStore } = await start();
		const data = discovery();
		data.effectiveCapabilities.offline.maxOfflineDays = 100_000_000;
		request.mockResolvedValue(reply(data));
		await loadSessionStore();
		expect(get(metadataSession)?.policy.maxOfflineDays).toBe(100_000_000);
		const now = vi.spyOn(Date, 'now').mockReturnValue(-86_400_000);
		try {
			await loadSessionStore();
			expect(get(metadataSession)).toBeNull();
		} finally {
			now.mockRestore();
		}
	});
});

describe('metadata-only lifecycle', () => {
	// #756: a synchronous UI observer can replace a delivered response, but
	// only a current authenticated discovery may publish cache authority.
	it('finishes readiness when a subscriber replaces the session without transferring proof', async () => {
		const { jmapSession, metadataSession, sessionResolved, loadSessionStore } = await start();
		request.mockResolvedValueOnce(reply(discovery()));
		let replacement: JmapSession | null = null;
		const stop = jmapSession.subscribe(session => {
			if (!session || replacement) return;
			replacement = { ...session, state: 'replacement' };
			jmapSession.set(replacement);
		});
		try {
			await loadSessionStore();
			expect(replacement).not.toBeNull();
			expect(get(jmapSession)).toBe(replacement);
			expect(get(metadataSession)).toBeNull();
			expect(request).toHaveBeenCalledOnce();
			expect(get(sessionResolved)).toBe(true);
		} finally {
			stop();
		}
	});

	it('does not rediscover or complete the old request when credentials rotate during publication', async () => {
		const { auth, jmapSession, metadataSession, sessionResolved, loadSessionStore } = await start();
		const first = discovery();
		const next = discovery();
		request.mockResolvedValueOnce(reply(first)).mockResolvedValueOnce(reply(next));
		let rotated = false;
		const stop = jmapSession.subscribe(session => {
			if (!session || rotated) return;
			rotated = true;
			auth.rotateMailCredentials();
		});
		try {
			await loadSessionStore();
			expect(rotated).toBe(true);
			expect(request).toHaveBeenCalledOnce();
			expect(get(jmapSession)).toBe(first);
			expect(get(metadataSession)).toBeNull();
			expect(get(sessionResolved)).toBe(false);
		} finally {
			stop();
		}
		await loadSessionStore();
		expect(request).toHaveBeenCalledTimes(2);
		expect(get(metadataSession)?.session).toBe(next);
		expect(get(sessionResolved)).toBe(true);
	});

	it('expires metadata immediately on mailbox loss, guest, account change, impersonation, wipe and logout', async () => {
		const { auth, metadataSession, loadSessionStore } = await start();
		for (const change of [
			() => auth.updateMailIdentity({ ...profile, hasMailbox: false }, true, false),
			() => auth.updateMailIdentity({ ...profile, userId: 8 }, true, false),
			() => auth.updateMailIdentity({ ...profile, accountType: 'guest' }, true, false),
			() => auth.updateMailIdentity({ ...profile, accountType: 'member' }, true, false),
			() => auth.updateMailIdentity(profile, false, false),
			() => auth.updateMailIdentity(profile, true, true),
			() => auth.updateMailIdentity({ ...profile, email: '' }, true, false),
			() => auth.updateMailIdentity({ ...profile, userId: Number.MAX_SAFE_INTEGER + 1 }, true, false),
			() => auth.endMailLogin()
		]) {
			auth.updateMailIdentity(profile, true, false);
			request.mockResolvedValueOnce(reply(discovery()));
			await loadSessionStore();
			const proof = get(metadataSession)!;
			const login = auth.captureMailLogin();
			expect(proof.current()).toBe(true);
			change();
			expect(login()).toBe(false);
			expect(proof.current()).toBe(false);
			expect(get(metadataSession)).toBeNull();
			expect(get(auth.personalLease)).toBeNull();
		}
	});

	it('retires only cache authority on policy withdrawal, including in-flight reads', async () => {
		const { auth, metadataSession, loadSessionStore, jmapSession, refreshMetadataSession } = await start();
		request.mockResolvedValueOnce(reply(discovery()));
		await loadSessionStore();
		const first = get(metadataSession)!;
		const login = auth.captureMailLogin();
		const original = auth.captureMetadataMember()!;
		const pending = Promise.withResolvers<Response>();
		request.mockReturnValueOnce(pending.promise);
		const reading = refreshMetadataSession(login);
		const current = request.mock.calls[1][1]!.stillCurrent!;
		expect(current()).toBe(true);
		auth.revokeMailPolicy();
		expect(login()).toBe(true);
		expect(original()).toBe(false);
		expect(current()).toBe(false);
		expect(auth.captureMetadataMember()).toBeNull();
		expect(first.current()).toBe(false);
		expect(get(metadataSession)).toBeNull();
		expect(get(auth.personalLease)).toBeNull();
		auth.updateMailIdentity(profile, true, false);
		const late = reply(discovery());
		const decode = vi.spyOn(late, 'json');
		pending.resolve(late);
		await reading;
		expect(decode).not.toHaveBeenCalled();
		expect(get(metadataSession)).toBeNull();
		expect(get(jmapSession)).toBe(first.session);
		expect(login()).toBe(true);
		expect(original()).toBe(false);
	});

	it.each(['initial', 'capsChanged', 'reconnect'])('replaces one interrupted %s discovery even with retained UI state', async event => {
		const { auth, metadataSession, loadSessionStore, refreshMetadataSession, jmapSession } = await start();
		if (event !== 'initial') {
			request.mockResolvedValueOnce(reply(discovery()));
			await loadSessionStore();
			expect(get(metadataSession)?.current()).toBe(true);
		}
		request.mockClear();
		const login = auth.captureMailLogin();
		const late = Promise.withResolvers<Response>();
		const current = discovery();
		request.mockReturnValueOnce(late.promise).mockResolvedValueOnce(reply(current));
		const operation = event === 'initial' ? loadSessionStore() : refreshMetadataSession(login);
		expect(get(metadataSession)).toBeNull();
		expect(!!get(jmapSession)).toBe(event !== 'initial');
		auth.rotateMailCredentials();
		const staleBody = vi.fn(async () => discovery());
		late.resolve({ ok: true, json: staleBody } as unknown as Response);
		await operation;
		expect(staleBody).not.toHaveBeenCalled();
		expect(request).toHaveBeenCalledTimes(2);
		expect(login()).toBe(true);
		expect(get(metadataSession)?.session).toBe(current);
		expect(get(metadataSession)?.current()).toBe(true);
		const proved = get(metadataSession)!;
		auth.rotateMailCredentials();
		expect(proved.current()).toBe(false);
		expect(get(metadataSession)).toBeNull();
		expect(request).toHaveBeenCalledTimes(2);
	});

	it('never retries the replacement on another rotation', async () => {
		const { auth, metadataSession, loadSessionStore, refreshMetadataSession, jmapSession } = await start();
		request.mockResolvedValueOnce(reply(discovery()));
		await loadSessionStore();
		const retained = get(jmapSession);
		const first = Promise.withResolvers<Response>();
		const second = Promise.withResolvers<Response>();
		request.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
		const operation = refreshMetadataSession(() => true);
		auth.rotateMailCredentials();
		first.resolve(reply(discovery()));
		await vi.waitFor(() => expect(request).toHaveBeenCalledTimes(3));
		auth.rotateMailCredentials();
		second.resolve(reply(discovery()));
		await operation;
		expect(request).toHaveBeenCalledTimes(3);
		expect(get(metadataSession)).toBeNull();
		expect(get(jmapSession)).toBe(retained);
	});

	it.each(['failure', 'denied', 'http'])('invalidates early and prevents a late allowed body from superseding %s', async outcome => {
		const { loadSessionStore, metadataSession, refreshMetadataSession, jmapSession } = await start();
		request.mockResolvedValueOnce(reply(discovery()));
		await loadSessionStore();
		const original = get(metadataSession)!;
		const pending = Promise.withResolvers<unknown>();
		const json = vi.fn(() => pending.promise);
		request.mockResolvedValueOnce({ ok: true, json } as unknown as Response);
		const first = refreshMetadataSession(() => true);
		expect(get(metadataSession)).toBeNull();
		expect(original.current()).toBe(false);
		await vi.waitFor(() => expect(json).toHaveBeenCalledOnce());
		const denial = discovery();
		denial.effectiveCapabilities.offline.allowed = false;
		if (outcome === 'failure') request.mockRejectedValueOnce(new Error('offline'));
		else request.mockResolvedValueOnce(outcome === 'http' ? new Response(null, { status: 503 }) : reply(denial));
		await refreshMetadataSession(() => true);
		pending.resolve(discovery());
		await first;
		expect(get(metadataSession)).toBeNull();
		expect(get(jmapSession)).toBe(outcome === 'denied' ? denial : original.session);
		jmapSession.set(original.session);
		expect(get(metadataSession)).toBeNull();
	});

	it('refuses late publication on disposed controls, manual session replacement and login replacement', async () => {
		const { auth, loadSessionStore, metadataSession, refreshMetadataSession, jmapSession } = await start();
		for (const kind of ['disposed', 'replaced', 'logout']) {
			request.mockResolvedValueOnce(reply(discovery()));
			await loadSessionStore();
			let live = true;
			const pending = Promise.withResolvers<Response>();
			request.mockReturnValueOnce(pending.promise);
			const operation = refreshMetadataSession(() => live);
			if (kind === 'disposed') live = false;
			if (kind === 'replaced') jmapSession.set(discovery() as unknown as JmapSession);
			if (kind === 'logout') auth.endMailLogin();
			expect(request.mock.calls.at(-1)?.[1]?.stillCurrent?.()).toBe(false);
			pending.resolve(reply(discovery()));
			await operation;
			expect(get(metadataSession)).toBeNull();
		}
	});

	it('never revives a disposed proof and requires a fresh wire read', async () => {
		const { metadataSession, refreshMetadataSession } = await start();
		let live = true;
		request.mockResolvedValueOnce(reply(discovery()));
		await refreshMetadataSession(() => live);
		const proof = get(metadataSession)!;
		live = false;
		expect(proof.current()).toBe(false);
		live = true;
		expect(proof.current()).toBe(false);
		expect(get(metadataSession)).toBeNull();
	});
});
