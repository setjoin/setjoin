// #756. Exercise both real discovery consumers and synchronous store subscribers.
// Only the host ports and the HTTP responses are synthetic.
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import { get } from 'svelte/store';
import { setImmediate as drainMicrotasks } from 'node:timers/promises';
import type { JmapSession } from '$lib/types/jmap';

const request = vi.hoisted(() => vi.fn<typeof fetch>());
vi.mock('$lib/http', () => ({ httpRequest: request, typedFetch: vi.fn() }));

const origin = 'https://mail.example.test';
const member = { email: 'member@example.test', userId: 19, accountType: 'member', hasMailbox: true } as const;
const primary = 'urn:ietf:params:jmap:mail';

function session(state: string): JmapSession {
	const prefs = { automaticNetwork: 'unmetered', attachmentPrefetch: 'never' };
	return {
		state, username: member.email, apiUrl: origin + '/jmap',
		downloadUrl: '', uploadUrl: '', eventSourceUrl: '', capabilities: {},
		primaryAccounts: { [primary]: '42' },
		accounts: { '42': { isPersonal: true, name: member.email, accountCapabilities: {} } },
		effectiveCapabilities: {
			apps: { mail: true }, features: { external_labels: state === 'caps' },
			offline: {
				allowed: true, approvalState: 'approved', maxOfflineDays: 30,
				watermark: state === 'caps', wipeOnLogout: 'never', requireApproval: false,
				syncQoS: {
					schemaVersion: 1, backgroundAllowed: false,
					requested: { ...prefs, backgroundSyncEnabled: false }, effective: prefs
				}
			}
		}
	};
}

function reply(body: JmapSession) {
	const response = Response.json(body);
	Object.defineProperty(response, 'url', { value: origin + '/.well-known/jmap' });
	return response;
}

function delayBody(port: typeof request, body: JmapSession) {
	const gate = Promise.withResolvers<JmapSession>();
	const response = reply(body);
	const reading = vi.spyOn(response, 'json').mockReturnValueOnce(gate.promise);
	port.mockResolvedValueOnce(response);
	return {
		started: () => vi.waitFor(() => expect(reading).toHaveBeenCalledOnce()),
		finish: () => gate.resolve(body)
	};
}

async function start() {
	const context = vi.fn(async () => ({ origin }));
	const db = {
		isOpen: vi.fn(async () => true), query: vi.fn(async () => [{ value: '3' }]),
		migrateStore: vi.fn(async () => ({ version: 3 })), transactionBatch: vi.fn(async () => 1)
	};
	vi.stubGlobal('location', new URL(origin));
	vi.stubGlobal('setjoinNative', {
		version: 2, capabilities: ['mailDb', 'vault', 'attachmentCache'],
		db, vault: { version: 2, isUnlocked: async () => true },
		attachmentTransfer: { context }, attachmentCache: {}
	});
	const auth = await import('./personalSession');
	const ui = await import('$lib/stores/session');
	const { installCapsHandler } = await import('./wipe');
	const { offline } = await import('./state.svelte');
	const { getStore } = await import('./store');
	auth.updateMailIdentity(member, true, false);
	const caps = vi.fn<typeof fetch>(async () => reply(session('caps')));
	function install() {
		const stop = installCapsHandler({ fetch: caps });
		let installed = true;
		const dispose = () => {
			if (installed) stop();
			installed = false;
		};
		onTestFinished(dispose);
		return dispose;
	}
	onTestFinished(auth.endMailLogin);
	return { auth, ui, offline, getStore, context, db, caps, install };
}

beforeEach(() => {
	vi.resetModules();
	request.mockReset().mockImplementation(async () => reply(session('ui')));
});
afterEach(() => {
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
});

describe('full native discovery and publication', () => {
	it('keeps the caps-first subscriber replacement and releases readiness, then refuses downgrade', async () => {
		const { auth, ui, offline, context, caps, install, getStore } = await start();
		const pending = delayBody(caps, session('caps'));
		install();
		await pending.started();
		pending.finish();
		// The second context read is the caps postflight. The UI has not loaded yet.
		await vi.waitFor(() => expect(context).toHaveBeenCalledTimes(2));
		expect(get(ui.jmapSession)).toBeNull();
		expect(get(ui.sessionResolved)).toBe(false);
		const publications: JmapSession[] = [];
		onTestFinished(ui.jmapSession.subscribe(value => { if (value) publications.push(value); }));
		await ui.loadSessionStore();
		expect(publications).toHaveLength(2);
		const [initial, latest] = publications;
		expect(initial).not.toBe(latest);
		expect(initial.effectiveCapabilities?.features.external_labels).toBe(false);
		expect(latest.effectiveCapabilities?.features.external_labels).toBe(true);
		expect(latest.state).toBe('ui');
		expect(get(ui.jmapSession)).toBe(latest);
		expect(get(ui.sessionResolved)).toBe(true);
		expect(offline.capsAllowed && offline.watermarkEnabled).toBe(true);
		expect(auth.isDisplayOnlySession(latest)).toBe(false);

		onTestFinished(auth.registerPersonalMailbox(latest, getStore()!, () => get(ui.jmapSession) === latest));
		await vi.waitFor(() => expect(get(auth.personalLease)).not.toBeNull());
		auth.suspendMailPolicy();
		expect(get(auth.personalLease)).toBeNull();
		context.mockRejectedValue(new Error('unavailable'));
		await ui.loadSessionStore();
		expect(request).toHaveBeenCalledOnce();
		expect(caps).toHaveBeenCalledOnce();
		expect(auth.isDisplayOnlySession(get(ui.jmapSession))).toBe(false);
		expect(get(auth.personalLease)).toBeNull();
	});

	it.each(['caps', 'ui'] as const)('admits only one online UI fetch when %s preflight rejects first', async first => {
		const { auth, ui, context, db, caps, install, offline } = await start();
		const a = Promise.withResolvers<{ origin: string }>();
		const b = Promise.withResolvers<{ origin: string }>();
		context.mockReturnValueOnce(a.promise).mockReturnValueOnce(b.promise);
		const held = delayBody(request, session('ui'));
		let loading: Promise<void>;
		if (first === 'caps') {
			install();
			await vi.waitFor(() => expect(context).toHaveBeenCalledOnce());
			loading = ui.loadSessionStore();
		} else {
			loading = ui.loadSessionStore();
			await vi.waitFor(() => expect(context).toHaveBeenCalledOnce());
			install();
		}
		await vi.waitFor(() => expect(context).toHaveBeenCalledTimes(2));
		a.reject(new Error('unavailable'));
		await drainMicrotasks();
		expect(request).toHaveBeenCalledTimes(first === 'caps' ? 0 : 1);
		b.reject(new Error('unavailable'));
		await drainMicrotasks();
		await held.started();
		held.finish();
		await loading;
		expect(caps).not.toHaveBeenCalled();
		expect(request).toHaveBeenCalledOnce();
		expect(get(ui.jmapSession)?.state).toBe('ui');
		expect(get(ui.jmapSession)?.effectiveCapabilities?.offline).toBeUndefined();
		expect(get(ui.sessionResolved)).toBe(true);
		expect(auth.isDisplayOnlySession(get(ui.jmapSession))).toBe(true);
		expect(offline.capsAllowed || offline.watermarkEnabled).toBe(false);
		expect(get(auth.personalLease)).toBeNull();
		expect(db.query).not.toHaveBeenCalled();
		expect(db.transactionBatch).not.toHaveBeenCalled();
	});

	it.each(['replace', 'logout', 'new login'] as const)('respects a synchronous subscriber on %s', async event => {
		const { auth, ui, context } = await start();
		context.mockRejectedValueOnce(new Error('unavailable'));
		const replacement = session('subscriber');
		let seen = false;
		onTestFinished(ui.jmapSession.subscribe(value => {
			if (seen || !value) return;
			seen = true;
			if (event === 'replace') ui.jmapSession.set(replacement);
			else if (event === 'logout') auth.endMailLogin();
			else auth.updateMailIdentity({ ...member, userId: 23 }, true, false);
		}));
		await ui.loadSessionStore();
		expect(seen).toBe(true);
		expect(get(ui.jmapSession)).toBe(event === 'replace' ? replacement : null);
		expect(get(ui.sessionResolved)).toBe(event === 'replace');
		expect(auth.isDisplayOnlySession(get(ui.jmapSession))).toBe(event === 'replace');
		expect(get(auth.personalLease)).toBeNull();
		expect(request).toHaveBeenCalledOnce();
	});

	it.each(['update', 'same null', 'new request'] as const)('does not publish a slow body over %s', async event => {
		const { ui } = await start();
		const held = delayBody(request, session('obsolete'));
		const loading = ui.loadSessionStore();
		await held.started();
		const latest = session('latest');
		if (event === 'update') ui.jmapSession.update(() => latest);
		else if (event === 'same null') ui.jmapSession.set(null);
		else {
			request.mockResolvedValueOnce(reply(latest));
			await ui.loadSessionStore();
		}
		held.finish();
		await loading;
		expect(get(ui.jmapSession)?.state).toBe(event === 'same null' ? undefined : 'latest');
		expect(get(ui.sessionResolved)).toBe(event === 'new request');
		expect(request).toHaveBeenCalledTimes(event === 'new request' ? 2 : 1);
	});

	it('leaves readiness to a newer request started synchronously by a subscriber', async () => {
		const { ui } = await start();
		request.mockResolvedValueOnce(reply(session('first')));
		const held = delayBody(request, session('second'));
		let newer: Promise<void> | undefined;
		onTestFinished(ui.jmapSession.subscribe(value => {
			if (value?.state === 'first') newer = ui.loadSessionStore();
		}));
		await ui.loadSessionStore();
		await held.started();
		expect(get(ui.sessionResolved)).toBe(false);
		held.finish();
		await newer;
		expect(get(ui.jmapSession)?.state).toBe('second');
		expect(get(ui.sessionResolved)).toBe(true);
		expect(request).toHaveBeenCalledTimes(2);
	});

	it('does not apply an already disposed caps response to a later paired UI', async () => {
		const { ui, auth, offline, caps, install } = await start();
		const pending = delayBody(caps, session('caps'));
		const dispose = install();
		await pending.started();
		dispose();
		pending.finish();
		await ui.loadSessionStore();
		expect(get(ui.jmapSession)?.effectiveCapabilities?.features.external_labels).toBe(false);
		expect(get(ui.sessionResolved)).toBe(true);
		expect(offline.capsAllowed || offline.watermarkEnabled).toBe(false);
		expect(get(auth.personalLease)).toBeNull();
		expect(caps).toHaveBeenCalledOnce();
	});

	it.each(['revoke', 'dispose'] as const)('denies a pending ordinary body on %s', async event => {
		const { auth, ui, caps, context, install } = await start();
		context.mockRejectedValue(new Error('unavailable'));
		const dispose = install();
		await drainMicrotasks();
		const held = delayBody(request, session('ordinary'));
		const loading = ui.loadSessionStore();
		await held.started();
		if (event === 'revoke') auth.revokeMailPolicy();
		else dispose();
		held.finish();
		await loading;
		expect(get(ui.jmapSession)).toBeNull();
		expect(get(auth.personalLease)).toBeNull();
		expect(request).toHaveBeenCalledOnce();
		expect(caps).not.toHaveBeenCalled();
	});

	it('a paired caps observation alone blocks the in-flight ordinary reply', async () => {
		const { auth, ui, caps, context, install } = await start();
		context.mockRejectedValueOnce(new Error('unavailable'));
		const held = delayBody(request, session('ordinary'));
		const loading = ui.loadSessionStore();
		await held.started();
		const paired = delayBody(caps, session('caps'));
		const dispose = install();
		await paired.started();
		held.finish();
		await loading;
		expect(get(ui.jmapSession)).toBeNull();
		expect(auth.isDisplayOnlySession(null)).toBe(false);
		expect(request).toHaveBeenCalledOnce();
		dispose();
		paired.finish();
		await drainMicrotasks();
		expect(get(ui.jmapSession)).toBeNull();
	});
});

describe('full native credential-rotation ordering', () => {
	it.each(['paired', 'unavailable', 'twice'] as const)('replaces an eligible %s preflight at most once', async mode => {
		const { ui, context, auth } = await start();
		const first = Promise.withResolvers<{ origin: string }>();
		const second = Promise.withResolvers<{ origin: string }>();
		context.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
		const loading = ui.loadSessionStore();
		await vi.waitFor(() => expect(context).toHaveBeenCalledOnce());
		auth.rotateMailCredentials();
		if (mode === 'unavailable') first.reject(new Error('unavailable'));
		else first.resolve({ origin });
		await vi.waitFor(() => expect(context).toHaveBeenCalledTimes(2));
		expect(request).not.toHaveBeenCalled();
		if (mode === 'twice') auth.rotateMailCredentials();
		second.resolve({ origin });
		await loading;
		if (mode === 'twice') {
			expect(context).toHaveBeenCalledTimes(2);
			expect(request).not.toHaveBeenCalled();
			expect(get(ui.jmapSession)).toBeNull();
			expect(get(ui.sessionResolved)).toBe(false);
			await ui.loadSessionStore();
		}
		expect(request).toHaveBeenCalledOnce();
		expect(get(ui.jmapSession)?.state).toBe('ui');
		expect(auth.isDisplayOnlySession(get(ui.jmapSession))).toBe(false);
		expect(get(ui.sessionResolved)).toBe(true);
	});

	it.each(['invalid', 'revoked', 'observed'] as const)('does not retry %s evidence after rotation', async mode => {
		const { ui, auth, context } = await start();
		const first = Promise.withResolvers<{ origin: string }>();
		context.mockReturnValueOnce(first.promise);
		const loading = ui.loadSessionStore();
		await vi.waitFor(() => expect(context).toHaveBeenCalledOnce());
		if (mode === 'observed') {
			const proof = await auth.pairedDiscovery(async () => session('observed'), auth.captureMailRequest());
			expect(proof?.state).toBe('observed');
		}
		if (mode === 'revoked') auth.revokeMailPolicy();
		const calls = context.mock.calls.length;
		auth.rotateMailCredentials();
		if (mode === 'observed') first.reject(new Error('unavailable'));
		else first.resolve({ origin: mode === 'invalid' ? origin + '/path' : origin });
		await loading;
		expect(context).toHaveBeenCalledTimes(calls);
		expect(request).not.toHaveBeenCalled();
		expect(get(ui.jmapSession)).toBeNull();
		expect(get(auth.personalLease)).toBeNull();
		await ui.loadSessionStore();
		expect(request).toHaveBeenCalledOnce();
		expect(get(ui.jmapSession)?.state).toBe('ui');
		expect(get(ui.sessionResolved)).toBe(true);
	});

	it('does not repeat an already dispatched request when a denial and rotation race', async () => {
		const { auth, ui } = await start();
		const denied = session('denied');
		denied.effectiveCapabilities = { apps: { mail: false }, features: {} };
		const held = delayBody(request, denied);
		const loading = ui.loadSessionStore();
		await held.started();
		auth.rotateMailCredentials();
		held.finish();
		await loading;
		expect(request).toHaveBeenCalledOnce();
		expect(get(ui.jmapSession)).toBeNull();
		expect(get(ui.sessionResolved)).toBe(false);
		expect(get(auth.personalLease)).toBeNull();
	});
});

// #756. Only the latest listener may replace a valid pre-wire preflight.
// Rotation cannot hide an invalid enrollment or supersede a refusal.
describe('capability refresh at the paired host', () => {
	it.each(['invalid', 'foreign', 'drift', 'revoked', 'unavailable', 'twice'])(
		'never dispatches a stale %s preflight', async cause => {
			const { auth, ui, offline, context, db, caps, install } = await start();
			const first = Promise.withResolvers<{ origin: string }>();
			const second = Promise.withResolvers<{ origin: string }>();
			context.mockReturnValueOnce(first.promise);
			if (cause === 'twice') context.mockReturnValueOnce(second.promise);
			const revision = get(auth.mailAuthorityRevision);
			install();
			expect(context).toHaveBeenCalledOnce();
			if (cause === 'revoked') auth.revokeMailPolicy();
			if (cause === 'drift') db.isOpen = vi.fn(async () => true);
			auth.rotateMailCredentials();
			if (cause === 'unavailable') first.reject(new Error('unavailable'));
			else first.resolve({ origin: cause === 'foreign' ? 'https://other.example.test' :
				cause === 'invalid' ? origin + '/path' : origin });
			await drainMicrotasks();
			if (cause === 'twice') {
				expect(context).toHaveBeenCalledTimes(2);
				auth.rotateMailCredentials();
				second.resolve({ origin });
				await drainMicrotasks();
			}
			expect(context).toHaveBeenCalledTimes(cause === 'twice' ? 2 : 1);
			expect(caps).not.toHaveBeenCalled();
			expect(offline.capsAllowed || offline.watermarkEnabled).toBe(false);
			if (cause !== 'unavailable' && cause !== 'twice') {
				expect(get(auth.mailAuthorityRevision)).toBeGreaterThan(revision);
				context.mockRejectedValue(new Error('unavailable'));
				await ui.loadSessionStore();
				expect(request).not.toHaveBeenCalled();
				expect(get(ui.jmapSession)).toBeNull();
			}
		}
	);

	it('revokes a production caps request before a stale response can be decoded', async () => {
		const { ui, offline, auth } = await start();
		const { installCapsHandler } = await import('./wipe');
		ui.jmapSession.set(session('ui'));
		const gate = Promise.withResolvers<Response>();
		request.mockReturnValueOnce(gate.promise);
		onTestFinished(installCapsHandler());
		await vi.waitFor(() => expect(request).toHaveBeenCalledOnce());
		const options = request.mock.calls[0][1] as { stillCurrent?: () => boolean };
		const activeBefore = options.stillCurrent?.();
		auth.revokeMailPolicy();
		const res = reply(session('caps'));
		const json = vi.spyOn(res, 'json');
		gate.resolve(res);
		await drainMicrotasks();
		expect(activeBefore).toBe(true);
		expect(options.stillCurrent?.()).toBe(false);
		expect(json).not.toHaveBeenCalled();
		expect(offline.capsAllowed || offline.watermarkEnabled).toBe(false);
		expect(get(ui.jmapSession)?.state).toBe('ui');
	});

	it.each(['invalid', 'foreign', 'drift'])('invalidates a %s postflight before checking rotation', async cause => {
		const { auth, offline, db, context, caps, install } = await start();
		const gate = Promise.withResolvers<{ origin: string }>();
		context.mockResolvedValueOnce({ origin }).mockReturnValueOnce(gate.promise);
		const revision = get(auth.mailAuthorityRevision);
		install();
		await vi.waitFor(() => expect(context).toHaveBeenCalledTimes(2));
		auth.rotateMailCredentials();
		if (cause === 'drift') db.isOpen = vi.fn(async () => true);
		gate.resolve({ origin: cause === 'invalid' ? origin + '/path' :
			cause === 'foreign' ? 'https://other.example.test' : origin });
		await drainMicrotasks();
		expect(get(auth.mailAuthorityRevision)).toBeGreaterThan(revision);
		expect(context).toHaveBeenCalledTimes(2);
		expect(caps).toHaveBeenCalledOnce();
		expect(offline.capsAllowed || offline.watermarkEnabled).toBe(false);
	});
});
