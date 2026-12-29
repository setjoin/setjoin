import { get } from 'svelte/store';
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { endMailLogin, personalLease, rotateMailCredentials, updateMailIdentity } from '../offline/personalSession';
import {
	jmapSession,
	effectiveCaps,
	firstEnabledApp,
	appsCapsStrict,
	loadSessionStore,
	sessionResolved,
} from './session';

vi.mock('$lib/http', () => ({ httpRequest: vi.fn() }));
import { httpRequest } from '$lib/http';
import type { AppId } from '$lib/types/jmap';

beforeEach(() => {
	vi.mocked(httpRequest).mockReset();
	jmapSession.set(null);
	sessionResolved.set(false);
});

describe('effectiveCaps', () => {
	it('requires both a member session and explicit Notes access', async () => {
		for (const isGuest of [true, false]) {
			vi.mocked(httpRequest).mockResolvedValueOnce(Response.json({
				username: 'person@example.test', state: 'ready', isGuest,
				effectiveCapabilities: { apps: { notes: true }, features: {} }
			}));
			await loadSessionStore();
			expect(get(effectiveCaps).enabledApps).toEqual(isGuest ? [] : ['notes']);
		}
	});

	it('keeps ordinary authenticated discovery in an online-only desktop without a mail database', async () => {
		vi.stubGlobal('setjoinNative', { version: 2, capabilities: ['notify'] });
		updateMailIdentity({
			userId: 17, email: 'member@example.test', accountType: 'member', hasMailbox: true
		}, true, false);
		try {
			vi.mocked(httpRequest).mockResolvedValueOnce(Response.json({
				username: 'member@example.test', state: 'online-only',
				effectiveCapabilities: { apps: { mail: true }, features: {} }
			}));
			await loadSessionStore();
			expect(get(jmapSession)?.state).toBe('online-only');
			expect(get(effectiveCaps).enabledApps).toEqual(['mail']);
			expect(get(sessionResolved)).toBe(true);
			expect(get(personalLease)).toBeNull();
		} finally {
			vi.unstubAllGlobals();
			endMailLogin();
		}
	});

	it('does not strand first browser discovery on a same-login rotation', async () => {
		updateMailIdentity({
			userId: 17, email: 'member@example.test', accountType: 'member', hasMailbox: true
		}, true, false);
		try {
			const pending = Promise.withResolvers<Response>();
			vi.mocked(httpRequest).mockReturnValueOnce(pending.promise)
				.mockResolvedValueOnce(Response.json({ state: 'current' }));
			const loading = loadSessionStore();
			rotateMailCredentials();
			pending.resolve(Response.json({ state: 'obsolete' }));
			await loading;
			expect(get(jmapSession)?.state).toBe('current');
			expect(get(sessionResolved)).toBe(true);
		} finally {
			endMailLogin();
		}
	});
	it('does not retry withdrawn browser discovery when credentials rotate', async () => {
		updateMailIdentity({
			userId: 17, email: 'member@example.test', accountType: 'member', hasMailbox: true
		}, true, false);
		try {
			const pending = Promise.withResolvers<Response>();
			vi.mocked(httpRequest).mockReturnValueOnce(pending.promise)
				.mockResolvedValueOnce(Response.json({ effectiveCapabilities: { apps: { mail: true } } }));
			const loading = loadSessionStore();
			jmapSession.set(null);
			rotateMailCredentials();
			pending.resolve(Response.json({ state: 'obsolete' }));
			await loading;
			expect(httpRequest).toHaveBeenCalledOnce();
			expect(get(jmapSession)).toBeNull();
			expect(get(effectiveCaps).enabledApps).toEqual([]);
			expect(get(sessionResolved)).toBe(true);
		} finally {
			endMailLogin();
		}
	});

	it.each([['logout', endMailLogin], ['rotation', rotateMailCredentials]] as const)('ignores stale discovery and completion after %s', async (_, invalidate) => {
		const pending = Promise.withResolvers<Response>();
		vi.mocked(httpRequest).mockReturnValueOnce(pending.promise);
		const loading = loadSessionStore();
		invalidate();
		pending.resolve(Response.json({ state: 'obsolete' }));
		await loading;
		expect(get(jmapSession)).toBeNull();
		expect(get(sessionResolved)).toBe(false);
	});

	it('never publishes an older response over a more recent discovery', async () => {
		const pending = Promise.withResolvers<Response>();
		vi.mocked(httpRequest).mockReturnValueOnce(pending.promise)
			.mockResolvedValueOnce(Response.json({ state: 'new' }));
		const first = loadSessionStore();
		await loadSessionStore();
		pending.resolve(Response.json({ state: 'old' }));
		await first;
		expect(get(jmapSession)?.state).toBe('new');
		expect(get(sessionResolved)).toBe(true);
	});

	it('keeps an explicit capability withdrawal during browser discovery body decoding', async () => {
		const body = Promise.withResolvers<unknown>();
		const response = Response.json({});
		const decode = vi.spyOn(response, 'json').mockReturnValueOnce(body.promise);
		vi.mocked(httpRequest).mockResolvedValueOnce(response);
		const loading = loadSessionStore();
		await vi.waitFor(() => expect(decode).toHaveBeenCalledOnce());
		jmapSession.set(null);
		expect(vi.mocked(httpRequest).mock.calls[0][1]?.stillCurrent?.()).toBe(false);
		body.resolve({ state: 'obsolete', effectiveCapabilities: { apps: { mail: true } } });
		await loading;
		expect(get(jmapSession)).toBeNull();
		expect(get(effectiveCaps).enabledApps).toEqual([]);
		expect(get(sessionResolved)).toBe(true);
	});

	it('fails closed (enabledApps=[], all flags false) when jmapSession is null', () => {
		jmapSession.set(null);
		const caps = get(effectiveCaps);
		expect(get(appsCapsStrict)).toBe(true);
		expect(caps.enabledApps).toEqual([]);
		expect(caps.deviceLockdown).toBe(false);
		expect(caps.externalLabels).toBe(false);
		expect(caps.agentAccess).toBe(false);
	});

	it('derives agentAccess only for non-guest sessions with explicit features.agent_access === true', () => {
		jmapSession.set({
			effectiveCapabilities: {
				apps: {},
				features: { assist: false, bundles: false, agent_access: true },
			},
		} as never);
		expect(get(effectiveCaps).agentAccess).toBe(true);

		jmapSession.set({
			isGuest: true,
			effectiveCapabilities: {
				apps: {},
				features: { assist: false, bundles: false, agent_access: true },
			},
		} as never);
		expect(get(effectiveCaps).agentAccess).toBe(false);

		jmapSession.set({
			effectiveCapabilities: {
				apps: {},
				features: { assist: false, bundles: false, agent_access: false },
			},
		} as never);
		expect(get(effectiveCaps).agentAccess).toBe(false);
	});

	it('derives external labels only from an explicit true capability', () => {
		jmapSession.set({
			effectiveCapabilities: {
				apps: {},
				features: { assist: false, bundles: false, external_labels: true },
			},
		} as never);
		expect(get(effectiveCaps).externalLabels).toBe(true);

		jmapSession.set({
			effectiveCapabilities: {
				apps: {},
				features: {},
			},
		} as never);
		expect(get(effectiveCaps).externalLabels).toBe(false);
	});

	it('fails closed (enabledApps=[]) when session has no effectiveCapabilities key', () => {
		jmapSession.set({
			apiUrl: '/jmap',
			downloadUrl: '/blobs/{blobId}',
			uploadUrl: '/upload',
			eventSourceUrl: '/events',
			state: 'abc',
			accounts: {},
			primaryAccounts: {},
			username: 'user@example.com',
			capabilities: {}
			// no effectiveCapabilities
		});
		const caps = get(effectiveCaps);
		expect(caps.enabledApps).toEqual([]);
		expect(caps.deviceLockdown).toBe(false);
		expect(caps.externalLabels).toBe(false);
	});

	it('guest invite capabilities fail closed when either server bit is absent', () => {
		jmapSession.set({ effectiveCapabilities: { apps: {}, features: { assist: false, bundles: false, guest_accounts: true } } } as never);
		let caps: import('$lib/types/jmap').EffectiveCapabilities | undefined;
		const unsubscribe = effectiveCaps.subscribe((value) => { caps = value; });
		expect(caps?.guestAccounts).toBe(true);
		expect(caps?.guestInvite).toBe(false);
		unsubscribe();
	});

	it('derives optional guest runtime policy fail closed', () => {
		jmapSession.set({
			isGuest: true,
			effectiveCapabilities: {
				apps: { meet: true },
				features: {},
				guest: { allowMeetCreate: true, allowDownload: true },
			},
		} as never);
		let caps = get(effectiveCaps);
		expect(caps.allowMeetCreate).toBe(true);
		expect(caps.allowMeetHost).toBe(false);
		expect(caps.allowDownload).toBe(true);

		jmapSession.set({
			isGuest: true,
			effectiveCapabilities: {
				apps: { meet: true },
				features: {},
				guest: { allowMeetHost: true },
			},
		} as never);
		caps = get(effectiveCaps);
		expect(caps.allowMeetCreate).toBe(false);
		expect(caps.allowMeetHost).toBe(true);
		expect(caps.allowDownload).toBe(false);
	});

	it('filters enabledApps from apps payload (mail+tasks only)', () => {
		jmapSession.set({
			apiUrl: '/jmap',
			downloadUrl: '/blobs/{blobId}',
			uploadUrl: '/upload',
			eventSourceUrl: '/events',
			state: 'abc',
			accounts: {},
			primaryAccounts: {},
			username: 'user@example.com',
			capabilities: {},
			effectiveCapabilities: {
				apps: { mail: true, calendar: false, contacts: false, tasks: true, approvals: false, drive: false, chat: false, meet: false },
				features: {}
			}
		});
		const caps = get(effectiveCaps);
		expect(caps.enabledApps).toEqual(['mail', 'tasks']);
	});

	it('fails closed: an absent app key disables the app (explicit true only)', () => {
		jmapSession.set({
			apiUrl: '/jmap',
			downloadUrl: '/blobs/{blobId}',
			uploadUrl: '/upload',
			eventSourceUrl: '/events',
			state: 'abc',
			accounts: {},
			primaryAccounts: {},
			username: 'user@example.com',
			capabilities: {},
			effectiveCapabilities: {
				apps: { mail: true, contacts: false, tasks: true } as Record<string, boolean> as Record<AppId, boolean>,
				features: {}
			}
		});
		const caps = get(effectiveCaps);
		expect(caps.enabledApps).toEqual(['mail', 'tasks']);
		expect(caps.enabledApps).not.toContain('calendar');
	});

	it('fails closed: a payload with no apps map at all enables nothing', () => {
		jmapSession.set({
			effectiveCapabilities: { features: {} }
		} as never);
		expect(get(effectiveCaps).enabledApps).toEqual([]);
		expect(get(firstEnabledApp)).toBe('/apps');
	});
});

describe('loadSessionStore strict capability hydration', () => {
	const strictSession = {
		capabilities: { 'urn:setjoin:params:jmap:mail': { appsStrictEntitlements: true } },
		effectiveCapabilities: { apps: { mail: true }, features: {} },
	};

	it('keeps strict ON and exposes explicitly enabled apps on session load', async () => {
		vi.mocked(httpRequest).mockResolvedValue({ json: async () => strictSession } as unknown as Response);
		await loadSessionStore();
		expect(get(appsCapsStrict)).toBe(true);
		expect(get(effectiveCaps).enabledApps).toEqual(['mail']);
	});

	it('stays strict even if session lacks vendor strict signal', async () => {
		vi.mocked(httpRequest).mockResolvedValue({
			json: async () => ({ effectiveCapabilities: { apps: { mail: true }, features: {} } }),
		} as unknown as Response);
		await loadSessionStore();
		expect(get(appsCapsStrict)).toBe(true);
		expect(get(effectiveCaps).enabledApps).toEqual(['mail']);
	});

	it('remains fail-closed on a failed load', async () => {
		vi.mocked(httpRequest).mockRejectedValue(new Error('network down'));
		await loadSessionStore();
		expect(get(appsCapsStrict)).toBe(true);
		expect(get(jmapSession)).toBe(null);
		expect(get(effectiveCaps).enabledApps).toEqual([]);
		expect(get(sessionResolved)).toBe(true);
	});
});

describe('firstEnabledApp', () => {
	it('returns /inbox when enabledApps starts with mail', () => {
		jmapSession.set({
			apiUrl: '/jmap',
			downloadUrl: '/blobs/{blobId}',
			uploadUrl: '/upload',
			eventSourceUrl: '/events',
			state: 'abc',
			accounts: {},
			primaryAccounts: {},
			username: 'user@example.com',
			capabilities: {},
			effectiveCapabilities: {
				apps: { mail: true, calendar: true, contacts: false, tasks: false, approvals: false, drive: false, chat: false },
				features: {}
			}
		});
		expect(get(firstEnabledApp)).toBe('/inbox');
	});

	it('returns /tasks when only tasks is enabled', () => {
		jmapSession.set({
			apiUrl: '/jmap',
			downloadUrl: '/blobs/{blobId}',
			uploadUrl: '/upload',
			eventSourceUrl: '/events',
			state: 'abc',
			accounts: {},
			primaryAccounts: {},
			username: 'user@example.com',
			capabilities: {},
			effectiveCapabilities: {
				apps: { mail: false, calendar: false, contacts: false, tasks: true, approvals: false, drive: false, chat: false },
				features: {}
			}
		});
		expect(get(firstEnabledApp)).toBe('/tasks');
	});

	it('returns /apps (not a guarded app route) when enabledApps is empty', () => {
		jmapSession.set({
			apiUrl: '/jmap',
			downloadUrl: '/blobs/{blobId}',
			uploadUrl: '/upload',
			eventSourceUrl: '/events',
			state: 'abc',
			accounts: {},
			primaryAccounts: {},
			username: 'user@example.com',
			capabilities: {},
			effectiveCapabilities: {
				apps: { mail: false, calendar: false, contacts: false, tasks: false, approvals: false, drive: false, chat: false, meet: false },
				features: {}
			}
		});
		// Must NOT fall back to '/inbox': that is itself a route-guarded app path, so
		// the layout route guard would redirect /inbox → firstEnabledApp=/inbox forever.
		expect(get(firstEnabledApp)).toBe('/apps');
	});
});
