import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { get } from 'svelte/store';
import * as dpop from '$lib/auth/dpop';
import { deviceBlock } from '$lib/stores/deviceBlock';
import { composeStore } from '$lib/stores/compose';
import {
	DRAFT_RECOVERY_STORAGE_KEY,
	registerDraftRecoveryAuthContext
} from '$lib/stores/draftRecovery';
import {
	jmapCall,
	loadSession,
	getAccountId,
	mailboxGet,
	emailQuery,
	emailChanges,
	emailGetWithState,
	mailboxState,
	searchSnippetGet,
	type MailReadOptions,
	emailGet,
	calendarGet,
	addressBookGet,
	taskGet,
	contactQuery,
	contactGet,
	galSearch,
	contactGroupGet,
	contactGroupQuery,
	contactGroupSet,
	contactGroupExpand,
	emailSet,
	emailSubmissionSet,
	taskSet,
	emailSubmissionCancel,
	emailRecover,
	emailPurge,
	emailNudgeDismiss,
	reminderDismiss,
	reminderSnooze,
	calendarEventRsvp,
	calendarEventRsvpOnBehalf,
	calendarEventCounter,
	calendarEventSendUpdate,
	calendarShareSet,
	calendarEventSetOccurrence,
	emailBundles,
	emailSubmissionQuery,
	reminderGet,
	identityGet,
	usingFor,
	resetJmapAuthContext,
	JmapMethodError
} from './client';

describe('jmap client', () => {
	beforeEach(() => {
		resetJmapAuthContext();
		vi.stubGlobal('fetch', vi.fn());
		vi.stubGlobal('window', { location: { href: '' } });
	});

	afterEach(() => {
		vi.unstubAllGlobals();
	});

	describe('jmapCall', () => {
		it('posts correct structure', async () => {
			const mockFetch = vi.fn().mockResolvedValue({
				ok: true,
				status: 200,
				json: async () => ({
					sessionState: 's1',
					methodResponses: [['Mailbox/get', { list: [] }, '0']]
				})
			});
			vi.stubGlobal('fetch', mockFetch);

			await jmapCall([['Mailbox/get', { accountId: 'a1' }, '0']]);
			const opts = mockFetch.mock.calls[0][1];
			expect(opts.method).toBe('POST');
			expect(opts.credentials).toBe('include');
			const body = JSON.parse(opts.body);
			expect(body.using).toContain('urn:ietf:params:jmap:core');
			expect(body.using).toContain('urn:ietf:params:jmap:mail');
			expect(body.methodCalls).toHaveLength(1);
		});

		it('uses custom capabilities when provided', async () => {
			const mockFetch = vi.fn().mockResolvedValue({
				ok: true,
				status: 200,
				json: async () => ({
					sessionState: 's1',
					methodResponses: []
				})
			});
			vi.stubGlobal('fetch', mockFetch);

			await jmapCall([], ['urn:ietf:params:jmap:calendars']);
			const body = JSON.parse(mockFetch.mock.calls[0][1].body);
			expect(body.using).toEqual(['urn:ietf:params:jmap:calendars']);
		});

		it('redirects on 401 to /?reason=session_expired and snapshots live drafts', async () => {
			sessionStorage.clear();
			composeStore.reset();
			registerDraftRecoveryAuthContext(() => ({
				authenticated: true,
				user: { email: 'alice@example.com', hasMailbox: true, accountType: 'member' },
				ownerIdentity: 'email:alice@example.com',
				impersonating: false,
				isGuestSession: false
			}));
			const id = composeStore.open()!;
			const unreg = composeStore.registerSnapshotReader(id, () => ({
				to: 'bob@example.com',
				cc: '',
				bcc: '',
				from: 'alice@example.com',
				accountId: null,
				replyToAddr: '',
				subject: 'JMAP 401 draft',
				body: '<p>Live JMAP body</p>',
				priority: 'normal',
				sensitivity: 'normal',
				categories: [],
				scheduledAt: '',
				readReceipt: false,
				useVoting: false,
				voteOptions: [''],
				voteResponse: '',
				editingDraftId: null
			}));
			const mockFetch = vi.fn().mockResolvedValue({
				ok: false,
				status: 401
			});
			vi.stubGlobal('fetch', mockFetch);

			await expect(jmapCall([])).rejects.toThrow('Session expired');
			expect(window.location.href).toBe('/?reason=session_expired');
			const stored = JSON.parse(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)!);
			expect(stored.drafts[0].subject).toBe('JMAP 401 draft');
			unreg();
			composeStore.reset();
			sessionStorage.clear();
		});

		it('throws on non-ok status', async () => {
			const mockFetch = vi.fn().mockResolvedValue({
				ok: false,
				status: 500
			});
			vi.stubGlobal('fetch', mockFetch);

			await expect(jmapCall([])).rejects.toThrow('JMAP error: 500');
		});

		// HARD WIRE CONTRACT (c6): a 403 whose body carries code 'BZ095' is the
		// SYNTHETIC device-lockdown block from middleware/device_trust_gate.go —
		// the client must set the deviceBlock store (routing to /blocked) and
		// throw 'device_blocked', NOT surface a generic JMAP error. Pinned on
		// the Go side by TestDeviceLockdownGate_SyntheticBZ095Body.
		it('403 + body code BZ095 sets deviceBlock and throws device_blocked', async () => {
			const body = { title: 'Forbidden', status: 403, code: 'BZ095' };
			const res = {
				ok: false,
				status: 403,
				headers: { get: (k: string) => (k === 'X-CA-Correlation-Id' ? 'ref-123' : null) },
				clone: () => ({ json: async () => body }),
				json: async () => body
			};
			vi.stubGlobal('fetch', vi.fn().mockResolvedValue(res));

			deviceBlock.set({ blocked: false });
			await expect(jmapCall([])).rejects.toThrow('device_blocked');
			expect(get(deviceBlock)).toEqual({ blocked: true, ref: 'ref-123' });
			deviceBlock.set({ blocked: false });
		});

		it('403 without BZ095 body stays a generic JMAP error (no device block)', async () => {
			const res = {
				ok: false,
				status: 403,
				headers: { get: () => null },
				clone: () => ({ json: async () => ({ detail: 'some other 403' }) }),
				json: async () => ({ detail: 'some other 403' })
			};
			vi.stubGlobal('fetch', vi.fn().mockResolvedValue(res));

			deviceBlock.set({ blocked: false });
			await expect(jmapCall([])).rejects.toThrow('JMAP error: 403');
			expect(get(deviceBlock)).toEqual({ blocked: false });
		});

		it('passes AbortSignal', async () => {
			const mockFetch = vi.fn().mockResolvedValue({
				ok: true,
				status: 200,
				json: async () => ({ sessionState: 's1', methodResponses: [] })
			});
			vi.stubGlobal('fetch', mockFetch);

			await jmapCall([]);
			const opts = mockFetch.mock.calls[0][1];
			expect(opts.signal).toBeInstanceOf(AbortSignal);
		});
	});

	describe.each([
		{
			method: 'Email/set',
			write: (account: string | null, current: () => boolean) =>
				emailSet(null, { a: { keywords: { $seen: true } } }, null, account, current),
			receipt: { updated: { a: null } },
		},
		{
			method: 'EmailSubmission/set',
			write: (account: string | null, current: () => boolean) =>
				emailSubmissionSet({ send: { emailId: 'a' } }, account, current),
			receipt: { created: { send: { id: 's', emailId: 'a' } } },
		},
	])('guarded $method lifetime and account', ({ method, write, receipt }) => {
		const reply = (name: string, args: object) => ({
			ok: true, status: 200, json: async () => ({ methodResponses: [[name, args, '0']] }),
		});

		it('does not start device proof for an already obsolete write', async () => {
			const getId = vi.fn(async () => '7');
			const deviceProof = vi.fn(async () => null);
			vi.stubGlobal('window', { location: { href: '' }, setjoinNative: {
				version: 2, capabilities: ['deviceProof'], deviceProof, secureStore: { get: getId },
			} });
			await expect(write('71', () => false)).rejects.toThrow();
			expect(getId).not.toHaveBeenCalled();
			expect(deviceProof).not.toHaveBeenCalled();
			expect(fetch).not.toHaveBeenCalled();
		});

		it.each([false, true])('publishes device denial only for the initiating login (retired: %s)', async (retired) => {
			let current = true;
			deviceBlock.set({ blocked: false });
			vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
				ok: false, status: 403, headers: new Headers({ 'X-CA-Correlation-Id': 'case' }),
				clone: () => ({ json: async () => { current = !retired; return { code: 'BZ095' }; } }),
			}));
			try {
				await expect(write('71', () => current)).rejects.toThrow();
				expect(get(deviceBlock)).toEqual(retired ? { blocked: false } : { blocked: true, ref: 'case' });
			} finally {
				deviceBlock.set({ blocked: false });
			}
		});

		it('does not read a response body for an obsolete login', async () => {
			let current = true;
			const json = vi.fn(async () => ({ methodResponses: [[method, receipt, '0']] }));
			vi.stubGlobal('fetch', vi.fn(async () => {
				current = false;
				return { ok: true, status: 200, json };
			}));
			await expect(write('71', () => current)).rejects.toThrow('Unconfirmed mail response');
			expect(json).not.toHaveBeenCalled();
		});

		it.each(['', '   '])('keeps a blank method error type unconfirmed (%j)', async (type) => {
			vi.stubGlobal('fetch', vi.fn().mockResolvedValue(reply('error', { type })));
			await expect(write('71', () => true)).rejects.toThrow('Unconfirmed mail response');
		});

		it('refuses both a success and a definitive denial for a different mailbox', async () => {
			vi.stubGlobal('fetch', vi.fn()
				.mockResolvedValueOnce(reply(method, { ...receipt, accountId: '72' }))
				.mockResolvedValueOnce(reply('error', { type: 'forbidden', accountId: '72' })));
			await expect(write('71', () => true)).rejects.toThrow('Unconfirmed mail response');
			await expect(write('71', () => true)).rejects.toThrow('Unconfirmed mail response');
		});

		it('correlates the reply to the original primary even across a session refresh', async () => {
			const discovery = (id: string) => ({
				ok: true, status: 200, json: async () => ({ primaryAccounts: { 'urn:ietf:params:jmap:mail': id } }),
			});
			const original = { accountId: '71', ...receipt };
			const send = vi.fn()
				.mockResolvedValueOnce(discovery('71'))
				.mockImplementationOnce(async () => {
					await loadSession();
					return reply(method, original);
				})
				.mockResolvedValueOnce(discovery('72'));
			vi.stubGlobal('fetch', send);
			await loadSession();
			await expect(write(null, () => true)).resolves.toEqual(original);
			expect(JSON.parse(send.mock.calls[1][1].body).methodCalls[0][1].accountId).toBe('71');
			expect(await getAccountId()).toBe('72');
		});
	});

	describe('guarded mail replies', () => {
		it.each([
			[['Email/set', { updated: { a: null } }, 'other']],
			[['Email/get', { updated: { a: null } }, '0']],
			[['error', {}, '0']],
			[['Email/set', {}, '0'], ['Email/set', {}, '0']]
		].map(methodResponses => ({ methodResponses })))('refuses an unmatched reply %#', async body => {
			vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, status: 200, json: async () => body }));
			await expect(emailSet(null, { a: {} }, null, '71', () => true)).rejects.toThrow('Unconfirmed mail response');
		});

		it('preserves the gateway Email/set updated object with an exact null entry', async () => {
			// server/crates/domains/jmap/src/http/reply.rs and http/set.rs both
			// use this same acknowledgement for a seen flag update.
			const response = { accountId: '71', oldState: '9', newState: '10', updated: { '12': null }, notUpdated: {} };
			vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
				ok: true, status: 200, json: async () => ({ methodResponses: [['Email/set', response, '0']] }),
			}));
			await expect(emailSet(null, { '12': { keywords: { $seen: true } } }, null, '71', () => true))
				.resolves.toEqual(response);
		});

		it('retains the gateway error type even when its descriptive detail suggests a different failure', async () => {
			const type = 'urn:ietf:params:jmap:error:serverFail';
			const error = { type, status: 500, detail: 'commit outcome unknown' };
			vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
				ok: true, status: 200, json: async () => ({ methodResponses: [['error', error, '0']] }),
			}));
			await expect(emailSet(null, { '12': { keywords: { $seen: true } } }, null, '71', () => true))
				.rejects.toMatchObject({ name: 'JmapMethodError', jmapType: type });
		});

		it('preserves the method-level rejection tied to a live request', async () => {
			vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
				ok: true, status: 200, json: async () => ({ methodResponses: [['error', { type: 'forbidden' }, '0']] })
			}));
			await expect(emailSet(null, { a: {} }, null, '71', () => true)).rejects.toBeInstanceOf(JmapMethodError);
		});
	});

	// The #756 metadata cursor is valid only for the explicit personal mailbox
	// and the same live registration. A stale page must never become a checkpoint.
	describe('guarded metadata reads', () => {
		const page = { ids: ['7'], position: 3, total: 4 };
		const changes = { newState: '11', created: [], updated: ['7'], destroyed: [], hasMoreChanges: false };
		const messages = { state: '11', list: [{ id: '7', subject: 'Synthetic' }] };
		const reads = [
			{
				method: 'Email/query',
				read: (options: MailReadOptions) => emailQuery({}, null, 12, 3, undefined, options),
				args: { filter: {}, sort: [{ property: 'receivedAt', isAscending: false }], limit: 12, position: 3 },
				result: page,
			},
			{
				method: 'Email/changes',
				read: (options: MailReadOptions) => emailChanges('10', 64, undefined, options),
				args: { sinceState: '10', maxChanges: 64 },
				result: changes,
			},
			{
				method: 'Email/get',
				read: (options: MailReadOptions) => emailGetWithState(['7'], ['id', 'subject'], undefined, options),
				args: { ids: ['7'], properties: ['id', 'subject'] },
				result: messages,
			},
			{
				method: 'SearchSnippet/get',
				read: async (options: MailReadOptions) => ({
					list: await searchSnippetGet({ inAllMail: true, text: 'Harbor' }, ['7'], options),
				}),
				args: { filter: { inAllMail: true, text: 'Harbor' }, emailIds: ['7'] },
				result: { list: [{ emailId: '7', subject: 'Harbor', preview: '<mark>Harbor</mark>' }] },
			},
		];
		const live: MailReadOptions = { accountId: '42', errorPolicy: 'throw', stillCurrent: () => true };
		const reply = (methodResponses: unknown[]) => ({
			ok: true, status: 200, json: async () => ({ methodResponses }),
		});

		afterEach(() => { vi.restoreAllMocks(); });

		it.each(reads)('binds $method to its explicit account without serializing guard fields', async ({ method, read, args, result }) => {
			const fetch = vi.fn().mockResolvedValue(reply([[method, { accountId: '42', ...result }, '0']]));
			vi.stubGlobal('fetch', fetch);
			await expect(read(live)).resolves.toEqual(result);
			expect(fetch).toHaveBeenCalledTimes(1);
			const request = fetch.mock.calls[0][1];
			expect(request).not.toHaveProperty('stillCurrent');
			expect(JSON.parse(request.body).methodCalls).toEqual([[method, { accountId: '42', ...args }, '0']]);
		});

		it.each(reads)('refuses obsolete or unbound $method reads before dispatch', async ({ read }) => {
			const fetch = vi.fn();
			vi.stubGlobal('fetch', fetch);
			await expect(read({ ...live, stillCurrent: () => false })).rejects.toMatchObject({ name: 'AbortError' });
			await expect(read({ ...live, accountId: null })).rejects.toThrow();
			await expect(read({ stillCurrent: () => true })).rejects.toThrow();
			expect(fetch).not.toHaveBeenCalled();
		});

		it.each(reads)('refuses unrelated $method replies and malformed errors', async ({ read, method, result }) => {
			const valid = [method, { accountId: '42', ...result }, '0'];
			const fetch = vi.fn();
			vi.stubGlobal('fetch', fetch);
			for (const responses of [
				[], [valid, valid], [[method, result, '0']],
				[[method, { accountId: '41', ...result }, '0']],
				[['Mailbox/get', valid[1], '0']], [[method, valid[1], 'other']],
				[['error', {}, '0']], [['error', { type: 'cannotCalculateChanges' }, 'other']],
				[[method, { accountId: '42', type: 'forbidden' }, '0']],
			]) {
				fetch.mockResolvedValueOnce(reply(responses));
				await expect(read(live)).rejects.toThrow('Unconfirmed mail response');
			}
		});

		it.each(reads)('checks $method again before and after response decoding', async ({ read, method, result }) => {
			for (const phase of ['response', 'decode']) {
				let current = true;
				const json = vi.fn(async () => {
					current = false;
					return { methodResponses: [[method, { accountId: '42', ...result }, '0']] };
				});
				vi.stubGlobal('fetch', vi.fn(async () => {
					if (phase === 'response') current = false;
					return { status: 200, ok: true, json };
				}));
				await expect(read({ ...live, stillCurrent: () => current })).rejects.toMatchObject({ name: 'AbortError' });
				expect(json).toHaveBeenCalledTimes(phase === 'response' ? 0 : 1);
			}
		});

		it('preserves cannotCalculateChanges as a typed method error, never an empty page', async () => {
			vi.stubGlobal('fetch', vi.fn().mockResolvedValue(reply([['error', { type: 'cannotCalculateChanges' }, '0']])));
			await expect(emailChanges('10', 64, undefined, live)).rejects.toMatchObject({
				name: 'JmapMethodError', jmapType: 'cannotCalculateChanges',
			});
			await expect(emailChanges('10', 64)).resolves.toEqual({
				newState: '', created: [], updated: [], destroyed: [], hasMoreChanges: false,
			});
		});

		it('drops a page cancelled while its JSON response is being decoded', async () => {
			const abort = new AbortController();
			vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
				ok: true, status: 200,
				json: async () => {
					abort.abort();
					return { methodResponses: [['Email/get', { accountId: '42', ...messages }, '0']] };
				},
			}));
			await expect(emailGetWithState(['7'], undefined, abort.signal, live))
				.rejects.toMatchObject({ name: 'AbortError' });
		});

		it('does not publish a superseded device denial into the next session', async () => {
			let current = true;
			deviceBlock.set({ blocked: false });
			vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
				ok: false, status: 403, headers: new Headers(),
				clone: () => ({ json: async () => { current = false; return { code: 'BZ095' }; } }),
			}));
			await expect(emailQuery({}, null, 1, 0, undefined, { ...live, stillCurrent: () => current })).rejects.toThrow();
			expect(get(deviceBlock)).toEqual({ blocked: false });
		});

		it('does not dispatch after the device proof invalidates the read', async () => {
			let current = true;
			const deviceProof = vi.fn(async () => { current = false; return null; });
			vi.stubGlobal('window', { location: { href: '' }, setjoinNative: {
				version: 2, capabilities: ['deviceProof'], deviceProof, secureStore: { get: async () => '7' },
			} });
			const fetch = vi.fn();
			vi.stubGlobal('fetch', fetch);
			await expect(emailGetWithState([], undefined, undefined, { ...live, stillCurrent: () => current }))
				.rejects.toMatchObject({ name: 'AbortError' });
			expect(deviceProof).toHaveBeenCalledOnce();
			expect(fetch).not.toHaveBeenCalled();
		});

		it.each(['signing', 'recovery'])('guards the real HTTP dispatch after asynchronous %s', async (phase) => {
			let current = true;
			vi.stubGlobal('location', { protocol: 'https:', host: 'example.test', origin: 'https://example.test' });
			vi.spyOn(dpop, 'peekDpopKeySync').mockReturnValue({
				jwk: { kty: 'EC' },
				sign: async () => {
					if (phase === 'signing') current = false;
					return 'synthetic-proof';
				},
			});
			const recover = vi.spyOn(dpop, 'recoverAccessTokenForProofs').mockImplementation(async () => {
				current = false;
				return 'synthetic';
			});
			const fetch = vi.fn().mockResolvedValue(new Response(JSON.stringify({ code: 'dpop_admission' }), {
				status: 401, headers: { 'content-type': 'application/problem+json' },
			}));
			vi.stubGlobal('fetch', fetch);
			await expect(emailChanges('10', 64, undefined, { ...live, stillCurrent: () => current }))
				.rejects.toMatchObject({ name: 'AbortError' });
			expect(recover).toHaveBeenCalledTimes(phase === 'recovery' ? 1 : 0);
			expect(fetch).toHaveBeenCalledTimes(phase === 'recovery' ? 1 : 0);
		});
	});

	describe('guarded All Mail pages', () => {
		const live: MailReadOptions = { accountId: '42', errorPolicy: 'throw', stillCurrent: () => true };
		const filter = { inAllMail: true, inMailbox: '13', text: 'Harbor' };
		const page = (position = 2) => emailQuery(filter, null, 2, position, undefined, live);
		const response = (name: string, fields: object, call = '0') => ({
			ok: true, status: 200,
			json: async () => ({ methodResponses: [[name, { accountId: '42', ...fields }, call]] }),
		});

		it('preserves the server page position, total and state across label and text narrowing', async () => {
			const fetch = vi.fn()
				.mockResolvedValueOnce(response('Email/query', { ids: ['8', '7'], position: 2, total: 4, state: '16' }))
				.mockResolvedValueOnce(response('Email/query', { ids: [], position: 0, total: 0, queryState: '17' }));
			vi.stubGlobal('fetch', fetch);
			await expect(page()).resolves.toEqual({ ids: ['8', '7'], position: 2, total: 4, queryState: '16' });
			await expect(page(0)).resolves.toEqual({ ids: [], position: 0, total: 0, queryState: '17' });
			expect(JSON.parse(fetch.mock.calls[0][1].body).methodCalls).toEqual([['Email/query', {
				accountId: '42', filter: { inAllMail: true, inMailbox: '13', text: 'Harbor' },
				position: 2, limit: 2, sort: [{ property: 'receivedAt', isAscending: false }],
			}, '0']]);
		});

		it('retries a page whose count and IDs disagree because the list changed between reads', async () => {
			const fetch = vi.fn()
				.mockResolvedValueOnce(response('Email/query', { ids: ['7', '8', '9'], position: 0, total: 2, state: '16' }))
				.mockResolvedValueOnce(response('Email/query', { ids: ['7', '8', '9'], position: 0, total: 3, state: '17' }));
			vi.stubGlobal('fetch', fetch);
			await expect(emailQuery(filter, null, 3, 0, undefined, live)).resolves.toEqual({
				ids: ['7', '8', '9'], position: 0, total: 3, queryState: '17',
			});
			expect(fetch).toHaveBeenCalledTimes(2);
		});

		it('retries an empty page that its earlier count says should still have rows', async () => {
			const fetch = vi.fn()
				.mockResolvedValueOnce(response('Email/query', { ids: [], position: 2, total: 4, state: '16' }))
				.mockResolvedValueOnce(response('Email/query', { ids: [], position: 2, total: 2, state: '17' }));
			vi.stubGlobal('fetch', fetch);
			await expect(page()).resolves.toEqual({ ids: [], position: 2, total: 2, queryState: '17' });
			expect(fetch).toHaveBeenCalledTimes(2);
		});

		it.each([
			['missing IDs', { total: 2, position: 2 }],
			['null IDs', { ids: null, total: 2, position: 2 }],
			['scalar IDs', { ids: '7', total: 3, position: 2 }],
			['non-string ID', { ids: [7], total: 3, position: 2 }],
			['blank ID', { ids: ['  '], total: 3, position: 2 }],
			['duplicate ID', { ids: ['7', '7'], total: 4, position: 2 }],
			['too many IDs', { ids: ['7', '8', '9'], total: 5, position: 2 }],
			['missing total', { ids: ['7'], position: 2 }],
			['negative total', { ids: [], total: -1, position: 2 }],
			['fractional total', { ids: ['7'], total: 3.5, position: 2 }],
			['unsafe total', { ids: ['7'], total: Number.MAX_SAFE_INTEGER + 1, position: 2 }],
			['text total', { ids: ['7'], total: '3', position: 2 }],
			['missing position', { ids: ['7'], total: 3 }],
			['different position', { ids: ['7'], total: 3, position: 0 }],
			['text position', { ids: ['7'], total: 3, position: '2' }],
			['page beyond its total', { ids: ['7'], total: 2, position: 2 }],
			['empty page before its total', { ids: [], total: 3, position: 2 }],
		] as const)('rejects %s without manufacturing an empty page', async (_case, fields) => {
			vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response('Email/query', fields)));
			await expect(page()).rejects.toThrow('Unconfirmed mail response');
		});

		it('accepts partial, reordered hydration with an explicitly vanished message', async () => {
			const list = [{ id: '9', subject: 'Later' }, { id: '7', subject: 'Earlier' }];
			vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response('Email/get', { list, state: '18', notFound: ['8'] })));
			await expect(emailGetWithState(['7', '8', '9'], undefined, undefined, live))
				.resolves.toEqual({ list, state: '18' });
		});

		it.each([
			['missing list', {}],
			['null list', { list: null }],
			['non-list response', { list: {} }],
			['null message', { list: [null] }],
			['unidentified message', { list: [{}] }],
			['numeric message ID', { list: [{ id: 7 }] }],
			['extra message', { list: [{ id: '7' }, { id: '11' }] }],
			['repeated message', { list: [{ id: '7' }, { id: '7' }] }],
		] as const)('rejects Email/get with %s', async (_case, fields) => {
			vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response('Email/get', { state: '18', ...fields })));
			await expect(emailGetWithState(['7'], undefined, undefined, live)).rejects.toThrow('Unconfirmed mail response');
		});

		const snippet = { emailId: '7', subject: 'Harbor', preview: 'Harbor preview' };
		it.each([
			['missing list', {}],
			['unrelated message', { list: [{ ...snippet, emailId: '8' }] }],
			['duplicate highlight', { list: [snippet, snippet] }],
			['invalid subject', { list: [{ ...snippet, subject: null }] }],
			['invalid preview', { list: [{ ...snippet, preview: [] }] }],
		] as const)('rejects an optional SearchSnippet/get with %s', async (_case, fields) => {
			vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response('SearchSnippet/get', fields)));
			await expect(searchSnippetGet(filter, ['7'], live)).rejects.toThrow('Unconfirmed mail response');
		});

		it('cancels highlights before dispatch and while decoding the body', async () => {
			const cancelled = new AbortController();
			cancelled.abort();
			const active = new AbortController();
			const fetch = vi.fn().mockResolvedValue({
				ok: true, status: 200,
				json: async () => {
					active.abort();
					return { methodResponses: [['SearchSnippet/get', { accountId: '42', list: [snippet] }, '0']] };
				},
			});
			vi.stubGlobal('fetch', fetch);
			await expect(searchSnippetGet(filter, ['7'], live, cancelled.signal)).rejects.toMatchObject({ name: 'AbortError' });
			expect(fetch).not.toHaveBeenCalled();
			await expect(searchSnippetGet(filter, ['7'], live, active.signal)).rejects.toMatchObject({ name: 'AbortError' });
			expect(fetch).toHaveBeenCalledOnce();
		});

		it('only anchors a mailbox state from the selected live mailbox and matching call', async () => {
			const fetch = vi.fn()
				.mockResolvedValueOnce(response('Mailbox/get', { state: '20', accountId: '3' }))
				.mockResolvedValueOnce(response('Mailbox/get', { state: '20' }, 'other'))
				.mockResolvedValueOnce(response('Email/get', { state: '20' }))
				.mockResolvedValueOnce(response('Mailbox/get', { state: '21', list: [{ id: '13' }] }));
			vi.stubGlobal('fetch', fetch);
			await expect(mailboxState(live)).rejects.toThrow('Unconfirmed mail response');
			await expect(mailboxState(live)).rejects.toThrow('Unconfirmed mail response');
			await expect(mailboxState(live)).rejects.toThrow('Unconfirmed mail response');
			await expect(mailboxState(live)).resolves.toBe('21');
			expect(JSON.parse(fetch.mock.calls[3][1].body).methodCalls).toEqual([
				['Mailbox/get', { accountId: '42', properties: ['id'] }, '0'],
			]);
		});
	});

	describe('loadSession', () => {
		it('requires a live response for offline replay even with a populated session cache', async () => {
			const session = { primaryAccounts: { 'urn:ietf:params:jmap:mail': '71' }, accounts: { '71': {} } };
			const send = vi.fn().mockResolvedValueOnce({ ok: true, status: 200, json: async () => session })
				.mockRejectedValueOnce(new TypeError('offline'));
			vi.stubGlobal('fetch', send);
			await loadSession();
			await expect(loadSession({ fresh: true })).rejects.toThrow();
			expect(send.mock.calls[1][1].cache).toBe('no-store');
		});

		it('does not cache or infer a primary from a fresh discovery for a claimed operation', async () => {
			const send = vi.fn()
				.mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({ accounts: { primary: {} } }) })
				.mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({ accounts: { delegated: {} } }) });
			vi.stubGlobal('fetch', send);
			await loadSession();
			expect((await loadSession({ fresh: true })).accounts).toHaveProperty('delegated');
			expect(await getAccountId()).toBe('primary');
		});

		it('throws on failure when no session has ever loaded', async () => {
			const mockFetch = vi.fn().mockResolvedValue({
				ok: false,
				status: 500
			});
			vi.stubGlobal('fetch', mockFetch);

			await expect(loadSession()).rejects.toThrow('Session load failed');
		});

		it('loads session and extracts accountId', async () => {
			const mockFetch = vi.fn().mockResolvedValue({
				ok: true,
				status: 200,
				json: async () => ({
					apiUrl: '/jmap',
					accounts: { u1: { name: 'Alice' } },
					primaryAccounts: {}
				})
			});
			vi.stubGlobal('fetch', mockFetch);

			const session = await loadSession();
			expect(session.apiUrl).toBe('/jmap');
			expect(await getAccountId()).toBe('u1');
		});

		it('returns the cached session when a REFRESH fails (SW-claim abort resilience)', async () => {
			const initialFetch = vi.fn().mockResolvedValue({
				ok: true,
				status: 200,
				json: async () => ({ apiUrl: '/jmap', accounts: { u1: {} }, primaryAccounts: {} })
			});
			vi.stubGlobal('fetch', initialFetch);
			await loadSession();

			// A session is cached by the explicit load above; a failing refresh must fall
			// back to it instead of failing the action that triggered the refresh
			// (e.g. the service worker's first-install clients.claim() aborting
			// in-flight fetches with net::ERR_ABORTED).
			const mockFetch = vi.fn().mockRejectedValue(new TypeError('Failed to fetch'));
			vi.stubGlobal('fetch', mockFetch);

			const session = await loadSession();
			expect(session.apiUrl).toBe('/jmap'); // stale-but-usable cached session
		});

		it('auth generation fences delayed user-A discovery after teardown and user-B discovery', async () => {
			let resolveUserA!: (value: unknown) => void;
			const userABody = new Promise((resolve) => { resolveUserA = resolve; });
			const fetchMock = vi.fn()
				.mockResolvedValueOnce({ ok: true, status: 200, json: () => userABody })
				.mockResolvedValueOnce({
					ok: true,
					status: 200,
					json: async () => ({
						apiUrl: '/jmap',
						accounts: { 'user-b': { name: 'User B' } },
						primaryAccounts: { 'urn:ietf:params:jmap:mail': 'user-b' }
					})
				});
			vi.stubGlobal('fetch', fetchMock);

			const delayedUserA = loadSession();
			resetJmapAuthContext();
			await expect(loadSession()).resolves.toMatchObject({ accounts: { 'user-b': expect.anything() } });

			resolveUserA({
				apiUrl: '/jmap',
				accounts: { 'user-a': { name: 'User A' } },
				primaryAccounts: { 'urn:ietf:params:jmap:mail': 'user-a' }
			});
			await expect(delayedUserA).rejects.toThrow('auth context changed');
			expect(await getAccountId()).toBe('user-b');
			expect(fetchMock).toHaveBeenCalledTimes(2);
		});
	});

	describe('mail account call options', () => {
		async function seedPersonalAccount(): Promise<void> {
			vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
				ok: true,
				status: 200,
				json: async () => ({
					apiUrl: '/jmap',
					accounts: { personal: { name: 'Personal' } },
					primaryAccounts: { 'urn:ietf:params:jmap:mail': 'personal' }
				})
			}));
			await loadSession();
		}

		function jmapResponse(payload: unknown) {
			return {
				ok: true,
				status: 200,
				json: async () => ({ methodResponses: [['Mailbox/get', payload, '0']] })
			};
		}

		it('routes personal → shared A → shared B → personal with one request per operation', async () => {
			await seedPersonalAccount();
			const fetchMock = vi.fn().mockResolvedValue(jmapResponse({ list: [] }));
			vi.stubGlobal('fetch', fetchMock);

			await mailboxGet(undefined, { errorPolicy: 'throw' });
			await mailboxGet(undefined, { accountId: 'shared-a', errorPolicy: 'throw' });
			await mailboxGet(undefined, { accountId: 'shared-b', errorPolicy: 'throw' });
			await mailboxGet(undefined, { errorPolicy: 'throw' });

			const accountIds = fetchMock.mock.calls.map((call) =>
				JSON.parse(call[1].body).methodCalls[0][1].accountId
			);
			expect(accountIds).toEqual(['personal', 'shared-a', 'shared-b', 'personal']);
			expect(fetchMock).toHaveBeenCalledTimes(4);
		});

		it('keeps explicit empty accountId and error policy independent', async () => {
			await seedPersonalAccount();
			const fetchMock = vi.fn().mockResolvedValue(jmapResponse({
				type: 'accountNotFound',
				description: 'account missing'
			}));
			vi.stubGlobal('fetch', fetchMock);

			await expect(mailboxGet(undefined, {
				accountId: 'shared-a',
				errorPolicy: 'return-empty'
			})).resolves.toEqual([]);
			await expect(mailboxGet(undefined, {
				accountId: '',
				errorPolicy: 'throw'
			})).rejects.toThrow('account missing');
			await expect(mailboxGet(undefined, {
				errorPolicy: 'throw'
			})).rejects.toThrow('account missing');

			const accountIds = fetchMock.mock.calls.map((call) =>
				JSON.parse(call[1].body).methodCalls[0][1].accountId
			);
			expect(accountIds).toEqual(['shared-a', '', 'personal']);
			expect(fetchMock).toHaveBeenCalledTimes(3);
		});

		it('keeps forbidden/account-not-found distinct from transport failure', async () => {
			await seedPersonalAccount();
			const fetchMock = vi.fn()
				.mockResolvedValueOnce(jmapResponse({ type: 'forbidden', description: 'forbidden' }))
				.mockResolvedValueOnce(jmapResponse({ type: 'accountNotFound', description: 'missing' }))
				.mockRejectedValueOnce(new TypeError('Failed to fetch'));
			vi.stubGlobal('fetch', fetchMock);

			await expect(mailboxGet(undefined, { accountId: 'shared-a', errorPolicy: 'throw' }))
				.rejects.toThrow('forbidden');
			await expect(mailboxGet(undefined, { accountId: 'shared-b', errorPolicy: 'throw' }))
				.rejects.toThrow('missing');
			await expect(mailboxGet(undefined, { accountId: 'shared-b', errorPolicy: 'return-empty' }))
				.rejects.toThrow('Network error');
			expect(fetchMock).toHaveBeenCalledTimes(3);
		});

		// b1r2-011 r3: assertOk throws JmapMethodError — the structured type rides
		// on the thrown Error (offline replay classification reads it instead of
		// description prose), while the message stays `description || type` so
		// every existing .message consumer is unaffected (assertOk semantics
		// unchanged: same throw condition, same message).
		it('a method-level error carries the structured type + description on JmapMethodError', async () => {
			await seedPersonalAccount();
			const fetchMock = vi.fn().mockResolvedValue(jmapResponse({
				type: 'notFound',
				description: 'Message was deleted'
			}));
			vi.stubGlobal('fetch', fetchMock);

			const err: unknown = await mailboxGet(undefined, { accountId: 'shared-a', errorPolicy: 'throw' }).then(
				() => {
					throw new Error('expected a method-level rejection');
				},
				(e) => e
			);
			expect(err).toBeInstanceOf(JmapMethodError);
			expect(err).toMatchObject({
				name: 'JmapMethodError',
				jmapType: 'notFound',
				jmapDescription: 'Message was deleted',
				message: 'Message was deleted'
			});
		});

		it('a method-level error with no description keeps the type as its message (unchanged message shape)', async () => {
			await seedPersonalAccount();
			const fetchMock = vi.fn().mockResolvedValue(jmapResponse({ type: 'serverFail' }));
			vi.stubGlobal('fetch', fetchMock);

			await expect(mailboxGet(undefined, { accountId: 'shared-a', errorPolicy: 'throw' }))
				.rejects.toMatchObject({
					name: 'JmapMethodError',
					jmapType: 'serverFail',
					jmapDescription: undefined,
					message: 'serverFail'
				});
		});

		it('mutation helpers surface the error envelope as JmapMethodError too (emailSet assertOk path)', async () => {
			await seedPersonalAccount();
			const fetchMock = vi.fn().mockResolvedValue({
				ok: true,
				status: 200,
				json: async () => ({
					methodResponses: [['Email/set', { type: 'overQuota', description: 'mailbox is full' }, '0']]
				})
			});
			vi.stubGlobal('fetch', fetchMock);

			await expect(emailSet(null, { e1: { keywords: { $seen: true } } }, null))
				.rejects.toMatchObject({ jmapType: 'overQuota', jmapDescription: 'mailbox is full', message: 'mailbox is full' });
		});
	});

	describe('mailboxGet', () => {
		it('returns mailboxes', async () => {
			const mockFetch = vi.fn()
				.mockResolvedValueOnce({
					ok: true,
					status: 200,
					json: async () => ({ apiUrl: '/jmap', accounts: { u1: {} }, primaryAccounts: {} })
				})
				.mockResolvedValueOnce({
					ok: true,
					status: 200,
					json: async () => ({
						methodResponses: [
							[
								'Mailbox/get',
								{ accountId: 'u1', list: [{ id: 'm1', name: 'Inbox' }] },
								'0'
							]
						]
					})
				});
			vi.stubGlobal('fetch', mockFetch);

			await loadSession();
			const mailboxes = await mailboxGet();
			expect(mailboxes).toHaveLength(1);
			expect(mailboxes[0].name).toBe('Inbox');
		});
	});

	describe('emailQuery', () => {
		it('returns email ids', async () => {
			const mockFetch = vi.fn()
				.mockResolvedValueOnce({
					ok: true,
					status: 200,
					json: async () => ({ apiUrl: '/jmap', accounts: { u1: {} }, primaryAccounts: {} })
				})
				.mockResolvedValueOnce({
					ok: true,
					status: 200,
					json: async () => ({
						methodResponses: [
							[
								'Email/query',
								{ accountId: 'u1', ids: ['e1', 'e2'] },
								'0'
							]
						]
					})
				});
			vi.stubGlobal('fetch', mockFetch);

			await loadSession();
			const result = await emailQuery({ inMailbox: 'inbox' }, null, 20);
			expect(result.ids).toEqual(['e1', 'e2']);
		});

		it('keeps the query state of an ordinary list page so paging can detect a moved population', async () => {
			const mockFetch = vi.fn()
				.mockResolvedValueOnce({
					ok: true,
					status: 200,
					json: async () => ({ apiUrl: '/jmap', accounts: { u1: {} }, primaryAccounts: {} })
				})
				.mockResolvedValueOnce({
					ok: true,
					status: 200,
					json: async () => ({
						methodResponses: [
							[
								'Email/query',
								{ accountId: 'u1', ids: ['e1'], total: 1, position: 0, state: 'q1' },
								'0'
							]
						]
					})
				});
			vi.stubGlobal('fetch', mockFetch);

			await loadSession();
			const result = await emailQuery({ inMailbox: 'inbox' }, null, 20);
			expect(result).toEqual({ ids: ['e1'], total: 1, position: 0, queryState: 'q1' });
		});
	});

	describe('calendarGet', () => {
		it('uses calendar capabilities', async () => {
			const mockFetch = vi.fn()
				.mockResolvedValueOnce({
					ok: true,
					status: 200,
					json: async () => ({ apiUrl: '/jmap', accounts: { u1: {} }, primaryAccounts: {} })
				})
				.mockResolvedValueOnce({
					ok: true,
					status: 200,
					json: async () => ({
						methodResponses: [
							['Calendar/get', { accountId: 'u1', list: [] }, '0']
						]
					})
				});
			vi.stubGlobal('fetch', mockFetch);

			await loadSession();
			await calendarGet();
			const body = JSON.parse(mockFetch.mock.calls[1][1].body);
			expect(body.using).toContain('urn:ietf:params:jmap:calendars');
		});
	});

	describe('addressBookGet', () => {
		it('returns address books', async () => {
			const mockFetch = vi.fn()
				.mockResolvedValueOnce({
					ok: true,
					status: 200,
					json: async () => ({ apiUrl: '/jmap', accounts: { u1: {} }, primaryAccounts: {} })
				})
				.mockResolvedValueOnce({
					ok: true,
					status: 200,
					json: async () => ({
						methodResponses: [
							[
								'AddressBook/get',
								{ accountId: 'u1', list: [{ id: 'ab1', name: 'Personal' }] },
								'0'
							]
						]
					})
				});
			vi.stubGlobal('fetch', mockFetch);

			await loadSession();
			const books = await addressBookGet();
			expect(books).toHaveLength(1);
			expect(books[0].name).toBe('Personal');
		});
	});

	describe('taskGet', () => {
		it('returns tasks', async () => {
			const mockFetch = vi.fn()
				.mockResolvedValueOnce({
					ok: true,
					status: 200,
					json: async () => ({ apiUrl: '/jmap', accounts: { u1: {} }, primaryAccounts: {} })
				})
				.mockResolvedValueOnce({
					ok: true,
					status: 200,
					json: async () => ({
						methodResponses: [
							[
								'Task/get',
								{ accountId: 'u1', list: [{ id: 't1', title: 'Buy milk' }] },
								'0'
							]
						]
					})
				});
			vi.stubGlobal('fetch', mockFetch);

			await loadSession();
			const tasks = await taskGet(['t1']);
			expect(tasks).toHaveLength(1);
			expect(tasks[0].title).toBe('Buy milk');
		});
	});

	describe('getAccountId TTL cache', () => {
		beforeEach(() => {
			vi.useFakeTimers({ toFake: ['Date'] });
			// Expire any previously cached accountId from other tests in this file
			vi.advanceTimersByTime(120_000);
		});

		afterEach(() => {
			vi.useRealTimers();
		});

		it('returns cached accountId within 60s TTL and re-fetches after expiry', async () => {
			let callCount = 0;
			const mockFetch = vi.fn().mockImplementation(() => {
				callCount++;
				return Promise.resolve({
					ok: true,
					status: 200,
					json: async () => ({
						apiUrl: '/jmap',
						accounts: { [`u${callCount}`]: { name: `User ${callCount}` } },
						primaryAccounts: {}
					})
				});
			});
			vi.stubGlobal('fetch', mockFetch);

			// First call: should fetch session via /.well-known/jmap
			const id1 = await getAccountId();
			expect(id1).toBe('u1');
			expect(callCount).toBe(1);

			// Advance 30s (within 60s TTL): should return cached value, no new fetch
			vi.advanceTimersByTime(30_000);
			const id2 = await getAccountId();
			expect(id2).toBe('u1');
			expect(callCount).toBe(1);

			// Advance another 31s (total 61s, past 60s TTL): should re-fetch
			vi.advanceTimersByTime(31_000);
			const id3 = await getAccountId();
			expect(id3).toBe('u2');
			expect(callCount).toBe(2);

			// Advance 30s again (within TTL from last fetch): cached, no new fetch
			vi.advanceTimersByTime(30_000);
			const id4 = await getAccountId();
			expect(id4).toBe('u2');
			expect(callCount).toBe(2);
			});

		it('rejects delayed user-A getAccountId after reset and user-B discovery without a follow-on mutation', async () => {
			let resolveUserA!: (value: unknown) => void;
			const userABody = new Promise((resolve) => { resolveUserA = resolve; });
			const fetchMock = vi.fn()
				.mockResolvedValueOnce({ ok: true, status: 200, json: () => userABody })
				.mockResolvedValueOnce({
					ok: true,
					status: 200,
					json: async () => ({
						apiUrl: '/jmap',
						accounts: { 'user-b': {} },
						primaryAccounts: { 'urn:ietf:params:jmap:mail': 'user-b' }
					})
				});
			vi.stubGlobal('fetch', fetchMock);

			const staleMutation = getAccountId().then(() =>
				emailSet(null, { message: { keywords: { $seen: true } } }, null)
			);
			await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
			resetJmapAuthContext();
			await expect(getAccountId()).resolves.toBe('user-b');

			resolveUserA({
				apiUrl: '/jmap',
				accounts: { 'user-a': {} },
				primaryAccounts: { 'urn:ietf:params:jmap:mail': 'user-a' }
			});
			await expect(staleMutation).rejects.toMatchObject({ name: 'JmapAuthGenerationError' });
			expect(fetchMock).toHaveBeenCalledTimes(2);
			expect(fetchMock.mock.calls.some(([url]) => url === '/jmap')).toBe(false);
		});

		it('keeps the stale account fallback for a same-generation refresh failure', async () => {
			const initialFetch = vi.fn().mockResolvedValue({
				ok: true,
				status: 200,
				json: async () => ({
					apiUrl: '/jmap',
					accounts: { personal: {} },
					primaryAccounts: { 'urn:ietf:params:jmap:mail': 'personal' }
				})
			});
			vi.stubGlobal('fetch', initialFetch);
			await expect(getAccountId()).resolves.toBe('personal');
			vi.advanceTimersByTime(61_000);
			const failedRefresh = vi.fn().mockRejectedValue(new TypeError('Failed to fetch'));
			vi.stubGlobal('fetch', failedRefresh);

			await expect(getAccountId()).resolves.toBe('personal');
			expect(failedRefresh).toHaveBeenCalledOnce();
		});
		});

	describe('AbortSignal propagation', () => {
		// Helper: create a mock that rejects if the passed signal is aborted
		function mockRejectingOnAbortedSignal(response: unknown) {
			return vi.fn().mockImplementation((_url: string, opts: RequestInit) => {
				if (opts.signal?.aborted) {
					return Promise.reject(new DOMException('The operation was aborted', 'AbortError'));
				}
				return Promise.resolve({
					ok: true,
					status: 200,
					json: async () => response
				});
			});
		}

		beforeEach(async () => {
			// Set up a valid session so accountId is non-null for
			// contactQuery / contactGet tests which don't auto-refresh.
			const sessionFetch = vi.fn().mockResolvedValue({
				ok: true,
				status: 200,
				json: async () => ({ apiUrl: '/jmap', accounts: { u1: {} }, primaryAccounts: {} })
			});
			vi.stubGlobal('fetch', sessionFetch);
			await loadSession();
		});

		it('jmapCall rejects with AbortError when passed a pre-aborted signal', async () => {
			const controller = new AbortController();
			controller.abort();

			// Mock fetch to immediately reject if signal is aborted.
			// When signal forwarding works, fetch receives an aborted signal
			// and the mock rejects — the test passes.
			const fetchMock = mockRejectingOnAbortedSignal({
				sessionState: 's1',
				methodResponses: []
			});
			vi.stubGlobal('fetch', fetchMock);

			await expect(jmapCall([], undefined, controller.signal)).rejects.toThrow('cancelled');
		});

		it('emailQuery rejects with AbortError when passed a pre-aborted signal', async () => {
			const controller = new AbortController();
			controller.abort();

			const fetchMock = mockRejectingOnAbortedSignal({
				sessionState: 's1',
				methodResponses: [['Email/query', { ids: [], total: 0, position: 0 }, '0']]
			});
			vi.stubGlobal('fetch', fetchMock);

			await expect(emailQuery({}, null, 20, undefined, controller.signal)).rejects.toThrow('cancelled');
		});

		it('emailGet rejects with AbortError when passed a pre-aborted signal', async () => {
			const controller = new AbortController();
			controller.abort();

			const fetchMock = mockRejectingOnAbortedSignal({
				sessionState: 's1',
				methodResponses: [['Email/get', { list: [] }, '0']]
			});
			vi.stubGlobal('fetch', fetchMock);

			await expect(emailGet(['e1'], undefined, controller.signal)).rejects.toThrow('cancelled');
		});

		it('contactQuery rejects with AbortError when passed a pre-aborted signal', async () => {
			const controller = new AbortController();
			controller.abort();

			const fetchMock = mockRejectingOnAbortedSignal({
				sessionState: 's1',
				methodResponses: [['ContactCard/query', { ids: [], total: 0, position: 0 }, '0']]
			});
			vi.stubGlobal('fetch', fetchMock);

			await expect(contactQuery({}, null, 0, 100, controller.signal)).rejects.toThrow('cancelled');
		});

		it('contactGet rejects with AbortError when passed a pre-aborted signal', async () => {
			const controller = new AbortController();
			controller.abort();

			const fetchMock = mockRejectingOnAbortedSignal({
				sessionState: 's1',
				methodResponses: [['ContactCard/get', { list: [] }, '0']]
			});
			vi.stubGlobal('fetch', fetchMock);

			await expect(contactGet(['c1'], undefined, controller.signal)).rejects.toThrow('cancelled');
		});

		it('galSearch rejects with AbortError when passed a pre-aborted signal', async () => {
			const controller = new AbortController();
			controller.abort();

			const fetchMock = mockRejectingOnAbortedSignal({
				sessionState: 's1',
				methodResponses: [['ContactCard/galSearch', { list: [] }, '0']]
			});
			vi.stubGlobal('fetch', fetchMock);

			await expect(galSearch('test', 50, controller.signal)).rejects.toThrow('cancelled');
		});

		it('active signal — function resolves normally when signal is not aborted', async () => {
			const fetchMock = mockRejectingOnAbortedSignal({
				sessionState: 's1',
				methodResponses: [['Email/query', { ids: ['e1'], total: 1, position: 0 }, '0']]
			});
			vi.stubGlobal('fetch', fetchMock);

			const controller = new AbortController();
			const result = await emailQuery({}, null, 20, undefined, controller.signal);

			expect(result.ids).toEqual(['e1']);
			expect(controller.signal.aborted).toBe(false);
		});
	});

	describe('contact groups (A4)', () => {
		function mock(response: unknown, method: string) {
			const fetchMock = vi.fn().mockResolvedValue({
				ok: true,
				status: 200,
				json: async () => ({
					sessionState: 's1',
					methodResponses: [[method, response, '0']]
				})
			});
			vi.stubGlobal('fetch', fetchMock);
			return fetchMock;
		}

		it('contactGroupQuery returns ids', async () => {
			mock({ ids: ['1', '2'], total: 2 }, 'ContactGroup/query');
			const out = await contactGroupQuery();
			expect(out.ids).toEqual(['1', '2']);
		});

		it('contactGroupGet returns the group list', async () => {
			mock({ list: [{ id: '1', name: 'Team', memberCount: 2 }] }, 'ContactGroup/get');
			const out = await contactGroupGet(['1']);
			expect(out[0].name).toBe('Team');
		});

		it('contactGroupSet sends the contacts capability and returns the response', async () => {
			const fetchMock = mock({ created: { k1: { id: '9' } } }, 'ContactGroup/set');
			const out = await contactGroupSet({ k1: { name: 'New' } }, null, null);
			expect(out.created?.k1?.id).toBe('9');
			const body = JSON.parse(fetchMock.mock.calls[0][1].body);
			expect(body.using).toContain('urn:ietf:params:jmap:contacts');
		});

		it('contactGroupExpand returns recipient list', async () => {
			const fetchMock = mock({ list: [{ name: 'Alice', email: 'alice@x.test' }] }, 'ContactGroup/expand');
			const out = await contactGroupExpand('42');
			expect(out[0].email).toBe('alice@x.test');
			const body = JSON.parse(fetchMock.mock.calls[0][1].body);
			expect(body.methodCalls[0][0]).toBe('ContactGroup/expand');
			expect(body.methodCalls[0][1].groupId).toBe('42');
		});
	});

	describe('mutation error envelopes (assertOk)', () => {
		// The gateway returns a method-level error envelope (name "error" + type/
		// description) on reducer exceptions (RLS/quota/invalid-state). Mutation
		// helpers must throw, not cast the error body to a success shape.
		function envelopeMock(method: string, args: unknown) {
			const fetchMock = vi.fn().mockResolvedValue({
				ok: true,
				status: 200,
				json: async () => ({ sessionState: 's1', methodResponses: [[method, args, '0']] })
			});
			vi.stubGlobal('fetch', fetchMock);
			return fetchMock;
		}

		it('emailSet throws on a method-level error envelope', async () => {
			envelopeMock('error', { type: 'serverFail', description: 'quota exceeded' });
			await expect(emailSet(null, { e1: { keywords: {} } }, null)).rejects.toThrow('quota exceeded');
		});

		it('emailSet resolves on success', async () => {
			envelopeMock('Email/set', { updated: { e1: null } });
			const out = await emailSet(null, { e1: { keywords: {} } }, null);
			expect(out.updated?.e1).toBeNull();
		});

		it('taskSet throws on a method-level error envelope', async () => {
			envelopeMock('error', { type: 'invalidState' });
			await expect(taskSet({ k1: { title: 'x' } }, null, null)).rejects.toThrow('invalidState');
		});

		// ── Destructive/undo helpers (b1r2-010): their callers discard return
		// values, so an unguarded HTTP-200 error envelope read as silent success —
		// canceled mail still sent and purged mail stayed retrievable. Every
		// mutating helper must surface the envelope as a rejection to its caller.
		// Some calendar reducers (rsvp/sendUpdate/setOccurrence) also pass through
		// error-SHAPED bodies ({type, description}) under their own method name
		// instead of raising, so assertOk's envelope check is the only guard.

		it('emailSubmissionCancel throws on an undo-window rejection envelope', async () => {
			const fetchMock = envelopeMock('error', { type: 'invalidState', description: 'undo window elapsed' });
			await expect(emailSubmissionCancel('e1')).rejects.toThrow('undo window elapsed');
			const body = JSON.parse(fetchMock.mock.calls[0][1].body);
			expect(body.methodCalls[0][0]).toBe('EmailSubmission/cancel');
		});

		it('emailSubmissionCancel surfaces shared-mailbox rejections with the account override', async () => {
			const fetchMock = envelopeMock('error', { type: 'forbidden', description: 'send grant revoked' });
			await expect(emailSubmissionCancel('7', 'mbx-9')).rejects.toThrow('send grant revoked');
			const body = JSON.parse(fetchMock.mock.calls[0][1].body);
			expect(body.methodCalls[0][1].accountId).toBe('mbx-9');
		});

		it('emailSubmissionCancel resolves on success', async () => {
			envelopeMock('EmailSubmission/cancel', { message_id: '7', received_at: '2026-01-01T00:00:00Z', undo: true });
			const out = await emailSubmissionCancel('7');
			expect(out).toMatchObject({ message_id: '7', undo: true });
		});

		it('emailRecover throws on a method-level error envelope', async () => {
			envelopeMock('error', { type: 'serverFail', description: 'database error' });
			await expect(emailRecover(['1'])).rejects.toThrow('database error');
		});

		it('emailRecover resolves with the recovered buckets', async () => {
			envelopeMock('Email/recover', { recovered: { '1': null }, notRecovered: {} });
			const out = await emailRecover(['1']);
			expect(out).toMatchObject({ recovered: { '1': null } });
		});

		it('emailPurge throws on a quota rejection envelope', async () => {
			envelopeMock('error', { type: 'quotaRequest', description: 'storage quota exceeded' });
			await expect(emailPurge(['1'])).rejects.toThrow('storage quota exceeded');
		});

		it('emailPurge resolves with the purged buckets', async () => {
			envelopeMock('Email/purge', { purged: ['1'], notPurged: {} });
			const out = await emailPurge(['1']);
			expect(out).toMatchObject({ purged: ['1'] });
		});

		it('emailNudgeDismiss throws on a method-level error envelope', async () => {
			envelopeMock('error', { type: 'serverFail', description: 'dismiss failed' });
			await expect(emailNudgeDismiss('t1')).rejects.toThrow('dismiss failed');
		});

		// Reminder/* helpers resolve the account via getAccountId → loadSession,
		// so the mock serves the discovery response before the method envelope.
		function sessionThenEnvelope(method: string, args: unknown) {
			const fetchMock = vi.fn()
				.mockResolvedValueOnce({
					ok: true,
					status: 200,
					json: async () => ({
						apiUrl: '/jmap',
						accounts: { u1: { name: 'Alice' } },
						primaryAccounts: { 'urn:ietf:params:jmap:mail': 'u1' }
					})
				})
				.mockResolvedValueOnce({
					ok: true,
					status: 200,
					json: async () => ({ sessionState: 's1', methodResponses: [[method, args, '0']] })
				});
			vi.stubGlobal('fetch', fetchMock);
			return fetchMock;
		}

		it('reminderDismiss throws on a foreign-reminder rejection envelope', async () => {
			sessionThenEnvelope('error', { type: 'forbidden', description: 'reminder not found in this account' });
			await expect(reminderDismiss('3')).rejects.toThrow('reminder not found');
		});

		it('reminderDismiss resolves on success', async () => {
			sessionThenEnvelope('Reminder/dismiss', { dismissed: true, reminderId: '3' });
			await expect(reminderDismiss('3')).resolves.toBeUndefined();
		});

		it('reminderSnooze throws on a past-time rejection envelope', async () => {
			sessionThenEnvelope('error', { type: 'invalidArguments', description: 'snooze time must be in the future' });
			await expect(reminderSnooze('3', '2020-01-01T00:00:00Z')).rejects.toThrow('must be in the future');
		});

		it('calendarEventRsvp throws on an error-shaped pass-through body', async () => {
			envelopeMock('CalendarEvent/rsvp', { type: 'notFound', description: 'Attendee not found for this event' });
			await expect(calendarEventRsvp('1', 'accepted')).rejects.toThrow('Attendee not found');
		});

		it('calendarEventRsvp resolves on success', async () => {
			envelopeMock('CalendarEvent/rsvp', { accountId: '1', oldState: '4', newState: '5', updated: 1 });
			const out = await calendarEventRsvp('1', 'accepted');
			expect(out).toMatchObject({ updated: 1 });
		});

		it('calendarEventRsvpOnBehalf throws on a delegate-grant rejection', async () => {
			envelopeMock('CalendarEvent/rsvp', { type: 'forbidden', description: 'Not authorized to respond on behalf of this mailbox' });
			await expect(calendarEventRsvpOnBehalf('1', 'declined', 'mgr@x.test')).rejects.toThrow('on behalf of');
		});

		it('calendarEventCounter throws on an attendee-membership rejection', async () => {
			envelopeMock('error', { type: 'forbidden', description: 'Not an attendee of this event' });
			await expect(calendarEventCounter('1', '2026-09-11T10:00:00Z', '2026-09-11T11:00:00Z')).rejects.toThrow('Not an attendee');
		});

		it('calendarEventSendUpdate throws on a notMeeting pass-through body', async () => {
			envelopeMock('CalendarEvent/sendUpdate', { type: 'notMeeting', description: 'Event is not a meeting' });
			await expect(calendarEventSendUpdate('1')).rejects.toThrow('not a meeting');
		});

		it('calendarShareSet throws on an ACL rejection envelope', async () => {
			envelopeMock('error', { type: 'forbidden', description: 'not the calendar owner' });
			await expect(calendarShareSet('1', [{ userEmail: 'a@x.test', level: 'manage' }], [])).rejects.toThrow('not the calendar owner');
		});

		it('calendarEventSetOccurrence throws on an invalid-scope pass-through body', async () => {
			envelopeMock('CalendarEvent/setOccurrence', { type: 'invalidArguments', description: 'scope must be this, following, or series' });
			const bogusScope = 'bogus' as unknown as 'this' | 'following' | 'series';
			await expect(calendarEventSetOccurrence('1', '2026-09-11T10:00:00Z', bogusScope, {})).rejects.toThrow('scope must be');
		});
	});
});

// Use the same method metadata as the Rust registry tests. A method
// moving to another capability must update usingFor in the same change.
// A helper whose `using` array omits the method's required capability is rejected
// with 400 unknownCapability — this shipped TWICE (EmailSubmission/* and
// Email/bundles both 400'd in production). This guard catches the whole class.
// vitest cwd is webmail — the registry lives in the setjoind data directory.
const METHOD_METADATA_PATH = resolve(process.cwd(), '../server/bins/setjoind/data/jmap_methods.tsv');

function methodRegistry(): Map<string, string> {
	const rows = new Map<string, string>();
	for (const line of readFileSync(METHOD_METADATA_PATH, 'utf8').trim().split('\n')) {
		const [method, capability] = line.split('\t');
		rows.set(method, capability);
	}
	return rows;
}

function requiredCap(method: string): string {
	const cap = methodRegistry().get(method);
	if (!cap) throw new Error(`${method} is not in the server method registry`);
	return cap;
}

describe('jmap client — usingFor mirrors the server method registry', () => {
	it('declares every registered method with its server-required capability', () => {
		const registry = methodRegistry();
		expect(registry.size).toBeGreaterThan(70);
		for (const [method, capability] of registry) {
			expect(usingFor([method]), `usingFor(${method})`).toContain(capability);
		}
	});
});

describe('jmap client — every helper declares the gateway-required capability', () => {
	beforeEach(() => {
		vi.stubGlobal('window', { location: { href: '' } });
	});
	afterEach(() => vi.unstubAllGlobals());

	// One representative call per capability family (each family shares a *_CAPS
	// const, so one rep guards the whole family).
	const cases: Array<[string, () => Promise<unknown>]> = [
		['Mailbox/get', () => mailboxGet()],
		['Email/query', () => emailQuery({}, null)],
		['Email/recover', () => emailRecover(['m'])],
		['Email/bundles', () => emailBundles()],
		['EmailSubmission/query', () => emailSubmissionQuery()],
		['Calendar/get', () => calendarGet()],
		['ContactCard/query', () => contactQuery({}, null, undefined, undefined)],
		['Task/get', () => taskGet([])],
		['Reminder/get', () => reminderGet()],
		['Identity/get', () => identityGet()]
	];

	for (const [method, invoke] of cases) {
		it(`${method} → using ⊇ ${requiredCap(method)}`, async () => {
			const mockFetch = vi.fn(async (_url: string, _opts: { body: string }) => ({
				ok: true,
				status: 200,
				json: async () => ({
					apiUrl: '/jmap',
					accounts: { '1': {} },
					primaryAccounts: {},
					sessionState: 's',
					methodResponses: [[method, { list: [], ids: [], bundles: [], created: {}, accountId: '1' }, '0']]
				})
			}));
			vi.stubGlobal('fetch', mockFetch);

			await loadSession();
			await invoke().catch(() => { /* only the request shape matters */ });

			const call = mockFetch.mock.calls.find((c) => {
				try {
					return JSON.parse(c[1].body).methodCalls?.[0]?.[0] === method;
				} catch {
					return false;
				}
			});
			expect(call, `no /jmap request carried ${method}`).toBeTruthy();
			const using = JSON.parse(call![1].body).using as string[];
			expect(using, `${method} using=${JSON.stringify(using)}`).toContain(requiredCap(method));
		});
	}
});
