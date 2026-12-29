import { readMail } from '$lib/mail/protectedMail';
import { withKnownSensitivity } from '$lib/mail/sensitivity';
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
	FULL_EMAIL_PROPS,
	mailboxState,
	searchSnippetGet,
	threadGet,
	type MailReadOptions,
	emailGet,
	calendarGet,
	calendarEventQueryFreeSlots,
	putBlob,
	addressBookGet,
	taskGet,
	taskQuery,
	taskAssignedGet,
	taskAssignedSetStatus,
	taskActivityList,
	taskCommentCreate,
	taskListSet,
	taskListMemberSet,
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
	JmapMethodError,
	taskListGet,
	taskListTasks,
	taskListTaskSet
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
		it.each(['', '.', '..'])('rejects blob path segment %j before creating a request', async id => {
			const xhr = vi.fn();
			vi.stubGlobal('XMLHttpRequest', xhr);
			await expect(putBlob(id, new File([], 'test'))).rejects.toThrow('Invalid blob ID');
			expect(xhr).not.toHaveBeenCalled();
		});

		it('keeps free-slot queries on the personal account when parameters carry another account', async () => {
			const send = vi.fn()
				.mockResolvedValueOnce(Response.json({ accounts: { '71': { isPersonal: true } } }))
				.mockResolvedValueOnce(Response.json({ methodResponses: [['CalendarEvent/queryFreeSlots', {}, '0']] }));
			vi.stubGlobal('fetch', send);
			await loadSession();
			const params = { accountId: '22', userIds: ['3'], start: '2031-03-03T09:00:00Z', end: '2031-03-03T10:00:00Z' };
			await calendarEventQueryFreeSlots(params);
			expect(JSON.parse(send.mock.calls[1][1].body).methodCalls).toEqual([
				['CalendarEvent/queryFreeSlots', { ...params, accountId: '71' }, '0'],
			]);
		});

		it('declares vendor mail alongside submission for isolated inline sends', async () => {
			const mockFetch = vi.fn().mockResolvedValue({
				ok: true, status: 200, json: async () => ({
					methodResponses: [['EmailSubmission/set', { accountId: '71', created: { x: { id: '5' } } }, '0']],
				}),
			});
			vi.stubGlobal('fetch', mockFetch);
			const create = { x: { delegateMode: 'send_as', inlineEmail: { from: [{ email: 'shared@example.test' }] } } };
			await emailSubmissionSet(create, '71', () => true);
			const body = JSON.parse(mockFetch.mock.calls[0][1].body);
			expect(body.using).toEqual(expect.arrayContaining([
				'urn:ietf:params:jmap:submission', 'urn:ietf:params:jmap:mail', 'urn:setjoin:params:jmap:mail',
			]));
			expect(body.methodCalls).toEqual([['EmailSubmission/set', { accountId: '71', create }, '0']]);
		});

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
				args: { ids: ['7'], properties: ['id', 'subject', 'cryptoType'] },
				result: messages,
			},
			{
				method: 'Thread/get',
				read: async (options: MailReadOptions) => ({ list: await threadGet(['7'], options) }),
				args: { ids: ['7'] },
				result: { list: [{ id: '7', emailIds: ['8'] }] },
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

		it.each([
			{ id: '8', emailIds: ['9'] }, { id: '7' }, { id: '7', emailIds: [8] },
		])('rejects an unrelated or malformed thread row %#', async row => {
			vi.stubGlobal('fetch', vi.fn().mockResolvedValue(reply([['Thread/get', { accountId: '42', list: [row] }, '0']])));
			await expect(threadGet(['7'], live)).rejects.toThrow('Unconfirmed mail response');
		});

		it.each([
			{ newState: {} }, { oldState: '9' }, { hasMoreChanges: 'true' },
			{ hasMoreChanges: true, newState: '10' }, { created: undefined }, { destroyed: '7' },
			{ updated: [7] }, { updated: [''] }, { destroyed: ['7'] }, { updated: ['7', '8', '9'] },
		])('rejects a malformed or oversized delta before checkpointing %#', async fields => {
			const body = { accountId: '42', ...changes, ...fields };
			vi.stubGlobal('fetch', vi.fn().mockResolvedValue(reply([['Email/changes', body, '0']])));
			await expect(emailChanges('10', 2, undefined, live)).rejects.toThrow('Unconfirmed mail response');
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
			['total beyond integer precision', { ids: ['7'], total: Number.MAX_SAFE_INTEGER + 1, position: 2 }],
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

		it('requests follow-up times for both list and reading-pane loads', async () => {
			const fetch = vi.fn().mockResolvedValue(response('Email/get', { list: [] }));
			vi.stubGlobal('fetch', fetch);
			for (const properties of [undefined, FULL_EMAIL_PROPS]) {
				await emailGet(['7'], properties, undefined, '42');
				const args = JSON.parse(fetch.mock.calls.at(-1)?.[1].body).methodCalls[0][1];
				expect(args.properties).toEqual(expect.arrayContaining(['flagDueAt', 'flagReminderAt']));
			}
		});

		it('keeps hosted decryption out of partial and unconfirmed reads', async () => {
			const list = [{ id: '7', cryptoType: 'smime-encrypted', decryptState: 'decrypted',
				bodyText: 'secret', preview: 'secret', attachments: [{ blobId: 'secret' }] }];
			const fetch = vi.fn().mockResolvedValue(response('Email/get', { list }));
			vi.stubGlobal('fetch', fetch);
			const workspace = new AbortController();
			for (const key of [undefined, 'preview', 'attachments', 'subject', 'hasAttachment', 'inlineImages', 'smimeStatus', 'bodyText']) {
				const props = key ? ['id', key] : undefined;
				const [row] = await emailGet(['7'], props, workspace.signal, '42');
				expect(JSON.parse(fetch.mock.calls.at(-1)?.[1].body).methodCalls[0][1].properties).toContain('cryptoType');
				expect(JSON.stringify(row)).not.toContain('secret');
				expect(readMail(row, '42', 'preview').error?.code).toBe('unauthorized');
			}
			const [full] = await emailGet(['7'], FULL_EMAIL_PROPS, workspace.signal, '42');
			expect(readMail(full, '42', 'preview').email.bodyText).toBe('secret');
			fetch.mockResolvedValueOnce(response('Email/get', { list, accountId: undefined }));
			const [unconfirmed] = await emailGet(['7'], FULL_EMAIL_PROPS, workspace.signal, '42');
			expect(readMail(unconfirmed, '42', 'preview').error?.code).toBe('unauthorized');
			workspace.abort();
			expect(readMail(full, '42', 'preview').error?.code).toBe('unauthorized');
		});

		it('keeps a full S/MIME read unlocked when the list projection reports a decryption error', async () => {
			const encrypted = { id: '7', cryptoType: 'smime-encrypted', decryptState: 'error' };
			const content = { subject: 'Private subject', bodyText: 'Private body', smimeStatus: 'valid',
				smimeSignerCn: 'Alice', smimeSignerEmail: 'alice@example.test' };
			const fetch = vi.fn()
				.mockResolvedValueOnce(response('Email/get', { list: [encrypted] }))
				.mockResolvedValueOnce(response('Email/get', { list: [
					{ ...encrypted, ...content, blobId: 'ciphertext', decryptState: 'decrypted' },
				] }));
			vi.stubGlobal('fetch', fetch);
			const workspace = new AbortController();
			const [row] = await emailGet(['7'], undefined, workspace.signal, live);
			expect(row.decryptState).toBeUndefined();
			expect(readMail(row, '42', 'preview').error?.code).toBe('unauthorized');
			const [full] = await emailGet(['7'], FULL_EMAIL_PROPS, workspace.signal, live);
			expect(JSON.parse(fetch.mock.calls[1][1].body).methodCalls[0][1].properties).toEqual(
				expect.arrayContaining(['blobId', 'smimeStatus', 'smimeSignerCn', 'smimeSignerEmail']),
			);
			expect(full).not.toHaveProperty('blobId');
			const merged = withKnownSensitivity(full, row);
			expect(readMail(merged, '42', 'preview')).toMatchObject({ email: content, error: null });
			workspace.abort();
			expect(readMail(merged, '42', 'preview').error?.code).toBe('unauthorized');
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
		const ownerRights = {
			mayReadItems: true, mayAddItems: true, mayRemoveItems: true, maySetSeen: true, maySetKeywords: true,
			mayCreateChild: true, mayRename: false, mayDelete: false, maySubmit: true,
		};

		it('scopes V025 personal tags by query IDs even when delegated rows sort first and share owner rights', async () => {
			const sent = { id: '1', name: 'Sent', role: 'sent', myRights: ownerRights };
			const drafts = { id: '2', name: 'Drafts', role: 'drafts', myRights: ownerRights };
			const list = [
				{ ...sent, id: '3', myRights: { ...ownerRights, maySubmit: false } }, // full_access
				{ ...drafts, id: '4' }, // full_access + send_as
				sent, drafts,
			];
			const accountId = '71';
			const fetchMock = vi.fn().mockResolvedValue(Response.json({ methodResponses: [
				['Mailbox/get', { accountId, state: '5', list }, '0'],
				['Mailbox/query', { accountId, state: '5', ids: ['1', '2'], position: 0, total: 2 }, 'scope'],
			] }));
			vi.stubGlobal('fetch', fetchMock);
			await expect(mailboxGet(undefined, { accountId, errorPolicy: 'throw', stillCurrent: () => true }))
				.resolves.toEqual([{ ...sent, accountId }, { ...drafts, accountId }]);
			expect(JSON.parse(fetchMock.mock.calls[0][1].body).methodCalls).toEqual([
				['Mailbox/get', { accountId }, '0'],
				['Mailbox/query', { accountId, position: 0, limit: 256 }, 'scope'],
			]);
		});

		it('never falls back to a lone delegated Sent when personal ownership is unconfirmed', async () => {
			const accountId = '71';
			const list = [{ id: '3', name: 'Sent', role: 'sent', myRights: { ...ownerRights, maySubmit: false } }];
			const get = ['Mailbox/get', { accountId, state: '5', list }, '0'];
			const scope = { accountId, state: '5', position: 0, ids: [], total: 0 };
			vi.stubGlobal('fetch', vi.fn()
				.mockResolvedValueOnce(Response.json({ methodResponses: [get, ['Mailbox/query', scope, 'scope']] }))
				.mockResolvedValueOnce(Response.json({ methodResponses: [get] })));
			await expect(mailboxGet(undefined, accountId)).resolves.toEqual([]);
			await expect(mailboxGet(undefined, accountId)).rejects.toThrow('Unconfirmed mailbox response');
		});

		it.each(['read', 'send_as', 'send_on_behalf', 'full_access'])('keeps delegated V025 %s folders', async grant => {
			const manage = grant === 'full_access';
			const submit = grant === 'send_as' || grant === 'send_on_behalf';
			const folder = { id: '9', name: 'Drafts', role: 'drafts', myRights: {
				...ownerRights, mayAddItems: manage || submit, mayRemoveItems: manage, mayCreateChild: manage,
				maySetKeywords: manage || grant === 'send_as', maySubmit: submit,
			} };
			vi.stubGlobal('fetch', vi.fn()
				.mockResolvedValueOnce(Response.json({
					primaryAccounts: { 'urn:ietf:params:jmap:mail': '71' },
					accounts: { '71': { isPersonal: true }, '22': { isPersonal: false, isReadOnly: !manage,
						accountCapabilities: { 'urn:setjoin:params:jmap:mail': { delegateGrants: [grant] } },
					} },
				}))
				.mockResolvedValueOnce(Response.json({ methodResponses: [
					['Mailbox/get', { accountId: '22', list: [folder] }, '0'],
				] })));
			await loadSession();
			await expect(mailboxGet(undefined, '22')).resolves.toEqual([{ ...folder, accountId: '22' }]);
		});

		it('checks the account and state across every page of personal IDs', async () => {
			const accountId = '71';
			const list = [{ id: '257', name: 'Sent', role: 'sent', myRights: ownerRights }];
			const ids = Array.from({ length: 256 }, (_, i) => String(i + 1));
			const page = { accountId, state: '5', ids, position: 0, total: 257 };
			const last = { ...page, ids: ['257'], position: 256 };
			for (const tail of [last, { ...last, accountId: '22' }, { ...last, state: '6' }, { ...last, ids: [] }]) {
				const fetchMock = vi.fn().mockResolvedValueOnce(Response.json({ methodResponses: [
					['Mailbox/get', { accountId, list, state: '5' }, '0'], ['Mailbox/query', page, 'scope'],
				] })).mockResolvedValueOnce(Response.json({ methodResponses: [['Mailbox/query', tail, 'scope']] }));
				vi.stubGlobal('fetch', fetchMock);
				const result = mailboxGet(['257'], accountId);
				if (tail === last) await expect(result).resolves.toEqual([{ ...list[0], accountId }]);
				else await expect(result).rejects.toThrow();
				expect(JSON.parse(fetchMock.mock.calls[1][1].body).methodCalls).toEqual([
					['Mailbox/query', { accountId, position: 256, limit: 256 }, 'scope'],
				]);
			}
		});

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
							],
							['Mailbox/query', { accountId: 'u1', ids: ['m1'], position: 0, total: 1 }, 'scope']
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
	describe('strict task verification', () => {
		const sessionReply = {
			ok: true,
			status: 200,
			json: async () => ({ apiUrl: '/jmap', accounts: { '71': { isPersonal: true } }, primaryAccounts: { 'urn:ietf:params:jmap:mail': '71' } })
		};

		function stubJmap(methodResponses: unknown[]) {
			const fetchMock = vi.fn()
				.mockResolvedValueOnce(sessionReply)
				.mockResolvedValueOnce({
					ok: true,
					status: 200,
					json: async () => ({ sessionState: 's1', methodResponses })
				});
			vi.stubGlobal('fetch', fetchMock);
			return fetchMock;
		}

		async function withReply<T>(methodResponses: unknown[], action: () => Promise<T>): Promise<T> {
			resetJmapAuthContext();
			stubJmap(methodResponses);
			await loadSession();
			return action();
		}

		type ReadCase = {
			method: string;
			invoke: () => Promise<unknown>;
			request: Record<string, unknown>;
			response: Record<string, unknown>;
			bad: Record<string, unknown>;
			expected: unknown;
		};

		const readCases: ReadCase[] = [
			{
				method: 'Task/get',
				invoke: () => taskGet(['11'], { verify: true }),
				request: { accountId: '71', ids: ['11'] },
				response: { accountId: '71', list: [{ id: '11', title: 'Buy milk' }] },
				bad: { accountId: '71', list: { id: '11' } },
				expected: [{ id: '11', title: 'Buy milk' }]
			},
			{
				method: 'Task/query',
				invoke: () => taskQuery({ status: 'needs-action' }, 500, { verify: true }),
				request: { accountId: '71', filter: { status: 'needs-action' }, limit: 500 },
				response: { accountId: '71', ids: ['11'] },
				bad: { accountId: '71', ids: { t1: true } },
				expected: ['11']
			},
			{
				method: 'TaskAssigned/get',
				invoke: () => taskAssignedGet({ verify: true }),
				request: {},
				response: { list: [{ id: '21' }] },
				bad: { accountId: '71', list: '21' },
				expected: [{ id: '21' }]
			}
		];

		it.each(readCases)('strict $method read accepts exact reply', async (c) => {
			const fetchMock = stubJmap([[c.method, c.response, '0']]);
			await loadSession();
			await expect(c.invoke()).resolves.toEqual(c.expected);
			const body = JSON.parse(fetchMock.mock.calls[1][1].body);
			expect(body.methodCalls).toEqual([[c.method, c.request, '0']]);
		});

		it.each(readCases)('strict $method read rejects malformed replies', async (c) => {
			const wrongName = c.method === 'Task/get' ? 'Task/query' : 'Task/get';
			await expect(withReply([[c.method, c.bad, '0']], c.invoke)).rejects.toThrow();
			await expect(withReply([[wrongName, c.response, '0']], c.invoke)).rejects.toThrow();
			await expect(withReply([[c.method, c.response, '1']], c.invoke)).rejects.toThrow();
			await expect(withReply([[c.method, c.response, '0'], [c.method, c.response, '0']], c.invoke)).rejects.toThrow();
			await expect(withReply([['error', { type: 'serverFail', description: 'denied' }, '0']], c.invoke)).rejects.toThrow();
		});

		type MutationInvoke = (
			create: Parameters<typeof taskSet>[0],
			update: Parameters<typeof taskSet>[1],
			destroy: Parameters<typeof taskSet>[2]
		) => Promise<unknown>;

		type MutationCase = {
			method: string;
			scope: Record<string, string>;
			invoke: MutationInvoke;
		};

		const mutationCases: MutationCase[] = [
			{
				method: 'Task/set',
				scope: { accountId: '71' },
				invoke: (create, update, destroy) => taskSet(create, update, destroy, { verify: true })
			},
			{
				method: 'TaskList/taskSet',
				scope: { listId: '29' },
				invoke: (create, update, destroy) => taskListTaskSet('29', create, update, destroy, { verify: true })
			}
		];

		// #901. jmap_task.sql and task_list_tasks.sql return decimal created
		// IDs, numeric destroyed IDs and per-item errors in a successful HTTP response.
		it.each(mutationCases)('strict $method accepts only the requested creation', async (c) => {
			const create = { k1: { title: 'Restore a copy' } };
			const action = () => c.invoke(create, null, null);
			const created = { k1: { id: '123' } };
			const valid = { ...c.scope, created, updated: [], destroyed: [], notCreated: {} };
			const fetchMock = stubJmap([[c.method, valid, '0']]);
			await loadSession();
			await expect(action()).resolves.toMatchObject({ created });
			const body = JSON.parse(fetchMock.mock.calls[1][1].body);
			expect(body.methodCalls).toEqual([[c.method, { ...c.scope, create }, '0']]);
			for (const fields of [
				{ created: {} }, { created: { k1: {} } }, { created: { ...created, k2: { id: '124' } } },
				{ notCreated: { k1: { type: 'invalidProperties' } } }, { destroyed: [123] }, { updated: [123] },
				...[123, '0', '0123', '-1', '9223372036854775808'].map((id) => ({ created: { k1: { id } } })),
			]) await expect(withReply([[c.method, { ...valid, ...fields }, '0']], action)).rejects.toThrow();
		});

		it.each(mutationCases)('strict $method binds deletion to the original ID', async (c) => {
			const action = () => c.invoke(null, null, ['123']);
			for (const id of [123, '123']) {
				const valid = { ...c.scope, destroyed: [id], created: {}, notCreated: {}, updated: [], notDestroyed: {} };
				await expect(withReply([[c.method, valid, '0']], action)).resolves.toMatchObject({ destroyed: [id] });
			}
			for (const fields of [
				{}, { destroyed: [] }, { destroyed: [123, 124] }, { destroyed: [124] }, { destroyed: ['0123'] },
				{ notDestroyed: { '123': { type: 'notFound' } } },
				{ destroyed: [123], notDestroyed: { '123': { type: 'forbidden' } } },
				{ destroyed: [123], created: { k1: { id: '124' } } },
			]) await expect(withReply([[c.method, { ...c.scope, ...fields }, '0']], action)).rejects.toThrow();
		});

		it.each(mutationCases)('strict $method rejects mismatched scope and malformed envelopes', async (c) => {
			const valid = { ...c.scope, destroyed: [123] };
			const wrongScope = c.method === 'Task/set' ? { accountId: '72' } : { listId: '30' };
			const wrongName = c.method === 'Task/set' ? 'TaskList/taskSet' : 'Task/set';
			const action = () => c.invoke(null, null, ['123']);
			await expect(withReply([[c.method, { ...wrongScope, destroyed: [123] }, '0']], action)).rejects.toThrow();
			await expect(withReply([[wrongName, valid, '0']], action)).rejects.toThrow();
			await expect(withReply([[c.method, valid, '1']], action)).rejects.toThrow();
			await expect(withReply([[c.method, valid, '0'], [c.method, valid, '0']], action)).rejects.toThrow();
			await expect(withReply([['error', { type: 'serverFail', description: 'denied' }, '0']], action)).rejects.toThrow();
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
			controller.abort(new DOMException('cancelled', 'AbortError'));

			const fetchMock = mockRejectingOnAbortedSignal({
				sessionState: 's1',
				methodResponses: [['ContactCard/query', { ids: [], total: 0, position: 0 }, '0']]
			});
			vi.stubGlobal('fetch', fetchMock);

			await expect(contactQuery({}, null, 0, 100, controller.signal)).rejects.toThrow('cancelled');
			expect(fetchMock).not.toHaveBeenCalled();
		});

		it('contactGet rejects with AbortError when passed a pre-aborted signal', async () => {
			const controller = new AbortController();
			controller.abort(new DOMException('cancelled', 'AbortError'));

			const fetchMock = mockRejectingOnAbortedSignal({
				sessionState: 's1',
				methodResponses: [['ContactCard/get', { list: [] }, '0']]
			});
			vi.stubGlobal('fetch', fetchMock);

			await expect(contactGet(['c1'], undefined, controller.signal)).rejects.toThrow('cancelled');
			expect(fetchMock).not.toHaveBeenCalled();
		});

		it('galSearch rejects with AbortError when passed a pre-aborted signal', async () => {
			const controller = new AbortController();
			controller.abort(new DOMException('cancelled', 'AbortError'));

			const fetchMock = mockRejectingOnAbortedSignal({
				sessionState: 's1',
				methodResponses: [['ContactCard/galSearch', { list: [] }, '0']]
			});
			vi.stubGlobal('fetch', fetchMock);

			await expect(galSearch('test', 50, controller.signal)).rejects.toThrow('cancelled');
			expect(fetchMock).not.toHaveBeenCalled();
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

		it.each(['', '   '])('never widens a blank reminder ID %j to dismiss all', async id => {
			await expect(reminderDismiss(id)).rejects.toThrow('Invalid reminder ID');
			expect(fetch).not.toHaveBeenCalled();
		});

		it('dismisses all reminders only when the ID is omitted', async () => {
			const request = sessionThenEnvelope('Reminder/dismiss', { dismissed: true });
			await reminderDismiss();
			expect(JSON.parse(request.mock.calls[1][1].body).methodCalls).toEqual([
				['Reminder/dismiss', { accountId: 'u1', all: true }, '0'],
			]);
		});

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

	describe('task list read response validation', () => {
		const reply = (method: string, args: unknown) => ({
			ok: true,
			status: 200,
			json: async () => ({
				sessionState: 's1',
				methodResponses: [[method, args, '0']],
			}),
		});

		const stubReply = (method: string, args: unknown) => {
			const fetchMock = vi.fn().mockResolvedValue(reply(method, args));
			vi.stubGlobal('fetch', fetchMock);
			return fetchMock;
		};

		const invalidLists: Array<[string, Record<string, unknown>]> = [
			['null', { lists: null }],
			['absent', {}],
			['non-array', { lists: { id: 'active-list' } }],
		];

		const invalidTaskLists: Array<[string, Record<string, unknown>]> = [
			['null', { state: 'state-1', list: null }],
			['absent', { state: 'state-1' }],
			['non-array', { state: 'state-1', list: { id: 'active-task' } }],
		];

		it('taskListGet returns a verified empty list summary', async () => {
			stubReply('TaskList/get', { lists: [] });
			await expect(taskListGet({ verify: true })).resolves.toEqual([]);
		});

		it('taskListGet returns a single active list reply', async () => {
			const lists = [{ id: 'active-list', name: 'Active projects' }];
			stubReply('TaskList/get', { lists });
			await expect(taskListGet({ verify: true })).resolves.toEqual(lists);
		});

		it.each(invalidLists)('taskListGet rejects a 200 success response with %s lists', async (_case, args) => {
			stubReply('TaskList/get', args);
			await expect(taskListGet({ verify: true })).rejects.toThrow();
		});

		it('taskListGet rejects an unsupported method response', async () => {
			stubReply('error', { type: 'unknownMethod', description: 'TaskList/get is not supported' });
			await expect(taskListGet({ verify: true })).rejects.toThrow();
		});

		it('taskListTasks returns a verified empty task list', async () => {
			stubReply('TaskList/tasks', { state: 'state-1', list: [] });
			await expect(taskListTasks('active-list', { verify: true })).resolves.toEqual({ state: 'state-1', list: [] });
		});

		it('taskListTasks returns a single active task reply', async () => {
			const list = [{ id: 'active-task', title: 'Active task' }];
			stubReply('TaskList/tasks', { state: 'state-1', list });
			await expect(taskListTasks('active-list', { verify: true })).resolves.toEqual({ state: 'state-1', list });
		});

		it.each(invalidTaskLists)('taskListTasks rejects a 200 success response with %s list', async (_case, args) => {
			stubReply('TaskList/tasks', args);
			await expect(taskListTasks('active-list', { verify: true })).rejects.toThrow();
		});

		it.each([
			[['TaskList/get', { list: [] }, '0']],
			[['TaskList/tasks', { list: [] }, 'other']],
			[['TaskList/tasks', { list: [] }, '0'], ['TaskList/tasks', { list: [] }, '0']],
			[['TaskList/tasks', null, '0']],
			[]
		].map((responses) => ({ responses })))('does not publish a mismatched task reply $responses', async ({ responses }) => {
			vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ methodResponses: responses })));
			await expect(taskListTasks('active-list', { verify: true })).rejects.toThrow();
		});

		it('taskListTasks rejects an unsupported method response', async () => {
			stubReply('error', { type: 'unknownMethod', description: 'TaskList/tasks is not supported' });
			await expect(taskListTasks('active-list', { verify: true })).rejects.toThrow();
		});
	});
	describe('verified task write and read contracts', () => {
		const reply = (method: string, args: unknown) => ({
			ok: true,
			status: 200,
			json: async () => ({
				sessionState: 's1',
				methodResponses: [[method, args, '0']]
			})
		});

		const stubReply = (method: string, args: unknown) => {
			const fetchMock = vi.fn().mockResolvedValue(reply(method, args));
			vi.stubGlobal('fetch', fetchMock);
			return fetchMock;
		};

		const deferredFetch = (response: unknown) => {
			let markStarted!: () => void;
			let releaseResponse!: () => void;
			const started = new Promise<void>((resolve) => {
				markStarted = resolve;
			});
			const fetchMock = vi.fn(() => {
				markStarted();
				return new Promise((resolve) => {
					releaseResponse = () => resolve(response);
				});
			});
			vi.stubGlobal('fetch', fetchMock);
			return { started, release: () => releaseResponse() };
		};

		const withReply = async <T>(methodResponses: unknown[], action: () => Promise<T>): Promise<T> => {
			resetJmapAuthContext();
			const fetchMock = vi.fn()
				.mockResolvedValueOnce({
					ok: true,
					status: 200,
					json: async () => ({
						apiUrl: '/jmap',
						accounts: { '71': { isPersonal: true } },
						primaryAccounts: { 'urn:ietf:params:jmap:mail': '71' }
					})
				})
				.mockResolvedValueOnce({
					ok: true,
					status: 200,
					json: async () => ({ sessionState: 's1', methodResponses })
				});
			vi.stubGlobal('fetch', fetchMock);
			await loadSession();
			return action();
		};

		const guardedTaskOperations: Array<[string, () => Promise<unknown>]> = [
			['Task/get', () => taskGet(['42'], { verify: true })],
			['Task/query', () => taskQuery({}, 10, { verify: true })],
			['TaskList/get', () => taskListGet({ verify: true })],
			['TaskList/tasks', () => taskListTasks('list-1', { verify: true })],
			['TaskAssigned/get', () => taskAssignedGet({ verify: true })],
			['TaskAssigned/setStatus', () => taskAssignedSetStatus('42', 'completed')],
			['TaskComment/get', () => taskActivityList('42')],
			['TaskComment/set', () => taskCommentCreate('42', 'Note')],
			['TaskList/set', () => taskListSet(null, { '20': { name: 'Schedule' } }, null)],
			['TaskListMember/set', () => taskListMemberSet('20', [], ['7'])],
			['Task/set update', () => taskSet(null, { '42': { title: 'edit' } }, null)],
			['TaskList/taskSet update', () => taskListTaskSet('list-1', null, { '42': { title: 'edit' } }, null)],
			['Task/set', () => taskSet({ c1: { title: 'copy' } }, null, null, { verify: true })],
			['TaskList/taskSet', () => taskListTaskSet('list-1', { c1: { title: 'copy' } }, null, null, { verify: true })]
		];

		it('taskSet accepts null unused set sections and preserves the created task identity', async () => {
			const created = { c1: { id: '9223372036854775807' } };
			stubReply('Task/set', {
				created,
				updated: null,
				notUpdated: null,
				notCreated: null,
				destroyed: null,
				notDestroyed: null
			});
			const out = await taskSet({ c1: { title: 'copy' } }, null, null, { verify: true });
			expect(out.created).toEqual(created);
		});

		it('taskListTaskSet accepts null unused set sections and preserves the created task identity', async () => {
			const created = { c1: { id: '9223372036854775807' } };
			stubReply('TaskList/taskSet', {
				listId: 'list-1',
				created,
				updated: null,
				notUpdated: null,
				notCreated: null,
				destroyed: null,
				notDestroyed: null
			});
			const out = await taskListTaskSet('list-1', { c1: { title: 'copy' } }, null, null, { verify: true });
			expect(out.created).toEqual(created);
		});

		it('preserves alreadyExists only for the requested creation key', async () => {
			stubReply('Task/set', { notCreated: { c1: { type: 'alreadyExists' } } });
			await expect(taskSet({ c1: { title: 'copy' } }, null, null, { verify: true }))
				.rejects.toMatchObject({ jmapType: 'alreadyExists' });
			stubReply('Task/set', { notCreated: { other: { type: 'alreadyExists' } } });
			await expect(taskSet({ c1: { title: 'copy' } }, null, null, { verify: true }))
				.rejects.toThrow('Unconfirmed task operation');
		});

		it('taskSet rejects a null used set section', async () => {
			stubReply('Task/set', { created: null });
			await expect(taskSet({ c1: { title: 'copy' } }, null, null, { verify: true }))
				.rejects.toThrow('Unconfirmed task operation');
		});

		it('taskListTaskSet rejects a null used set section', async () => {
			stubReply('TaskList/taskSet', { listId: 'list-1', destroyed: null });
			await expect(taskListTaskSet('list-1', null, null, ['42'], { verify: true }))
				.rejects.toThrow('Unconfirmed task operation');
		});

		it('taskSet rejects a populated unused set section', async () => {
			stubReply('Task/set', {
				created: { c1: { id: '101' } },
				notCreated: { c1: { type: 'serverFail' } }
			});
			await expect(taskSet({ c1: { title: 'copy' } }, null, null, { verify: true }))
				.rejects.toThrow('Unconfirmed task operation');
		});

		it('taskListTaskSet rejects a populated unused set section', async () => {
			stubReply('TaskList/taskSet', {
				listId: 'list-1',
				created: { c1: { id: '101' } },
				destroyed: ['42']
			});
			await expect(taskListTaskSet('list-1', { c1: { title: 'copy' } }, null, null, { verify: true }))
				.rejects.toThrow('Unconfirmed task operation');
		});

		it('taskSet rejects create responses that do not preserve exact identity', async () => {
			for (const created of [
				{ other: { id: '101' } },
				{ c1: { id: '0101' } },
				{ c1: { id: '101' }, c2: { id: '102' } }
			]) {
				stubReply('Task/set', { created });
				await expect(taskSet({ c1: { title: 'copy' } }, null, null, { verify: true }))
					.rejects.toThrow('Unconfirmed task operation');
			}
		});

		it('taskSet destroys only the exact requested task identity', async () => {
			stubReply('Task/set', { destroyed: [42] });
			const out = await taskSet(null, null, ['42'], { verify: true });
			expect(out.destroyed).toEqual([42]);

			stubReply('Task/set', { destroyed: [43] });
			await expect(taskSet(null, null, ['42'], { verify: true }))
				.rejects.toThrow('Unconfirmed task operation');

			stubReply('Task/set', { destroyed: [9007199254740992] });
			await expect(taskSet(null, null, ['9007199254740992'], { verify: true }))
				.rejects.toThrow('Unconfirmed task operation');
		});

		it('taskListTaskSet destroys only the exact requested task identity', async () => {
			stubReply('TaskList/taskSet', { listId: 'list-1', destroyed: ['42'] });
			const out = await taskListTaskSet('list-1', null, null, ['42'], { verify: true });
			expect(out.destroyed).toEqual(['42']);

			stubReply('TaskList/taskSet', { listId: 'list-1', destroyed: [43] });
			await expect(taskListTaskSet('list-1', null, null, ['42'], { verify: true }))
				.rejects.toThrow('Unconfirmed task operation');
		});

		it('taskSet preserves the current personal mailbox identity and rejects another mailbox', async () => {
			const created = { c1: { id: '101' } };
			const fetchMock = vi.fn(async (_input: unknown, init?: RequestInit) => {
				if (init?.method === 'POST') {
					return reply('Task/set', { accountId: 'u1', created });
				}
				return {
					ok: true,
					status: 200,
					json: async () => ({
						apiUrl: '/jmap',
						accounts: { u1: { name: 'Alice' } },
						primaryAccounts: { 'urn:ietf:params:jmap:mail': 'u1' }
					})
				};
			});
			vi.stubGlobal('fetch', fetchMock);
			await expect(getAccountId()).resolves.toBe('u1');
			const out = await taskSet({ c1: { title: 'copy' } }, null, null, { verify: true });
			expect(out.created).toEqual(created);

			stubReply('Task/set', { accountId: 'u2', created });
			await expect(taskSet({ c1: { title: 'copy' } }, null, null, { verify: true }))
				.rejects.toThrow('Mismatched task scope');
		});

		it('taskListTaskSet rejects a response echoed for another list', async () => {
			stubReply('TaskList/taskSet', { listId: 'list-2', created: { c1: { id: '101' } } });
			await expect(taskListTaskSet('list-1', { c1: { title: 'copy' } }, null, null, { verify: true }))
				.rejects.toThrow('Mismatched task scope');
		});

		it.each(guardedTaskOperations)('suppresses a 403 device block after auth retirement for %s', async (_method, start) => {
			deviceBlock.set({ blocked: false });
			const body = { title: 'Forbidden', status: 403, code: 'BZ095' };
			const { started, release } = deferredFetch({
				ok: false,
				status: 403,
				headers: { get: () => null },
				clone: () => ({ json: async () => body }),
				json: async () => body
			});
			const pending = start();
			await started;
			resetJmapAuthContext();
			release();
			await expect(pending).rejects.toMatchObject({ name: 'AbortError', message: 'Request cancelled' });
			expect(get(deviceBlock)).toEqual({ blocked: false });
			deviceBlock.set({ blocked: false });
		});

		it.each(guardedTaskOperations)('suppresses a stale 401 redirect after auth retirement for %s', async (_method, start) => {
			sessionStorage.clear();
			window.location.href = '/tasks';
			const { started, release } = deferredFetch({ ok: false, status: 401 });
			const pending = start();
			await started;
			resetJmapAuthContext();
			release();
			await expect(pending).rejects.toMatchObject({ name: 'AbortError', message: 'Request cancelled' });
			expect(window.location.href).toBe('/tasks');
			expect(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)).toBeNull();
			sessionStorage.clear();
		});

		const legitimateRestores: Array<[string, () => Promise<unknown>, unknown]> = [
			[
				'Task/set',
				() => taskSet({ c1: { title: 'copy' } }, null, null, { verify: true }),
				reply('Task/set', { created: { c1: { id: '101' } } })
			],
			[
				'TaskList/taskSet',
				() => taskListTaskSet('list-1', { c1: { title: 'copy' } }, null, null, { verify: true }),
				reply('TaskList/taskSet', { listId: 'list-1', created: { c1: { id: '101' } } })
			]
		];

		it.each(legitimateRestores)('keeps a legitimate verified %s copy restore after leaving Tasks while auth remains current', async (_method, start, response) => {
			window.location.href = '/tasks';
			const { started, release } = deferredFetch(response);
			const pending = start();
			await started;
			window.location.href = '/mail';
			release();
			await expect(pending).resolves.toMatchObject({ created: { c1: { id: '101' } } });
		});

		it('taskGet verifies the task list response', async () => {
			const list = [{ id: '1', title: 'One' }];
			stubReply('Task/get', { list });
			await expect(taskGet(['1'], { verify: true })).resolves.toEqual(list);
			stubReply('Task/get', { list: null });
			await expect(taskGet(['1'], { verify: true })).rejects.toThrow();
		});

		it('taskQuery verifies the task id response', async () => {
			stubReply('Task/query', { ids: ['1', '2'], total: 2 });
			await expect(taskQuery({}, 10, { verify: true })).resolves.toEqual(['1', '2']);
			stubReply('Task/query', { ids: null });
			await expect(taskQuery({}, 10, { verify: true })).rejects.toThrow();
		});

		it('taskAssignedGet verifies the assigned task list response', async () => {
			const list = [{ id: '1', status: 'todo' }];
			stubReply('TaskAssigned/get', { list });
			await expect(taskAssignedGet({ verify: true })).resolves.toEqual(list);
			stubReply('TaskAssigned/get', { list: null });
			await expect(taskAssignedGet({ verify: true })).rejects.toThrow();
		});

		it('taskListGet verifies the list summary response and rejects a mismatched call id', async () => {
			const lists = [{ id: 'list-1', name: 'Team' }];
			stubReply('TaskList/get', { lists });
			await expect(taskListGet({ verify: true })).resolves.toEqual(lists);
			vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({
				methodResponses: [['TaskList/get', { lists: [] }, 'other']]
			})));
			await expect(taskListGet({ verify: true })).rejects.toThrow();
		});

		it('taskListTasks verifies the task list response', async () => {
			const list = [{ id: '1', title: 'One' }];
			stubReply('TaskList/tasks', { state: 'state-1', list });
			await expect(taskListTasks('list-1', { verify: true })).resolves.toEqual({ state: 'state-1', list });
			stubReply('TaskList/tasks', { state: 'state-1', list: null });
			await expect(taskListTasks('list-1', { verify: true })).rejects.toThrow();
		});

		it('taskSet allows a personal update without verify', async () => {
			const response = { accountId: null, updated: { t1: null } };
			const fetchMock = stubReply('Task/set', response);
			const out = await taskSet(null, { t1: { title: 'Personal update' } }, null);
			expect(out.updated).toEqual({ t1: null });
			const body = JSON.parse(fetchMock.mock.calls[0][1].body);
			expect(body.methodCalls[0][1]).toEqual({
				accountId: null,
				update: { t1: { title: 'Personal update' } }
			});
		});

		it('taskListTaskSet allows a list update without verify', async () => {
			const response = { listId: 'list-1', updated: { t1: null } };
			const fetchMock = stubReply('TaskList/taskSet', response);
			const out = await taskListTaskSet('list-1', null, { t1: { title: 'List update' } }, null);
			expect(out.updated).toEqual({ t1: null });
			const body = JSON.parse(fetchMock.mock.calls[0][1].body);
			expect(body.methodCalls[0][1]).toEqual({
				listId: 'list-1',
				update: { t1: { title: 'List update' } }
			});
		});

		it('verified task writes reject empty, mixed and batched commands before sending a request', async () => {
			const fetchMock = vi.fn();
			vi.stubGlobal('fetch', fetchMock);
			await expect(taskSet(null, { t1: { title: 'one' }, t2: { title: 'two' } }, null, { verify: true }))
				.rejects.toThrow('Expected one task command');
			await expect(taskSet(null, { t1: { title: 'one' } }, ['42'], { verify: true }))
				.rejects.toThrow('Expected one task command');
			await expect(taskSet({ k1: { title: 'new' } }, { '42': { title: 'one' } }, null, { verify: true }))
				.rejects.toThrow('Expected one task command');
			await expect(taskSet(null, null, null, { verify: true }))
				.rejects.toThrow('Expected one task command');
			await expect(taskListTaskSet('list-1', null, { t1: { title: 'one' }, t2: { title: 'two' } }, null, { verify: true }))
				.rejects.toThrow('Expected one task command');
			await expect(taskListTaskSet('list-1', null, null, ['42', '43'], { verify: true }))
				.rejects.toThrow('Expected one task command');
			await expect(taskListTaskSet('list-1', null, null, null, { verify: true }))
				.rejects.toThrow('Expected one task command');
			expect(fetchMock).not.toHaveBeenCalled();
		});

		it('verified task updates accept only the exact requested task identity', async () => {
			stubReply('Task/set', { updated: [42] });
			await expect(taskSet(null, { '42': { status: 'completed' } }, null, { verify: true }))
				.resolves.toMatchObject({ updated: [42] });
			stubReply('Task/set', { updated: ['42'] });
			await expect(taskSet(null, { '42': { title: 'edited' } }, null, { verify: true }))
				.resolves.toBeTruthy();
			stubReply('TaskList/taskSet', { listId: 'list-1', updated: [42] });
			await expect(taskListTaskSet('list-1', null, { '42': { status: 'completed' } }, null, { verify: true }))
				.resolves.toMatchObject({ updated: [42] });
			stubReply('TaskList/taskSet', { listId: 'list-1', updated: ['42'] });
			await expect(taskListTaskSet('list-1', null, { '42': { title: 'edited' } }, null, { verify: true }))
				.resolves.toBeTruthy();
		});

		it.each([
			['personal missing updated', 'Task/set', { notUpdated: { '42': { type: 'invalidProperties' } } }],
			['personal wrong identity', 'Task/set', { updated: [43] }],
			['personal extra identity', 'Task/set', { updated: [42, 43] }],
			['personal empty updated', 'Task/set', { updated: [] }],
			['personal null updated', 'Task/set', { updated: null }],
			['personal populated unused create', 'Task/set', { updated: [42], created: { c1: { id: '101' } } }],
			['personal populated unused destroy', 'Task/set', { updated: [42], destroyed: [43] }],
			['personal mixed notUpdated', 'Task/set', { updated: [42], notUpdated: { '43': { type: 'notFound' } } }],
			['list missing updated', 'TaskList/taskSet', { listId: 'list-1', notUpdated: { '42': { type: 'notFound' } } }],
			['list wrong identity', 'TaskList/taskSet', { listId: 'list-1', updated: ['43'] }],
			['list extra identity', 'TaskList/taskSet', { listId: 'list-1', updated: ['42', '43'] }],
			['list empty updated', 'TaskList/taskSet', { listId: 'list-1', updated: [] }],
			['list null updated', 'TaskList/taskSet', { listId: 'list-1', updated: null }],
			['list populated unused destroy', 'TaskList/taskSet', { listId: 'list-1', updated: ['42'], destroyed: ['43'] }],
			['list mixed notUpdated', 'TaskList/taskSet', { listId: 'list-1', updated: ['42'], notUpdated: { '43': { type: 'notFound' } } }],
		] as const)('verified task update rejects %s', async (_label, method, response) => {
			stubReply(method, response);
			const pending = method === 'Task/set'
				? taskSet(null, { '42': { status: 'completed' } }, null, { verify: true })
				: taskListTaskSet('list-1', null, { '42': { status: 'completed' } }, null, { verify: true });
			await expect(pending).rejects.toThrow('Unconfirmed task operation');
		});

		it('verified task updates reject a response echoed for another scope', async () => {
			stubReply('Task/set', { accountId: 'u2', updated: [42] });
			await expect(taskSet(null, { '42': { status: 'completed' } }, null, { verify: true }))
				.rejects.toThrow('Mismatched task scope');
			stubReply('TaskList/taskSet', { listId: 'list-2', updated: ['42'] });
			await expect(taskListTaskSet('list-1', null, { '42': { status: 'completed' } }, null, { verify: true }))
				.rejects.toThrow('Mismatched task scope');
		});

		it('taskAssignedSetStatus requires the exact returned id and status', async () => {
			stubReply('TaskAssigned/setStatus', { id: '42', status: 'completed' });
			await expect(taskAssignedSetStatus('42', 'completed')).resolves.toEqual({ id: '42', status: 'completed' });
			stubReply('TaskAssigned/setStatus', { id: 42, status: 'completed' });
			await expect(taskAssignedSetStatus('42', 'completed')).resolves.toEqual({ id: '42', status: 'completed' });
			for (const response of [
				{ id: '43', status: 'completed' },
				{ id: '42', status: 'in-progress' },
				{ id: '42' },
				{ status: 'completed' },
				{ taskId: '42', status: 'completed' },
				{},
			]) {
				stubReply('TaskAssigned/setStatus', response);
				await expect(taskAssignedSetStatus('42', 'completed')).rejects.toThrow('Unconfirmed task status');
			}
			stubReply('error', { type: 'notFound', description: 'task not found' });
			await expect(taskAssignedSetStatus('42', 'completed')).rejects.toThrow('task not found');
		});

		it('verified TaskList/set requires exact create, update and destroy receipts', async () => {
			stubReply('TaskList/set', { created: { k1: { id: '41', name: 'Team' } } });
			await expect(taskListSet({ k1: { name: 'Team' } }, null, null, { verify: true }))
				.resolves.toMatchObject({ created: { k1: { id: '41' } } });
			stubReply('TaskList/set', { updated: ['20'] });
			await expect(taskListSet(null, { '20': { name: 'Renamed' } }, null, { verify: true }))
				.resolves.toMatchObject({ updated: ['20'] });
			stubReply('TaskList/set', { destroyed: ['20'] });
			await expect(taskListSet(null, null, ['20'], { verify: true }))
				.resolves.toMatchObject({ destroyed: ['20'] });
		});

		const listSetRejections: Array<[string, Record<string, unknown>]> = [
			['create wrong key', { created: { other: { id: '41' } } }],
			['create non-canonical id', { created: { k1: { id: '041' } } }],
			['create rejected', { notCreated: { k1: { type: 'invalidArguments' } } }],
			['create null used section', { created: null }],
			['create extra unused section', { created: { k1: { id: '41' } }, updated: ['20'] }],
			['update wrong identity', { updated: ['21'] }],
			['update rejected', { notUpdated: { '20': { type: 'notFound' } } }],
			['update empty', { updated: [] }],
			['update extra unused section', { updated: ['20'], destroyed: ['21'] }],
			['destroy wrong identity', { destroyed: ['21'] }],
			['destroy rejected', { notDestroyed: { '20': { type: 'notFound' } } }],
			['destroy empty', { destroyed: [] }],
			['destroy extra unused section', { destroyed: ['20'], updated: ['21'] }],
			['empty response', {}],
		];
		it.each(listSetRejections)('verified TaskList/set rejects %s', async (_label, response) => {
			stubReply('TaskList/set', response);
			const operation = response.created !== undefined || response.notCreated !== undefined
				? taskListSet({ k1: { name: 'Team' } }, null, null, { verify: true })
				: response.updated !== undefined || response.notUpdated !== undefined
					? taskListSet(null, { '20': { name: 'Renamed' } }, null, { verify: true })
					: response.destroyed !== undefined || response.notDestroyed !== undefined
						? taskListSet(null, null, ['20'], { verify: true })
						: taskListSet(null, { '20': { name: 'Renamed' } }, null, { verify: true });
			await expect(operation).rejects.toThrow('Unconfirmed task list operation');
		});

		it('verified TaskList/set rejects empty, mixed and batched commands before sending', async () => {
			const fetchMock = vi.fn();
			vi.stubGlobal('fetch', fetchMock);
			for (const operation of [
				() => taskListSet(null, null, null, { verify: true }),
				() => taskListSet({ k1: { name: 'new' } }, { '20': { name: 'Renamed' } }, null, { verify: true }),
				() => taskListSet({ k1: { name: 'new' }, k2: { name: 'two' } }, null, null, { verify: true }),
				() => taskListSet(null, { '20': { name: 'one' }, '21': { name: 'two' } }, null, { verify: true }),
				() => taskListSet(null, null, ['20', '21'], { verify: true }),
			]) {
				await expect(operation()).rejects.toThrow('Expected one task list command');
			}
			expect(fetchMock).not.toHaveBeenCalled();
		});

		it('taskListMemberSet requires an exact roster receipt and surfaces item failures', async () => {
			const roster = [
				{ userId: '7', email: 'guest@example.test', displayName: 'Guest', role: 'member' },
				{ userId: '1', email: 'owner@example.test', displayName: 'Owner', role: 'owner' }
			];
			const valid = { listId: '20', members: roster, notAdded: {}, notRemoved: {} };
			await expect(withReply([['TaskListMember/set', valid, '0']],
				() => taskListMemberSet('20', ['Guest@Example.test'], [])))
				.resolves.toMatchObject(valid);
			await expect(withReply([['TaskListMember/set', valid, '0']],
				() => taskListMemberSet('20', [], ['7'])))
				.resolves.toMatchObject(valid);

			for (const responses of [
				[['TaskListMember/set', { ...valid, listId: '21' }, '0']],
				[['TaskList/set', valid, '0']],
				[['TaskListMember/set', valid, '1']],
				[['TaskListMember/set', valid, '0'], ['TaskListMember/set', valid, '0']],
				[['error', { type: 'notFound', description: 'task list not found' }, '0']]
			]) {
				await expect(withReply(responses, () => taskListMemberSet('20', ['guest@example.test'], [])))
					.rejects.toThrow();
			}
			for (const response of [
				{ listId: '20', notAdded: {}, notRemoved: {} },
				{ listId: '20', members: 'guest@example.test', notAdded: {}, notRemoved: {} },
				{ listId: '20', members: [], notAdded: {}, notRemoved: {} },
				{ listId: '20', members: roster, notAdded: 'invalid', notRemoved: {} }
			]) {
				await expect(withReply([['TaskListMember/set', response, '0']],
					() => taskListMemberSet('20', ['guest@example.test'], [])))
					.rejects.toThrow('Unconfirmed task list member operation');
			}
			await expect(withReply([['TaskListMember/set', {
				...valid,
				notAdded: { 'guest@example.test': { type: 'invalidArguments', description: 'not an internal user' } }
			}, '0']], () => taskListMemberSet('20', ['guest@example.test'], [])))
				.rejects.toMatchObject({ name: 'JmapMethodError', message: 'not an internal user' });
			await expect(withReply([['TaskListMember/set', {
				...valid,
				notRemoved: { '7': { type: 'invalidArguments', description: 'cannot remove the owner' } }
			}, '0']], () => taskListMemberSet('20', [], ['7'])))
				.rejects.toMatchObject({ name: 'JmapMethodError', message: 'cannot remove the owner' });
			await expect(withReply([['TaskListMember/set', {
				members: roster,
				notAdded: { 'guest@example.test': { type: 'invalidArguments', description: 'not an internal user' } },
				notRemoved: {}
			}, '0']], () => taskListMemberSet('20', ['guest@example.test'], [])))
				.rejects.toThrow('Unconfirmed task list member operation');
			const fetchMock = vi.fn();
			vi.stubGlobal('fetch', fetchMock);
			await expect(taskListMemberSet('20', [], []))
				.rejects.toThrow('Expected one task list member command');
			expect(fetchMock).not.toHaveBeenCalled();
		});

		it('taskListMemberSet accepts alias and AD UPN invites resolved to the primary email', async () => {
			const roster = [
				{ userId: '7', email: 'guest@example.test', displayName: 'Guest', role: 'member' },
				{ userId: '1', email: 'owner@example.test', displayName: 'Owner', role: 'owner' }
			];
			const valid = { listId: '20', members: roster, notAdded: {}, notRemoved: {} };
			for (const submitted of [
				'guest.alias@example.test',
				'Guest@Corp.Example.test'
			]) {
				await expect(withReply([['TaskListMember/set', valid, '0']],
					() => taskListMemberSet('20', [submitted], [])))
					.resolves.toMatchObject(valid);
			}
		});

		it.each([
			['missing listId', { members: [{ userId: '7', email: 'guest@example.test', role: 'member' }], notAdded: {}, notRemoved: {} }],
			['missing notAdded', { listId: '20', members: [{ userId: '7', email: 'guest@example.test', role: 'member' }], notRemoved: {} }],
			['missing notRemoved', { listId: '20', members: [{ userId: '7', email: 'guest@example.test', role: 'member' }], notAdded: {} }],
			['null notAdded', { listId: '20', members: [{ userId: '7', email: 'guest@example.test', role: 'member' }], notAdded: null, notRemoved: {} }],
			['null notRemoved', { listId: '20', members: [{ userId: '7', email: 'guest@example.test', role: 'member' }], notAdded: {}, notRemoved: null }],
			['array notAdded', { listId: '20', members: [{ userId: '7', email: 'guest@example.test', role: 'member' }], notAdded: [], notRemoved: {} }],
			['array notRemoved', { listId: '20', members: [{ userId: '7', email: 'guest@example.test', role: 'member' }], notAdded: {}, notRemoved: [] }]
		] as const)('taskListMemberSet rejects %s for add and remove', async (_label, response) => {
			const invocations = [
				() => taskListMemberSet('20', ['guest@example.test'], []),
				() => taskListMemberSet('20', [], ['7'])
			];
			for (const invoke of invocations) {
				await expect(withReply([['TaskListMember/set', response, '0']], invoke))
					.rejects.toThrow('Unconfirmed task list member operation');
			}
		});

		it('taskListMemberSet rejects a mismatched listId for add and remove', async () => {
			const response = {
				listId: '21',
				members: [{ userId: '7', email: 'guest@example.test', role: 'member' }],
				notAdded: {},
				notRemoved: {}
			};
			await expect(withReply([['TaskListMember/set', response, '0']],
				() => taskListMemberSet('20', ['guest@example.test'], [])))
				.rejects.toThrow('Mismatched task scope');
			await expect(withReply([['TaskListMember/set', response, '0']],
				() => taskListMemberSet('20', [], ['7'])))
				.rejects.toThrow('Mismatched task scope');
		});

		it.each([
			['add', () => taskListMemberSet('20', ['guest@example.test'], [])],
			['remove', () => taskListMemberSet('20', [], ['7'])]
		] as const)('taskListMemberSet rejects empty and malformed members for %s', async (_label, invoke) => {
			for (const members of [
				[],
				[null],
				['guest@example.test'],
				[{ email: 'guest@example.test', role: 'member' }],
				[{ userId: '0', email: 'guest@example.test', role: 'member' }],
				[{ userId: 'bad', email: 'guest@example.test', role: 'member' }],
				[{ userId: '7', email: '   ', role: 'member' }],
				[{ userId: '7', role: 'member' }],
				[{ userId: '7', email: 'guest@example.test', role: 'admin' }],
				[{ userId: '7', email: 'guest@example.test' }]
			]) {
				await expect(withReply([['TaskListMember/set', { listId: '20', members, notAdded: {}, notRemoved: {} }, '0']], invoke))
					.rejects.toThrow('Unconfirmed task list member operation');
			}
		});

		it('taskCommentCreate requires a canonical activity id receipt', async () => {
			await expect(withReply([['TaskComment/set', { id: '42' }, '0']],
				() => taskCommentCreate('11', 'Looks good')))
				.resolves.toBeUndefined();
			await expect(withReply([['TaskComment/set', { id: 42 }, '0']],
				() => taskCommentCreate('11', 'Looks good')))
				.resolves.toBeUndefined();
			await expect(withReply([['TaskComment/set', {
				id: '42',
				notCreated: { c1: { type: 'invalidArguments' } }
			}, '0']], () => taskCommentCreate('11', 'Looks good')))
				.rejects.toThrow('Unconfirmed task comment operation');
			for (const response of [{}, { id: '' }, { id: '0' }, { id: '042' }, { id: 'bad' }, { id: '9223372036854775808' }]) {
				await expect(withReply([['TaskComment/set', response, '0']],
					() => taskCommentCreate('11', 'Looks good')))
					.rejects.toThrow('Unconfirmed task comment operation');
			}
			for (const responses of [
				[['TaskComment/get', { id: '42' }, '0']],
				[['TaskComment/set', { id: '42' }, '1']],
				[['TaskComment/set', { id: '42' }, '0'], ['TaskComment/set', { id: '42' }, '0']],
				[['error', { type: 'notFound', description: 'task not found' }, '0']]
			]) {
				await expect(withReply(responses, () => taskCommentCreate('11', 'Looks good')))
					.rejects.toThrow();
			}
		});

		it('taskCommentCreate binds its request and receipt to the account captured before await', async () => {
			for (const receiptAccountId of ['71', '72']) {
				resetJmapAuthContext();
				const sessionA = {
					apiUrl: '/jmap',
					accounts: { '71': {} },
					primaryAccounts: { 'urn:ietf:params:jmap:mail': '71' }
				};
				const sessionB = {
					apiUrl: '/jmap',
					accounts: { '72': {} },
					primaryAccounts: { 'urn:ietf:params:jmap:mail': '72' }
				};
				let releaseTaskReply!: (value: unknown) => void;
				const taskReply = new Promise((resolve) => { releaseTaskReply = resolve; });
				const fetchMock = vi.fn()
					.mockResolvedValueOnce({ ok: true, status: 200, json: async () => sessionA })
					.mockResolvedValueOnce({ ok: true, status: 200, json: () => taskReply })
					.mockResolvedValueOnce({ ok: true, status: 200, json: async () => sessionB });
				vi.stubGlobal('fetch', fetchMock);
				await loadSession();
				const pending = taskCommentCreate('11', 'Looks good');
				await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
				expect(JSON.parse(fetchMock.mock.calls[1][1].body).methodCalls[0][1].accountId).toBe('71');
				await loadSession();
				expect(await getAccountId()).toBe('72');
				releaseTaskReply({
					sessionState: 's1',
					methodResponses: [['TaskComment/set', { accountId: receiptAccountId, id: '42' }, '0']]
				});
				if (receiptAccountId === '71') {
					await expect(pending).resolves.toBeUndefined();
				} else {
					await expect(pending).rejects.toThrow('Mismatched task scope');
				}
			}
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
