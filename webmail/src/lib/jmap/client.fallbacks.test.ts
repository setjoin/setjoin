import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	addressBookGet,
	calendarEventGet,
	calendarEventGetShared,
	calendarEventImport,
	calendarEventQuery,
	calendarEventSet,
	calendarGet,
	calendarGetShared,
	contactFindDuplicates,
	contactGet,
	contactGroupExpand,
	contactGroupGet,
	contactGroupQuery,
	contactGroupSet,
	contactQuery,
	getDelegatedAccounts,
	emailBundles,
	emailDeletedQuery,
	emailGet,
	emailNudges,
	emailQuery,
	emailSubmissionGet,
	emailSubmissionQuery,
	galSearch,
	loadSession,
	resetJmapAuthContext,
	identityGet,
	mailboxGet,
	putBlob,
	searchSnippetGet,
	taskActivityList,
	taskAssignedGet,
	taskGet,
	taskListGet,
	taskListSet,
	taskListTaskSet,
	taskListTasks,
	taskQuery,
	taskSet,
	threadGet,
	assistComplete,
	usingFor,
} from './client';

function ok(method = 'Any/get', payload: unknown = {}) {
	return {
		ok: true,
		status: 200,
		json: async () => ({ sessionState: 's1', methodResponses: [[method, payload, '0']] }),
	};
}

async function personalSession() {
	vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({
		accounts: { '18': { isPersonal: false }, '71': { isPersonal: true } },
		primaryAccounts: { 'urn:ietf:params:jmap:mail': '71' }
	})));
	await loadSession();
}

describe('JMAP helper boundary fallbacks', () => {
	afterEach(() => {
		resetJmapAuthContext();
		vi.unstubAllGlobals();
	});

	it('rejects invalid shared occurrence timing instead of returning an empty window', async () => {
		await personalSession();
		vi.stubGlobal('fetch', vi.fn().mockResolvedValue(ok('error', { type: 'invalidArguments' })));
		await expect(calendarEventGetShared('owner@example.test', 'bad', '2026-02-01'))
			.rejects.toMatchObject({ jmapType: 'invalidArguments' });
	});

	it('returns deterministic empty shapes when optional server collections are absent', async () => {
		vi.stubGlobal('fetch', vi.fn().mockResolvedValue(ok()));
		expect(await mailboxGet()).toEqual([]);
		expect(await emailGet([])).toEqual([]);
		expect(await searchSnippetGet({ text: 'x' }, [])).toEqual([]);
		expect(await identityGet()).toEqual([]);
		expect(await contactGroupGet()).toEqual([]);
		expect(await contactGroupQuery()).toEqual({ ids: [], total: undefined });
		expect(await contactGroupExpand('g')).toEqual([]);
		expect(await taskGet([])).toEqual([]);
		expect(await taskQuery({})).toEqual([]);
		expect(await taskActivityList('t')).toEqual([]);
		expect(await taskListGet()).toEqual([]);
		expect(await taskListTasks('l')).toEqual({ state: '0', list: [] });
		expect(await taskAssignedGet()).toEqual([]);
		expect(await emailSubmissionQuery()).toEqual({ ids: [], total: undefined, position: undefined });
		expect(await emailSubmissionGet([])).toEqual([]);
		expect(await emailBundles()).toEqual({ bundles: [], position: 0 });
		expect(await emailNudges()).toEqual([]);
		expect(await threadGet([])).toEqual([]);
		expect(await emailDeletedQuery()).toEqual({ list: [] });
	});

	const page = { accountId: '71', state: 's1', position: 0, total: 0 };
	const owner = 'owner@example.test';
	const shared = { accountId: '97', ownerEmail: owner };
	const reads: [string, () => Promise<unknown>, Record<string, unknown>, string, unknown][] = [
		['Calendar/get', () => calendarGet(), page, 'list', []],
		['CalendarEvent/query', () => calendarEventQuery({}), page, 'ids', []],
		['CalendarEvent/get', () => calendarEventGet([]), page, 'list', []],
		['Calendar/getShared', () => calendarGetShared(owner, 97), shared, 'list', []],
		['CalendarEvent/getShared', () => calendarEventGetShared(owner, undefined, undefined, 97), shared, 'list', []],
		['AddressBook/get', () => addressBookGet(), page, 'list', []],
		['ContactCard/query', () => contactQuery({}, undefined, undefined, undefined), page, 'ids', { ...page, ids: [] }],
		['ContactCard/get', () => contactGet([]), page, 'list', []],
		['ContactCard/galSearch', () => galSearch('x'), page, 'list', []]
	];

	it.each(reads)('%s distinguishes a verified empty result from errors and mismatched replies', async (method, read, scope, key, expected) => {
		await personalSession();
		const body = { ...scope, [key]: [] };
		const send = vi.fn().mockResolvedValueOnce(ok(method, body));
		vi.stubGlobal('fetch', send);
		await expect(read()).resolves.toEqual(expected);
		expect(JSON.parse(send.mock.calls[0][1].body).methodCalls[0][1].accountId).toBe('71');
		for (const name of ['error', method]) {
			send.mockResolvedValueOnce(ok(name, { ...body, type: 'forbidden', description: 'denied' }));
			await expect(read()).rejects.toMatchObject({ jmapType: 'forbidden', jmapDescription: 'denied' });
		}
		for (const responses of [
			[], [[method, body, '0'], [method, body, '0']],
			[['Any/get', body, '0']], [[method, body, 'other']],
			[[method, { ...body, accountId: '18' }, '0']], [[method, { [key]: [] }, '0']],
			[[method, scope, '0']], [[method, { ...body, [key]: {} }, '0']],
			[[method, { ...body, [key]: [null] }, '0']]
		]) {
			send.mockResolvedValueOnce(Response.json({ methodResponses: responses }));
			await expect(read()).rejects.toThrow();
		}
	});

	it('checks shared owner and viewer without collapsing separate occurrences of a master', async () => {
		await personalSession();
		const list = ['01', '08'].map(day => ({ id: '9', calendarId: '8', start: '2026-01-' + day + 'T00:00:00Z' }));
		const get = () => calendarEventGetShared(owner, '2026-01-01', '2026-02-01', 97);
		vi.stubGlobal('fetch', vi.fn()
			.mockResolvedValueOnce(ok('CalendarEvent/getShared', { ...shared, list }))
			.mockResolvedValueOnce(ok('CalendarEvent/getShared', { ...shared, list, accountId: '71' }))
			.mockResolvedValueOnce(ok('CalendarEvent/getShared', { ...shared, list, ownerEmail: 'other@example.test' })));
		await expect(get()).resolves.toEqual(list);
		await expect(get()).rejects.toThrow();
		await expect(get()).rejects.toThrow();
	});

	it('rejects incomplete or stale details, malformed addresses and over-limit results', async () => {
		await personalSession();
		const card = { id: '24', email: 'one@example.test' };
		const send = vi.fn()
			.mockResolvedValueOnce(ok('ContactCard/get', { ...page, list: [card] }))
			.mockResolvedValueOnce(ok('ContactCard/get', { ...page, list: [card] }))
			.mockResolvedValueOnce(ok('ContactCard/galSearch', { ...page, list: [{ ...card, addresses: [{}] }] }))
			.mockResolvedValueOnce(ok('ContactCard/galSearch', { ...page, list: [card, { ...card, id: '25' }] }))
			.mockResolvedValueOnce(ok('CalendarEvent/query', { ...page, ids: ['9', '9'] }))
			.mockResolvedValueOnce(ok('CalendarEvent/get', { ...page, list: [], notFound: ['9'] }));
		vi.stubGlobal('fetch', send);
		await expect(contactGet(['25'])).rejects.toThrow();
		await expect(contactGet(['24'], undefined, undefined, { accountId: '71', state: 's2' })).rejects.toThrow();
		await expect(galSearch('one')).rejects.toThrow();
		await expect(galSearch('one', 1)).rejects.toThrow();
		await expect(calendarEventQuery({})).rejects.toThrow();
		await expect(calendarEventGet(['9'])).rejects.toThrow();
	});

	it.each(['abort', 'reset'])('drops a delayed calendar response on %s even if the provider ignores cancellation', async reason => {
		await personalSession();
		const delayed = Promise.withResolvers<Response>();
		const send = vi.fn().mockReturnValue(delayed.promise);
		vi.stubGlobal('fetch', send);
		const controller = new AbortController();
		const pending = calendarGet(undefined, controller.signal);
		await vi.waitFor(() => expect(send).toHaveBeenCalledTimes(1));
		if (reason === 'abort') controller.abort();
		else resetJmapAuthContext();
		delayed.resolve(Response.json({ methodResponses: [['Calendar/get', { ...page, list: [] }, '0']] }));
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
		expect(send).toHaveBeenCalledTimes(1);
	});

	it('never sends a contacts request to a delegated or disabled contacts account', async () => {
		for (const discovery of [
			{ primaryAccounts: { 'urn:ietf:params:jmap:mail': '18' } },
			{ primaryAccounts: { 'urn:ietf:params:jmap:mail': '71', 'urn:ietf:params:jmap:contacts': '18' } },
			{ primaryAccounts: { 'urn:ietf:params:jmap:mail': '71' }, effectiveCapabilities: { apps: { contacts: false } } }
		]) {
			const send = vi.fn().mockResolvedValue(Response.json({
				accounts: { '18': { isPersonal: false }, '71': { isPersonal: true } }, ...discovery
			}));
			vi.stubGlobal('fetch', send);
			await loadSession();
			await expect(galSearch('x')).rejects.toThrow();
			await expect(contactQuery({}, null, 0, 100)).rejects.toThrow();
			expect(send).toHaveBeenCalledTimes(1);
		}
	});

	it('preserves missing collections for unguarded metadata reads outside All Mail', async () => {
		const send = vi.fn()
			.mockResolvedValueOnce(ok('Email/query', { accountId: '42' }))
			.mockResolvedValueOnce(ok('Email/get', { accountId: '42' }))
			.mockResolvedValueOnce(ok('SearchSnippet/get', { accountId: '42' }));
		vi.stubGlobal('fetch', send);
		const options = { accountId: '42', errorPolicy: 'throw' as const };
		await expect(emailQuery({}, null, 12, 0, undefined, options))
			.resolves.toEqual({ ids: [], total: undefined, position: undefined });
		await expect(emailGet(['7'], ['id'], undefined, options)).resolves.toEqual([]);
		await expect(searchSnippetGet({ text: 'Harbor' }, ['7'], options)).resolves.toEqual([]);
		const args = JSON.parse(send.mock.calls[0][1].body).methodCalls[0][1];
		expect(args.filter).toEqual({});
	});

	it('preserves explicit optional query, paging, and date-range arguments', async () => {
		await personalSession();
		const fetchMock = vi.fn().mockResolvedValue(ok())
			.mockResolvedValueOnce(ok()).mockResolvedValueOnce(ok())
			.mockResolvedValueOnce(ok('Calendar/get', { ...page, list: [{ id: 'c1', name: 'Calendar' }] }))
			.mockResolvedValueOnce(ok('CalendarEvent/getShared', { ...shared, list: [] }))
			.mockResolvedValueOnce(ok('AddressBook/get', { ...page, list: [{ id: 'a1', name: 'Personal' }] }));
		vi.stubGlobal('fetch', fetchMock);
		await mailboxGet(['m1']);
		await emailQuery({}, [], 10, 25);
		await calendarGet(['c1']);
		await calendarEventGetShared('owner@example.test', '2026-01-01', '2026-02-01');
		await addressBookGet(['a1']);
		await contactGroupGet(['g1']);
		await contactGroupQuery({ name: 'team' });
		await emailSubmissionQuery({ state: 'pending' }, 5, 10);
		const bodies = fetchMock.mock.calls.map((call) => JSON.parse(call[1].body).methodCalls[0][1]);
		expect(bodies[0]).toEqual(expect.objectContaining({ ids: ['m1'] }));
		expect(bodies[1]).toEqual(expect.objectContaining({ position: 25, limit: 10 }));
		expect(bodies[3]).toEqual(expect.objectContaining({ after: '2026-01-01', before: '2026-02-01' }));
		expect(bodies.at(-1)).toEqual(expect.objectContaining({ filter: { state: 'pending' }, position: 5, limit: 10 }));
	});

	it('serializes every optional mutation section only when requested', async () => {
		const fetchMock = vi.fn().mockResolvedValue(ok('Any/set', {}));
		vi.stubGlobal('fetch', fetchMock);
		await calendarEventSet({ c: { title: 'new' } }, { e: { title: 'edit' } }, ['old']);
		await taskSet({ c: { title: 'new' } }, { e: { title: 'edit' } }, ['old']);
		await contactGroupSet({ c: { name: 'new' } }, { e: { name: 'edit' } }, ['old'], { groupId: 'g', add: [] });
		await taskListTaskSet('list', { c: { title: 'new' } }, { e: { title: 'edit' } }, ['old']);
		for (const call of fetchMock.mock.calls) {
			const args = JSON.parse(call[1].body).methodCalls[0][1];
			expect(args).toEqual(expect.objectContaining({ create: expect.any(Object), update: expect.any(Object), destroy: ['old'] }));
		}
	});

	it('omits every absent optional mutation section', async () => {
		const fetchMock = vi.fn().mockResolvedValue(ok('Any/set', {}));
		vi.stubGlobal('fetch', fetchMock);
		await calendarEventSet(null, null, null);
		await taskSet(null, null, null);
		await contactGroupSet(null, null, null);
		await taskListSet(null, null, null);
		await taskListTaskSet('list', null, null, null);
		for (const call of fetchMock.mock.calls) {
			const args = JSON.parse(call[1].body).methodCalls[0][1];
			expect(args).not.toHaveProperty('create');
			expect(args).not.toHaveProperty('update');
			expect(args).not.toHaveProperty('destroy');
		}
	});

	it('rejects a malformed duplicate result, preserves the import fallback and normalizes real ids', async () => {
		const fetchMock = vi.fn()
			.mockResolvedValueOnce(ok('ContactCard/findDuplicates', { unexpected: true }))
			.mockResolvedValueOnce(ok('CalendarEvent/import', {}))
			.mockResolvedValueOnce(ok('ContactCard/findDuplicates', [{ email: 'same@example.test', contactIds: [1, 2] }]));
		vi.stubGlobal('fetch', fetchMock);
		await expect(contactFindDuplicates()).rejects.toThrow();
		expect(await calendarEventImport('c', 'BEGIN:VCALENDAR', 'skip')).toEqual({ imported: 0, skipped: 0 });
		expect(await contactFindDuplicates()).toEqual([{ email: 'same@example.test', contactIds: ['1', '2'] }]);
	});

	it('ignores unknown method families while retaining submission mail capability', () => {
		expect(usingFor(['Unknown/get'])).toEqual(['urn:ietf:params:jmap:core']);
		expect(usingFor(['EmailSubmission/set'])).toEqual(expect.arrayContaining([
			'urn:ietf:params:jmap:submission', 'urn:ietf:params:jmap:mail',
		]));
	});

	it('enumerates only delegated accounts and applies fail-closed metadata defaults', async () => {
		vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
			ok: true, status: 200,
			json: async () => ({
				primaryAccounts: { 'urn:ietf:params:jmap:mail': 'own' },
				accounts: {
					own: { name: 'Me', isReadOnly: false },
					shared: { name: 'Shared', accountCapabilities: { 'urn:setjoin:params:jmap:mail': {
						delegateGrants: ['send_as'],
						sendAsAliases: ['sales@shared.test'],
					} } },
					drafts: { name: 'Drafts', isReadOnly: false, accountCapabilities: { 'urn:setjoin:params:jmap:mail': {
						delegateGrants: ['full_access'],
						sendAsAliases: ['stale@shared.test'],
					} } },
					behalf: { name: 'Team', isReadOnly: false, accountCapabilities: { 'urn:setjoin:params:jmap:mail': {
						delegateGrants: ['full_access', 'send_on_behalf'],
						sendAsAliases: ['stale@shared.test'],
					} } },
					legacy: { name: 'Legacy', isReadOnly: false },
				},
			}),
		}));
		expect(await getDelegatedAccounts()).toEqual([
			{
				id: 'shared',
				name: 'Shared',
				isReadOnly: true,
				grants: ['send_as'],
				sendAsAliases: ['sales@shared.test'],
			},
			{ id: 'drafts', name: 'Drafts', isReadOnly: false, grants: ['full_access'], sendAsAliases: [] },
			{ id: 'behalf', name: 'Team', isReadOnly: false, grants: ['full_access', 'send_on_behalf'], sendAsAliases: [] },
			{ id: 'legacy', name: 'Legacy', isReadOnly: false, grants: [], sendAsAliases: [] },
		]);
	});

	it('bounds assist locale/content fallbacks and propagates server detail', async () => {
		const fetchMock = vi.fn()
			.mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({}) })
			.mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({ content: 'done' }) })
			.mockResolvedValueOnce({ ok: false, status: 503, json: async () => ({ detail: 'model unavailable' }) });
		vi.stubGlobal('fetch', fetchMock);
		expect(await assistComplete([{ role: 'user', content: 'x' }])).toBe('');
		expect(await assistComplete([{ role: 'user', content: 'x' }], 'zh-CN')).toBe('done');
		expect(JSON.parse(fetchMock.mock.calls[1][1].body)).toHaveProperty('locale', 'zh-CN');
		await expect(assistComplete([])).rejects.toThrow('model unavailable');
	});

	it('covers blob upload progress, success, HTTP error, transport error, and cancellation', async () => {
		class FakeXHR {
			static instances: FakeXHR[] = [];
			status = 204;
			upload: { onprogress?: (event: ProgressEvent) => void } = {};
			onload?: () => void;
			onerror?: () => void;
			onabort?: () => void;
			open = vi.fn();
			setRequestHeader = vi.fn();
			send = vi.fn();
			abort = vi.fn(() => this.onabort?.());
			constructor() { FakeXHR.instances.push(this); }
		}
		vi.stubGlobal('XMLHttpRequest', FakeXHR);
		const progress = vi.fn();
		const file = new File(['abc'], 'x.txt', { type: 'text/plain' });
		const success = putBlob('hash', file, { onProgress: progress });
		const first = FakeXHR.instances[0];
		expect(first.open).toHaveBeenCalledWith('PUT', '/api/blobs/hash');
		expect(first.setRequestHeader).toHaveBeenCalledWith('Content-Type', 'text/plain');
		first.upload.onprogress?.({ lengthComputable: false, loaded: 1, total: 0 } as ProgressEvent);
		first.upload.onprogress?.({ lengthComputable: true, loaded: 1, total: 2 } as ProgressEvent);
		expect(progress).toHaveBeenCalledWith(0.5);
		first.onload?.();
		await expect(success).resolves.toBeUndefined();

		const bad = putBlob('bad', new File(['x'], 'x', { type: '' }));
		const second = FakeXHR.instances[1];
		second.status = 500;
		second.onload?.();
		await expect(bad).rejects.toThrow('Upload failed (500)');

		const network = putBlob('network', file);
		FakeXHR.instances[2].onerror?.();
		await expect(network).rejects.toThrow('Upload failed');

		const preAborted = new AbortController();
		preAborted.abort();
		await expect(putBlob('pre', file, { signal: preAborted.signal })).rejects.toMatchObject({ name: 'AbortError' });

		const controller = new AbortController();
		const pending = putBlob('cancel', file, { signal: controller.signal });
		controller.abort();
		expect(FakeXHR.instances[3].abort).toHaveBeenCalledOnce();
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
	});
});
