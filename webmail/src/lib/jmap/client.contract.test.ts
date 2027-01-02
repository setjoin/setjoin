import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { get } from 'svelte/store';
import { contacts, deleteContact, reset } from '$lib/stores/contacts';
import * as jmap from './client';

type Contract = [name: keyof typeof jmap, args: unknown[], method: string];

// Public helper-to-wire contracts. These exercise the actual request builder
// and ensure helper names cannot silently drift from the gateway method
// registry while still returning a conveniently empty result in UI tests.
const contracts: Contract[] = [
	['mailboxGet', [['m1'], 'shared'], 'Mailbox/get'],
	['emailQuery', [{ inMailbox: 'm1' }, [{ property: 'subject' }], 25, 10, undefined, 'shared'], 'Email/query'],
	['emailGet', [['e1'], ['id', 'bodyText'], undefined, 'shared'], 'Email/get'],
	['searchSnippetGet', [{ text: 'hello' }, ['e1'], 'shared'], 'SearchSnippet/get'],
	['emailSet', [{ c1: { subject: 'Hi' } }, { e1: { subject: 'Updated' } }, ['e2'], 'shared'], 'Email/set'],
	['identityGet', [], 'Identity/get'],
	['calendarGet', [['cal1']], 'Calendar/get'],
	['calendarEventQuery', [{ after: '2026-01-01' }, 20], 'CalendarEvent/query'],
	['calendarEventGet', [['ev1']], 'CalendarEvent/get'],
	['calendarEventSet', [{ c1: { title: 'Review' } }, { ev1: { title: 'Updated' } }, ['ev2']], 'CalendarEvent/set'],
	['calendarEventImport', ['cal1', 'BEGIN:VCALENDAR\nEND:VCALENDAR', 'skip'], 'CalendarEvent/import'],
	['calendarEventRsvp', ['ev1', 'accepted'], 'CalendarEvent/rsvp'],
	['calendarEventCounter', ['ev1', '2026-01-01T10:00:00Z', '2026-01-01T11:00:00Z'], 'CalendarEvent/counter'],
	['calendarEventQueryFreeSlots', [{ userIds: ['u1'], start: '2026-01-01T10:00:00Z', end: '2026-01-01T18:00:00Z' }], 'CalendarEvent/queryFreeSlots'],
	['calendarGetShared', ['owner@example.test'], 'Calendar/getShared'],
	['calendarEventGetShared', ['owner@example.test', '2026-01-01', '2026-02-01'], 'CalendarEvent/getShared'],
	['calendarShareGet', ['cal1'], 'Calendar/shareGet'],
	['calendarShareSet', ['cal1', [{ userEmail: 'user@example.test', level: 'read' }], [{ userEmail: 'old@example.test' }]], 'Calendar/shareSet'],
	['calendarDelegateList', [], 'Calendar/delegateList'],
	['calendarEventSetOccurrence', ['ev1', '20260101T100000Z', 'this', { title: 'Moved' }], 'CalendarEvent/setOccurrence'],
	['calendarEventResourceList', [], 'CalendarEvent/resourceList'],
	['calendarEventSendUpdate', ['ev1'], 'CalendarEvent/sendUpdate'],
	['calendarEventRsvpOnBehalf', ['ev1', 'declined', 'delegate@example.test'], 'CalendarEvent/rsvp'],
	['addressBookGet', [['ab1']], 'AddressBook/get'],
	['addressBookSet', [{ c1: { name: 'Personal' } }, { ab1: { name: 'People' } }, ['ab2']], 'AddressBook/set'],
	['contactQuery', [{ text: 'Ada' }, [{ property: 'name' }], 5, 25], 'ContactCard/query'],
	['contactGet', [['ct1'], ['id', 'name']], 'ContactCard/get'],
	['contactSet', [{ c1: { name: 'Ada' } }, { ct1: { name: 'Ada L.' } }, ['ct2']], 'ContactCard/set'],
	['galSearch', ['Ada', 10], 'ContactCard/galSearch'],
	['contactFindDuplicates', [], 'ContactCard/findDuplicates'],
	['contactMerge', ['41', '42'], 'ContactCard/merge'],
	['contactGroupGet', [['g1']], 'ContactGroup/get'],
	['contactGroupQuery', [{ name: 'Team' }], 'ContactGroup/query'],
	['contactGroupSet', [{ c1: { name: 'Team' } }, { g1: { name: 'Core' } }, ['g2'], { groupId: 'g1', add: [] }], 'ContactGroup/set'],
	['contactGroupExpand', ['g1'], 'ContactGroup/expand'],
	['taskGet', [['t1']], 'Task/get'],
	['taskQuery', [{ status: 'open' }, 5, 20], 'Task/query'],
	['taskSet', [{ c1: { title: 'Review' } }, { t1: { title: 'Ship' } }, ['t2']], 'Task/set'],
	['taskActivityList', ['t1'], 'TaskComment/get'],
	['taskCommentCreate', ['t1', 'Looks good', ['reviewer@example.test']], 'TaskComment/set'],
	['taskListGet', [], 'TaskList/get'],
	['taskListSet', [{ c1: { name: 'Launch' } }, { l1: { name: 'Release' } }, ['l2']], 'TaskList/set'],
	['taskListMemberSet', ['l1', ['user@example.test'], []], 'TaskListMember/set'],
	['taskListTasks', ['l1'], 'TaskList/tasks'],
	['taskListTaskSet', ['l1', ['t1', 't2']], 'TaskList/taskSet'],
	['taskAssignedGet', [], 'TaskAssigned/get'],
	['taskAssignedSetStatus', ['t1', 'done'], 'TaskAssigned/setStatus'],
	['emailSubmissionSet', [{ s1: { emailId: 'e1' } }], 'EmailSubmission/set'],
	['emailSubmissionCancel', ['e1', 'shared'], 'EmailSubmission/cancel'],
	['emailSubmissionQuery', [{ undoStatus: 'pending' }, 10], 'EmailSubmission/query'],
	['emailSubmissionGet', [['s1']], 'EmailSubmission/get'],
	['emailBundles', [10, 5], 'Email/bundles'],
	['emailNudges', [10, 5], 'Email/nudges'],
	['emailNudgeDismiss', ['th1'], 'Email/nudgeDismiss'],
	['threadGet', [['th1'], ['id', 'emailIds']], 'Thread/get'],
	['emailDeletedQuery', [20, 5], 'Email/deletedQuery'],
	['emailRecover', [['e1']], 'Email/recover'],
	['emailPurge', [['e1']], 'Email/purge'],
	['reminderGet', [], 'Reminder/get'],
	['reminderDismiss', ['r1'], 'Reminder/dismiss'],
	['reminderSnooze', ['r1', '2026-01-01T10:00:00Z'], 'Reminder/snooze'],
];

describe('JMAP helper method contracts', () => {
	let fetchMock: ReturnType<typeof vi.fn>;

	beforeEach(() => {
		jmap.resetJmapAuthContext();
		fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			if (url.includes('/.well-known/jmap')) {
				return {
					ok: true,
					status: 200,
					json: async () => ({ apiUrl: '/jmap', accounts: { a1: { isPersonal: true } }, primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' }, sessionState: 's' }),
				};
			}
			const body = JSON.parse(String(init?.body ?? '{}'));
			const method = body.methodCalls?.[0]?.[0] ?? 'Unknown/method';
			const payload = method === 'ContactCard/findDuplicates' ? []
				: method === 'Calendar/get' ? { accountId: 'a1', list: [{ id: 'cal1', name: 'Calendar' }] }
				: method === 'CalendarEvent/query' ? { accountId: 'a1', ids: [] }
				: method === 'ContactCard/galSearch' ? { accountId: 'a1', list: [] }
				: method === 'CalendarEvent/get' ? { accountId: 'a1', list: [{ id: 'ev1', calendarId: 'cal1', start: '2026-01-10T10:00:00Z' }] }
				: method.endsWith('/getShared') ? { accountId: '97', ownerEmail: 'owner@example.test', list: [] }
				: method === 'AddressBook/get' ? { accountId: 'a1', list: [{ id: 'ab1', name: 'Personal' }] }
				: method === 'ContactCard/query' ? { accountId: 'a1', state: 's1', position: 5, total: 5, ids: [] }
				: method === 'ContactCard/get' ? { accountId: 'a1', list: [{ id: 'ct1', displayName: 'Ada' }] }
				: method === 'ContactCard/set' ? { accountId: 'a1', destroyed: ['ct2'] }
				: method === 'ContactCard/merge' ? { merged: 41 }
				: method === 'TaskAssigned/setStatus' ? { id: 't1', status: 'done' }
				: method === 'TaskComment/set' ? { id: '1' }
				: method === 'TaskListMember/set' ? {
					listId: 'l1',
					members: [{ userId: '7', email: 'user@example.test', displayName: 'User', role: 'member' }],
					notAdded: {},
					notRemoved: {}
				}
				: { list: [], ids: [], created: {}, updated: {}, imported: 0, skipped: 0 };
			return {
				ok: true,
				status: 200,
				json: async () => ({ methodResponses: [[method, payload, '0']] }),
			};
		});
		vi.stubGlobal('fetch', fetchMock);
		vi.stubGlobal('window', { location: { href: '' } });
	});

	afterEach(() => vi.unstubAllGlobals());

	it.each(contracts)('%s emits %s', async (name, args, expectedMethod) => {
		if (name === 'contactSet') await jmap.loadSession();
		const invoke = jmap[name] as unknown as (...values: unknown[]) => Promise<unknown>;
		await invoke(...args);
		const request = fetchMock.mock.calls.find(([, init]) => {
			try { return JSON.parse(String((init as RequestInit)?.body)).methodCalls?.[0]?.[0] === expectedMethod; }
			catch { return false; }
		});
		expect(request, `${String(name)} did not emit ${expectedMethod}`).toBeTruthy();
		const body = JSON.parse(String((request![1] as RequestInit).body));
		expect(body.using).toEqual(expect.arrayContaining(jmap.usingFor([expectedMethod])));
	});

	it('accepts only a creation receipt for this call and personal account, and never redispatches after teardown', async () => {
		await jmap.loadSession();
		const create = () => jmap.contactSet({ k1: { addressbookId: '13', displayName: 'Sam' } }, null, null);
		const ack = { accountId: 'a1', created: { k1: { id: '20' } } };
		for (const reply of [
			['AddressBook/set', ack, '0'], ['ContactCard/set', ack, '1'],
			['ContactCard/set', { ...ack, accountId: 'a2' }, '0']
		]) {
			fetchMock.mockResolvedValueOnce(Response.json({ methodResponses: [reply] }));
			await expect(create()).rejects.toThrow();
		}
		jmap.resetJmapAuthContext();
		fetchMock.mockClear();
		await expect(create()).rejects.toThrow();
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('removes only the requested contact after an exact numeric or string deletion receipt', async () => {
		await jmap.loadSession();
		const existing = [{ id: '41', displayName: 'Selected' }, { id: '42', displayName: 'Untouched' }];
		try {
			for (const id of [41, '41']) {
				contacts.set(existing);
				fetchMock.mockClear();
				fetchMock.mockResolvedValueOnce(Response.json({ methodResponses: [[
					'ContactCard/set', { accountId: 'a1', destroyed: [id], notDestroyed: {} }, '0'
				]] }));
				await deleteContact('41');
				expect(fetchMock).toHaveBeenCalledTimes(1);
				const request = JSON.parse(String((fetchMock.mock.calls[0][1] as RequestInit).body));
				expect(request.methodCalls).toEqual([['ContactCard/set', { accountId: 'a1', destroy: ['41'] }, '0']]);
				expect(get(contacts)).toEqual([existing[1]]);
			}
		} finally {
			reset();
		}
	});

	it.each([
		{ kind: 'missing receipt', reply: ['ContactCard/set', {}, '0'] },
		{ kind: 'different item', reply: ['ContactCard/set', { destroyed: [42] }, '0'] },
		{ kind: 'explicit refusal', reply: ['ContactCard/set', {
			destroyed: [41], notDestroyed: { '41': { type: 'notFound', description: 'contact not found' } }
		}, '0'] },
		{ kind: 'wrong method', reply: ['ContactGroup/set', { destroyed: [41] }, '0'] },
		{ kind: 'unrelated call', reply: ['ContactCard/set', { destroyed: [41] }, 'other'] },
		{ kind: 'other account', reply: ['ContactCard/set', { accountId: 'a2', destroyed: [41] }, '0'] }
	])('keeps the contact visible on a $kind deletion response', async ({ reply }) => {
		await jmap.loadSession();
		const existing = [{ id: '41', displayName: 'Selected' }, { id: '42', displayName: 'Untouched' }];
		contacts.set(existing);
		try {
			fetchMock.mockClear();
			fetchMock.mockResolvedValueOnce(Response.json({ methodResponses: [reply] }));
			await expect(deleteContact('41')).rejects.toThrow();
			expect(fetchMock).toHaveBeenCalledTimes(1);
			expect(get(contacts)).toEqual(existing);
		} finally {
			reset();
		}
	});

	it('accepts only the exact keeper receipt for a distinct pair of contacts', async () => {
		for (const reply of [
			['error', { type: 'notFound' }, '0'],
			['ContactCard/set', { merged: 41 }, '0'],
			['ContactCard/merge', { merged: 41 }, 'other'],
			['ContactCard/merge', {}, '0'],
			['ContactCard/merge', { merged: 42 }, '0'],
			['ContactCard/merge', { merged: '041' }, '0'],
			['ContactCard/merge', { merged: Number.MAX_SAFE_INTEGER + 1 }, '0']
		]) {
			fetchMock.mockResolvedValueOnce(Response.json({ methodResponses: [reply] }));
			await expect(jmap.contactMerge('41', '42')).rejects.toThrow();
		}
		fetchMock.mockResolvedValueOnce(Response.json({ methodResponses: [['ContactCard/merge', { merged: '41' }, '0']] }));
		await expect(jmap.contactMerge('41', '42')).resolves.toBeUndefined();
		fetchMock.mockClear();
		await expect(jmap.contactMerge('41', '41')).rejects.toThrow();
		await expect(jmap.contactMerge('41', '42-other')).rejects.toThrow();
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('does not report a failed or incomplete duplicate search as an empty address book', async () => {
		for (const reply of [
			['error', { type: 'serverFail' }, '0'],
			['ContactCard/get', [], '0'],
			['ContactCard/findDuplicates', [], 'other'],
			['ContactCard/findDuplicates', [{ email: 'same@example.test', contactIds: [41, 41] }], '0'],
			['ContactCard/findDuplicates', [{ email: 'same@example.test', contactIds: [41, 0] }], '0'],
			['ContactCard/findDuplicates', [{ email: 'same@example.test', contactIds: [41, Number.MAX_SAFE_INTEGER + 1] }], '0']
		]) {
			fetchMock.mockResolvedValueOnce(Response.json({ methodResponses: [reply] }));
			await expect(jmap.contactFindDuplicates()).rejects.toThrow();
		}
		await expect(jmap.contactFindDuplicates()).resolves.toEqual([]);
	});

	it('keeps contact and group read failures distinct from empty queries and records', async () => {
		await jmap.loadSession();
		for (const read of [
			() => jmap.contactQuery({}, undefined, 0, 100),
			() => jmap.contactGet(['41']),
			() => jmap.contactGroupQuery(),
			() => jmap.contactGroupGet(['21'])
		]) {
			fetchMock.mockResolvedValueOnce(Response.json({ methodResponses: [['error', { type: 'serverFail' }, '0']] }));
			await expect(read()).rejects.toThrow();
		}
	});

	it('uses the server position for deleted mail and preserves the returned range', async () => {
		const result = { accountId: '41', list: [{ id: '301' }], ids: ['301'], total: 101, position: 100 };
		fetchMock.mockResolvedValueOnce({
			ok: true, status: 200, json: async () => ({ methodResponses: [['Email/deletedQuery', result, '0']] })
		});
		const page = await jmap.emailDeletedQuery(100, 100, undefined, { accountId: '41' });
		const request = JSON.parse(String((fetchMock.mock.calls[0][1] as RequestInit).body));
		expect(request.methodCalls[0][1]).toMatchObject({ accountId: '41', limit: 100, position: 100 });
		expect(request.methodCalls[0][1]).not.toHaveProperty('offset');
		expect(page).toMatchObject({ total: 101, position: 100, list: [{ id: '301' }] });
	});

	it('rejects a deleted mail page returned for another account', async () => {
		const result = { accountId: '42', list: [{ id: '301' }], ids: ['301'], total: 1, position: 0 };
		fetchMock.mockResolvedValueOnce(Response.json({ methodResponses: [['Email/deletedQuery', result, '0']] }));
		await expect(jmap.emailDeletedQuery(100, 0, undefined, { accountId: '41' }))
			.rejects.toThrow('Unconfirmed mail response');
	});

	it('setMessageFocus preserves the result-bound REST endpoint', async () => {
		await jmap.setMessageFocus('mail/id', true);
		const [url, options] = fetchMock.mock.calls.at(-1) as [string, RequestInit];
		expect(url).toBe('/api/messages/mail%2Fid/focus');
		expect(options.method).toBe('POST');
		expect(JSON.parse(String(options.body))).toEqual({ focused: true });
	});
});
