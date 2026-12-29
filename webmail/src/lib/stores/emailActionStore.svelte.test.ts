import { describe, it, expect, vi, beforeEach, onTestFinished } from 'vitest';
import { SvelteDate } from 'svelte/reactivity';
import { JmapMethodError } from '$lib/jmap/client';
import { assertQueueInput } from '$lib/offline/personalQueueRecords';
import type { Email, Mailbox } from '$lib/types/jmap';

// ── JMAP client / offline-client mocks ──
const loadSession = vi.fn();
const threadGet = vi.fn();
const emailGet = vi.fn();
const emailSubmissionCancel = vi.fn();
const setMessageFocus = vi.fn();
const emailSet = vi.fn();
const emailSubmissionSet = vi.fn();
const applyQuickStep = vi.fn();

let login = 1;
vi.mock('$lib/offline/personalSession', () => ({
	captureMailLogin: () => {
		const ticket = login;
		return () => login === ticket;
	},
}));
vi.mock('$lib/jmap/client', async (original) => ({
	...await original<typeof import('$lib/jmap/client')>(),
	loadSession: (...a: unknown[]) => loadSession(...a),
	threadGet: (...a: unknown[]) => threadGet(...a),
	emailGet: (...a: unknown[]) => emailGet(...a),
	emailSubmissionCancel: (...a: unknown[]) => emailSubmissionCancel(...a),
	setMessageFocus: (...a: unknown[]) => setMessageFocus(...a),
}));
vi.mock('$lib/jmap/offline-client', () => ({
	emailSet: (...a: unknown[]) => emailSet(...a),
	emailSubmissionSet: (...a: unknown[]) => emailSubmissionSet(...a),
}));
vi.mock('$lib/jmap/quicksteps', () => ({
	applyQuickStep: (...a: unknown[]) => applyQuickStep(...a),
}));

import { EmailActionStore, type Snapshot, type DispatchResult } from './emailActionStore.svelte';

/** Narrow a dispatch result to a Snapshot (or null) for the undoable-mutation tests. */
function asSnap(r: DispatchResult): Snapshot | null {
	return r as Snapshot | null;
}

// ── Fixtures ──
function mb(id: string, overrides: Partial<Mailbox> = {}): Mailbox {
	return { id, name: id, ...overrides };
}
function em(id: string, overrides: Partial<Email> = {}): Email {
	return { id, mailboxIds: {}, threadId: id, keywords: {}, ...overrides };
}

function inboxMember(id: string): Email {
	return em(id, { threadId: 'thread', mailboxIds: { 'mb-inbox': true } });
}

const MAILBOXES: Mailbox[] = [
	mb('mb-inbox', { role: 'inbox', name: 'Inbox' }),
	mb('mb-sent', { role: 'sent', name: 'Sent' }),
	mb('mb-trash', { role: 'trash', name: 'Trash' }),
	mb('mb-spam', { role: 'spam', name: 'Spam' }),
	mb('mb-drafts', { role: 'drafts', name: 'Drafts' }),
	mb('mb-finance', { name: 'Finance', color: 'green' }),
	mb('archive-label', { name: 'Archive', role: 'archive', myRights: { mayRename: true, mayDelete: true } }),
	mb('mb-muted', { name: 'Muted' }),
	mb('mb-other', { name: 'Other' }),
];

/**
 * A minimal InboxStore-like host. EmailActionStore reads/writes through this seam
 * so the page binds the real InboxStore and the test binds a plain object.
 */
function makeHost(over: Partial<Record<string, unknown>> = {}) {
	return {
		mailboxes: MAILBOXES,
		selectedEmail: null as Email | null,
		threadEmails: [] as Email[],
		recordFlagChange: vi.fn(),
		emails: [] as Email[],
		threads: new Map(),
		mutating: new Set<string>(),
		mutedTagId: 'mb-muted' as string | null,
		otherTagId: 'mb-other',
		accountOverride: null as string | null,
		accessRevoked: false,
		loadEmails: vi.fn().mockResolvedValue(undefined),
		refreshMailboxes: vi.fn().mockResolvedValue(undefined),
		...over,
	};
}

beforeEach(() => {
	loadSession.mockReset().mockResolvedValue(undefined);
	threadGet.mockReset();
	emailGet.mockReset();
	emailSubmissionCancel.mockReset().mockResolvedValue(undefined);
	emailSet.mockReset().mockImplementation(async (_, updates) => ({
		kind: 'online', response: { updated: Object.fromEntries(Object.keys(updates ?? {}).map((id) => [id, null])) },
	}));
	emailSubmissionSet.mockReset().mockResolvedValue({
		kind: 'online', response: { created: { 'sub-1': { id: 'sent' } } },
	});
	applyQuickStep.mockReset().mockResolvedValue(undefined);
	setMessageFocus.mockReset().mockResolvedValue(undefined);
});

it('keeps shared message IDs out of personal focus and recall requests', async () => {
	const target = inboxMember('e1');
	const host = makeHost({ accountOverride: 'shared-1', selectedEmail: target });
	const store = new EmailActionStore(host as never);
	const fetchMock = vi.fn();
	vi.stubGlobal('fetch', fetchMock);
	onTestFinished(() => { vi.unstubAllGlobals(); });
	await expect(store.dispatch({ type: 'focus', email: target, focused: false }))
		.rejects.toMatchObject({ reason: 'unavailable' });
	await expect(store.dispatch({ type: 'recall', email: target }))
		.rejects.toMatchObject({ reason: 'unavailable' });
	expect(target.mailboxIds).toEqual({ 'mb-inbox': true });
	expect(setMessageFocus).not.toHaveBeenCalled();
	expect(fetchMock).not.toHaveBeenCalled();
	expect(host.loadEmails).not.toHaveBeenCalled();
});

describe('EmailActionStore.dispatch — focus (Focused/Other split, V078)', () => {
	it('move to Other: adds the Other tag optimistically, POSTs focused=false, reloads', async () => {
		const target = em('e1', { mailboxIds: { 'mb-inbox': true } });
		const host = makeHost({ selectedEmail: target });
		const store = new EmailActionStore(host as never);

		const res = await store.dispatch({ type: 'focus', email: target, focused: false });

		expect(res).toBeNull();
		expect(target.mailboxIds).toEqual({ 'mb-inbox': true, 'mb-other': true });
		expect(setMessageFocus).toHaveBeenCalledWith('e1', false);
		expect(host.loadEmails).toHaveBeenCalled();
	});

	it('move to Focused: removes the Other tag optimistically and POSTs focused=true', async () => {
		const target = em('e2', { mailboxIds: { 'mb-inbox': true, 'mb-other': true } });
		const host = makeHost({ selectedEmail: target });
		const store = new EmailActionStore(host as never);

		await store.dispatch({ type: 'focus', email: target, focused: true });

		expect(target.mailboxIds).toEqual({ 'mb-inbox': true });
		expect(setMessageFocus).toHaveBeenCalledWith('e2', true);
	});

	it('reverts the optimistic tag change when the POST fails', async () => {
		setMessageFocus.mockRejectedValueOnce(new Error('boom'));
		const target = em('e3', { mailboxIds: { 'mb-inbox': true } });
		const host = makeHost({ selectedEmail: target });
		const store = new EmailActionStore(host as never);

		await expect(store.dispatch({ type: 'focus', email: target, focused: false })).rejects.toThrow('boom');
		expect(target.mailboxIds).toEqual({ 'mb-inbox': true });
		expect(host.loadEmails).not.toHaveBeenCalled();
	});
});

describe('EmailActionStore.dispatch — archive', () => {
	it.each(['archive', 'trash', 'mute'] as const)('keeps the Archive label through delegated %s and one-shot Undo', async type => {
		const labels = { 'archive-label': true, 'mb-finance': true, 'unknown': true };
		const original = { ...labels, 'mb-inbox': true };
		const email = em('e1', { threadId: 'thread', mailboxIds: original });
		const host = makeHost({ accountOverride: 'team', selectedEmail: email });
		host.threads.set('thread', { emails: [email], expanded: true, muted: false });
		const store = new EmailActionStore(host);
		const snapshot = asSnap(await store.dispatch({ type, email }));
		const location = type === 'trash' ? { 'mb-trash': true } : type === 'mute' ? { 'mb-muted': true } : {};
		expect(emailSet).toHaveBeenCalledWith(null, {
			e1: type === 'archive' ? { 'mailboxIds/mb-inbox': null } : { mailboxIds: { ...labels, ...location } },
		}, null, 'team', { current: expect.any(Function) });
		expect(snapshot).not.toBeNull();
		await store.undo(snapshot!);
		await store.undo(snapshot!);
		expect(emailSet).toHaveBeenCalledTimes(2);
		expect(emailSet).toHaveBeenLastCalledWith(null, {
			e1: type === 'archive' ? { 'mailboxIds/mb-inbox': true } : { mailboxIds: original },
		}, null, 'team', { current: expect.any(Function) });
	});

	it('strips the location tag, clears the selection, reloads, and returns an undo snapshot', async () => {
		const target = em('e1', { mailboxIds: { 'mb-inbox': true, 'mb-finance': true } });
		const host = makeHost({ selectedEmail: target });
		const store = new EmailActionStore(host as never);

		const snap = asSnap(await store.dispatch({ type: 'archive', email: target }));

		expect(loadSession).toHaveBeenCalled();
		expect(emailSet.mock.calls[0][1]).toEqual({ e1: { 'mailboxIds/mb-inbox': null } });
		expect(host.selectedEmail).toBeNull();
		expect(host.loadEmails).toHaveBeenCalled();
		expect(snap).toEqual({ emailId: 'e1', archived: { location: 'mb-inbox', ids: ['e1'] } });
	});

	it('restores only Sent after a live refresh adds one label and removes another', async () => {
		const kept = { 'archive-label': true, 'mb-snoozed': true };
		const target = em('e1', { mailboxIds: { ...kept, 'mb-sent': true, 'mb-finance': true } });
		const host = makeHost({
			selectedEmail: target, emails: [target], mailboxes: [...MAILBOXES, mb('mb-snoozed', { role: 'snoozed' })],
		});
		const store = new EmailActionStore(host);
		const snap = asSnap(await store.dispatch({ type: 'archive', email: target }));

		host.emails = [em('e1', { mailboxIds: { ...kept, 'new-label': true } })];
		await store.undo(snap!);

		expect(emailSet.mock.calls.map(([, update]) => update)).toEqual([
			{ e1: { 'mailboxIds/mb-sent': null } },
			{ e1: { 'mailboxIds/mb-sent': true } },
		]);
		expect(host.loadEmails).toHaveBeenCalledTimes(2);
	});

	it.each([
		['unchanged', '8', null],
		['changed', '9', { emailId: 'e1', archived: { location: 'mb-inbox', ids: ['e1'] } }],
	] as const)('refreshes the row and checks the %s state before offering Undo', async (_, newState, expected) => {
		const email = inboxMember('e1');
		const host = makeHost({ selectedEmail: email });
		emailSet.mockResolvedValueOnce({
			kind: 'online', response: { updated: { e1: null }, oldState: '8', newState },
		});
		await expect(new EmailActionStore(host).dispatch({ type: 'archive', email })).resolves.toEqual(expected);
		expect(host.loadEmails).toHaveBeenCalledTimes(1);
		expect(emailSet).toHaveBeenCalledTimes(1);
	});

	it.each([
		['no tags', {}],
		['a user label named Archive', { 'archive-label': true, 'unknown': true }],
	] as const)('skips an already archived message with %s without offering Undo', async (_, mailboxIds) => {
		const email = em('e1', { mailboxIds: { ...mailboxIds } });
		const host = makeHost({ selectedEmail: email });
		await expect(new EmailActionStore(host).dispatch({ type: 'archive', email })).resolves.toBeNull();
		expect(emailSet).not.toHaveBeenCalled();
		expect(host.selectedEmail).toBe(email);
		expect(host.loadEmails).not.toHaveBeenCalled();
	});

	it.each([
		['conflicting locations', em('e1', { mailboxIds: { 'mb-inbox': true, 'mb-sent': true } })],
		['a blank location ID', em('e1', { mailboxIds: { ' ': true } })],
		['a blank message ID', inboxMember(' ')],
	] as const)('refuses to archive a message with %s', async (_, email) => {
		const host = makeHost({ selectedEmail: email, mailboxes: [...MAILBOXES, mb(' ', { role: 'trash' })] });
		await expect(new EmailActionStore(host).dispatch({ type: 'archive', email }))
			.rejects.toMatchObject({ reason: 'unknown' });
		expect(emailSet).not.toHaveBeenCalled();
		expect(host.selectedEmail).toBe(email);
		expect(host.loadEmails).not.toHaveBeenCalled();
	});

	it.each([
		['a different account', { accountId: 'other', updated: { e1: null } }, 'unknown'],
		['a different message', { updated: { e2: null } }, 'unknown'],
		['a missing receipt', { updated: {}, oldState: '8', newState: '8' }, 'unknown'],
		['an unrelated denial', { notUpdated: { e2: { type: 'forbidden' } } }, 'unknown'],
		['a refusal', { notUpdated: { e1: { type: 'overQuota' } } }, 'rejected'],
	] as const)('keeps the selection and permits another Archive after %s', async (_, response, reason) => {
		const email = inboxMember('e1');
		const host = makeHost({ accountOverride: 'team', selectedEmail: email });
		const store = new EmailActionStore(host);
		emailSet.mockResolvedValueOnce({ kind: 'online', response });
		await expect(store.dispatch({ type: 'archive', email })).rejects.toMatchObject({ reason });
		expect(host.selectedEmail).toBe(email);
		expect(host.accessRevoked).toBe(false);
		expect(host.loadEmails).not.toHaveBeenCalled();
		await expect(store.dispatch({ type: 'archive', email })).resolves.toMatchObject({
			archived: { location: 'mb-inbox', ids: ['e1'] },
		});
		expect(emailSet).toHaveBeenCalledTimes(2);
	});

	it.each([
		['queued', { kind: 'queued', offline: true, operation: 'edit' }],
		['unconfirmed', { kind: 'online', response: { updated: {} } }],
	] as const)('does not reload or repeat Archive Undo when %s', async (outcome, receipt) => {
		const host = makeHost();
		const store = new EmailActionStore(host);
		const snap = asSnap(await store.dispatch({ type: 'archive', email: inboxMember('e1') }));
		const onError = vi.fn();
		emailSet.mockResolvedValueOnce(receipt);
		const result = await store.undo(snap!, onError);
		await store.undo(snap!, onError);
		expect(result).toEqual(outcome === 'queued' ? { pending: true } : undefined);
		if (outcome === 'queued') expect(onError).not.toHaveBeenCalled();
		else expect(onError).toHaveBeenCalledWith(expect.objectContaining({ reason: 'unknown' }));
		expect(emailSet).toHaveBeenCalledTimes(2);
		expect(emailSet.mock.calls[1][1]).toEqual({ e1: { 'mailboxIds/mb-inbox': true } });
		expect(host.loadEmails).toHaveBeenCalledTimes(1);
	});

	it('ignores Undo once the original workspace has closed, even with the same account ID', async () => {
		const host = makeHost({ accountOverride: 'team' });
		const store = new EmailActionStore(host);
		let active = true;
		const snap = asSnap(await store.dispatch({ type: 'archive', email: inboxMember('e1') }, () => active));
		active = false;
		await store.undo(snap!);
		expect(emailSet).toHaveBeenCalledTimes(1);
		expect(host.loadEmails).toHaveBeenCalledTimes(1);
	});
});

describe('EmailActionStore.dispatch — archive thread', () => {
	function conversation(count = 2) {
		const ids = Array.from({ length: count }, (_, index) => `e${index + 1}`);
		const email = inboxMember(ids[0]);
		const host = makeHost({ selectedEmail: email, accountOverride: 'shared-1' });
		host.threads.set('thread', { emails: [email] });
		threadGet.mockResolvedValue([{ id: 'thread', emailIds: ids }]);
		emailGet.mockImplementation(async (batch: string[]) => batch.map(inboxMember));
		const store = new EmailActionStore(host);
		const archive = () => store.dispatch({ type: 'archive', email, threadId: 'thread' });
		return { host, store, email, ids, archive };
	}

	it('undoes only Inbox removal so later label additions and removals survive on and off page', async () => {
		const { host, store, email, ids, archive } = conversation(4);
		email.mailboxIds['archive-label'] = true;
		emailGet.mockResolvedValueOnce([
			em('e2', { threadId: 'thread', mailboxIds: { 'mb-inbox': true, 'mb-finance': true, 'archive-label': true } }),
			em('e3', { threadId: 'thread', mailboxIds: { 'mb-sent': true } }),
			em('e4', { threadId: 'thread', mailboxIds: { 'mb-trash': true } }),
			em('e1', { threadId: 'thread', mailboxIds: { 'mb-inbox': true, 'mb-other': true, 'archive-label': true } }),
		]);
		const snap = asSnap(await archive());
		const options = { accountId: 'shared-1', errorPolicy: 'throw' };
		expect(threadGet).toHaveBeenCalledWith(['thread'], options);
		expect(emailGet).toHaveBeenCalledWith(ids, ['id', 'threadId', 'mailboxIds'], undefined, options);
		expect(emailSet).toHaveBeenCalledWith(null, {
			e1: { 'mailboxIds/mb-inbox': null }, e2: { 'mailboxIds/mb-inbox': null },
		}, null, 'shared-1', { current: expect.any(Function) });
		expect(host.selectedEmail).toBeNull();
		expect(host.loadEmails).toHaveBeenCalledTimes(1);
		expect(host.mutating.size).toBe(0);
		await store.undo(snap!);
		expect(emailSet).toHaveBeenLastCalledWith(null, {
			e1: { 'mailboxIds/mb-inbox': true },
			e2: { 'mailboxIds/mb-inbox': true },
		}, null, 'shared-1', { current: expect.any(Function) });
		await store.undo(snap!);
		expect(emailSet).toHaveBeenCalledTimes(2);
	});

	it('never uses the Archive label as the initiating location for an already archived thread', async () => {
		const { email, archive } = conversation();
		email.mailboxIds = { 'archive-label': true };
		await expect(archive()).rejects.toMatchObject({ reason: 'unknown' });
		expect(threadGet).not.toHaveBeenCalled();
		expect(emailSet).not.toHaveBeenCalled();
	});

	it('shares one Undo across the original thread snapshot and its proxy', async () => {
		const { store, archive } = conversation(2);
		const snap = asSnap(await archive())!;
		await store.undo(new Proxy(snap, {}));
		await store.undo(snap);
		expect(emailSet).toHaveBeenCalledTimes(2);
		expect(emailSet).toHaveBeenLastCalledWith(null, {
			e1: { 'mailboxIds/mb-inbox': true },
			e2: { 'mailboxIds/mb-inbox': true },
		}, null, 'shared-1', { current: expect.any(Function) });
	});

	it('keeps a proxied Undo bound to the original mailbox after a switch', async () => {
		const { host, store, archive } = conversation(2);
		const snap = asSnap(await archive())!;
		host.accountOverride = 'next';
		await store.undo(new Proxy(snap, {}));
		expect(emailSet).toHaveBeenCalledOnce();
	});

	it('does not restore a thread in another mailbox session', async () => {
		const { host, store, archive } = conversation(2);
		const snap = asSnap(await archive());
		host.accountOverride = 'next';
		await store.undo(snap!);
		expect(emailSet).toHaveBeenCalledTimes(1);
	});

	it('bounds reads, writes and Undo and confirms every member across batches', async () => {
		const { store, ids, archive } = conversation(257);
		const snap = asSnap(await archive());
		expect(emailGet.mock.calls.map(([batch]) => batch.length)).toEqual([128, 128, 1]);
		expect(snap!.archived).toEqual({ location: 'mb-inbox', ids });
		await store.undo(snap!);
		const batches = emailSet.mock.calls.map(([, update]) => Object.keys(update));
		expect(batches.map(batch => batch.length)).toEqual([128, 128, 1, 128, 128, 1]);
		expect(batches.flat()).toEqual([...ids, ...ids]);
	});

	it.each([
		{ id: 'other', emailIds: ['e1'] },
		{ id: 'thread', emailIds: ['e2'] },
		{ id: 'thread', emailIds: ['e1', 'e1'] },
		{ id: 'thread', emailIds: ['e1', ''] },
	])('refuses an inconsistent Thread/get result (%j)', async (thread) => {
		const { host, archive } = conversation();
		threadGet.mockResolvedValueOnce([thread]);
		await expect(archive()).rejects.toMatchObject({ reason: 'unknown' });
		expect(emailGet).not.toHaveBeenCalled();
		expect(emailSet).not.toHaveBeenCalled();
		expect(host.mutating.size).toBe(0);
	});

	it.each([
		{ rows: [inboxMember('e1')] },
		{ rows: [inboxMember('e1'), inboxMember('e1')] },
		{ rows: [inboxMember('e1'), inboxMember('unrequested')] },
		{ rows: [inboxMember('e1'), em('e2', { threadId: 'other' })] },
		{ rows: [inboxMember('e1'), { id: 'e2', threadId: 'thread' }] },
		{ rows: [em('e1', { threadId: 'thread' }), inboxMember('e2')] },
	])('rejects missing, unrelated or stale member data before writing (%j)', async ({ rows }) => {
		const { host, email, archive } = conversation();
		emailGet.mockResolvedValueOnce(rows);
		await expect(archive()).rejects.toMatchObject({ reason: 'unknown' });
		expect(emailSet).not.toHaveBeenCalled();
		expect(host.selectedEmail).toBe(email);
		expect(host.mutating.size).toBe(0);
	});

	it('validates the final read batch before sending the first write', async () => {
		const { ids, archive } = conversation(129);
		emailGet.mockResolvedValueOnce(ids.slice(0, 128).map(inboxMember)).mockResolvedValueOnce([]);
		await expect(archive()).rejects.toMatchObject({ reason: 'unknown' });
		expect(emailSet).not.toHaveBeenCalled();
	});

	it('does not fall back to the visible page when shared thread access is denied', async () => {
		const { host, archive } = conversation();
		const denial = new JmapMethodError('forbidden');
		threadGet.mockRejectedValueOnce(denial);
		await expect(archive()).rejects.toBe(denial);
		expect(host.accessRevoked).toBe(true);
		expect(emailGet).not.toHaveBeenCalled();
		expect(emailSet).not.toHaveBeenCalled();
		expect(host.mutating.size).toBe(0);
	});

	it('stops a stale read without borrowing the next account', async () => {
		const { host, archive } = conversation(129);
		emailGet.mockImplementationOnce(async (batch: string[]) => {
			host.accountOverride = 'next';
			return batch.map(inboxMember);
		});
		await expect(archive()).rejects.toMatchObject({ reason: 'stale' });
		expect(emailGet).toHaveBeenCalledTimes(1);
		expect(emailSet).not.toHaveBeenCalled();
		expect(host.mutating.size).toBe(0);
	});

	it('refreshes after a later incomplete receipt and never reports thread success', async () => {
		const { host, email, ids, archive } = conversation(130);
		emailSet.mockResolvedValueOnce({
			kind: 'online', response: { updated: Object.fromEntries(ids.slice(0, 128).map(id => [id, null])) },
		}).mockResolvedValueOnce({ kind: 'online', response: { updated: { e129: null } } });
		await expect(archive()).rejects.toMatchObject({ reason: 'unknown' });
		expect(host.loadEmails).toHaveBeenCalledTimes(1);
		expect(host.selectedEmail).toBe(email);
		expect(host.mutating.size).toBe(0);
	});

	it('returns pending without an Undo snapshot if any batch was queued', async () => {
		const { host, email, archive } = conversation(129);
		emailSet.mockResolvedValueOnce({ kind: 'queued', offline: true, operation: 'edit' });
		await expect(archive()).resolves.toEqual({ pending: true });
		expect(emailSet).toHaveBeenCalledTimes(2);
		expect(host.selectedEmail).toBe(email);
		expect(host.loadEmails).not.toHaveBeenCalled();
	});
});

describe('EmailActionStore.dispatch — trash', () => {
	it('requires a system Trash destination even if a user label advertises that role', async () => {
		const email = inboxMember('e1');
		const mailboxes = MAILBOXES.map(box => box.role === 'trash' ? { ...box, myRights: { mayRename: true } } : box);
		const store = new EmailActionStore(makeHost({ mailboxes }));
		await expect(store.dispatch({ type: 'trash', email })).rejects.toMatchObject({ reason: 'destination_missing' });
		expect(emailSet).not.toHaveBeenCalled();
	});
	it('moves the email into Trash and snapshots the prior location for undo', async () => {
		const target = em('e1', { mailboxIds: { 'mb-inbox': true } });
		const host = makeHost({ selectedEmail: target });
		const store = new EmailActionStore(host as never);

		const snap = asSnap(await store.dispatch({ type: 'trash', email: target }));

		const patch = emailSet.mock.calls[0][1] as Record<string, { mailboxIds: Record<string, boolean> }>;
		expect(patch['e1'].mailboxIds).toEqual({ 'mb-trash': true });
		expect(host.selectedEmail).toBeNull();
		expect(snap!.prevMailboxIds).toEqual({ 'mb-inbox': true });
	});

	it('rejects a move when the trash mailbox is missing, before loading or clearing selection', async () => {
		const target = em('e1', { mailboxIds: { 'mb-inbox': true } });
		const host = makeHost({
			mailboxes: MAILBOXES.filter((m) => m.role !== 'trash'),
			selectedEmail: target,
		});
		const store = new EmailActionStore(host as never);

		await expect(store.dispatch({ type: 'trash', email: target })).rejects.toThrow();

		expect(loadSession).not.toHaveBeenCalled();
		expect(emailSet).not.toHaveBeenCalled();
		expect(host.loadEmails).not.toHaveBeenCalled();
		expect(host.selectedEmail).toBe(target);
	});

	it('rejects a move when the trash destination is duplicate or ambiguous', async () => {
		const target = em('e1', { mailboxIds: { 'mb-inbox': true } });
		const host = makeHost({
			mailboxes: [...MAILBOXES, mb('mb-trash-2', { role: 'trash', name: 'Trash' })],
			selectedEmail: target,
		});
		const store = new EmailActionStore(host as never);

		await expect(store.dispatch({ type: 'trash', email: target })).rejects.toThrow();

		expect(loadSession).not.toHaveBeenCalled();
		expect(emailSet).not.toHaveBeenCalled();
		expect(host.loadEmails).not.toHaveBeenCalled();
		expect(host.selectedEmail).toBe(target);
	});

	it('rejects moving an already-trashed row that also carries another label, without loading or clearing selection', async () => {
		const trash = mb('mb-bin', { role: 'trash', name: 'Wastebasket' });
		const target = em('e1', { mailboxIds: { 'mb-bin': true, 'mb-finance': true } });
		const host = makeHost({
			mailboxes: [...MAILBOXES.filter((m) => m.role !== 'trash'), trash],
			selectedEmail: target,
		});
		const store = new EmailActionStore(host as never);

		await expect(store.dispatch({ type: 'trash', email: target })).rejects.toThrow();

		expect(loadSession).not.toHaveBeenCalled();
		expect(emailSet).not.toHaveBeenCalled();
		expect(host.loadEmails).not.toHaveBeenCalled();
		expect(host.selectedEmail).toBe(target);
	});

	it('replaces location labels with Trash while retaining unrelated labels', async () => {
		const target = em('e1', { mailboxIds: { 'mb-inbox': true, 'mb-finance': true } });
		const host = makeHost({ selectedEmail: target });
		const store = new EmailActionStore(host as never);

		const snap = asSnap(await store.dispatch({ type: 'trash', email: target }));

		const patch = emailSet.mock.calls[0][1] as Record<string, { mailboxIds: Record<string, boolean> }>;
		expect(patch['e1'].mailboxIds).toEqual({ 'mb-trash': true, 'mb-finance': true });
		expect(host.selectedEmail).toBeNull();
		expect(snap!.prevMailboxIds).toEqual({ 'mb-inbox': true, 'mb-finance': true });
	});

	it.each([
		{
			scenario: 'the destination disappears',
			reason: 'destination_missing',
			mailboxes: () => MAILBOXES.filter((m) => m.role !== 'trash'),
		},
		{
			scenario: 'the destination is renamed',
			reason: 'destination_ambiguous',
			mailboxes: () => MAILBOXES.map((m) =>
				m.role === 'trash' ? { ...m, id: 'mb-trash-renamed' } : m,
			),
		},
		{
			scenario: 'a competing Trash role appears',
			reason: 'destination_ambiguous',
			mailboxes: () => [...MAILBOXES, mb('mb-trash-2', { role: 'trash', name: 'Trash' })],
		},
		{
			scenario: 'a mailbox ID is duplicated anywhere',
			reason: 'invalid_target',
			mailboxes: () => [...MAILBOXES, mb('mb-finance', { name: 'Finance duplicate' })],
		},
	] as const)('rejects with $reason after discovery when $scenario', async ({ reason, mailboxes }) => {
		const target = em('e1', { mailboxIds: { 'mb-inbox': true, 'mb-finance': true } });
		const host = makeHost({ selectedEmail: target });
		const store = new EmailActionStore(host as never);
		let finish!: () => void;
		loadSession.mockImplementationOnce(() => new Promise<void>((resolve) => { finish = resolve; }));
		const pending = store.dispatch({ type: 'trash', email: target });
		await vi.waitFor(() => expect(loadSession).toHaveBeenCalledTimes(1));
		host.mailboxes = [...mailboxes()];
		finish();
		await expect(pending).rejects.toMatchObject({ reason });
		expect(emailSet).not.toHaveBeenCalled();
		expect(host.loadEmails).not.toHaveBeenCalled();
		expect(host.selectedEmail).toBe(target);
		expect(target.mailboxIds).toEqual({ 'mb-inbox': true, 'mb-finance': true });
	});
});

describe('EmailActionStore.dispatch — snooze', () => {
	it.each([
		['Inbox', { 'mb-inbox': true, 'mb-finance': true }],
		['Sent', { 'mb-sent': true, 'mb-finance': true }],
		['labeled archive', { 'mb-finance': true }],
		['unlabeled archive', {}],
	] as const)('undo restores the captured %s memberships even with Inbox available', async (_, mailboxIds) => {
		const target = em('e1', { mailboxIds: { ...mailboxIds } });
		const store = new EmailActionStore(makeHost({ selectedEmail: target }));
		const snap = asSnap(await store.dispatch({ type: 'snooze', email: target, date: new Date('2030-01-01T09:00:00Z') }));
		target.mailboxIds['mb-snoozed'] = true;
		await store.undo(snap!);
		expect(emailSet).toHaveBeenLastCalledWith(null, { e1: { mailboxIds } }, null, null, { current: expect.any(Function) });
	});

	it('sets snoozeUntil, clears the selection, and returns a snapshot keyed by id', async () => {
		const when = new Date('2026-07-01T09:00:00Z');
		const target = em('e1', { mailboxIds: { 'mb-inbox': true } });
		const host = makeHost({ selectedEmail: target });
		const store = new EmailActionStore(host as never);

		const snap = asSnap(await store.dispatch({ type: 'snooze', email: target, date: when }));

		const patch = emailSet.mock.calls[0][1] as Record<string, { snoozeUntil: string }>;
		expect(patch['e1'].snoozeUntil).toBe(when.toISOString());
		expect(host.selectedEmail).toBeNull();
		expect(snap!.emailId).toBe('e1');
	});
});

describe('EmailActionStore.dispatch — star', () => {
	it('toggles $flagged optimistically and persists, returning no undo snapshot', async () => {
		const target = em('e1', { keywords: {} });
		const host = makeHost({ selectedEmail: target });
		const store = new EmailActionStore(host as never);

		const snap = await store.dispatch({ type: 'star', email: target });

		const patch = emailSet.mock.calls[0][1] as Record<string, { keywords: Record<string, boolean> }>;
		expect(patch['e1'].keywords.$flagged).toBe(true);
		expect(target.keywords?.$flagged).toBe(true);
		expect(snap).toBeNull();
	});

	const schedule = { flagDueAt: '2026-06-14T17:00:00Z', flagReminderAt: '2026-06-14T16:00:00Z' };

	it('blocks a follow-up on another copy until the unflag settles', async () => {
		const target = em('e1', { keywords: { $flagged: true }, ...schedule });
		const pane = em('e1', { keywords: { $flagged: true }, ...schedule });
		const store = new EmailActionStore(makeHost({ selectedEmail: pane, emails: [target] }) as never);
		let finish!: () => void;
		emailSet.mockReturnValueOnce(new Promise<void>(resolve => { finish = resolve; })
			.then(() => ({ kind: 'online', response: { updated: { e1: null } } })));
		const unflag = store.dispatch({ type: 'star', email: target });
		await vi.waitFor(() => expect(emailSet).toHaveBeenCalledOnce());
		const dueAt = new SvelteDate('2026-09-01T12:00:00Z');
		const followUp = () => store.dispatch({ type: 'followUp', email: pane, dueAt, reminderAt: null });
		await expect(followUp()).rejects.toMatchObject({ reason: 'busy' });
		expect(emailSet).toHaveBeenCalledOnce();
		finish();
		await unflag;
		await followUp();
		for (const copy of [target, pane]) {
			expect(copy).toMatchObject({ keywords: { $flagged: true }, flagDueAt: dueAt.toISOString() });
		}
	});

	it('clears the follow-up schedule on unflag and does not revive it on reflag', async () => {
		const target = em('e1', { keywords: { $flagged: true }, ...schedule });
		const pane = em('e1', { keywords: { $flagged: true, $seen: true }, ...schedule });
		const store = new EmailActionStore(makeHost({ selectedEmail: pane, emails: [target] }) as never);
		await store.dispatch({ type: 'star', email: target });
		expect(target.flagDueAt).toBeUndefined();
		expect(target.flagReminderAt).toBeUndefined();
		expect(pane.keywords).toMatchObject({ $flagged: false, $seen: true });
		expect(pane.flagDueAt).toBeUndefined();
		expect(pane.flagReminderAt).toBeUndefined();
		await store.dispatch({ type: 'star', email: pane });
		expect(target.keywords?.$flagged).toBe(true);
		expect(target.flagDueAt).toBeUndefined();
		expect(target.flagReminderAt).toBeUndefined();
	});

	it('rolls back the optimistic flag and rethrows so the page owns the error banner', async () => {
		emailSet.mockRejectedValueOnce(new Error('boom'));
		const target = em('e1', { keywords: { $flagged: true }, ...schedule });
		const host = makeHost({ selectedEmail: target });
		const store = new EmailActionStore(host as never);

		// The store rethrows; the page's dispatch wrapper catches it into store.error.
		await expect(store.dispatch({ type: 'star', email: target })).rejects.toThrow('boom');
		expect(target.keywords?.$flagged).toBe(true); // rolled back to prior value
		expect(target).toMatchObject(schedule);
	});
});

describe('EmailActionStore.dispatch — toggleTag', () => {
	it('adds a tag when absent and removes when present (snapshot only on removal)', async () => {
		const target = em('e1', { mailboxIds: {} });
		const host = makeHost({ selectedEmail: target });
		const store = new EmailActionStore(host as never);

		// add → no undo snapshot
		const addSnap = asSnap(await store.dispatch({ type: 'toggleTag', email: target, tagId: 'mb-finance' }));
		expect(target.mailboxIds?.['mb-finance']).toBe(true);
		expect(addSnap).toBeNull();

		// remove → returns a snapshot so the page can offer Undo
		const removeSnap = asSnap(await store.dispatch({ type: 'toggleTag', email: target, tagId: 'mb-finance' }));
		expect(target.mailboxIds?.['mb-finance']).toBeUndefined();
		expect(removeSnap).not.toBeNull();
		expect(removeSnap!.prevMailboxIds?.['mb-finance']).toBe(true);
	});

	it.each(['online', 'queued'])('keeps a %s tag Undo and intervening changes through the next pane edit', async kind => {
		const target = em('e1', { mailboxIds: { 'mb-finance': true, old: true } });
		const row = em('e1', { mailboxIds: { ...target.mailboxIds } });
		const host = makeHost({ selectedEmail: target, emails: [row], accountOverride: '42' });
		const store = new EmailActionStore(host);
		const snap = asSnap(await store.dispatch({ type: 'toggleTag', email: target, tagId: 'mb-finance' }));
		await store.dispatch({ type: 'toggleTag', email: target, tagId: 'old' });
		await store.dispatch({ type: 'toggleTag', email: target, tagId: 'new' });

		const receipt = Promise.withResolvers<unknown>();
		emailSet.mockReturnValueOnce(receipt.promise);
		const undo = store.undo(snap!);
		const next = store.dispatch({ type: 'toggleTag', email: target, tagId: 'next' });
		receipt.resolve(kind === 'queued' ? { kind, operation: 'edit' } : { kind, response: { updated: { e1: null } } });
		await Promise.all([undo, next]);
		expect(emailSet).toHaveBeenNthCalledWith(4, null, { e1: { 'mailboxIds/mb-finance': true } },
			null, '42', expect.objectContaining({ current: expect.any(Function) }));
		const expected = { 'mb-finance': true, new: true, next: true };
		expect(emailSet.mock.calls[4][1]).toEqual({ e1: { mailboxIds: expected } });
		expect(target.mailboxIds).toEqual(expected);
		expect(row.mailboxIds).toEqual(expected);
		expect(host.recordFlagChange).toHaveBeenCalledTimes(kind === 'queued' ? 4 : 5);
	});

	it('serializes overlapping toggles on one email so the second write carries the first tag', async () => {
		// Email/set replaces the WHOLE mailboxIds map server-side, so if toggle B
		// computed its map before toggle A committed, B's write would drop A
		// (last-writer-wins). The store must queue B behind A.
		const target = em('e1', { mailboxIds: {} });
		const host = makeHost({ selectedEmail: target });
		const store = new EmailActionStore(host as never);

		// Hold A's emailSet open until B has been dispatched.
		let releaseA!: () => void;
		emailSet.mockImplementationOnce(
			() => new Promise((resolve) => { releaseA = () => resolve({ kind: 'online', response: { updated: { e1: null } } }); }),
		);

		const a = store.dispatch({ type: 'toggleTag', email: target, tagId: 'tag-a' });
		const b = store.dispatch({ type: 'toggleTag', email: target, tagId: 'tag-b' });
		await vi.waitFor(() => expect(emailSet).toHaveBeenCalledTimes(1)); // A in flight, B queued
		releaseA();
		await Promise.all([a, b]);

		const patchB = emailSet.mock.calls[1][1] as Record<string, { mailboxIds: Record<string, boolean> }>;
		expect(patchB['e1'].mailboxIds).toEqual({ 'tag-a': true, 'tag-b': true });
		expect(target.mailboxIds).toEqual({ 'tag-a': true, 'tag-b': true });
	});

	it.each(['online', 'queued'])('carries a %s tag removal across pane and list toggles', async kind => {
		const pane = em('e1', { mailboxIds: { inbox: true, old: true } });
		const row = em('e1', { mailboxIds: { inbox: true, old: true } });
		const host = makeHost({ selectedEmail: pane, emails: [row] });
		const store = new EmailActionStore(host);
		if (kind === 'queued') emailSet.mockResolvedValue({ kind, operation: 'edit' });

		await Promise.all([
			store.dispatch({ type: 'toggleTag', email: pane, tagId: 'old' }),
			store.dispatch({ type: 'toggleTag', email: row, tagId: 'new' }),
		]);

		const expected = { inbox: true, new: true };
		expect(emailSet.mock.calls[1][1]).toEqual({ e1: { mailboxIds: expected } });
		expect(row.mailboxIds).toEqual(expected);
		expect(pane.mailboxIds).toEqual(expected);
		expect(host.recordFlagChange).toHaveBeenCalledTimes(kind === 'queued' ? 0 : 2);
	});
});

describe('EmailActionStore.dispatch — setRead', () => {
	it('patches $seen and refreshes mailbox counts; no-ops when already in the desired state', async () => {
		const target = em('e1', { keywords: { $seen: false } });
		const host = makeHost({ selectedEmail: target });
		const store = new EmailActionStore(host as never);

		await store.dispatch({ type: 'setRead', email: target, read: true });
		const patch = emailSet.mock.calls[0][1] as Record<string, { keywords: Record<string, boolean> }>;
		expect(patch['e1'].keywords.$seen).toBe(true);
		expect(host.refreshMailboxes).toHaveBeenCalled();

		emailSet.mockClear();
		await store.dispatch({ type: 'setRead', email: target, read: true });
		expect(emailSet).not.toHaveBeenCalled(); // already read → no-op
	});
});

describe('EmailActionStore system destinations', () => {
	it.each([
		['blockSender', 'spam'], ['blockSender', 'junk'], ['notSpam', 'inbox'],
	] as const)('keeps %s out of a user label with the %s role', async (type, role) => {
		const label = mb('label', { role, myRights: { mayDelete: true } });
		const host = makeHost({ mailboxes: [label] });
		const store = new EmailActionStore(host);
		const email = em('e1');
		expect(await store.dispatch({ type, email })).toBeNull();
		expect(emailSet).not.toHaveBeenCalled();
		host.mailboxes = [label, mb('system', { role })];
		await store.dispatch({ type, email });
		expect(emailSet).toHaveBeenCalledOnce();
		expect(emailSet.mock.calls[0][1]).toEqual({ e1: { mailboxIds: { system: true } } });
	});

	it('stages inline replies in system Drafts even when a Drafts label appears first', async () => {
		const label = mb('label', { role: 'drafts', tagType: 'user' });
		const store = new EmailActionStore(makeHost({ mailboxes: [label, ...MAILBOXES] }));
		emailSet.mockResolvedValueOnce({ kind: 'queued', offline: true, operation: 'create' });
		const email = em('e1', { from: [{ email: 'author@example.test' }] });
		await store.dispatch({ type: 'sendReply', email, selfEmail: 'me@example.test', text: 'Thanks' });
		expect(emailSet.mock.calls[0][0]['reply-1'].mailboxIds).toEqual({ 'mb-drafts': true });
	});
});

describe('EmailActionStore.dispatch — blockSender', () => {
	it('moves the email to Spam and returns an undo snapshot', async () => {
		const target = em('e1', { mailboxIds: { 'mb-inbox': true } });
		const host = makeHost({ selectedEmail: target });
		const store = new EmailActionStore(host as never);

		const snap = asSnap(await store.dispatch({ type: 'blockSender', email: target }));

		const patch = emailSet.mock.calls[0][1] as Record<string, { mailboxIds: Record<string, boolean> }>;
		expect(patch['e1'].mailboxIds).toEqual({ 'mb-spam': true });
		expect(host.selectedEmail).toBeNull();
		expect(snap!.prevMailboxIds).toEqual({ 'mb-inbox': true });
	});
});

describe('EmailActionStore.dispatch — notSpam', () => {
	it('moves the email back to Inbox and reloads', async () => {
		const target = em('e1', { mailboxIds: { 'mb-spam': true } });
		const host = makeHost({ selectedEmail: target });
		const store = new EmailActionStore(host as never);

		await store.dispatch({ type: 'notSpam', email: target });

		const patch = emailSet.mock.calls[0][1] as Record<string, { mailboxIds: Record<string, boolean> }>;
		expect(patch['e1'].mailboxIds).toEqual({ 'mb-inbox': true });
		expect(host.loadEmails).toHaveBeenCalled();
	});
});

describe('EmailActionStore.dispatch — applyQuickStep', () => {
	it('runs the macro, reloads, and refreshes counts (guards re-entry)', async () => {
		const target = em('e1');
		const host = makeHost({ selectedEmail: target });
		const store = new EmailActionStore(host as never);

		await store.dispatch({ type: 'applyQuickStep', email: target, id: 'qs1' });

		expect(applyQuickStep).toHaveBeenCalledWith('qs1', 'e1');
		expect(host.loadEmails).toHaveBeenCalled();
		expect(host.refreshMailboxes).toHaveBeenCalled();
	});
});

describe('EmailActionStore.dispatch — recall', () => {
	it('aborts recall and retires direct reply cancellation when the original workspace closes', async () => {
		const workspace = new AbortController();
		const host = { ...makeHost(), workspaceSignal: workspace.signal };
		const store = new EmailActionStore(host);
		const response = Promise.withResolvers<Response>();
		const fetchMock = vi.fn().mockReturnValueOnce(response.promise);
		vi.stubGlobal('fetch', fetchMock);
		onTestFinished(() => { vi.unstubAllGlobals(); });
		const pending = expect(store.dispatch({ type: 'recall', email: em('e1') })).rejects.toThrow();
		await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledOnce());
		workspace.abort();
		host.workspaceSignal = new AbortController().signal;
		expect(fetchMock.mock.calls[0][1].signal.aborted).toBe(true);
		response.resolve(Response.json({ recalled_count: 1 }));
		await pending;
		await expect(store.cancelReply('reply')).resolves.toBe(false);
		expect(emailSubmissionCancel).not.toHaveBeenCalled();
	});

	it('POSTs the recall endpoint and returns the parsed result', async () => {
		const fetchMock = vi.fn().mockResolvedValue({
			ok: true,
			status: 200,
			json: async () => ({ recalled_count: 3 }),
		});
		vi.stubGlobal('fetch', fetchMock);
		const target = em('e1');
		const host = makeHost({ selectedEmail: target });
		const store = new EmailActionStore(host as never);

		const res = await store.dispatch({ type: 'recall', email: target });

		expect(fetchMock).toHaveBeenCalledWith('/api/messages/e1/recall', expect.objectContaining({ method: 'POST' }));
		expect(res).toEqual({ recall: { ok: true, status: 200, recalledCount: 3 } });
		vi.unstubAllGlobals();
	});
});

describe('EmailActionStore.dispatch — sendReply', () => {
	it.each(['', 'owner', '01'])('never falls back to the default mailbox for an invalid reply source (%s)', async sourceAccount => {
		loadSession.mockResolvedValueOnce({
			username: 'me@example.test', primaryAccounts: { 'urn:ietf:params:jmap:mail': sourceAccount },
			accounts: { [sourceAccount]: { isPersonal: true } },
		});
		await expect(new EmailActionStore(makeHost()).dispatch({
			type: 'sendReply', email: em('source'), text: 'Thanks', selfEmail: 'me@example.test', sourceAccount,
		})).rejects.toMatchObject({ reason: 'stale' });
		expect(emailSet).not.toHaveBeenCalled();
		expect(emailSubmissionSet).not.toHaveBeenCalled();
	});

	it.each(['actor', 'mailbox', 'delegated', 'receipt'])('stops inline preparation when the %s changes', async changed => {
		const target = em('source', { replyTo: [{ email: 'desk@example.test' }] });
		const store = new EmailActionStore(makeHost({ selectedEmail: target }));
		loadSession.mockResolvedValueOnce({
			username: changed === 'actor' ? 'other@example.test' : 'me@example.test',
			primaryAccounts: { 'urn:ietf:params:jmap:mail': changed === 'mailbox' ? '42' : '41' },
			accounts: { '41': { isPersonal: changed !== 'delegated' } },
		});
		emailSet.mockResolvedValueOnce({ kind: 'online', response: {
			accountId: '42', created: { 'reply-1': { id: 'draft' } },
		} });
		await expect(store.dispatch({
			type: 'sendReply', email: target, text: 'Thanks', selfEmail: 'me@example.test', sourceAccount: '41',
		})).rejects.toMatchObject({ reason: changed === 'receipt' ? 'unknown' : 'stale' });
		expect(emailSet).toHaveBeenCalledTimes(changed === 'receipt' ? 1 : 0);
		expect(emailSubmissionSet).not.toHaveBeenCalled();
	});

	it('uses the same distinct Reply-To addresses in the draft and submission envelope', async () => {
		const target = em('e1', {
			from: [{ email: 'sender@example.test' }],
			replyTo: [
				{ email: ' desk@example.test ' }, { email: 'me@EXAMPLE.test' },
				{ email: 'other@example.test' }, { email: 'Desk@example.test' },
			],
		});
		const recipients = [{ email: 'desk@example.test' }, { email: 'other@example.test' }];
		emailSet.mockResolvedValueOnce({ kind: 'online', response: { created: { 'reply-1': { id: 'draft' } } } });
		const store = new EmailActionStore(makeHost({ selectedEmail: target }));
		await store.dispatch({ type: 'sendReply', email: target, text: 'Thanks', selfEmail: 'me@example.test' });
		expect(emailSet.mock.calls[0][0]['reply-1']).toMatchObject({ inReplyTo: 'e1', to: recipients });
		expect(emailSubmissionSet.mock.calls[0][0]['sub-1'].envelope.rcptTo).toEqual(recipients);
	});

	it('preserves advisory sensitivity on inline replies without copying the original body', async () => {
		const target = em('e1', {
			sensitivityPolicy: { kind: 'advisory', label: 'confidential' },
			from: [{ email: 'author@example.test' }], bodyText: 'Original',
		});
		emailSet.mockResolvedValueOnce({ kind: 'queued', offline: true, operation: 'create' });
		const store = new EmailActionStore(makeHost({ selectedEmail: target }));
		await store.dispatch({ type: 'sendReply', email: target, text: 'Thanks', selfEmail: 'me@example.test' });
		const draft = emailSet.mock.calls[0][0]['reply-1'];
		expect(draft.sensitivity).toBe('confidential');
		expect(draft.bodyValues.text.value).toBe('Thanks');
		expect(() => assertQueueInput(draft)).not.toThrow();
	});

	// webmail/DOX.md, Undo-send. The legacy personal path only schedules
	// cancellation when sendAt is in the future (jmap_email_submission.sql).
	it('schedules a personal reply for five seconds and keeps its confirmed deadline', async () => {
		const now = Date.parse('2030-01-01T00:00:00Z');
		const clock = vi.spyOn(Date, 'now').mockReturnValue(now);
		onTestFinished(() => { clock.mockRestore(); });
		loadSession.mockResolvedValueOnce({
			username: 'me@setjoin.local', primaryAccounts: { 'urn:ietf:params:jmap:mail': '41' },
			accounts: { '41': { isPersonal: true } },
		});
		emailSubmissionSet.mockResolvedValueOnce({ kind: 'online', response: {
			accountId: '41', created: { 'sub-1': {
				id: 'eReply', emailId: 'eReply', undoStatus: 'pending', sendAt: '2030-01-01T08:00:05+08:00',
			} },
		} });
		emailSet.mockResolvedValueOnce({ kind: 'online', response: { created: { 'reply-1': { id: 'eReply' } } } });
		const target = em('e1', { subject: 'Hi', from: [{ email: 'alice@example.com' }] });
		const host = makeHost({ selectedEmail: target });
		const store = new EmailActionStore(host as never);

		const res = await store.dispatch({
			type: 'sendReply',
			email: target,
			text: 'thanks',
			selfEmail: 'me@setjoin.local', sourceAccount: '41',
		});

		const created = emailSet.mock.calls[0][0] as Record<string, { subject: string; inReplyTo: string }>;
		expect(created['reply-1'].subject).toBe('Re: Hi');
		expect(created['reply-1'].inReplyTo).toBe('e1');
		expect(emailSet.mock.calls[0][3]).toBeNull();
		expect(emailSubmissionSet.mock.calls[0][1]).toBeNull();
		expect(emailSet.mock.calls[0][4]).toMatchObject({ personalAccountId: '41' });
		expect(emailSubmissionSet.mock.calls[0][2]).toMatchObject({ personalAccountId: '41' });
		const submitted = emailSubmissionSet.mock.calls[0][0];
		expect(submitted['sub-1']).toMatchObject({
			emailId: 'eReply', onSendUndoWindowSeconds: 5, sendAt: '2030-01-01T00:00:05.000Z',
		});
		expect(() => assertQueueInput(submitted)).not.toThrow();
		expect(res).toEqual({ reply: { submissionId: 'eReply', undoUntil: now + 5000, offline: false } });
	});

	it.each([
		{ accountId: undefined }, { accountId: '42' },
		{ id: undefined }, { id: 'other' }, { emailId: undefined }, { emailId: 'other' },
		{ sendAt: undefined }, { sendAt: 'invalid' }, { sendAt: '2030-01-01T00:00:06Z' },
	])('refuses an unconfirmed pending inline reply, case %#', async mismatch => {
		const clock = vi.spyOn(Date, 'now').mockReturnValue(Date.parse('2030-01-01T00:00:00Z'));
		onTestFinished(() => { clock.mockRestore(); });
		loadSession.mockResolvedValueOnce({
			username: 'me@example.test', primaryAccounts: { 'urn:ietf:params:jmap:mail': '41' },
			accounts: { '41': { isPersonal: true } },
		});
		const { accountId, ...item } = {
			accountId: '41', id: 'stage', emailId: 'stage', undoStatus: 'pending', sendAt: '2030-01-01T00:00:05Z',
			...mismatch,
		};
		emailSet.mockResolvedValueOnce({ kind: 'online', response: { created: { 'reply-1': { id: 'stage' } } } });
		emailSubmissionSet.mockResolvedValueOnce({ kind: 'online', response: { accountId, created: { 'sub-1': item } } });
		await expect(new EmailActionStore(makeHost()).dispatch({
			type: 'sendReply', email: em('e1'), selfEmail: 'me@example.test', sourceAccount: '41', text: 'Keep',
		})).rejects.toMatchObject({ reason: 'unknown' });
		expect(emailSet).toHaveBeenCalledOnce();
		expect(emailSubmissionSet).toHaveBeenCalledOnce();
		expect(emailSubmissionCancel).not.toHaveBeenCalled();
	});

	it('distinguishes an admitted pending submission from an online Cancel window', async () => {
		const target = em('e1');
		const store = new EmailActionStore(makeHost({ selectedEmail: target }));
		emailSet.mockResolvedValueOnce({ kind: 'online', response: { created: { 'reply-1': { id: 'draft' } } } });
		emailSubmissionSet.mockResolvedValueOnce({ kind: 'queued', offline: true, operation: 'submission' });
		const result = await store.dispatch({ type: 'sendReply', email: target, text: 'keep', selfEmail: 'me@x' });
		expect(result).toEqual({ reply: { submissionId: null, offline: true, queued: 'submission' } });
		expect(emailSet).toHaveBeenCalledTimes(1);
	});

	it('reports a durable draft-only queue without submitting', async () => {
		emailSet.mockResolvedValueOnce({ kind: 'queued', offline: true, operation: 'create' });
		const target = em('e1', { from: [{ email: 'alice@example.com' }] });
		const host = makeHost({ selectedEmail: target });
		const store = new EmailActionStore(host as never);

		const res = await store.dispatch({ type: 'sendReply', email: target, text: 'hi', selfEmail: 'me@x' });
		expect(emailSubmissionSet).not.toHaveBeenCalled();
		expect(res).toEqual({ reply: { submissionId: null, offline: true, queued: 'create' } });
	});
});

describe('EmailActionStore.cancelReply', () => {
	it.each([
		[null, ''], [null, '01'], [null, '9223372036854775808'], ['42', '41'],
	] as const)('refuses an incompatible cancellation source in workspace %s (source %s)', async (accountOverride, source) => {
		const store = new EmailActionStore(makeHost({ accountOverride }));
		await expect(store.cancelReply('eReply', () => true, source)).resolves.toBe(false);
		expect(emailSubmissionCancel).not.toHaveBeenCalled();
	});

	it.each([
		[{ cancelled: true, messageId: 'eReply', accountId: '41' }, true],
		[{ cancelled: true, messageId: 'eReply' }, true],
		[{ cancelled: false, messageId: 'eReply' }, false],
		[{ cancelled: true, messageId: 'other' }, false],
		[{ cancelled: true }, false],
		[{ cancelled: true, messageId: 'eReply', accountId: '42' }, false],
		[undefined, false],
	] as const)('confirms only an exact inline cancellation receipt (%j)', async (receipt, confirmed) => {
		emailSubmissionCancel.mockResolvedValueOnce(receipt);
		const store = new EmailActionStore(makeHost());
		await expect(store.cancelReply('eReply', () => true, '41')).resolves.toBe(confirmed);
		expect(emailSubmissionCancel).toHaveBeenCalledWith('eReply', '41');
		expect(emailSubmissionCancel).toHaveBeenCalledOnce();
		expect(emailSubmissionSet).not.toHaveBeenCalled();
	});

	it('reports a failed cancellation without retrying', async () => {
		emailSubmissionCancel.mockRejectedValueOnce(new Error('already sent'));
		const store = new EmailActionStore(makeHost());
		await expect(store.cancelReply('gone')).resolves.toBe(false);
		expect(emailSubmissionCancel).toHaveBeenCalledOnce();
	});
});

describe('EmailActionStore uncovered mutation and recovery paths', () => {
	it('mutes an entire thread, strips location tags, and returns a per-email inverse', async () => {
		const first = em('e1', { threadId: 't1', mailboxIds: { 'mb-inbox': true, 'mb-finance': true } });
		const second = em('e2', { threadId: 't1', mailboxIds: { 'mb-inbox': true } });
		const thread = { emails: [first, second], expanded: true, muted: false };
		const host = makeHost({ threads: new Map([['t1', thread]]) });
		const store = new EmailActionStore(host as never);
		const result = asSnap(await store.dispatch({ type: 'mute', email: first }));

		const update = emailSet.mock.calls[0][1];
		expect(update.e1.mailboxIds).toEqual({ 'mb-finance': true, 'mb-muted': true });
		expect(update.e2.mailboxIds).toEqual({ 'mb-muted': true });
		expect(result?.threadPatch).toEqual({
			e1: { 'mb-inbox': true, 'mb-finance': true },
			e2: { 'mb-inbox': true },
		});
		expect(thread.muted).toBe(true);
		expect(host.mutating.size).toBe(0);
	});

	it('unmutes without an undo snapshot and guards missing or busy threads', async () => {
		const target = em('e1', { threadId: 't1', mailboxIds: { 'mb-muted': true, 'mb-finance': true } });
		const thread = { emails: [target], expanded: false, muted: true };
		const host = makeHost({ threads: new Map([['t1', thread]]) });
		const store = new EmailActionStore(host as never);
		expect(await store.dispatch({ type: 'mute', email: target })).toBeNull();
		expect(emailSet.mock.calls[0][1].e1.mailboxIds).toEqual({ 'mb-finance': true });

		host.mutedTagId = null;
		expect(await store.dispatch({ type: 'mute', email: target })).toBeNull();
		host.mutedTagId = 'mb-muted';
		host.threads.clear();
		expect(await store.dispatch({ type: 'mute', email: target })).toBeNull();
		host.threads.set('t1', thread);
		host.mutating.add('t1');
		expect(await store.dispatch({ type: 'mute', email: target })).toBeNull();
	});

	it('undoes a thread patch, ignores empty snapshots, and tolerates replay failure', async () => {
		const host = makeHost({ accountOverride: 'shared-1' });
		const store = new EmailActionStore(host as never);
		await store.undo({ emailId: 'e1', threadPatch: { e1: { inbox: true }, e2: { archive: true } } });
		expect(emailSet).toHaveBeenCalledWith(null, {
			e1: { mailboxIds: { inbox: true } },
			e2: { mailboxIds: { archive: true } },
		}, null, 'shared-1', { current: expect.any(Function) });
		await store.undo({ emailId: 'empty' });
		emailSet.mockRejectedValueOnce(new Error('offline'));
		await expect(store.undo({ emailId: 'e3', prevMailboxIds: { inbox: true } })).resolves.toBeUndefined();
	});

	it('uses prior snooze locations, reports missing Trash and tolerates Spam and Inbox absence', async () => {
		const target = em('e1', { mailboxIds: { archive: true } });
		const host = makeHost({ mailboxes: [] });
		const store = new EmailActionStore(host as never);
		const snooze = asSnap(await store.dispatch({ type: 'snooze', email: target, date: new Date('2026-08-01T00:00:00Z') }));
		expect(snooze?.prevMailboxIds).toEqual({ archive: true });
		emailSet.mockClear();
		await expect(store.dispatch({ type: 'trash', email: target })).rejects.toMatchObject({ reason: 'destination_missing' });
		expect(target.mailboxIds).toEqual({ archive: true });
		expect(emailSet).not.toHaveBeenCalled();
		expect(await store.dispatch({ type: 'blockSender', email: target })).toBeNull();
		expect(await store.dispatch({ type: 'notSpam', email: target })).toBeNull();
	});

	it('persists follow-up deadlines with and without reminders', async () => {
		const target = em('e1');
		const card = em('e1', { keywords: { $seen: true } });
		const store = new EmailActionStore(makeHost({ threadEmails: [card] }) as never);
		const due = new Date('2026-09-01T12:00:00Z');
		const reminder = new Date('2026-09-01T11:00:00Z');
		await store.dispatch({ type: 'followUp', email: target, dueAt: due, reminderAt: reminder });
		expect(target).toMatchObject({ flagDueAt: due.toISOString(), flagReminderAt: reminder.toISOString() });
		expect(card).toMatchObject({
			keywords: { $seen: true, $flagged: true },
			flagDueAt: due.toISOString(), flagReminderAt: reminder.toISOString(),
		});
		await store.dispatch({ type: 'followUp', email: target, dueAt: due, reminderAt: null });
		expect(card.flagReminderAt).toBeUndefined();
		expect(target.flagReminderAt).toBeUndefined();
	});

	it('rolls back failed read and tag mutations and releases their guards', async () => {
		const target = em('e1', { keywords: { $seen: false }, mailboxIds: { old: true } });
		const host = makeHost();
		const store = new EmailActionStore(host as never);
		emailSet.mockRejectedValueOnce(new Error('read failed'));
		await expect(store.dispatch({ type: 'setRead', email: target, read: true })).rejects.toThrow('read failed');
		expect(target.keywords?.$seen).toBe(false);

		emailSet.mockRejectedValueOnce(new Error('tag failed'));
		await expect(store.dispatch({ type: 'toggleTag', email: target, tagId: 'new' })).rejects.toThrow('tag failed');
		expect(target.mailboxIds).toEqual({ old: true });
		expect(host.mutating.has('new')).toBe(false);
		host.mutating.add('busy');
		expect(await store.dispatch({ type: 'toggleTag', email: target, tagId: 'busy' })).toBeNull();
	});

	it('marks shared access revoked when a shared-context mutation fails', async () => {
		const host = makeHost({ accountOverride: 'shared-1' });
		const store = new EmailActionStore(host as never);
		emailSet.mockRejectedValueOnce(new JmapMethodError('forbidden'));
		await expect(store.dispatch({ type: 'archive', email: inboxMember('e1') })).rejects.toThrow('forbidden');
		expect(host.accessRevoked).toBe(true);
	});

	it.each([
		['forbidden', 'forbidden', true],
		['accountNotFound', 'accountNotFound', true],
		['notFound', 'notFound', false],
		['forbidden', 'notFound', false]
	] as const)('handles a complete thread refusal (%s, %s) under the original grant', async (first, second, revoked) => {
		const email = inboxMember('e1');
		const host = makeHost({ accountOverride: 'shared-1', selectedEmail: email });
		host.threads.set('thread', { emails: [email] });
		threadGet.mockResolvedValueOnce([{ id: 'thread', emailIds: ['e1', 'e2'] }]);
		emailGet.mockResolvedValueOnce([email, inboxMember('e2')]);
		emailSet.mockResolvedValueOnce({
			kind: 'online', response: { accountId: 'shared-1', notUpdated: { e1: { type: first }, e2: { type: second } } }
		});
		await expect(new EmailActionStore(host).dispatch({
			type: 'archive', email, threadId: 'thread'
		})).rejects.toMatchObject({ reason: first === second ? 'rejected' : 'unknown' });
		expect(host.accessRevoked).toBe(revoked);
		expect(host.selectedEmail).toBe(email);
		expect(host.mutating.size).toBe(0);
		expect(host.loadEmails).not.toHaveBeenCalled();
	});

	// setjoind's jmap_batch_delegate.rs returns the registered JMAP problem
	// URN. An extension with similar wording does not prove a revoked grant.
	it.each([
		{ type: 'urn:ietf:params:jmap:error:forbidden', revoked: true },
		{ type: 'urn:ietf:params:jmap:error:accountNotFound', revoked: true },
		{ type: 'urn:other:error:forbidden', revoked: false },
		{ type: 'urn:other:error:accountNotFound', revoked: false },
		{ type: 'urn:ietf:params:jmap:error:forbiddenExtension', revoked: false },
		{ type: 'urn:ietf:params:jmap:error:accountNotFound.extra', revoked: false },
	])('checks the exact shared denial identity for $type', async ({ type, revoked }) => {
		const target = inboxMember('e1');
		const host = makeHost({ accountOverride: 'shared-1', selectedEmail: target });
		const error = new JmapMethodError(type, 'forbidden');
		emailSet.mockRejectedValueOnce(error);
		await expect(new EmailActionStore(host).dispatch({ type: 'archive', email: target })).rejects.toBe(error);
		expect(host.accessRevoked).toBe(revoked);
		expect(host.selectedEmail).toBe(target);
		expect(host.loadEmails).not.toHaveBeenCalled();
	});

	it('returns recall verdicts for non-ok, malformed, and empty responses', async () => {
		const store = new EmailActionStore(makeHost() as never);
		const fetchMock = vi.fn()
			.mockResolvedValueOnce({ ok: false, status: 409, text: async () => 'conflict', json: async () => ({}) })
			.mockResolvedValueOnce({ ok: true, status: 200, json: async () => { throw new Error('empty'); } });
		vi.stubGlobal('fetch', fetchMock);
		expect(await store.dispatch({ type: 'recall', email: em('e1') })).toEqual({ recall: { ok: false, status: 409, recalledCount: 0 } });
		expect(await store.dispatch({ type: 'recall', email: em('e2') })).toEqual({ recall: { ok: true, status: 200, recalledCount: 0 } });
		vi.unstubAllGlobals();
	});

	it('builds reply fallbacks and rejects an Email/set response without an id', async () => {
		const host = makeHost({ mailboxes: [] });
		const store = new EmailActionStore(host as never);
		emailSet.mockResolvedValueOnce({ kind: 'online', response: { created: { 'reply-1': { id: 'r1' } } } });
		await store.dispatch({ type: 'sendReply', email: em('e1', { subject: 'Re: Existing' }), text: 'ok', selfEmail: '' });
		const msg = emailSet.mock.calls[0][0]['reply-1'];
		expect(msg).toMatchObject({ mailboxIds: {}, to: [], subject: 'Re: Existing' });
		expect(msg.from).toBeUndefined();
		expect(msg).not.toHaveProperty('from');
		expect(() => assertQueueInput(emailSet.mock.calls[0][0])).not.toThrow();
		expect(emailSubmissionSet.mock.calls[0][0]['sub-1'].envelope).toEqual({
			mailFrom: { email: 'unknown@unknown' }, rcptTo: [],
		});

		emailSet.mockResolvedValueOnce({ kind: 'online', response: { created: {} } });
		await expect(store.dispatch({ type: 'sendReply', email: em('e2'), text: 'x', selfEmail: 'me@x.test' })).rejects.toThrow(/create reply/i);
	});

	it('serializes scheduled cancellation and always releases the mutation guard', async () => {
		const host = makeHost({ accountOverride: 'shared-1' });
		const store = new EmailActionStore(host as never);
		host.mutating.add('busy');
		await expect(store.dispatch({ type: 'cancelScheduled', emailId: 'busy' })).rejects.toMatchObject({ reason: 'busy' });
		expect(emailSubmissionCancel).not.toHaveBeenCalled();
		emailSubmissionCancel.mockRejectedValueOnce(new Error('cannot cancel'));
		await expect(store.dispatch({ type: 'cancelScheduled', emailId: 'e1' })).rejects.toThrow('cannot cancel');
		expect(host.mutating.has('e1')).toBe(false);
		expect(host.loadEmails).toHaveBeenCalledTimes(1);
		emailSubmissionCancel.mockResolvedValueOnce({ cancelled: true, messageId: 'e2' });
		const accepted = store.dispatch({ type: 'cancelScheduled', emailId: 'e2' });
		await expect(store.dispatch({ type: 'cancelScheduled', emailId: 'e2' })).rejects.toMatchObject({ reason: 'busy' });
		await expect(accepted).resolves.toBeNull();
		expect(emailSubmissionCancel).toHaveBeenCalledTimes(2);
		expect(emailSubmissionCancel).toHaveBeenLastCalledWith('e2', 'shared-1');
		expect(host.loadEmails).toHaveBeenCalledTimes(2);
		expect(host.mutating.has('e2')).toBe(false);
	});

	it.each([
		[{ cancelled: false, messageId: 'e1' }, 'rejected'],
		[{ cancelled: true, messageId: 'e2' }, 'unknown'],
		[{ cancelled: true }, 'unknown'],
		[{ cancelled: 'true', messageId: 'e1' }, 'unknown'],
		[{ cancelled: true, messageId: 'e1', accountId: 'other' }, 'unknown'],
		[undefined, 'unknown'],
	] as const)('refreshes without accepting a refused or unconfirmed cancellation (%j)', async (receipt, reason) => {
		const host = makeHost({ accountOverride: 'shared-1' });
		emailSubmissionCancel.mockResolvedValueOnce(receipt);
		await expect(new EmailActionStore(host).dispatch({ type: 'cancelScheduled', emailId: 'e1' }))
			.rejects.toMatchObject({ reason });
		expect(host.loadEmails).toHaveBeenCalledTimes(1);
		expect(host.mutating.size).toBe(0);
	});

	it('keeps an explicit cancellation refusal even if the list refresh fails', async () => {
		const host = makeHost();
		emailSubmissionCancel.mockResolvedValueOnce({ cancelled: false, messageId: 'e1' });
		host.loadEmails.mockRejectedValueOnce(new Error('reload failed'));
		await expect(new EmailActionStore(host).dispatch({ type: 'cancelScheduled', emailId: 'e1' }))
			.rejects.toMatchObject({ reason: 'rejected' });
		expect(host.loadEmails).toHaveBeenCalledTimes(1);
		expect(host.mutating.size).toBe(0);
	});

	it('does not refresh a new mailbox for an old cancellation receipt', async () => {
		const host = makeHost();
		emailSubmissionCancel.mockImplementationOnce(async () => {
			host.accountOverride = 'next';
			return { cancelled: true, messageId: 'e1' };
		});
		await expect(new EmailActionStore(host).dispatch({ type: 'cancelScheduled', emailId: 'e1' }))
			.rejects.toMatchObject({ reason: 'stale' });
		expect(host.loadEmails).not.toHaveBeenCalled();
		expect(host.mutating.size).toBe(0);
	});
});

describe('#756 personal writes and ownership changes', () => {
	it.each([
		{ offline: true },
		{ kind: 'unknown' },
		{ kind: 'online', response: { updated: { wrong: null } } },
		{ kind: 'online', response: { notUpdated: { e1: { type: 'forbidden' } } } },
	])('retains optimistic state if a read is not accepted (%j)', async (result) => {
		const target = em('e1', { keywords: { $seen: false } });
		const host = makeHost({ selectedEmail: target });
		emailSet.mockResolvedValueOnce(result);
		await expect(new EmailActionStore(host).dispatch({ type: 'setRead', email: target, read: true })).rejects.toThrow();
		expect(target.keywords?.$seen).toBe(false);
		expect(host.refreshMailboxes).not.toHaveBeenCalled();
	});

	it.each(['archive', 'trash', 'blockSender', 'notSpam'] as const)('keeps the selection on a failed %s', async (type) => {
		const target = type === 'archive' ? inboxMember('e1') : em('e1');
		const host = makeHost({ selectedEmail: target });
		emailSet.mockRejectedValueOnce(new Error('unavailable'));
		await expect(new EmailActionStore(host).dispatch({ type, email: target })).rejects.toThrow();
		expect(host.selectedEmail).toBe(target);
		expect(host.loadEmails).not.toHaveBeenCalled();
	});

	it.each(['cached', 'online'])('returns pending without archive success, refresh or Undo for a %s row', async source => {
		const target = source === 'cached' ? em('e1') : inboxMember('e1');
		const host = makeHost({ selectedEmail: target, cachedInboxId: () => source === 'cached' ? 'mb-inbox' : null });
		emailSet.mockResolvedValueOnce({ kind: 'queued', offline: true, operation: 'edit' });
		await expect(new EmailActionStore(host).dispatch({ type: 'archive', email: target })).resolves.toEqual({ pending: true });
		expect(emailSet.mock.calls[0][1]).toEqual({ e1: { 'mailboxIds/mb-inbox': null } });
		expect(() => assertQueueInput(emailSet.mock.calls[0][1])).not.toThrow();
		expect(loadSession).toHaveBeenCalledTimes(source === 'cached' ? 0 : 1);
		if (source === 'cached') expect(target.mailboxIds).toEqual({});
		expect(host.loadEmails).not.toHaveBeenCalled();
		expect(host.selectedEmail).toBe(target);
	});

	it('does not infer shared revocation from local text or execute a shared Quick Step', async () => {
		const host = makeHost({ accountOverride: 'shared-1' });
		const store = new EmailActionStore(host);
		emailSet.mockRejectedValueOnce(new Error('forbidden'));
		await expect(store.dispatch({ type: 'archive', email: inboxMember('e1') })).rejects.toThrow();
		await expect(store.dispatch({ type: 'applyQuickStep', id: '1', email: em('e1') })).rejects.toThrow();
		expect(host.accessRevoked).toBe(false);
		expect(applyQuickStep).not.toHaveBeenCalled();
	});

	it('does not rebind the Undo patch to a different login', async () => {
		const host = makeHost();
		const store = new EmailActionStore(host);
		const snap = asSnap(await store.dispatch({ type: 'archive', email: inboxMember('e1') }))!;
		login++;
		await store.undo(snap);
		expect(emailSet).toHaveBeenCalledTimes(1);
	});

	it('stops after creation if the account changes, even on a matching response', async () => {
		const host = makeHost();
		emailSet.mockImplementationOnce(async () => {
			host.accountOverride = 'next';
			return { kind: 'online', response: { created: { 'reply-1': { id: 'created' } } } };
		});
		await expect(new EmailActionStore(host).dispatch({ type: 'sendReply', email: em('e1'), text: 'keep', selfEmail: 'me@x' })).rejects.toThrow();
		expect(emailSubmissionSet).not.toHaveBeenCalled();
	});

	it.each([
		{ offline: true }, { kind: 'unknown' },
		{ kind: 'online', response: { notCreated: { 'sub-1': { type: 'overQuota' } } } },
		{ kind: 'online', response: { created: { wrong: { id: 'sent' } } } },
	])('refuses a false inline submission outcome (%j)', async (result) => {
		emailSet.mockResolvedValueOnce({ kind: 'online', response: { created: { 'reply-1': { id: 'stage' } } } });
		emailSubmissionSet.mockResolvedValueOnce(result);
		await expect(new EmailActionStore(makeHost()).dispatch({ type: 'sendReply', email: em('e1'), text: 'x', selfEmail: 'me@x' })).rejects.toThrow();
	});
});

describe('#756 grants and delayed work', () => {
	it('does not send a second queued tag toggle after a login change', async () => {
		const target = em('e1');
		const store = new EmailActionStore(makeHost());
		let finish!: () => void;
		emailSet.mockImplementationOnce(() => new Promise((resolve) => {
			finish = () => resolve({ kind: 'online', response: { updated: { e1: null } } });
		}));
		const tag = (tagId: string) => store.dispatch({ type: 'toggleTag', email: target, tagId });
		const results = Promise.allSettled([tag('first'), tag('second')]);
		await vi.waitFor(() => expect(emailSet).toHaveBeenCalledTimes(1));
		login++;
		finish();
		expect((await results).map((r) => r.status)).toEqual(['rejected', 'rejected']);
		expect(emailSet).toHaveBeenCalledTimes(1);
	});

	it('aborts a stale block operation after discovery without a shared revocation', async () => {
		const host = makeHost({ accountOverride: 'shared' });
		loadSession.mockImplementationOnce(async () => { login++; });
		await expect(new EmailActionStore(host).dispatch({ type: 'blockSender', email: em('a') })).rejects.toThrow();
		expect(host.accessRevoked).toBe(false);
		expect(emailSet).not.toHaveBeenCalled();
		expect(host.loadEmails).not.toHaveBeenCalled();
	});

	it('does not refresh after a stale Quick Step or accept a partial mute', async () => {
		const target = em('e1', { threadId: 'group' });
		const thread = { emails: [target, em('e2')], expanded: false, muted: false };
		const host = makeHost({ threads: new Map([['group', thread]]) });
		const store = new EmailActionStore(host);
		applyQuickStep.mockImplementationOnce(async () => { login++; });
		await expect(store.dispatch({ type: 'applyQuickStep', email: target, id: 'step' })).rejects.toThrow();
		expect(host.loadEmails).not.toHaveBeenCalled();
		emailSet.mockResolvedValueOnce({ kind: 'online', response: { updated: { e1: null } } });
		await expect(store.dispatch({ type: 'mute', email: target })).rejects.toThrow();
		expect(thread.muted).toBe(false);
		expect(host.mutating.size).toBe(0);
	});

	it('returns held review separately and refuses Cancel after replacement', async () => {
		const now = Date.parse('2030-01-01T00:00:00Z');
		const clock = vi.spyOn(Date, 'now').mockReturnValue(now);
		onTestFinished(() => { clock.mockRestore(); });
		loadSession.mockResolvedValue({
			username: 'me@x', primaryAccounts: { 'urn:ietf:params:jmap:mail': '41' },
			accounts: { '41': { isPersonal: true } },
		});
		emailSet.mockResolvedValue({ kind: 'online', response: { created: { 'reply-1': { id: 'reply' } } } });
		emailSubmissionSet.mockResolvedValueOnce({
			kind: 'online', response: { created: { 'sub-1': { id: 'held', heldForApproval: true } } },
		}).mockResolvedValueOnce({ kind: 'online', response: {
			accountId: '41', created: { 'sub-1': {
				id: 'reply', emailId: 'reply', undoStatus: 'pending', sendAt: '2030-01-01T00:00:05Z',
			} },
		} });
		const store = new EmailActionStore(makeHost());
		const reply = () => store.dispatch({
			type: 'sendReply', email: em('e1'), text: 'body', selfEmail: 'me@x', sourceAccount: '41',
		});
		await expect(reply()).resolves.toEqual({ reply: { submissionId: null, held: true, offline: false } });
		await expect(reply()).resolves.toEqual({ reply: { submissionId: 'reply', offline: false, undoUntil: now + 5000 } });
		login++;
		await store.cancelReply('reply');
		expect(emailSubmissionCancel).not.toHaveBeenCalled();
	});
});
