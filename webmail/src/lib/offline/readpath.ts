import { get } from 'svelte/store';
import type { Mailbox } from '$lib/types/jmap';
import { personalLease } from './personalSession';
import type { PersonalLease } from './personalQueue';
import { getStore } from './store';

export interface ListRow {
	id: string;
	receivedAt: number;
	subject?: string;
	from?: string;
	/** Only the Inbox membership was read. The rest of the label set is unknown. */
	currentInboxId: () => string | null;
}

function inboxKey(lease: PersonalLease) {
	return 'inbox:' + JSON.stringify([lease.origin, lease.userId, lease.mailboxId]);
}

export async function rememberInbox(lease: PersonalLease, folders: Mailbox[]) {
	if (!lease.isCurrent()) return;
	const inbox = folders.filter(m => m.role === 'inbox' && !m.myRights?.mayRename && !m.myRights?.mayDelete);
	await getStore()?.setMeta(inboxKey(lease), inbox.length === 1 ? inbox[0].id : '');
}

// Only the personal Inbox calls this selector. Never fall back to JMAP if
// connectivity changes while a cache read is pending.
async function cachedInbox(limit: number, offset: number, search?: string): Promise<ListRow[]> {
	const store = getStore();
	const lease = get(personalLease);
	if (!store?.listInbox || !lease?.isCurrent()) throw new Error('Offline mail cache unavailable');
	const tag = await store.getMeta(inboxKey(lease));
	if (!tag || !lease.isCurrent()) throw new Error('Offline Inbox unavailable');
	const rows = await store.listInbox(tag, limit, offset, search);
	if (!lease.isCurrent()) throw new Error('Offline mail cache unavailable');
	const currentInboxId = () => get(personalLease) === lease && lease.isCurrent() ? tag : null;
	return rows.map(({ id, receivedAt, subject, from }) => ({ id, receivedAt, subject, from, currentInboxId }));
}

export function loadList(opts: { limit: number; offset?: number }): Promise<ListRow[]> {
	return cachedInbox(opts.limit, opts.offset ?? 0);
}

export async function searchList(query: string, limit = 100): Promise<ListRow[]> {
	const search = query.trim();
	return search ? cachedInbox(limit, 0, search) : [];
}
