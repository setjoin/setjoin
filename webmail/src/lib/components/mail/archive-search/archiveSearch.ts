import {
	searchOnlineArchive,
	type OnlineArchiveBatch,
	type OnlineArchiveResult,
	type OnlineArchiveSession
} from '$lib/mail/onlineArchiveSearch';

export type SearchScope = OnlineArchiveSession['scope'];
export type PageCursor = NonNullable<OnlineArchiveResult['nextCursor']>;
export const pageSize = 20;

interface Mailbox {
	readonly source: OnlineArchiveSession['source'];
	readonly batch: (OnlineArchiveBatch & {
		/** Display labels keyed by message ID in this exact mailbox snapshot. */
		readonly retentionTags?: ReadonlyMap<string, { readonly canRead: boolean; readonly label: string }>;
	}) | null;
}

/** Discovery for both scopes shares the active identity and login generation. */
export interface SearchSession extends Omit<OnlineArchiveSession, 'scope' | 'source'> {
	readonly mailboxes: Readonly<Partial<Record<SearchScope, Mailbox>>>;
}

function retentionLabel(batch: NonNullable<Mailbox['batch']>, id: string): string | null {
	const tag = batch.retentionTags?.get(id);
	if (tag?.canRead !== true || typeof tag.label !== 'string' ||
		tag.label.length > 256 || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(tag.label)) return null;
	return tag.label.trim() || null;
}

/** Never fall back to a different mailbox or expose a refusal reason to the view. */
export function searchMailbox(
	session: SearchSession | null, scope: SearchScope, text: string, cursor?: PageCursor
) {
	const mailbox = session?.mailboxes[scope];
	if (!session || !mailbox?.batch || !text.trim()) return null;

	const { userId, accountId, primaryMailboxId, generation } = session;
	const { source, batch } = mailbox;
	const page = searchOnlineArchive(
		{ userId, accountId, primaryMailboxId, generation, scope, source },
		batch, { text, limit: pageSize }, cursor
	);
	if (!page.ok || !page.hits.length) return null;

	return {
		hits: page.hits.map(({ id, subject, receivedOn, snippet }) => ({
			id, subject, receivedOn, snippet, retentionTag: retentionLabel(batch, id)
		})),
		total: page.total,
		nextCursor: page.nextCursor
	};
}
