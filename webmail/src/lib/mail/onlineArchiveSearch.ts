// Synthetic, in-memory projection. Discovery and row permissions must come
// from the service. A folder label or a storage tier cannot grant access.
type Scope = 'primary' | 'online-archive';

interface MailboxKey {
	readonly userId: string;
	readonly accountId: string;
	readonly mailboxId: string;
	readonly retentionId: string;
}

interface Snapshot extends MailboxKey {
	readonly primaryMailboxId: string;
	readonly scope: Scope;
	readonly generation: number;
	readonly revision: string;
}

export interface OnlineArchiveSession {
	readonly userId: string;
	readonly accountId: string;
	readonly primaryMailboxId: string;
	readonly scope: Scope;
	/** Rotate on login, workspace switch and revocation, even on return to the same IDs. */
	readonly generation: number;
	/** Current discovery for the selected scope. Null means unavailable. */
	readonly source: (MailboxKey & {
		readonly scope: Scope | 'storage-tier';
		readonly primaryMailboxId: string;
		/** Changes with the corpus, retention policy or item rights. */
		readonly revision: string;
		readonly canRead: boolean;
		readonly canRestore: boolean;
	}) | null;
}

export interface OnlineArchiveMessage extends MailboxKey {
	readonly scope: Scope;
	readonly id: string;
	readonly receivedOn: string;
	readonly held: boolean;
	readonly redacted: boolean;
	readonly canRead: boolean;
	readonly canRestore: boolean;
	readonly subject: string;
	readonly text: string;
}

/** Complete synthetic input for one captured request, before pagination. */
export interface OnlineArchiveBatch extends Snapshot {
	readonly rows: readonly OnlineArchiveMessage[];
}

export interface OnlineArchiveFilter {
	readonly text: string;
	readonly from?: string;
	readonly before?: string;
	readonly limit: number;
}

type Source = Snapshot & { readonly canRestore: boolean };

type Hit = Readonly<Pick<OnlineArchiveMessage, 'id' | 'receivedOn' | 'subject' | 'canRestore'> & {
	snippet: string;
}>;

type Refusal = 'unavailable' | 'revoked' | 'invalid-source' | 'stale' |
	'invalid-filter' | 'invalid-cursor' | 'invalid-batch';

function refuse(reason: Refusal) {
	return Object.freeze({
		ok: false as const, reason, source: null, total: null,
		hits: Object.freeze([]), nextCursor: null
	});
}

export type OnlineArchiveResult = ReturnType<typeof refuse> | Readonly<{
	ok: true;
	source: Source;
	total: number;
	hits: readonly Hit[];
	nextCursor: SearchCursor | null;
}>;

function validId(value: string): boolean {
	return typeof value === 'string' && value.length > 0 && value.length <= 256 &&
		value.trim() === value && !/\p{Cc}/u.test(value);
}

function sameMailbox(left: MailboxKey, right: MailboxKey): boolean {
	return left.userId === right.userId && left.accountId === right.accountId &&
		left.mailboxId === right.mailboxId && left.retentionId === right.retentionId;
}

function sameSnapshot(left: Snapshot, right: Snapshot): boolean {
	return sameMailbox(left, right) && left.scope === right.scope &&
		left.primaryMailboxId === right.primaryMailboxId &&
		left.generation === right.generation && left.revision === right.revision;
}

function resolveSource(session: OnlineArchiveSession | null): Source | Refusal {
	if (!session) return 'revoked';
	const { userId, accountId, primaryMailboxId, scope, generation, source } = session;
	if (!source) return 'unavailable';
	if (source.canRead !== true) return 'revoked';
	const { mailboxId, retentionId, revision } = source;
	if (![userId, accountId, primaryMailboxId, mailboxId, retentionId, revision].every(validId) ||
		!Number.isSafeInteger(generation) || generation < 0 ||
		(scope !== 'primary' && scope !== 'online-archive') || source.scope !== scope ||
		source.userId !== userId || source.accountId !== accountId ||
		source.primaryMailboxId !== primaryMailboxId ||
		(scope === 'primary') !== (mailboxId === primaryMailboxId)) return 'invalid-source';

	return Object.freeze({
		userId, accountId, primaryMailboxId, scope, generation, mailboxId, retentionId, revision,
		canRestore: scope === 'online-archive' && source.canRestore === true
	});
}

/** Replace the entire displayed result with this value when discovery or login changes. */
export function revalidateOnlineArchiveSearch(
	session: OnlineArchiveSession | null, previous: OnlineArchiveResult
): OnlineArchiveResult {
	if (!previous.ok) return previous;
	const current = resolveSource(session);
	if (typeof current === 'string') return refuse(current);
	if (!sameSnapshot(current, previous.source) || current.canRestore !== previous.source.canRestore) {
		return refuse('stale');
	}
	return previous;
}

function validDay(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const time = Date.parse(value);
	return Number.isFinite(time) && new Date(time).toISOString().slice(0, 10) === value;
}

function validFilter(filter: OnlineArchiveFilter): boolean {
	if (!filter || Object.getPrototypeOf(filter) !== Object.prototype ||
		Object.keys(filter).some(key => !['text', 'from', 'before', 'limit'].includes(key))) return false;
	const { text, from, before, limit } = filter;
	return typeof text === 'string' && text.length <= 256 && text.trim().length > 0 &&
		!/\p{Cc}/u.test(text) && Number.isInteger(limit) && limit >= 1 && limit <= 100 &&
		(from === undefined || validDay(from)) && (before === undefined || validDay(before)) &&
		(from === undefined || before === undefined || from < before);
}

// Process-local continuations only. Neither the query nor a writable offset
// is exposed on the cursor. A wire protocol would need server-issued cursors.
class SearchCursor {
	readonly #binding: string;
	readonly #offset: number;

	constructor(binding: string, offset: number) {
		this.#binding = binding;
		this.#offset = offset;
		Object.freeze(this);
	}

	static offset(cursor: unknown, binding: string): number | null {
		if (cursor === undefined) return 0;
		return cursor instanceof SearchCursor && #binding in cursor && cursor.#binding === binding
			? cursor.#offset : null;
	}
}

function visible(row: OnlineArchiveMessage, source: Source): boolean {
	return !!row && row.scope === source.scope && sameMailbox(row, source) &&
		row.canRead === true && row.held === false && row.redacted === false;
}

export function searchOnlineArchive(
	session: OnlineArchiveSession | null, batch: OnlineArchiveBatch,
	filter: OnlineArchiveFilter, cursor?: unknown
): OnlineArchiveResult {
	const source = resolveSource(session);
	if (typeof source === 'string') return refuse(source);
	if (!batch || !sameSnapshot(source, batch)) return refuse('stale');
	if (!validFilter(filter)) return refuse('invalid-filter');
	const { from, before, limit } = filter;
	const query = filter.text.trim().toLowerCase();
	const binding = JSON.stringify([source, query, from, before, limit]);
	const offset = SearchCursor.offset(cursor, binding);
	if (offset === null || !Number.isSafeInteger(offset) || offset < 0 || offset % limit !== 0) {
		return refuse('invalid-cursor');
	}
	if (!Array.isArray(batch.rows)) return refuse('invalid-batch');

	const rows: readonly OnlineArchiveMessage[] = batch.rows;
	const matches: OnlineArchiveMessage[] = [];
	const ids = new Set<string>();
	for (const row of rows) {
		if (!visible(row, source)) continue;
		if (!validId(row.id) || ids.has(row.id) || !validDay(row.receivedOn) ||
			typeof row.subject !== 'string' || typeof row.text !== 'string') return refuse('invalid-batch');
		ids.add(row.id);
		if ((from && row.receivedOn < from) || (before && row.receivedOn >= before)) continue;
		if (row.subject.toLowerCase().includes(query) || row.text.toLowerCase().includes(query)) matches.push(row);
	}
	matches.sort((a, b) => {
		if (a.receivedOn !== b.receivedOn) return a.receivedOn > b.receivedOn ? -1 : 1;
		return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
	});
	if (offset > 0 && offset >= matches.length) return refuse('invalid-cursor');
	const end = offset + limit;
	const hits = matches.slice(offset, end).map(row => Object.freeze({
		id: row.id, receivedOn: row.receivedOn, subject: row.subject,
		snippet: row.text.slice(0, 160), canRestore: source.canRestore && row.canRestore === true
	}));
	return Object.freeze({
		ok: true as const, source, total: matches.length, hits: Object.freeze(hits),
		nextCursor: end < matches.length ? new SearchCursor(binding, end) : null
	});
}
