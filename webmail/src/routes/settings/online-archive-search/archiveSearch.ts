import type { OnlineArchiveBatch, OnlineArchiveSession } from '$lib/mail/onlineArchiveSearch';

export const MAX_RANGE_DAYS = 366;

// In-memory only. Capture the login and discovery revisions with the data,
// never when displaying a previously received batch.
export interface ArchiveSnapshot {
	readonly authGeneration: number;
	readonly session: OnlineArchiveSession;
	readonly batch: OnlineArchiveBatch;
}

interface ArchiveOwner {
	userId: number | undefined;
	primary: string | null;
	auth: number;
	discovery: number;
}

function validId(value: string): boolean {
	return typeof value === 'string' && value.length > 0 && value.length <= 256 &&
		value.trim() === value && !/\p{Cc}/u.test(value);
}

/** Admit one linked archive. Mail app visibility alone grants no archive access. */
export function resolveArchive(owner: ArchiveOwner, snapshot: ArchiveSnapshot | null) {
	const { primary } = owner;
	if (!snapshot || !primary || !validId(primary) ||
		!owner.userId || !Number.isSafeInteger(owner.userId) || owner.userId < 1 ||
		!Number.isSafeInteger(owner.auth) || owner.auth < 0 || snapshot.authGeneration !== owner.auth ||
		!Number.isSafeInteger(owner.discovery) || owner.discovery < 0) return null;

	const { session, batch } = snapshot;
	const source = session?.source;
	if (!source || !batch || !Object.hasOwn(session, 'source') ||
		!Object.hasOwn(source, 'canRead') || source.canRead !== true) return null;

	// Setjoin's primary JMAP account ID is the personal mailbox ID.
	for (const part of [session, source, batch]) {
		if (Array.isArray(part) || !Object.hasOwn(part, 'scope') ||
			part.scope !== 'online-archive' || part.userId !== String(owner.userId) ||
			part.accountId !== primary || part.primaryMailboxId !== primary) return null;
	}
	if (session.generation !== owner.discovery || batch.generation !== owner.discovery ||
		![source.mailboxId, source.retentionId, source.revision].every(validId) || source.mailboxId === primary ||
		batch.mailboxId !== source.mailboxId || batch.retentionId !== source.retentionId ||
		batch.revision !== source.revision || !Array.isArray(batch.rows)) return null;

	// The shared search model checks row ownership and read/retention rights
	// before matching, counting or projecting snippets.
	return { session, batch };
}

function midnight(day: string): string | null {
	if (typeof day !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(day) || day.startsWith('0000')) return null;
	const iso = day + 'T00:00:00.000Z';
	const time = Date.parse(iso);
	return Number.isFinite(time) && new Date(time).toISOString() === iso ? iso : null;
}

/** The panel searches calendar days using [from, before), both in UTC. */
export function archiveQuery(text: string, from: string, before: string) {
	if (typeof text !== 'string' || text.length > 256 || !text.trim() || /\p{Cc}/u.test(text)) {
		return { ok: false, reason: 'term' } as const;
	}
	if (from === '' && before === '') {
		return { ok: true, text: text.trim(), fromUtc: null, beforeUtc: null } as const;
	}
	const fromUtc = midnight(from);
	const beforeUtc = midnight(before);
	if (!fromUtc || !beforeUtc || fromUtc >= beforeUtc ||
		Date.parse(beforeUtc) - Date.parse(fromUtc) > MAX_RANGE_DAYS * 86_400_000) {
		return { ok: false, reason: 'range' } as const;
	}
	return { ok: true, text: text.trim(), fromUtc, beforeUtc } as const;
}
