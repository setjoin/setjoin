import type { components } from "../../../../../webmail/src/lib/edge/schema";
import type { NativeBinding } from "../native";

type Page = components["schemas"]["Notes.NotePage"];
type MailReference = Pick<components["schemas"]["Notes.NoteMailRef"], "id">;
type NotesStore = Pick<NativeBinding, "dbExec" | "dbQuery">;

/** Offline reading projection. Resolving a mail reference always requires live authorization. */
export type CachedNote = Pick<
	Page,
	"id" | "revision" | "title" | "content" | "role" | "isShared"
> & {
	mail_ref?: MailReference;
	import_origin?: Record<string, unknown>;
	mailRefs?: readonly MailReference[];
	importOrigin?: Page["importOrigin"];
};

export interface NotesCacheLimits {
	maxEntries: number;
	maxEntryBytes: number;
	maxBytes: number;
}

const STORE = "notes";
// All handles over the same native binding share the logout fence. A null
// session blocks reopening after a storage failure until the wipe is retried.
const sessionsByStore = new WeakMap<NotesStore, Map<number, symbol | null>>();

const SCHEMA = `CREATE TABLE IF NOT EXISTS notes_offline_pages (
	account_id INTEGER NOT NULL CHECK (account_id > 0),
	page_id TEXT NOT NULL,
	revision INTEGER NOT NULL CHECK (revision > 0),
	payload TEXT NOT NULL,
	bytes INTEGER GENERATED ALWAYS AS (length(CAST(payload AS BLOB))) STORED,
	PRIMARY KEY (account_id, page_id)
) WITHOUT ROWID`;

// Exclude the replaced row from both budgets. Refuse overflow without evicting
// other pages or losing their revision fences. SQLite serializes this entire write.
const PUT = `INSERT INTO notes_offline_pages (account_id, page_id, revision, payload)
	SELECT ?, ?, ?, ? FROM (
		SELECT count(*) AS entries, coalesce(sum(bytes), 0) AS used
		FROM notes_offline_pages WHERE account_id = ? AND page_id <> ?
	) WHERE entries < ? AND used <= ?
	ON CONFLICT (account_id, page_id) DO UPDATE SET
		revision = excluded.revision, payload = excluded.payload
	WHERE account_id = excluded.account_id AND revision < excluded.revision`;

function positive(value: number): number {
	if (!Number.isSafeInteger(value) || value <= 0) {
		throw new RangeError("Expected a positive integer");
	}
	return value;
}

function checkId(id: string): void {
	if (typeof id !== "string" || !id || id.trim() !== id || id.includes("\0")) {
		throw new TypeError("Invalid note identifier");
	}
}

function reference({ id }: MailReference): MailReference {
	checkId(id);
	return { id };
}

function snapshot(page: CachedNote, accountId: number): CachedNote {
	if (page === null || typeof page !== "object") throw new TypeError("Invalid offline note");
	if (
		("accountId" in page && page.accountId !== accountId) ||
		("account_id" in page && page.account_id !== accountId)
	) {
		throw new Error("Notes account mismatch");
	}
	const { id, revision, title, content, role, isShared } = page;
	checkId(id);
	positive(revision);
	if (
		typeof title !== "string" ||
		!content ||
		typeof content !== "object" ||
		Array.isArray(content) ||
		typeof isShared !== "boolean" ||
		(role !== "owner" && role !== "editor" && role !== "viewer")
	) {
		throw new TypeError("Invalid offline note");
	}
	const note: CachedNote = { id, revision, title, content, role, isShared };
	if (!isShared && role === "owner") {
		if (page.mail_ref) note.mail_ref = reference(page.mail_ref);
		if (page.mailRefs) note.mailRefs = page.mailRefs.map(reference);
		if (page.import_origin) note.import_origin = page.import_origin;
		if (page.importOrigin) note.importOrigin = page.importOrigin;
	}
	return note;
}

function stripOwnerFields(key: string, value: unknown): unknown {
	switch (key) {
		case "mail_ref":
		case "mail_refs":
		case "mailRef":
		case "mailRefs":
		case "import_origin":
		case "importOrigin":
			return undefined;
		default:
			return value;
	}
}

/**
 * One main-process cache per dedicated, already-open native Notes SQLCipher store.
 * Keep the store isolated from renderer SQL IPC. Only the authenticated session
 * owner opens handles and calls wipeAccount on logout or access revocation.
 */
export class NotesOfflineCache {
	readonly #db: NotesStore;
	readonly #limits: NotesCacheLimits;
	readonly #sessions: Map<number, symbol | null>;

	constructor(db: NotesStore, limits: Partial<NotesCacheLimits> = {}) {
		this.#db = db;
		this.#limits = {
			maxEntries: positive(limits.maxEntries ?? 512),
			maxEntryBytes: positive(limits.maxEntryBytes ?? 512 * 1024),
			maxBytes: positive(limits.maxBytes ?? 16 * 1024 * 1024),
		};
		db.dbExec(STORE, SCHEMA, "[]");
		this.#sessions = sessionsByStore.get(db) ?? new Map<number, symbol | null>();
		sessionsByStore.set(db, this.#sessions);
	}

	/** Capture this handle before fetching pages so late replies cannot cross a wipe. */
	openAccount(accountId: number) {
		positive(accountId);
		const current = this.#sessions.get(accountId);
		if (current === null) throw new Error("Notes wipe pending");
		const session = current ?? Symbol();
		this.#sessions.set(accountId, session);
		const checkSession = () => {
			if (this.#sessions.get(accountId) !== session) throw new Error("Notes session revoked");
		};
		const { maxEntries, maxEntryBytes, maxBytes } = this.#limits;
		return {
			/** Returns false for duplicate, stale or over-budget pages. */
			put: (page: CachedNote): boolean => {
				checkSession();
				const note = snapshot(page, accountId);
				const shared = note.isShared || note.role !== "owner";
				const payload = JSON.stringify(note, shared ? stripOwnerFields : undefined);
				const bytes = Buffer.byteLength(payload);
				if (bytes > maxEntryBytes || bytes > maxBytes) return false;
				const params = [
					accountId,
					note.id,
					note.revision,
					payload,
					accountId,
					note.id,
					maxEntries,
					maxBytes - bytes,
				];
				checkSession();
				return this.#db.dbExec(STORE, PUT, JSON.stringify(params)) === 1;
			},
			get: (pageId: string): CachedNote | null => {
				checkSession();
				checkId(pageId);
				const result = this.#db.dbQuery(
					STORE,
					`SELECT account_id, payload, revision FROM notes_offline_pages
					 WHERE account_id = ? AND page_id = ? AND bytes <= ?`,
					JSON.stringify([accountId, pageId, Math.min(maxEntryBytes, maxBytes)]),
				);
				const [row]: { account_id: number; payload: string; revision: number }[] = JSON.parse(result);
				if (!row) return null;
				const note = snapshot(JSON.parse(row.payload), accountId);
				if (row.account_id !== accountId || note.id !== pageId || note.revision !== row.revision) {
					throw new Error("Inconsistent cached note");
				}
				return note;
			},
		};
	}

	/** A failed DELETE leaves the account blocked until the caller retries successfully. */
	wipeAccount(accountId: number): void {
		positive(accountId);
		this.#sessions.set(accountId, null);
		this.#db.dbExec(
			STORE,
			"DELETE FROM notes_offline_pages WHERE account_id = ?",
			JSON.stringify([accountId]),
		);
		this.#sessions.delete(accountId);
	}
}
