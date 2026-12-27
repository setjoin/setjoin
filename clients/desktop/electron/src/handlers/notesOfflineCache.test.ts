import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { NativeBinding } from "../native";
import { type CachedNote, NotesOfflineCache } from "./notesOfflineCache";

function page(overrides: Partial<CachedNote> = {}): CachedNote {
	return {
		id: "page-1",
		revision: 1,
		title: "Project",
		content: { type: "doc", content: [{ type: "text", text: "Draft" }] },
		role: "owner",
		isShared: false,
		...overrides,
	};
}

function size(note: CachedNote): number {
	return Buffer.byteLength(JSON.stringify(note));
}

describe("NotesOfflineCache", () => {
	let db: DatabaseSync;
	let binding: Pick<NativeBinding, "dbExec" | "dbQuery">;
	let cache: NotesOfflineCache;

	beforeEach(() => {
		db = new DatabaseSync(":memory:");
		binding = {
			dbExec(store, sql, params) {
				expect(store).toBe("notes");
				return Number(db.prepare(sql).run(...(JSON.parse(params) as SQLInputValue[])).changes);
			},
			dbQuery(store, sql, params) {
				expect(store).toBe("notes");
				return JSON.stringify(db.prepare(sql).all(...(JSON.parse(params) as SQLInputValue[])));
			},
		};
		cache = new NotesOfflineCache(binding);
	});

	afterEach(() => db.close());

	it.each([0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, "1", null])(
		"rejects invalid account and revision %s without changing cached pages",
		(input) => {
			const invalid = input as number;
			const account = cache.openAccount(1);
			expect(account.put(page())).toBe(true);
			expect(() => cache.openAccount(invalid)).toThrow(RangeError);
			expect(() => cache.wipeAccount(invalid)).toThrow(RangeError);
			expect(() => account.put(page({ revision: invalid }))).toThrow(RangeError);
			expect(account.get("page-1")).toEqual(page());
		},
	);

	it("isolates identical page IDs and returned objects across accounts and reopen", () => {
		const first = cache.openAccount(12);
		const second = cache.openAccount(21);
		const original = page({ revision: 9 });
		expect(first.put(original)).toBe(true);
		original.content.content = [];
		expect(second.get(original.id)).toBeNull();
		const other = page({ title: "Other account" });
		expect(second.put(other)).toBe(true);
		const read = first.get(original.id);
		expect(read).toEqual(page({ revision: 9 }));
		if (read) read.content.content = [];
		const reopened = new NotesOfflineCache(binding);
		expect(reopened.openAccount(12).get(original.id)).toEqual(page({ revision: 9 }));
		expect(reopened.openAccount(21).get(original.id)).toEqual(other);
		expect(second.get("' OR 1=1 --")).toBeNull();
	});

	it("rejects non-object pages before checking account tags", () => {
		const account = cache.openAccount(1);
		for (const input of [null, undefined, "note", 1, false, () => {}]) {
			expect(() => account.put(input as unknown as CachedNote)).toThrow(
				new TypeError("Invalid offline note"),
			);
		}
	});

	it("rejects a foreign account tag even when the page ID is valid", () => {
		const account = cache.openAccount(1);
		const foreign = { ...page(), accountId: 2 };
		const conflicting = { ...page(), accountId: 1, account_id: 2 };
		expect(() => account.put(foreign)).toThrow(/mismatch/);
		expect(() => account.put(conflicting)).toThrow(/mismatch/);
		expect(account.get("page-1")).toBeNull();
		expect(cache.openAccount(2).get("page-1")).toBeNull();
	});

	it("rejects empty identities and malformed access flags before storage", () => {
		const account = cache.openAccount(1);
		expect(() => account.put(page({ id: " " }))).toThrow();
		expect(() => account.get("")).toThrow();
		expect(() => account.put(page({ isShared: undefined }))).toThrow();
		expect(() => account.put(page({ role: undefined }))).toThrow();
		expect(account.get("page-1")).toBeNull();
	});

	it("preserves private provenance but never caches live mail details", () => {
		const account = cache.openAccount(1);
		const ref = { id: "ref", subject: "Live subject", messageId: 42 };
		const note = page({
			mail_ref: ref,
			mailRefs: [ref],
			import_origin: { source: "outlook" },
			importOrigin: {
				source: "outlook",
				sourceCreatedAt: null,
				sourceModifiedAt: null,
				lastImportedRevision: 1,
				lastImportBatchId: null,
			},
		});
		expect(account.put(note)).toBe(true);
		expect(account.get(note.id)).toEqual({
			...note,
			mail_ref: { id: "ref" },
			mailRefs: [{ id: "ref" }],
		});
		expect(db.prepare("SELECT payload FROM notes_offline_pages").get()?.payload).not.toContain(
			"Live subject",
		);
	});

	it("rejects invalid limits", () => {
		expect(() => new NotesOfflineCache(binding, { maxBytes: -1 })).toThrow(RangeError);
		expect(() => new NotesOfflineCache(binding, { maxEntries: 0.5 })).toThrow(RangeError);
		expect(() => new NotesOfflineCache(binding, { maxEntryBytes: NaN })).toThrow(RangeError);
	});

	it("detects a mismatched stored revision", () => {
		const account = cache.openAccount(1);
		account.put(page());
		db.prepare("UPDATE notes_offline_pages SET revision = 2 WHERE account_id = ? AND page_id = ?")
			.run(1, "page-1");
		expect(() => account.get("page-1")).toThrow(/Inconsistent/);
	});

	it.each([
		{ role: "owner", isShared: true },
		{ role: "editor", isShared: true },
		{ role: "viewer", isShared: true },
		{ role: "viewer", isShared: false },
	] as const)("strips owner fields before budgeting and storage for %o", (access) => {
		const clean = page(access);
		const account = new NotesOfflineCache(binding, { maxEntryBytes: size(clean) }).openAccount(1);
		const ref = { id: "private" };
		const input = {
			...clean,
			mail_ref: ref,
			mailRefs: [ref],
			import_origin: { source: "private" },
			content: { ...clean.content, mail_ref: ref, importOrigin: "private" },
		};
		expect(account.put(input)).toBe(true);
		expect(account.get(clean.id)).toEqual(clean);
		const row = db.prepare("SELECT payload FROM notes_offline_pages").get();
		expect(JSON.parse(String(row?.payload))).toEqual(clean);
		expect(input.content.mail_ref).toEqual(ref);
	});

	it("only replaces a page with a strictly newer revision, including after reopen", () => {
		const account = cache.openAccount(1);
		expect(account.put(page({ revision: 3, mail_ref: { id: "ref" } }))).toBe(true);
		const next = page({ revision: 5, isShared: true, title: "New" });
		expect(account.put(next)).toBe(true);
		const reopened = new NotesOfflineCache(binding).openAccount(1);
		expect(reopened.put(page({ revision: 4 }))).toBe(false);
		expect(reopened.put(page({ revision: 5 }))).toBe(false);
		expect(reopened.get(next.id)).toEqual(next);
		expect(reopened.put(page({ id: "other" }))).toBe(true);
	});

	it("counts serialized UTF-8 bytes and refuses oversized entries without replacing data", () => {
		const exact = page({ title: "界" });
		const account = new NotesOfflineCache(binding, { maxEntryBytes: size(exact) }).openAccount(1);
		expect(account.put(exact)).toBe(true);
		expect(account.put(page({ title: "界a", revision: 2 }))).toBe(false);
		expect(account.get(exact.id)).toEqual(exact);
	});

	it("charges replacements only once and enforces aggregate bytes per account", () => {
		const first = page();
		const second = page({ id: "page-2" });
		cache = new NotesOfflineCache(binding, { maxBytes: size(first) + size(second) });
		const account = cache.openAccount(1);
		expect(account.put(first)).toBe(true);
		expect(account.put(second)).toBe(true);
		const larger = page({ revision: 2, title: "Project+" });
		expect(account.put(larger)).toBe(false);
		expect(account.get(first.id)).toEqual(first);
		expect(cache.openAccount(2).put(larger)).toBe(true);
		expect(account.put({ ...second, revision: 2, title: "" })).toBe(true);
		expect(account.put(larger)).toBe(true);
	});

	it("caps entries independently and allows updates at capacity", () => {
		cache = new NotesOfflineCache(binding, { maxEntries: 1 });
		const account = cache.openAccount(1);
		expect(account.put(page())).toBe(true);
		expect(account.put(page({ id: "other" }))).toBe(false);
		expect(account.put(page({ revision: 2 }))).toBe(true);
		expect(account.get("other")).toBeNull();
		expect(cache.openAccount(2).put(page())).toBe(true);
	});

	it("wipes only the revoked account and fences late replies even after a new login", () => {
		const first = cache.openAccount(1);
		const pending = new NotesOfflineCache(binding).openAccount(1);
		const other = cache.openAccount(2);
		first.put(page({ revision: 5 }));
		first.put(page({ id: "shared", isShared: true }));
		other.put(page());
		cache.wipeAccount(1);
		cache.wipeAccount(1);
		const fresh = cache.openAccount(1);
		expect(fresh.get("page-1")).toBeNull();
		expect(fresh.get("shared")).toBeNull();
		expect(fresh.put(page())).toBe(true);
		expect(() => first.get("page-1")).toThrow(/revoked/);
		expect(() => pending.put(page({ revision: 6 }))).toThrow(/revoked/);
		expect(fresh.get("page-1")).toEqual(page());
		expect(other.get("page-1")).toEqual(page());
	});

	it("rolls back a failed wipe and blocks the account until a successful retry", () => {
		const account = cache.openAccount(1);
		account.put(page());
		account.put(page({ id: "page-2" }));
		db.exec(`CREATE TRIGGER fail_wipe AFTER DELETE ON notes_offline_pages
			WHEN (SELECT count(*) FROM notes_offline_pages) = 0
			BEGIN SELECT raise(ABORT, 'wipe failed'); END`);
		expect(() => cache.wipeAccount(1)).toThrow(/wipe failed/);
		expect(db.prepare("SELECT count(*) AS n FROM notes_offline_pages").get()?.n).toBe(2);
		expect(() => account.get("page-1")).toThrow(/revoked/);
		expect(() => cache.openAccount(1)).toThrow(/pending/);
		expect(() => new NotesOfflineCache(binding).openAccount(1)).toThrow(/pending/);
		db.exec("DROP TRIGGER fail_wipe");
		cache.wipeAccount(1);
		expect(cache.openAccount(1).get("page-1")).toBeNull();
	});
});
