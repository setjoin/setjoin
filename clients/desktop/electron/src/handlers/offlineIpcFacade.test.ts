import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { type CachedNote, NotesOfflineCache } from "./notesOfflineCache";
import type { OfficeEditor } from "./officeHandoff";
import type { OfficeRecovery } from "./officeRecovery";
import { createOfflineIpcFacade, type OfflineIpcDependencies } from "./offlineIpcFacade";
import { MAX_OFFLINE_STATUS_LISTENERS, type OfflineStatusSender } from "./offlineStatusEvents";

const clientId = "abcdef01-2345-4678-9012-000000000001";
const editedHash = "1fb9f4097256db2d7b1e13aff79cee44339891a31c556b9cf6093885773b3618";
const serverOrigin = "https://drive.example";
const privateText = "private subject, body and token".repeat(500);
const note: CachedNote = {
	id: "page",
	revision: 1,
	title: "Example",
	content: { type: "doc" },
	role: "owner",
	isShared: false,
};

function gate() {
	let release!: () => void;
	const promise = new Promise<void>((resolve) => {
		release = resolve;
	});
	return { promise, release };
}

function recoveryStore(accountId: string) {
	return {
		owner: { accountId, serverOrigin },
		save: vi.fn<OfficeRecovery["save"]>().mockResolvedValue(undefined),
		purge: vi.fn<OfficeRecovery["purge"]>().mockResolvedValue(undefined),
		settle: vi.fn<OfficeRecovery["settle"]>().mockResolvedValue(undefined),
		pending: vi.fn<OfficeRecovery["pending"]>(),
		read: vi.fn<OfficeRecovery["read"]>(),
	};
}

function editor() {
	const editing = gate();
	const wipeTemp = vi.fn<OfficeEditor["wipeTemp"]>().mockResolvedValue(undefined);
	const unlock = vi.fn<OfficeEditor["unlock"]>().mockResolvedValue(undefined);
	const deps: ReturnType<NonNullable<OfflineIpcDependencies["office"]>> = {
		serverOrigin,
		lock: async () => ({
			status: "acquired",
			filename: "Report.docx",
			baseVersionId: 1,
			contentSha256: "0682c5f2076f099c34cfdd15a9e063849ed437a49677e6fcc5b4198c76575be5",
		}),
		authorized: async () => true,
		download: async () => Buffer.from("original"),
		writeTemp: async () => {},
		edit: () => {
			editing.release();
			return new Promise<string>(() => {});
		},
		readTemp: async () => Buffer.from("edited"),
		upload: async ({ operationId, baseVersionId, contentSha256 }) => ({
			status: "Saved",
			operationId,
			baseVersionId,
			contentSha256,
		}),
		wipeTemp,
		unlock,
	};
	return { deps, wipeTemp, unlock, editing: editing.promise };
}

describe("offline IPC account lifetime", () => {
	let db: DatabaseSync;

	beforeEach(() => {
		vi.useFakeTimers();
		db = new DatabaseSync(":memory:");
	});
	afterEach(() => {
		db.close();
		vi.useRealTimers();
		vi.restoreAllMocks();
	});

	async function fixture(
		overrides: Pick<
			OfflineIpcDependencies,
			"networkCost" | "office" | "officeRecovery" | "onPurgeError"
		> = {},
	) {
		const notes = new NotesOfflineCache({
			dbExec: (_, sql, params) =>
				Number(db.prepare(sql).run(...(JSON.parse(params) as SQLInputValue[])).changes),
			dbQuery: (_, sql, params) =>
				JSON.stringify(db.prepare(sql).all(...(JSON.parse(params) as SQLInputValue[]))),
		});
		const wipe = vi.spyOn(notes, "wipeAccount");
		const readMail = vi.fn<OfflineIpcDependencies["readMail"]>().mockResolvedValue("complete");
		const flushOutbox = vi
			.fn<OfflineIpcDependencies["flushOutbox"]>()
			.mockResolvedValue("complete");
		const purgeAccount = vi
			.fn<OfflineIpcDependencies["purgeAccount"]>()
			.mockResolvedValue(undefined);
		const office = vi.fn<NonNullable<OfflineIpcDependencies["office"]>>();
		const recovery = recoveryStore("7");
		const facade = createOfflineIpcFacade({
			notes,
			readMail,
			flushOutbox,
			purgeAccount,
			networkCost: async () => "unmetered",
			now: () => 100,
			office,
			officeRecovery: (accountId) => ({ ...recovery, owner: { accountId, serverOrigin } }),
			...overrides,
		});
		const session = await facade.switchAccount("7");
		if (!session) throw new Error("Expected active session");
		return { facade, session, notes, wipe, readMail, flushOutbox, purgeAccount, office, recovery };
	}

	it("rejects aliases and unsafe identities before touching the current epoch", async () => {
		const { facade, session, wipe, purgeAccount } = await fixture();
		const aliases = ["", " ", " 7", "7 ", "7\n", "7\0", "07", "0", "-7", "+7", "7.0", "7e0"];
		const invalid = /^Invalid offline account$/;
		for (const bad of [...aliases, "0x7", "9007199254740992", "9".repeat(2000), 7, undefined, {}]) {
			await expect(facade.switchAccount(bad as string)).rejects.toThrow(invalid);
			await expect(facade.revokeAccount(bad as string)).rejects.toThrow(invalid);
		}
		expect(await facade.switchAccount("7")).toBe(session);
		expect(wipe).not.toHaveBeenCalled();
		expect(purgeAccount).not.toHaveBeenCalled();
		expect(session.putNote(note)).toBe(true);
	});

	it("keeps claims in main and projects only bounded status events to subscribers", async () => {
		const { session, flushOutbox, facade } = await fixture();
		const { handlers } = session;
		const send = vi.fn<OfflineStatusSender>();
		session.subscribe(send);
		expect(handlers.offline_mail_enqueue(clientId, privateText)).toBe(true);
		expect(handlers.offline_mail_enqueue(clientId, privateText)).toBe(false);
		expect(handlers.offline_mail_peek()).toEqual({ clientId, attempts: 0, dueAt: 100 });
		await session.updateNetwork(true);
		await handlers.offline_sync();
		const [id, , outbox] = flushOutbox.mock.calls[0];
		expect(id).toBe("7");
		const claim = outbox.markSending(clientId);
		if (!claim) throw new Error("Expected one send claim");
		expect(claim.body).toBe(privateText);
		expect(outbox.markSent(claim)).toBe(true);
		expect(handlers.offline_mail_peek()).toBeNull();
		expect(send.mock.calls).toEqual([
			["offline_status", { app: "mail", status: "queued", toast: "default" }],
			["offline_status", { app: "mail", status: "syncing", toast: null }],
			["offline_status", { app: "mail", status: "sent", toast: "success" }],
		]);
		await facade.switchAccount(null);
		expect(claim.signal.aborted).toBe(true);
	});

	it("releases listener capacity and stops delivery during a reentrant logout", async () => {
		const { facade, session } = await fixture();
		const send = vi.fn<OfflineStatusSender>();
		const remove = Array.from({ length: MAX_OFFLINE_STATUS_LISTENERS }, () =>
			session.subscribe(send),
		);
		expect(() => session.subscribe(send)).toThrow(/^Offline operation failed$/);
		for (const unsubscribe of remove) {
			unsubscribe();
			unsubscribe();
		}
		session.subscribe(() => {
			void facade.revokeAccount("7");
		});
		const unsubscribe = session.subscribe(send);
		session.handlers.offline_mail_enqueue(clientId, privateText);
		await facade.revokeAccount("7");
		expect(send).not.toHaveBeenCalled();
		unsubscribe();
		expect(() => session.subscribe(send)).toThrow(/revoked/);
	});

	it("disposes listeners, sync and Office work without purging cached data", async () => {
		const { facade, session, notes, wipe, purgeAccount, office, readMail } = await fixture();
		const read = gate();
		readMail.mockImplementationOnce(async () => {
			await read.promise;
			return "complete";
		});
		session.putNote(note);
		const handoff = editor();
		office.mockReturnValueOnce(handoff.deps);
		const open = session.handlers.offline_office_open(1, 2, "libreoffice");
		await handoff.editing;
		await session.updateNetwork(true);
		await vi.advanceTimersByTimeAsync(0);
		const [, ctx] = readMail.mock.calls[0];
		const send = vi.fn<OfflineStatusSender>();
		const stopped = vi.fn();
		session.subscribe(() => {
			void facade.dispose().then(stopped);
		});
		session.subscribe(send);
		session.handlers.offline_mail_enqueue(clientId, privateText);
		const again = facade.dispose().then(stopped);
		expect(ctx.signal.aborted).toBe(true);
		expect(ctx.fence.isCommitAllowed()).toBe(false);
		expect(() => session.putNote(note)).toThrow(/revoked/);
		expect(send).not.toHaveBeenCalled();
		expect(await open).toBe("Revoked");
		expect(handoff.wipeTemp).toHaveBeenCalledOnce();
		expect(handoff.unlock).toHaveBeenCalledOnce();
		expect(stopped).not.toHaveBeenCalled();
		read.release();
		await again;
		expect(stopped).toHaveBeenCalledTimes(2);
		expect(await facade.switchAccount("7")).toBeNull();
		expect(notes.openAccount(7).get(note.id)).toEqual(note);
		expect(wipe).not.toHaveBeenCalled();
		expect(purgeAccount).not.toHaveBeenCalled();
	});

	it("joins a purge already in progress and cancels the incoming account on dispose", async () => {
		const { facade, notes, purgeAccount } = await fixture();
		const open = vi.spyOn(notes, "openAccount");
		const purge = gate();
		purgeAccount.mockReturnValueOnce(purge.promise);
		const switched = facade.switchAccount("8");
		const stopped = vi.fn();
		const shutdown = facade.dispose().then(stopped);
		await vi.advanceTimersByTimeAsync(0);
		expect(purgeAccount.mock.calls).toEqual([["7"]]);
		expect(stopped).not.toHaveBeenCalled();
		purge.release();
		await shutdown;
		expect(await switched).toBeNull();
		expect(open).not.toHaveBeenCalled();
	});

	it("treats a truthy non-boolean network observation as offline for sync and status", async () => {
		const networkCost = vi.fn<NonNullable<OfflineIpcDependencies["networkCost"]>>();
		const { session } = await fixture({ networkCost });
		const send = vi.fn<OfflineStatusSender>();
		session.subscribe(send);
		await session.updateNetwork("false" as unknown as boolean);
		expect(networkCost).not.toHaveBeenCalled();
		expect(send.mock.calls).toEqual([
			["offline_status", { app: "mail", status: "offline", toast: "default" }],
		]);
	});

	it("keeps an earlier revocation mandatory if its first purge failed before quit", async () => {
		const { facade, purgeAccount } = await fixture();
		purgeAccount.mockRejectedValueOnce(new Error(privateText));
		await expect(facade.revokeAccount("7")).rejects.toThrow(/^Offline account transition failed$/);
		await facade.dispose();
		expect(purgeAccount.mock.calls).toEqual([["7"], ["7"]]);
		expect(await facade.switchAccount("8")).toBeNull();
	});

	it("fences immediately, waits for late work, and admits only the latest target", async () => {
		const { facade, session, notes, readMail, flushOutbox, purgeAccount } = await fixture();
		const releaseRead = gate();
		const purge = gate();
		readMail.mockImplementationOnce(async () => {
			await releaseRead.promise;
			return "revoked";
		});
		purgeAccount.mockReturnValueOnce(purge.promise);
		const oldNotes = notes.openAccount(7);
		expect(session.putNote(note)).toBe(true);
		expect(session.handlers.offline_note_get(note.id)).toEqual(note);
		session.handlers.offline_mail_enqueue(clientId, privateText);
		await session.updateNetwork(true);
		await vi.advanceTimersByTimeAsync(0);
		const [, ctx] = readMail.mock.calls[0];
		const outbox = flushOutbox.mock.calls[0][2];
		const claim = outbox.markSending(clientId);
		if (!claim) throw new Error("Expected queued mail");
		const first = facade.switchAccount("8");
		expect(ctx.signal.aborted).toBe(true);
		expect(ctx.fence.isCommitAllowed()).toBe(false);
		expect(claim.signal.aborted).toBe(true);
		expect(outbox.markSent(claim)).toBe(false);
		expect(() => oldNotes.get(note.id)).toThrow(/revoked/);
		expect(() => session.putNote(note)).toThrow(/revoked/);
		const last = facade.switchAccount("9");
		const lateRevoke = facade.revokeAccount("7");
		expect(purgeAccount).not.toHaveBeenCalled();
		releaseRead.release();
		await vi.advanceTimersByTimeAsync(0);
		expect(purgeAccount.mock.calls).toEqual([["7"]]);
		purge.release();
		expect(await first).toBeNull();
		const next = await last;
		await lateRevoke;
		await facade.revokeAccount("7");
		expect(next?.handlers.offline_mail_peek()).toBeNull();
		const reopened = await facade.switchAccount("7");
		expect(reopened?.handlers.offline_note_get(note.id)).toBeNull();
		expect(reopened?.handlers.offline_mail_enqueue(clientId, "new")).toBe(true);
		expect(() => session.handlers.offline_mail_cancel(clientId)).toThrow(/revoked/);
		expect(() => session.putNote(note)).toThrow(/revoked/);
		expect(reopened?.handlers.offline_mail_cancel(clientId)).toBe(true);
	});

	it("coalesces revocations and cancels an incoming account before opening Notes", async () => {
		const old = recoveryStore("7");
		const incoming = recoveryStore("8");
		const officeRecovery = vi
			.fn(recoveryStore)
			.mockReturnValueOnce(old)
			.mockReturnValueOnce(incoming);
		const { facade, notes, purgeAccount, wipe } = await fixture({ officeRecovery });
		const open = vi.spyOn(notes, "openAccount");
		const slow = gate();
		incoming.purge.mockReturnValueOnce(slow.promise);
		const switched = facade.switchAccount("8");
		const settled = vi.fn();
		const revoked = facade.revokeAccount("8").then(settled);
		const duplicate = facade.revokeAccount("8").then(settled);
		const retiring = facade.revokeAccount("7");
		await vi.advanceTimersByTimeAsync(0);
		expect(settled).not.toHaveBeenCalled();
		expect(officeRecovery.mock.calls).toEqual([["7"], ["8"]]);
		expect(old.purge.mock.calls).toEqual([[]]);
		expect(incoming.purge.mock.calls).toEqual([[]]);
		slow.release();
		await Promise.all([revoked, duplicate, retiring]);
		expect(await switched).toBeNull();
		expect(open).not.toHaveBeenCalled();
		expect(purgeAccount).toHaveBeenCalledOnce();
		expect(purgeAccount.mock.calls).toEqual([["7"]]);
		expect(wipe.mock.calls).toEqual([[7]]);
	});

	it("drains both owners on a partial failure and retries only the failed sweep", async () => {
		const old = recoveryStore("7");
		const incoming = recoveryStore("8");
		const officeRecovery = vi
			.fn(recoveryStore)
			.mockReturnValueOnce(old)
			.mockReturnValueOnce(incoming);
		const { facade, notes } = await fixture({ officeRecovery });
		const open = vi.spyOn(notes, "openAccount");
		const slow = gate();
		old.purge.mockRejectedValueOnce(new Error(privateText));
		incoming.purge.mockReturnValueOnce(slow.promise);
		const settled = vi.fn();
		const error = /^Offline account transition failed$/;
		const switched = expect(facade.switchAccount("8")).rejects.toThrow(error);
		const revoked = expect(facade.revokeAccount("8").finally(settled)).rejects.toThrow(error);
		await vi.advanceTimersByTimeAsync(0);
		expect(old.purge).toHaveBeenCalledOnce();
		expect(settled).not.toHaveBeenCalled();
		slow.release();
		await Promise.all([switched, revoked]);
		expect(open).not.toHaveBeenCalled();
		expect(await facade.switchAccount("8")).not.toBeNull();
		expect(old.purge.mock.calls).toEqual([[], []]);
		expect(incoming.purge.mock.calls).toEqual([[]]);
		expect(open.mock.calls).toEqual([[8]]);
	});

	// clients/DOX.md, Offline Office recovery. A previous start may have left edits
	// even for an owner that has never had a live epoch in this process.
	it("holds a fresh grant until an inactive owner's failed sweep succeeds", async () => {
		const inactive = recoveryStore("8");
		const officeRecovery = vi
			.fn(recoveryStore)
			.mockReturnValueOnce(recoveryStore("7"))
			.mockReturnValueOnce(inactive);
		const { facade, session, notes } = await fixture({ officeRecovery });
		const open = vi.spyOn(notes, "openAccount");
		const first = gate();
		const retry = gate();
		inactive.purge
			.mockImplementationOnce(async () => {
				await first.promise;
				throw new Error(privateText);
			})
			.mockRejectedValueOnce(new Error(privateText))
			.mockReturnValueOnce(retry.promise);
		const failure = { message: "Offline account transition failed", stack: undefined };
		const revoked = expect(facade.revokeAccount("8")).rejects.toMatchObject(failure);
		expect(await facade.switchAccount("7")).toBe(session);
		const denied = expect(facade.switchAccount("8")).rejects.toMatchObject(failure);
		await vi.advanceTimersByTimeAsync(0);
		expect(open).not.toHaveBeenCalled();
		expect(inactive.purge).toHaveBeenCalledOnce();
		first.release();
		await Promise.all([revoked, denied]);
		await expect(facade.switchAccount("8")).rejects.toMatchObject(failure);
		expect(open).not.toHaveBeenCalled();
		const granted = facade.switchAccount("8");
		await vi.advanceTimersByTimeAsync(0);
		expect(inactive.purge.mock.calls).toEqual([[], [], []]);
		expect(officeRecovery.mock.calls).toEqual([["7"], ["8"]]);
		expect(open).not.toHaveBeenCalled();
		retry.release();
		expect(await granted).not.toBeNull();
		expect(open.mock.calls).toEqual([[8]]);
		expect(officeRecovery.mock.calls).toEqual([["7"], ["8"], ["8"]]);
	});

	it("rechecks the latest target after joining an inactive owner's purge", async () => {
		const { facade, recovery, notes } = await fixture();
		const open = vi.spyOn(notes, "openAccount");
		const slow = gate();
		recovery.purge.mockReturnValueOnce(slow.promise);
		const revoked = facade.revokeAccount("8");
		await vi.advanceTimersByTimeAsync(0);
		const superseded = facade.switchAccount("8");
		await vi.advanceTimersByTimeAsync(0);
		expect(open).not.toHaveBeenCalled();
		const latest = facade.switchAccount("9");
		slow.release();
		await revoked;
		expect(await superseded).toBeNull();
		expect(await latest).not.toBeNull();
		expect(open.mock.calls).toEqual([[9]]);
	});

	it("refuses a foreign inactive store and retries the right owner on quit", async () => {
		const foreign = recoveryStore("9");
		const inactive = recoveryStore("8");
		const officeRecovery = vi
			.fn(recoveryStore)
			.mockReturnValueOnce(recoveryStore("7"))
			.mockReturnValueOnce(foreign)
			.mockReturnValueOnce(inactive);
		const { facade, session, notes, purgeAccount, wipe } = await fixture({ officeRecovery });
		expect(session.putNote(note)).toBe(true);
		await expect(facade.revokeAccount("8")).rejects.toThrow(/^Offline account transition failed$/);
		expect(foreign.purge).not.toHaveBeenCalled();
		await facade.dispose();
		expect(officeRecovery.mock.calls).toEqual([["7"], ["8"], ["8"]]);
		expect(inactive.purge.mock.calls).toEqual([[]]);
		expect(notes.openAccount(7).get(note.id)).toEqual(note);
		expect(wipe).not.toHaveBeenCalled();
		expect(purgeAccount).not.toHaveBeenCalled();
	});

	it("ignores an old link observation even after the same identity signs back in", async () => {
		const cost = gate();
		const { facade, session, flushOutbox } = await fixture({
			networkCost: async () => {
				await cost.promise;
				return "unmetered";
			},
		});
		const late = session.updateNetwork(true);
		await facade.revokeAccount("7");
		const next = await facade.switchAccount("7");
		if (!next) throw new Error("Expected a new session");
		cost.release();
		await expect(late).rejects.toThrow(/revoked/);
		await next.handlers.offline_sync();
		expect(flushOutbox).not.toHaveBeenCalled();
		await next.updateNetwork(true);
		await next.handlers.offline_sync();
		expect(flushOutbox).toHaveBeenCalledOnce();
		await facade.switchAccount(null);
	});

	it.each(["readMail", "flushOutbox"] as const)("sweeps on %s revocation", async (work) => {
		const f = await fixture();
		f[work].mockResolvedValueOnce("revoked");
		f.session.putNote(note);
		await f.session.updateNetwork(true);
		await vi.advanceTimersByTimeAsync(0);
		expect(f.wipe.mock.calls).toEqual([[7]]);
		expect(f.purgeAccount.mock.calls).toEqual([["7"]]);
		expect(() => f.session.handlers.offline_mail_peek()).toThrow(/revoked/);
		if (work === "flushOutbox") expect(f.readMail).not.toHaveBeenCalled();
	});

	it.each([
		["readMail", "revoked"],
		["flushOutbox", "revoked"],
		["readMail", "retry"],
		["flushOutbox", "retry"],
	] as const)("drains a late %s %s on quit and purges only on denial", async (work, result) => {
		const f = await fixture();
		const { deps } = editor();
		deps.edit = async () => editedHash;
		const upload = vi.fn<OfficeEditor["upload"]>().mockResolvedValue("Unconfirmed");
		f.office.mockReturnValueOnce({ ...deps, upload });
		await expect(f.session.handlers.offline_office_open(11, 12, "libreoffice")).rejects.toThrow(
			/^Offline Office operation failed$/,
		);
		expect(f.recovery.save).toHaveBeenCalledOnce();
		expect(f.session.putNote(note)).toBe(true);
		const reply = gate();
		f[work].mockReturnValueOnce(reply.promise.then(() => result));
		await f.session.updateNetwork(true);
		await vi.advanceTimersByTimeAsync(0);
		const [, ctx] = f[work].mock.calls[0];
		const stopped = vi.fn();
		const shutdown = f.facade.dispose().then(stopped);
		expect(ctx.signal.aborted).toBe(true);
		await vi.advanceTimersByTimeAsync(0);
		expect(stopped).not.toHaveBeenCalled();
		expect(f.recovery.purge).not.toHaveBeenCalled();
		reply.release();
		await shutdown;
		const denied = result === "revoked";
		expect(f.purgeAccount.mock.calls).toEqual(denied ? [["7"]] : []);
		expect(f.wipe.mock.calls).toEqual(denied ? [[7]] : []);
		expect(f.recovery.purge.mock.calls).toEqual(denied ? [[]] : []);
		expect(f.notes.openAccount(7).get(note.id)).toEqual(denied ? null : note);
		expect(f.recovery.settle).not.toHaveBeenCalled();
		expect(upload).toHaveBeenCalledOnce();
		expect(f[work]).toHaveBeenCalledOnce();
		if (work === "flushOutbox") expect(f.readMail).not.toHaveBeenCalled();
	});

	it("keeps a late adapter denial mandatory across a failed shutdown sweep", async () => {
		const { facade, session, readMail, recovery } = await fixture();
		const reply = gate();
		readMail.mockReturnValueOnce(reply.promise.then(() => "revoked" as const));
		recovery.purge.mockRejectedValueOnce(new Error(privateText));
		await session.updateNetwork(true);
		await vi.advanceTimersByTimeAsync(0);
		const shutdown = facade.dispose();
		reply.release();
		await expect(shutdown).rejects.toMatchObject({
			message: "Offline account transition failed",
			stack: undefined,
		});
		await facade.dispose();
		expect(recovery.purge.mock.calls).toEqual([[], []]);
		expect(await facade.switchAccount("7")).toBeNull();
	});

	it("does not apply the old adapter's denial to a pending new grant for the same ID", async () => {
		const { facade, session, flushOutbox, purgeAccount, recovery } = await fixture();
		const reply = gate();
		flushOutbox.mockReturnValueOnce(reply.promise.then(() => "revoked" as const));
		await session.updateNetwork(true);
		await vi.advanceTimersByTimeAsync(0);
		const superseded = facade.switchAccount("8");
		const fresh = facade.switchAccount("7");
		reply.release();
		expect(await superseded).toBeNull();
		const current = await fresh;
		expect(current).not.toBe(session);
		expect(current?.putNote(note)).toBe(true);
		expect(() => session.putNote(note)).toThrow(/revoked/);
		expect(purgeAccount.mock.calls).toEqual([["7"]]);
		expect(recovery.purge.mock.calls).toEqual([[]]);
	});

	it.each(["purgeAccount", "wipeAccount", "handoff.revoke"])(
		"reports background %s failure once and keeps the account fenced even if reporting throws",
		async (source) => {
			const onPurgeError = vi.fn(() => {
				throw new Error("Observer failed");
			});
			const f = await fixture({ onPurgeError });
			let failedOpen: Promise<void> | undefined;
			if (source === "purgeAccount") {
				f.purgeAccount.mockRejectedValueOnce(new Error(privateText));
			} else if (source === "wipeAccount") {
				f.wipe.mockImplementationOnce(() => {
					throw new Error(privateText);
				});
			} else {
				const handoff = editor();
				handoff.wipeTemp.mockRejectedValueOnce(new Error(privateText));
				f.office.mockReturnValueOnce(handoff.deps);
				const open = f.session.handlers.offline_office_open(1, 2, "libreoffice");
				failedOpen = expect(open).rejects.toThrow(/^Offline Office operation failed$/);
				await handoff.editing;
			}
			f.readMail.mockResolvedValueOnce("revoked");
			await f.session.updateNetwork(true);
			await vi.advanceTimersByTimeAsync(0);
			await failedOpen;
			expect(onPurgeError.mock.calls).toEqual([["7"]]);
			expect(() => f.session.handlers.offline_mail_peek()).toThrow(/revoked/);
			await f.facade.revokeAccount("7");
			expect(f.wipe.mock.calls).toEqual([[7], [7]]);
			expect(await f.facade.switchAccount("8")).not.toBeNull();
		},
	);

	it("joins every editor wipe even after a synchronous failure", async () => {
		const { facade, session, office, wipe, purgeAccount } = await fixture();
		const first = editor();
		const last = editor();
		const slow = gate();
		first.wipeTemp.mockImplementationOnce(() => {
			throw new Error(privateText);
		});
		last.wipeTemp.mockReturnValueOnce(slow.promise);
		office.mockReturnValueOnce(first.deps).mockReturnValueOnce(last.deps);
		const open = session.handlers.offline_office_open;
		const failed = expect(open(1, 2, "libreoffice")).rejects.toThrow(
			/^Offline Office operation failed$/,
		);
		const revoked = open(1, 3, "libreoffice");
		await Promise.all([first.editing, last.editing]);
		const settled = vi.fn();
		const changed = facade.switchAccount("8").finally(settled);
		await failed;
		expect(first.unlock).toHaveBeenCalledOnce();
		expect(last.wipeTemp).toHaveBeenCalledOnce();
		expect(settled).not.toHaveBeenCalled();
		slow.release();
		await expect(changed).rejects.toThrow(/^Offline account transition failed$/);
		expect(await revoked).toBe("Revoked");
		expect(last.unlock).toHaveBeenCalledOnce();
		expect(wipe).toHaveBeenCalledWith(7);
		expect(purgeAccount).toHaveBeenCalledWith("7");
		expect(await facade.switchAccount("8")).not.toBeNull();
		expect(first.wipeTemp).toHaveBeenCalledTimes(2);
		expect(first.unlock).toHaveBeenCalledOnce();
		expect(last.wipeTemp).toHaveBeenCalledOnce();
	});

	it("keeps admission closed after storage errors and retries a sanitized purge", async () => {
		const { session, facade, wipe, purgeAccount, notes } = await fixture();
		const open = vi.spyOn(notes, "openAccount");
		wipe.mockImplementationOnce(() => {
			throw new Error(privateText);
		});
		purgeAccount.mockRejectedValueOnce(new Error(privateText));
		await expect(facade.switchAccount("8")).rejects.toMatchObject({
			message: "Offline account transition failed",
			stack: undefined,
		});
		expect(open).not.toHaveBeenCalled();
		expect(() => session.handlers.offline_note_get("page")).toThrow(/revoked/);
		await facade.revokeAccount("7");
		expect(wipe.mock.calls).toEqual([[7], [7]]);
		expect(purgeAccount.mock.calls).toEqual([["7"], ["7"]]);
		expect(await facade.switchAccount("8")).not.toBeNull();
	});

	it("requires main to enable Office and emits only the Drive conflict projection", async () => {
		const disabled = await fixture({ office: undefined });
		const open = disabled.session.handlers.offline_office_open;
		await expect(open(1, 2, "libreoffice")).rejects.toThrow(/^Invalid offline Office request$/);
		await disabled.facade.switchAccount(null);
		const unsafe = await fixture({ officeRecovery: undefined });
		const blocked = unsafe.session.handlers.offline_office_open(1, 2, "libreoffice");
		await expect(blocked).rejects.toThrow(/Invalid/);
		expect(unsafe.office).not.toHaveBeenCalled();
		await unsafe.facade.switchAccount(null);
		const { session, office } = await fixture();
		const send = vi.fn<OfflineStatusSender>();
		session.subscribe(send);
		const foreign = editor().deps;
		const lock = vi.spyOn(foreign, "lock");
		office.mockReturnValueOnce({ ...foreign, serverOrigin: "https://other.example" });
		await expect(session.handlers.offline_office_open(1, 2, "libreoffice")).rejects.toThrow(
			/^Offline Office operation failed$/,
		);
		expect(lock).not.toHaveBeenCalled();
		office.mockReturnValueOnce({ ...editor().deps, lock: async () => ({ status: "held" }) });
		expect(await session.handlers.offline_office_open(1, 2, "libreoffice")).toBe("Conflict");
		expect(send.mock.calls).toEqual([
			["offline_status", { app: "drive", status: "conflict", toast: "danger" }],
		]);
	});

	it.each(["switch", "revoke", "quit"] as const)(
		"carries the main identity and retains a completed ambiguous edit only on quit (%s)",
		async (action) => {
			const { facade, session, office, recovery } = await fixture();
			const { deps } = editor();
			deps.edit = async () => editedHash;
			deps.upload = async () => "Unconfirmed";
			office.mockReturnValueOnce(deps);
			const opening = session.handlers.offline_office_open(11, 12, "libreoffice");
			await expect(opening).rejects.toMatchObject({
				message: "Offline Office operation failed",
				stack: undefined,
			});
			expect(recovery.save.mock.calls[0][0]).toMatchObject({
				accountId: "7",
				serverOrigin,
				spaceId: 11,
				nodeId: 12,
				baseVersionId: 1,
				contentSha256: editedHash,
			});
			expect(recovery.settle).not.toHaveBeenCalled();
			expect(recovery.purge).not.toHaveBeenCalled();
			if (action === "quit") await facade.dispose();
			if (action === "switch") await facade.switchAccount("8");
			if (action === "revoke") await facade.revokeAccount("7");
			expect(recovery.purge.mock.calls).toEqual(action === "quit" ? [] : [[]]);
		},
	);

	it("joins a late writer and holds admission until purge succeeds", async () => {
		const { facade, session, office, recovery } = await fixture();
		const { deps, unlock, wipeTemp } = editor();
		deps.edit = async () => editedHash;
		const upload = vi.spyOn(deps, "upload");
		office.mockReturnValueOnce(deps);
		const entered = gate();
		const late = gate();
		recovery.save.mockImplementationOnce(async () => {
			entered.release();
			await late.promise;
		});
		recovery.purge.mockResolvedValueOnce(undefined).mockRejectedValueOnce(new Error(privateText));
		const pending = session.handlers.offline_office_open(11, 12, "libreoffice");
		await entered.promise;
		const changed = facade.switchAccount("8");
		expect(recovery.save.mock.calls[0][2].aborted).toBe(true);
		expect(recovery.purge).not.toHaveBeenCalled();
		expect(() => session.handlers.offline_mail_peek()).toThrow(/revoked/);
		late.release();
		expect(await pending).toBe("Revoked");
		await expect(changed).rejects.toThrow(/^Offline account transition failed$/);
		expect(await facade.switchAccount("8")).not.toBeNull();
		expect(recovery.purge.mock.calls).toEqual([
			[{ serverOrigin, accountId: "7", spaceId: 11, nodeId: 12 }],
			[],
			[],
		]);
		expect(upload).not.toHaveBeenCalled();
		expect(wipeTemp).toHaveBeenCalledOnce();
		expect(unlock).toHaveBeenCalledOnce();
	});

	it("fences same-document editors on a positive denial and leaves other nodes alone", async () => {
		const { session, office, recovery } = await fixture();
		const active = editor();
		const sibling = editor();
		const denied = editor();
		denied.deps.lock = async () => ({ status: "revoked" });
		office
			.mockReturnValueOnce(active.deps)
			.mockReturnValueOnce(sibling.deps)
			.mockReturnValueOnce(denied.deps);
		const open = session.handlers.offline_office_open;
		const first = open(11, 12, "libreoffice");
		const other = open(11, 13, "libreoffice");
		await Promise.all([active.editing, sibling.editing]);
		expect(await open(11, 12, "libreoffice")).toBe("Revoked");
		expect(await first).toBe("Revoked");
		expect(active.wipeTemp).toHaveBeenCalledOnce();
		expect(sibling.wipeTemp).not.toHaveBeenCalled();
		const scope = { accountId: "7", serverOrigin, spaceId: 11, nodeId: 12 };
		expect(recovery.purge.mock.calls).toEqual([[scope], [scope]]);
		office.mockReturnValueOnce(denied.deps);
		expect(await open(11, 13, "libreoffice")).toBe("Revoked");
		expect(await other).toBe("Revoked");
		expect(sibling.wipeTemp).toHaveBeenCalledOnce();
	});

	it("upgrades a shutdown in progress to a purge when access is revoked", async () => {
		const { facade, session, office, recovery } = await fixture();
		const { deps } = editor();
		const uploading = gate();
		const late = gate();
		deps.edit = async () => editedHash;
		deps.upload = async ({ operationId, baseVersionId, contentSha256 }) => {
			uploading.release();
			await late.promise;
			return { status: "Saved", operationId, baseVersionId, contentSha256 };
		};
		office.mockReturnValueOnce(deps);
		const pending = session.handlers.offline_office_open(11, 12, "libreoffice");
		await uploading.promise;
		const quit = facade.dispose();
		const revoked = facade.revokeAccount("7");
		late.release();
		await Promise.all([quit, revoked]);
		expect(await pending).toBe("Revoked");
		expect(recovery.settle).not.toHaveBeenCalled();
		expect(recovery.purge).toHaveBeenLastCalledWith();
	});

	it("sweeps a completed failed preservation on switch without retrying an upload", async () => {
		const { facade, session, office, recovery } = await fixture();
		const { deps, wipeTemp, unlock } = editor();
		deps.edit = async () => editedHash;
		const upload = vi.spyOn(deps, "upload");
		office.mockReturnValueOnce(deps);
		recovery.save.mockRejectedValueOnce(new Error(privateText));
		await expect(session.handlers.offline_office_open(11, 12, "libreoffice")).rejects.toThrow(
			/^Offline Office operation failed$/,
		);
		expect(wipeTemp).not.toHaveBeenCalled();
		await facade.switchAccount("8");
		expect(recovery.save).toHaveBeenCalledOnce();
		expect(upload).not.toHaveBeenCalled();
		expect(wipeTemp).toHaveBeenCalledOnce();
		expect(unlock).toHaveBeenCalledOnce();
		expect(recovery.purge).toHaveBeenLastCalledWith();
	});

	it("rejects untrusted inputs and never forwards arbitrary adapter diagnostics", async () => {
		const { session, office } = await fixture();
		const { offline_mail_enqueue: enqueue, offline_office_open: open } = session.handlers;
		expect(() => enqueue(privateText, privateText)).toThrow(/^Offline operation failed$/);
		const foreign = { ...note, accountId: 8 };
		expect(() => session.putNote(foreign)).toThrow(/^Offline operation failed$/);
		await expect(open(1, -1, "libreoffice")).rejects.toThrow(/^Invalid offline Office request$/);
		await expect(open(1, 2, privateText)).rejects.toThrow(/Invalid/);
		expect(office).not.toHaveBeenCalled();
		office.mockImplementation(() => {
			throw new Error(privateText);
		});
		await expect(open(1, 2, "libreoffice")).rejects.toMatchObject({
			message: "Offline Office operation failed",
			stack: undefined,
		});
		expect(office.mock.calls).toEqual([["7", 1, 2, "libreoffice"]]);
	});
});
