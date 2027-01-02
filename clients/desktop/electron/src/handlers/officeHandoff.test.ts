import { describe, expect, it, vi } from "vitest";
import { OfficeHandoff, type OfficeHandoffDeps } from "./officeHandoff.js";
import type { OfficeRecovery } from "./officeRecovery.js";

// SHA-256 of the literal fixtures, independent of the handler's hash calculation.
const originalHash = "0682c5f2076f099c34cfdd15a9e063849ed437a49677e6fcc5b4198c76575be5";
const editedHash = "1fb9f4097256db2d7b1e13aff79cee44339891a31c556b9cf6093885773b3618";
const owner = { accountId: "7", serverOrigin: "https://drive.example" };
const scope = { ...owner, spaceId: 11, nodeId: 12 };
const grant = {
	status: "acquired",
	filename: "Report (2).docx",
	baseVersionId: 42,
	contentSha256: originalHash,
} as const;

function fixture(overrides: Partial<OfficeHandoffDeps> = {}) {
	const original = Buffer.from("original");
	const edited = Buffer.from("edited");
	const states: string[] = [];
	const cleanup: string[] = [];
	const recovery = {
		owner,
		save: vi.fn<OfficeRecovery["save"]>().mockResolvedValue(undefined),
		purge: vi.fn<OfficeRecovery["purge"]>().mockResolvedValue(undefined),
		settle: vi.fn<OfficeRecovery["settle"]>().mockResolvedValue(undefined),
		pending: vi.fn<OfficeRecovery["pending"]>(),
		read: vi.fn<OfficeRecovery["read"]>(),
	};
	const upload = vi.fn<OfficeHandoffDeps["upload"]>(
		async ({ operationId, baseVersionId, contentSha256 }) => ({
			status: "Saved",
			operationId,
			baseVersionId,
			contentSha256,
		}),
	);
	const deps: OfficeHandoffDeps = {
		scope,
		recovery,
		lock: async () => grant,
		authorized: async () => {
			states.push(handoff.state);
			return true;
		},
		download: async () => original,
		writeTemp: async () => {},
		edit: async () => editedHash,
		readTemp: async () => edited,
		upload,
		wipeTemp: async () => {
			cleanup.push("wipe");
		},
		unlock: async () => {
			cleanup.push("unlock");
		},
		...overrides,
	};
	const handoff = new OfficeHandoff(deps);
	return { handoff, deps, original, edited, upload, states, cleanup, recovery };
}

function gate() {
	let release!: () => void;
	const wait = new Promise<void>((resolve) => {
		release = resolve;
	});
	return { wait, release };
}

function fail(): never {
	throw new Error("private adapter detail");
}

describe("OfficeHandoff", () => {
	it("sends the verified edit against the original version and clears both buffers", async () => {
		const { handoff, deps, original, edited, upload, states, cleanup, recovery } = fixture();
		const download = vi.spyOn(deps, "download");
		let staged: string | undefined;
		deps.writeTemp = async (name, bytes) => {
			staged = [name, Buffer.from(bytes).toString()].join(" ");
		};
		let sent: unknown;
		upload.mockImplementation(async (version) => {
			states.push(handoff.state);
			sent = { ...version, bytes: Buffer.from(version.bytes).toString() };
			const { operationId, baseVersionId, contentSha256 } = version;
			return { status: "Saved", operationId, baseVersionId, contentSha256 };
		});
		expect(handoff.state).toBe("Idle");
		const pending = handoff.run();
		await expect(handoff.run()).rejects.toThrow("no longer idle");
		expect(await pending).toBe("Saved");
		expect(states).toEqual(["Locked", "Downloading", "Editing", "Uploading"]);
		expect(download).toHaveBeenCalledWith(42, expect.any(AbortSignal));
		expect(staged).toBe("Report (2).docx original");
		const [operation] = recovery.save.mock.calls[0];
		expect(operation).toEqual({
			...scope,
			operationId: expect.stringMatching(/^[a-f0-9-]{36}$/),
			baseVersionId: 42,
			baseSha256: originalHash,
			contentSha256: editedHash,
		});
		expect(sent).toEqual({
			operationId: operation.operationId,
			baseVersionId: 42,
			contentSha256: editedHash,
			bytes: "edited",
		});
		expect(recovery.save).toHaveBeenCalledBefore(upload);
		expect(recovery.settle).toHaveBeenCalledExactlyOnceWith(operation);
		expect(recovery.purge).not.toHaveBeenCalled();
		expect(original).toEqual(Buffer.alloc(original.length));
		expect(edited).toEqual(Buffer.alloc(edited.length));
		await handoff.revoke();
		expect(handoff.state).toBe("Saved");
		await expect(handoff.run()).rejects.toThrow("no longer idle");
		expect(cleanup).toEqual(["wipe", "unlock"]);
	});

	it.each(["Conflict", "Revoked"] as const)("preserves Drive's %s verdict", async (result) => {
		const { handoff, upload, cleanup, recovery } = fixture();
		upload.mockResolvedValue(result);
		expect(await handoff.run()).toBe(result);
		expect(handoff.state).toBe(result);
		expect(upload).toHaveBeenCalledTimes(1);
		expect(recovery.settle).not.toHaveBeenCalled();
		expect(recovery.purge.mock.calls).toEqual(result === "Revoked" ? [[scope]] : []);
		expect(cleanup).toEqual(["wipe", "unlock"]);
	});

	it.each(["transport", "unknown", "stale", "base", "hash", "malformed"] as const)(
		"retains the verified operation after a %s response, even through shutdown",
		async (outcome) => {
			const { handoff, upload, edited, cleanup, recovery } = fixture();
			let snapshot = "";
			recovery.save.mockImplementation(async (_, bytes) => {
				snapshot = Buffer.from(bytes).toString();
			});
			upload.mockImplementation(async ({ operationId, baseVersionId, contentSha256 }) => {
				expect(snapshot).toBe("edited");
				if (outcome === "transport") return fail();
				if (outcome === "unknown") return "Unconfirmed";
				if (outcome === "malformed") return "Saved" as never;
				return {
					status: "Saved",
					operationId: outcome === "stale" ? "old-operation" : operationId,
					baseVersionId: outcome === "base" ? 43 : baseVersionId,
					contentSha256: outcome === "hash" ? originalHash : contentSha256,
				};
			});
			await expect(handoff.run()).rejects.toThrow(/^Office handoff failed$/);
			expect(handoff.state).toBe("Failed");
			expect(edited).toEqual(Buffer.alloc(edited.length));
			expect(cleanup).toEqual(["wipe", "unlock"]);
			expect(snapshot).toBe("edited");
			await handoff.dispose();
			expect(recovery.save).toHaveBeenCalledOnce();
			expect(recovery.settle).not.toHaveBeenCalled();
			expect(recovery.purge).not.toHaveBeenCalled();
			await Promise.all([handoff.revoke(), handoff.revoke()]);
			expect(recovery.purge).toHaveBeenCalledExactlyOnceWith(scope);
		},
	);

	it("preserves a verified edit if the final authorization check is unreachable", async () => {
		let checks = 0;
		const { handoff, upload, recovery } = fixture({
			authorized: async () => (++checks === 3 ? fail() : true),
		});
		await expect(handoff.run()).rejects.toThrow(/^Office handoff failed$/);
		expect(recovery.save).toHaveBeenCalledOnce();
		expect(upload).not.toHaveBeenCalled();
		expect(recovery.purge).not.toHaveBeenCalled();
	});

	it.each(["ENOSPC", "EACCES"] as const)(
		"keeps the only verified private copy on %s and retries preservation without upload",
		async (code) => {
			const { handoff, recovery, upload, cleanup } = fixture({
				readTemp: async () => Buffer.from("edited"),
			});
			recovery.save.mockRejectedValueOnce(new Error(code)).mockRejectedValueOnce(new Error(code));
			await expect(handoff.run()).rejects.toThrow(/^Office handoff failed$/);
			expect(cleanup).toEqual(["unlock"]);
			expect(handoff.needsCleanup).toBe(true);
			await expect(handoff.dispose()).rejects.toThrow(/^Office handoff cleanup failed$/);
			expect(cleanup).toEqual(["unlock"]);
			await Promise.all([handoff.dispose(), handoff.dispose()]);
			expect(handoff.needsCleanup).toBe(false);
			expect(recovery.save).toHaveBeenCalledTimes(3);
			expect(new Set(recovery.save.mock.calls.map(([op]) => op.operationId)).size).toBe(1);
			expect(recovery.purge).not.toHaveBeenCalled();
			expect(upload).not.toHaveBeenCalled();
			expect(cleanup).toEqual(["unlock", "wipe"]);
		},
	);

	it("won't promote a changed workspace on retry and wipes it on explicit revocation", async () => {
		const { handoff, deps, recovery, cleanup, upload } = fixture();
		recovery.save.mockRejectedValueOnce(new Error("quota"));
		await expect(handoff.run()).rejects.toThrow(/^Office handoff failed$/);
		deps.readTemp = async () => Buffer.from("replaced");
		await expect(handoff.dispose()).rejects.toThrow(/^Office handoff cleanup failed$/);
		expect(cleanup).toEqual(["unlock"]);
		await handoff.revoke();
		expect(cleanup).toEqual(["unlock", "wipe"]);
		expect(recovery.purge).toHaveBeenCalledExactlyOnceWith(scope);
		expect(recovery.save).toHaveBeenCalledOnce();
		expect(upload).not.toHaveBeenCalled();
	});

	it.each(["read", "save", "upload"] as const)("drains %s on normal quit", async (step) => {
		const entered = gate();
		const resume = gate();
		const { handoff, deps, upload, cleanup, recovery } = fixture();
		if (step === "read") {
			deps.readTemp = async (signal) => {
				entered.release();
				await resume.wait;
				signal.throwIfAborted();
				return Buffer.from("edited");
			};
		} else if (step === "save") {
			recovery.save.mockImplementation(async (_, _bytes, signal) => {
				entered.release();
				await resume.wait;
				signal.throwIfAborted();
			});
		} else {
			upload.mockImplementation(async ({ operationId, baseVersionId, contentSha256 }) => {
				entered.release();
				await resume.wait;
				return { status: "Saved", operationId, baseVersionId, contentSha256 };
			});
		}
		const cancelled = expect(handoff.run()).rejects.toThrow(/^Office handoff cancelled$/);
		await entered.wait;
		const closing = handoff.dispose();
		expect(cleanup).toEqual([]);
		resume.release();
		await Promise.all([cancelled, closing]);
		expect(handoff.state).toBe("Cancelled");
		expect(cleanup).toEqual(["wipe", "unlock"]);
		expect(recovery.save).toHaveBeenCalledOnce();
		expect(upload).toHaveBeenCalledTimes(step === "upload" ? 1 : 0);
		expect(recovery.settle).not.toHaveBeenCalled();
		expect(recovery.purge).not.toHaveBeenCalled();
	});

	it("retries failed settlement without resubmitting or touching sibling operations", async () => {
		const { handoff, recovery, upload, cleanup } = fixture();
		recovery.settle.mockRejectedValueOnce(new Error("denied"));
		await expect(handoff.run()).rejects.toThrow(/^Office handoff cleanup failed$/);
		await handoff.dispose();
		expect(handoff.needsCleanup).toBe(false);
		const [op] = recovery.save.mock.calls[0];
		expect(recovery.settle.mock.calls).toEqual([[op], [op]]);
		expect(upload).toHaveBeenCalledOnce();
		expect(cleanup).toEqual(["wipe", "unlock"]);
		expect(recovery.purge).not.toHaveBeenCalled();
	});

	// Under clients/DOX.md (Offline Office recovery), a receipt settles one
	// operation and document revocation must also remove its other pending edits.
	it.each(["pending", "completed", "settle failed", "purge failed"] as const)(
		"drains the document purge when revocation joins a settlement retry (%s)",
		async (scenario) => {
			const { handoff, recovery, upload, cleanup } = fixture();
			recovery.settle.mockRejectedValueOnce(new Error("private adapter detail"));
			await expect(handoff.run()).rejects.toThrow(/^Office handoff cleanup failed$/);
			expect(handoff.needsCleanup).toBe(true);

			const entered = gate();
			const settle = gate();
			const purge = gate();
			recovery.settle.mockImplementationOnce(() => {
				entered.release();
				return scenario === "settle failed" ? settle.wait.then(fail) : settle.wait;
			});
			recovery.purge.mockImplementationOnce(() =>
				scenario === "purge failed" ? purge.wait.then(fail) : purge.wait,
			);
			const finished = vi.fn();
			const closing = handoff.dispose().finally(finished);
			await entered.wait;
			// Queue behind the settlement continuation but before the shared retry exits.
			const revoking =
				scenario === "completed" ? settle.wait.then(() => handoff.revoke()) : handoff.revoke();
			const joined = Promise.allSettled([closing, revoking.finally(finished)]);
			expect(recovery.purge).not.toHaveBeenCalled();
			settle.release();
			await new Promise<void>((resolve) => setImmediate(resolve));
			expect(finished).not.toHaveBeenCalled();
			expect(handoff.state).toBe("Revoked");
			expect(handoff.needsCleanup).toBe(true);
			expect(recovery.purge).toHaveBeenCalledExactlyOnceWith(scope);
			purge.release();

			const expected =
				scenario === "settle failed" || scenario === "purge failed"
					? { status: "rejected", reason: new Error("Office handoff cleanup failed") }
					: { status: "fulfilled", value: undefined };
			expect(await joined).toEqual([expected, expected]);
			expect(handoff.needsCleanup).toBe(scenario === "purge failed");
			await Promise.all([handoff.dispose(), handoff.revoke(), handoff.revoke()]);
			expect(handoff.needsCleanup).toBe(false);
			expect(handoff.state).toBe("Revoked");
			expect(recovery.purge.mock.calls).toEqual(
				scenario === "purge failed" ? [[scope], [scope]] : [[scope]],
			);
			const [op] = recovery.save.mock.calls[0];
			expect(recovery.settle.mock.calls).toEqual([[op], [op]]);
			expect(recovery.save).toHaveBeenCalledOnce();
			expect(upload).toHaveBeenCalledOnce();
			expect(cleanup).toEqual(["wipe", "unlock"]);
		},
	);

	it("retains an unconfirmed edit through concurrent retries of ordinary shutdown", async () => {
		const { handoff, deps, recovery, upload } = fixture();
		let snapshot: Buffer | undefined;
		recovery.save.mockImplementation(async (_, bytes) => {
			snapshot = Buffer.from(bytes);
		});
		upload.mockResolvedValueOnce("Unconfirmed");
		const unlock = vi.spyOn(deps, "unlock").mockRejectedValueOnce(new Error("busy"));
		await expect(handoff.run()).rejects.toThrow(/^Office handoff cleanup failed$/);
		expect(handoff.needsCleanup).toBe(true);
		await Promise.all([handoff.dispose(), handoff.dispose()]);
		expect(handoff.needsCleanup).toBe(false);
		expect(unlock).toHaveBeenCalledTimes(2);
		expect(recovery.save).toHaveBeenCalledOnce();
		expect(snapshot).toEqual(Buffer.from("edited"));
		expect(upload).toHaveBeenCalledOnce();
		expect(recovery.settle).not.toHaveBeenCalled();
		expect(recovery.purge).not.toHaveBeenCalled();
	});

	it.each([
		["held", "Conflict"],
		["revoked", "Revoked"],
	] as const)("leaves a %s lock alone", async (status, expected) => {
		const { handoff, states, cleanup, upload } = fixture({ lock: async () => ({ status }) });
		expect(await handoff.run()).toBe(expected);
		expect(states).toEqual([]);
		expect(cleanup).toEqual([]);
		expect(upload).not.toHaveBeenCalled();
	});

	it.each([
		"",
		"..",
		"../escape.docx",
		"..\\escape.docx",
		"sub/report.xlsx",
		"\\\\host\\share\\report.docx",
		"/rooted.odt",
		"D:relative.pptx",
		"stream:report.docx",
		"bad\0name.docx",
		"CON .docx",
		"lpt².odt",
		"~$report.docx",
		".~lock.report.docx",
		"report.docx.",
		"report.docx.exe",
	])("rejects unsafe temp name %j before download", async (filename) => {
		const download = vi.fn(fail);
		const { handoff, cleanup } = fixture({ lock: async () => ({ ...grant, filename }), download });
		await expect(handoff.run()).rejects.toThrow("Office handoff failed");
		expect(handoff.state).toBe("Failed");
		expect(download).not.toHaveBeenCalled();
		expect(cleanup).toEqual(["unlock"]);
	});

	it("does not stage a corrupt download", async () => {
		const writeTemp = vi.fn(fail);
		const { handoff, original, cleanup } = fixture({ writeTemp });
		original[0] ^= 1;
		await expect(handoff.run()).rejects.toThrow("Office handoff failed");
		expect(writeTemp).not.toHaveBeenCalled();
		expect(cleanup).toEqual(["unlock"]);
	});

	it.each([originalHash, "", "malformed"])("rejects a mismatched edit digest %j", async (hash) => {
		const { handoff, upload, cleanup, edited, recovery } = fixture({ edit: async () => hash });
		await expect(handoff.run()).rejects.toThrow("Office handoff failed");
		expect(handoff.state).toBe("Failed");
		expect(recovery.save).not.toHaveBeenCalled();
		expect(upload).not.toHaveBeenCalled();
		expect(edited).toEqual(Buffer.alloc(edited.length));
		expect(cleanup).toEqual(["wipe", "unlock"]);
	});

	it.each([1, 2, 3])("stops when policy check %i denies access", async (denyAt) => {
		let checks = 0;
		const { handoff, deps, cleanup, upload } = fixture({
			authorized: async () => ++checks !== denyAt,
		});
		const edit = vi.spyOn(deps, "edit");
		expect(await handoff.run()).toBe("Revoked");
		expect(checks).toBe(denyAt);
		expect(edit).toHaveBeenCalledTimes(denyAt === 3 ? 1 : 0);
		expect(upload).not.toHaveBeenCalled();
		expect(cleanup).toEqual(denyAt === 1 ? ["unlock"] : ["wipe", "unlock"]);
	});

	it("refuses to start after revocation", async () => {
		const lock = vi.fn(fail);
		const { handoff } = fixture({ lock });
		await handoff.revoke();
		await expect(handoff.run()).rejects.toThrow("no longer idle");
		expect(lock).not.toHaveBeenCalled();
	});

	it("wipes without waiting for the user to close the editor", async () => {
		const entered = gate();
		const close = gate();
		const { handoff, deps, cleanup, upload } = fixture({
			edit: async () => {
				entered.release();
				await close.wait;
				return editedHash;
			},
		});
		const read = vi.spyOn(deps, "readTemp");
		const pending = handoff.run();
		await entered.wait;
		await handoff.revoke();
		expect(cleanup).toEqual(["wipe", "unlock"]);
		close.release();
		expect(await pending).toBe("Revoked");
		expect(read).not.toHaveBeenCalled();
		expect(upload).not.toHaveBeenCalled();
	});

	it.each(["lock", "download", "writeTemp", "readTemp", "upload"] as const)(
		"revocation fences late %s completion and joins cleanup once",
		async (step) => {
			const entered = gate();
			const resume = gate();
			const { handoff, deps, upload, cleanup } = fixture();
			let active: AbortSignal | undefined;
			async function pause<T>(signal: AbortSignal, value: T): Promise<T> {
				active = signal;
				entered.release();
				await resume.wait;
				return value;
			}
			switch (step) {
				case "lock":
					deps.lock = (signal) => pause(signal, grant);
					break;
				case "download":
					deps.download = (_, signal) => pause(signal, Buffer.from("original"));
					break;
				case "writeTemp":
					deps.writeTemp = (_, _bytes, signal) => pause(signal, undefined);
					break;
				case "readTemp":
					deps.readTemp = (signal) => pause(signal, Buffer.from("edited"));
					break;
				case "upload":
					upload.mockImplementation(({ operationId, baseVersionId, contentSha256 }, signal) =>
						pause(signal, { status: "Saved" as const, operationId, baseVersionId, contentSha256 }),
					);
			}
			const pending = handoff.run();
			await entered.wait;
			const first = handoff.revoke();
			const second = handoff.revoke();
			expect(active?.aborted).toBe(true);
			expect(handoff.state).toBe("Revoked");
			resume.release();
			await Promise.all([first, second]);
			expect(await pending).toBe("Revoked");
			expect(handoff.state).toBe("Revoked");
			expect(upload).toHaveBeenCalledTimes(step === "upload" ? 1 : 0);
			expect(cleanup).toEqual(
				step === "lock" || step === "download" ? ["unlock"] : ["wipe", "unlock"],
			);
		},
	);

	it.each(["lock", "download", "writeTemp", "edit", "readTemp", "upload"] as const)(
		"sanitizes %s failure and releases only owned resources",
		async (step) => {
			const { handoff, cleanup } = fixture({ [step]: fail });
			await expect(handoff.run()).rejects.toThrow(/^Office handoff failed$/);
			await expect(handoff.revoke()).resolves.toBeUndefined();
			expect(handoff.state).toBe("Revoked");
			const expected = step === "download" ? ["unlock"] : ["wipe", "unlock"];
			expect(cleanup).toEqual(step === "lock" ? [] : expected);
		},
	);

	it("waits for cleanup without replaying a failed transfer on revocation", async () => {
		const entered = gate();
		const resume = gate();
		const { handoff, cleanup } = fixture({
			edit: fail,
			wipeTemp: async () => {
				entered.release();
				await resume.wait;
			},
		});
		const pending = handoff.run();
		await entered.wait;
		const settled = vi.fn();
		const revoked = handoff.revoke().then(settled);
		await new Promise<void>((resolve) => setImmediate(resolve));
		expect(settled).not.toHaveBeenCalled();
		resume.release();
		await expect(pending).rejects.toThrow(/^Office handoff failed$/);
		await revoked;
		expect(cleanup).toEqual(["unlock"]);
	});

	it("keeps revocation terminal even if Drive has answered and cleanup is pending", async () => {
		const entered = gate();
		const resume = gate();
		const { handoff, cleanup } = fixture({
			wipeTemp: async () => {
				entered.release();
				await resume.wait;
			},
		});
		const pending = handoff.run();
		await entered.wait;
		const revoked = handoff.revoke();
		resume.release();
		await revoked;
		expect(await pending).toBe("Revoked");
		expect(cleanup).toEqual(["unlock"]);
	});

	it.each(["wipeTemp", "unlock"] as const)(
		"reports %s failure after attempting both",
		async (step) => {
			const { handoff, deps } = fixture({ [step]: fail });
			const wipe = vi.spyOn(deps, "wipeTemp");
			const unlock = vi.spyOn(deps, "unlock");
			await expect(handoff.run()).rejects.toThrow(/^Office handoff cleanup failed$/);
			await expect(handoff.revoke()).rejects.toThrow(/^Office handoff cleanup failed$/);
			expect(handoff.state).toBe("Revoked");
			expect(wipe).toHaveBeenCalledTimes(step === "wipeTemp" ? 2 : 1);
			expect(unlock).toHaveBeenCalledTimes(step === "unlock" ? 2 : 1);
		},
	);
});
