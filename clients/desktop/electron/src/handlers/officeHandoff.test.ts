import { describe, expect, it, vi } from "vitest";
import { OfficeHandoff, type OfficeHandoffDeps } from "./officeHandoff.js";

// SHA-256 of the literal fixtures, independent of the handler's hash calculation.
const originalHash = "0682c5f2076f099c34cfdd15a9e063849ed437a49677e6fcc5b4198c76575be5";
const editedHash = "1fb9f4097256db2d7b1e13aff79cee44339891a31c556b9cf6093885773b3618";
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
	const upload = vi.fn<OfficeHandoffDeps["upload"]>(async () => "Saved");
	const deps: OfficeHandoffDeps = {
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
	return { handoff, deps, original, edited, upload, states, cleanup };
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
		const { handoff, deps, original, edited, upload, states, cleanup } = fixture();
		const download = vi.spyOn(deps, "download");
		let staged: string | undefined;
		deps.writeTemp = async (name, bytes) => {
			staged = [name, Buffer.from(bytes).toString()].join(" ");
		};
		let sent: unknown;
		upload.mockImplementation(async (version) => {
			states.push(handoff.state);
			sent = { ...version, bytes: Buffer.from(version.bytes).toString() };
			return "Saved";
		});
		expect(handoff.state).toBe("Idle");
		const pending = handoff.run();
		await expect(handoff.run()).rejects.toThrow("no longer idle");
		expect(await pending).toBe("Saved");
		expect(states).toEqual(["Locked", "Downloading", "Editing", "Uploading"]);
		expect(download).toHaveBeenCalledWith(42, expect.any(AbortSignal));
		expect(staged).toBe("Report (2).docx original");
		expect(sent).toEqual({ baseVersionId: 42, contentSha256: editedHash, bytes: "edited" });
		expect(original).toEqual(Buffer.alloc(original.length));
		expect(edited).toEqual(Buffer.alloc(edited.length));
		await handoff.revoke();
		expect(handoff.state).toBe("Saved");
		await expect(handoff.run()).rejects.toThrow("no longer idle");
		expect(cleanup).toEqual(["wipe", "unlock"]);
	});

	it.each(["Conflict", "Revoked"] as const)("preserves Drive's %s verdict", async (result) => {
		const { handoff, upload, cleanup } = fixture();
		upload.mockResolvedValue(result);
		expect(await handoff.run()).toBe(result);
		expect(handoff.state).toBe(result);
		expect(upload).toHaveBeenCalledTimes(1);
		expect(cleanup).toEqual(["wipe", "unlock"]);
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
		expect(handoff.state).toBe("Revoked");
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
		const { handoff, upload, cleanup, edited } = fixture({ edit: async () => hash });
		await expect(handoff.run()).rejects.toThrow("Office handoff failed");
		expect(handoff.state).toBe("Revoked");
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
					upload.mockImplementation((_, signal) => pause(signal, "Saved" as const));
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
			expect(wipe).toHaveBeenCalledTimes(1);
			expect(unlock).toHaveBeenCalledTimes(1);
		},
	);
});
