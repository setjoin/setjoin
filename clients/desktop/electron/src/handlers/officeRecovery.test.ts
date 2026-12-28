import {
	link,
	mkdtemp,
	readFile,
	readdir,
	realpath,
	rename,
	rm,
	symlink,
	truncate,
	unlink,
	writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { OfficeHandoff } from "./officeHandoff";
import {
	FileOfficeRecovery,
	type OfficeOperation,
	type OfficeRecoverySecurity,
} from "./officeRecovery";

const owner = { accountId: "7", serverOrigin: "https://drive.example" };
const scope = { ...owner, spaceId: 11, nodeId: 12 };
const first: OfficeOperation = {
	...scope,
	operationId: "11b68836-7cde-47e5-ae78-8a53d32dab01",
	baseVersionId: 42,
	baseSha256: "0682c5f2076f099c34cfdd15a9e063849ed437a49677e6fcc5b4198c76575be5",
	contentSha256: "1fb9f4097256db2d7b1e13aff79cee44339891a31c556b9cf6093885773b3618",
};
const second = { ...first, operationId: "11b68836-7cde-47e5-ae78-8a53d32dab02" };
const signal = new AbortController().signal;

// Synthetic reversible fixture. Production must supply native authenticated protection.
function security(): OfficeRecoverySecurity {
	return {
		protect: async (bytes) => Buffer.from(bytes).reverse(),
		unprotect: async (bytes) => Buffer.from(bytes).reverse(),
		authorized: async () => true,
		privatePath: async () => true,
	};
}

describe("main-only Office recovery files", () => {
	let profile: string;
	let store: FileOfficeRecovery;

	beforeEach(async () => {
		profile = await realpath(await mkdtemp(path.join(tmpdir(), "sj-office-")));
		store = new FileOfficeRecovery(profile, owner, security());
	});

	afterEach(async () => {
		await rm(profile, { recursive: true, force: true });
	});

	async function entry() {
		const [folder] = await readdir(profile);
		const dir = path.join(profile, folder);
		const [name] = await readdir(dir);
		return { dir, file: path.join(dir, name) };
	}

	it("opens the exact verified snapshot from a fresh instance after a lost response", async () => {
		let uploaded = "";
		const wipeTemp = vi.fn(async () => {});
		const handoff = new OfficeHandoff({
			recovery: store,
			scope,
			lock: async () => ({
				status: "acquired",
				filename: "Report.docx",
				baseVersionId: first.baseVersionId,
				contentSha256: first.baseSha256,
			}),
			authorized: async () => true,
			download: async () => Buffer.from("original"),
			writeTemp: async () => {},
			edit: async () => first.contentSha256,
			readTemp: async () => Buffer.from("edited"),
			upload: async ({ operationId }) => {
				const [durable] = await new FileOfficeRecovery(profile, owner, security()).pending(scope);
				if (durable?.operationId === operationId) uploaded = operationId;
				throw new Error("lost response");
			},
			wipeTemp,
			unlock: async () => {},
		});
		await expect(handoff.run()).rejects.toThrow(/^Office handoff failed$/);
		await handoff.dispose();
		expect(wipeTemp).toHaveBeenCalledOnce();
		expect(uploaded).toMatch(/^[a-f0-9-]{36}$/);
		const restarted = new FileOfficeRecovery(profile, owner, security());
		const [operation] = await restarted.pending(scope);
		expect(operation).toEqual({ ...first, operationId: uploaded });
		expect(await restarted.read(scope, operation)).toEqual(Buffer.from("edited"));
		const { file } = await entry();
		expect((await readFile(file)).includes(Buffer.from("edited"))).toBe(false);
		expect(file).not.toContain("Report.docx");
		await restarted.settle(operation);
		expect(await store.pending(scope)).toEqual([]);
	});

	it("keeps simultaneous identical edits independent on one base", async () => {
		await Promise.all(
			[first, second, first].map((op) => store.save(op, Buffer.from("edited"), signal)),
		);
		expect(await store.pending(scope)).toHaveLength(2);
		await store.settle(first);
		await store.settle(first);
		expect(await store.read(scope, first)).toBeNull();
		expect(await store.pending(scope)).toEqual([second]);
		expect(await store.read(scope, second)).toEqual(Buffer.from("edited"));
	});

	it("denies other origins, owners, documents and mismatched operation metadata", async () => {
		await store.save(first, Buffer.from("edited"), signal);
		for (const change of [{ accountId: "8" }, { serverOrigin: "https://other.example" }]) {
			const other = new FileOfficeRecovery(profile, { ...owner, ...change }, security());
			const target = { ...scope, ...change };
			expect(await other.pending(target)).toEqual([]);
			await expect(other.read(target, first)).rejects.toThrow();
			await expect(other.settle(first)).rejects.toThrow();
			await expect(other.purge(scope)).rejects.toThrow();
		}
		for (const change of [{ spaceId: 9 }, { nodeId: 10 }]) {
			const other = { ...scope, ...change };
			expect(await store.pending(other)).toEqual([]);
			await expect(store.read(other, first)).rejects.toThrow();
			await store.purge(other);
		}
		for (const change of [
			{ baseVersionId: 43 },
			{ baseSha256: "e".repeat(64) },
			{ contentSha256: "f".repeat(64) },
			{ operationId: second.operationId },
		]) {
			const wrong = { ...first, ...change };
			expect(await store.read(scope, wrong)).toBeNull();
			await store.settle(wrong);
		}
		expect(await store.read(scope, first)).toEqual(Buffer.from("edited"));
	});

	it("checks current authority again after reading and leaves denied bytes unexposed", async () => {
		await store.save(first, Buffer.from("edited"), signal);
		const denied = security();
		const authorized = vi.fn().mockResolvedValueOnce(true).mockResolvedValue(false);
		const restarted = new FileOfficeRecovery(profile, owner, { ...denied, authorized });
		await expect(restarted.read(scope, first)).rejects.toThrow();
		expect(authorized).toHaveBeenCalledTimes(2);
		await expect(restarted.pending(scope)).rejects.toThrow();
	});

	it("rejects path components, noncanonical owners and corrupt inputs", async () => {
		for (const accountId of ["", "07", "x", "7/8"]) {
			expect(() => new FileOfficeRecovery(profile, { ...owner, accountId }, security())).toThrow();
		}
		for (const serverOrigin of ["file:///", "https://drive.example/", "http://remote.example"]) {
			const alias = { ...owner, serverOrigin };
			expect(() => new FileOfficeRecovery(profile, alias, security())).toThrow();
		}
		for (const change of [{ operationId: "../other" }, { baseVersionId: 0 }, { nodeId: NaN }]) {
			const invalid = { ...first, ...change };
			await expect(store.save(invalid, Buffer.from("edited"), signal)).rejects.toThrow();
		}
		await expect(store.save(first, Buffer.from("other"), signal)).rejects.toThrow();
		expect(await readdir(profile)).toEqual([]);
	});

	it("rejects substituted, corrupt or oversized snapshots", async () => {
		await store.save(first, Buffer.from("edited"), signal);
		const { file } = await entry();
		const swapped = file.replace(first.operationId, second.operationId);
		await rename(file, swapped);
		await expect(store.read(scope, second)).rejects.toThrow();
		await writeFile(swapped, Buffer.from("corrupt"));
		await expect(store.read(scope, second)).rejects.toThrow();
		await truncate(swapped, 140 * 1024 * 1024);
		await expect(store.read(scope, second)).rejects.toThrow();
	});

	it("rejects hard links for both read and deletion and retries cleanup safely", async () => {
		await store.save(first, Buffer.from("edited"), signal);
		const { file } = await entry();
		const other = path.join(profile, "other");
		await link(file, other);
		await expect(store.read(scope, first)).rejects.toThrow();
		await expect(store.settle(first)).rejects.toThrow();
		await expect(store.purge()).rejects.toThrow();
		expect(await readFile(other)).toEqual(await readFile(file));
		await unlink(other);
		await store.purge();
		expect(await new FileOfficeRecovery(profile, owner, security()).pending(scope)).toEqual([]);
	});

	it("never reads, writes or purges through a redirected owner directory", async () => {
		await store.save(first, Buffer.from("edited"), signal);
		const { dir, file } = await entry();
		const saved = path.join(profile, "displaced");
		await rename(dir, saved);
		await symlink(saved, dir, process.platform === "win32" ? "junction" : "dir");
		await expect(store.save(second, Buffer.from("edited"), signal)).rejects.toThrow();
		await expect(store.read(scope, first)).rejects.toThrow();
		await expect(store.purge()).rejects.toThrow();
		expect(await readdir(saved)).toEqual([path.basename(file)]);
	});

	it("requires the platform private-path check for ordinary-looking reparse points", async () => {
		const denied = new FileOfficeRecovery(profile, owner, {
			...security(),
			privatePath: async (target) => target === profile,
		});
		await expect(denied.save(first, Buffer.from("edited"), signal)).rejects.toThrow();
		expect(await store.pending(scope)).toEqual([]);
	});

	it("drains interrupted saves on account wipe and rejects late writes", async () => {
		let started!: () => void;
		let release!: () => void;
		const entered = new Promise<void>((resolve) => {
			started = resolve;
		});
		const paused = new Promise<void>((resolve) => {
			release = resolve;
		});
		const slow = new FileOfficeRecovery(profile, owner, {
			...security(),
			async protect(bytes) {
				started();
				await paused;
				return Buffer.from(bytes).reverse();
			},
		});
		await store.save(first, Buffer.from("edited"), signal);
		const pending = slow.save(second, Buffer.from("edited"), signal);
		await entered;
		const purge = slow.purge();
		release();
		await expect(pending).rejects.toThrow();
		await purge;
		await expect(slow.save(second, Buffer.from("edited"), signal)).rejects.toThrow();
		expect(await store.pending(scope)).toEqual([]);
	});
});
