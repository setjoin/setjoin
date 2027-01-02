import { createHash } from "node:crypto";
import { constants, type BigIntStats } from "node:fs";
import { lstat, mkdir, open, opendir, realpath, rename, unlink } from "node:fs/promises";
import path from "node:path";
import { validDigest, validId } from "../lib/handoff/scope";
import { validOrigin } from "./offlineIpcOriginGuard";

export interface OfficeOwner {
	readonly serverOrigin: string;
	readonly accountId: string;
}

export interface OfficeScope extends OfficeOwner {
	readonly spaceId: number;
	readonly nodeId: number;
}

export interface OfficeOperation extends OfficeScope {
	readonly baseVersionId: number;
	readonly baseSha256: string;
	readonly contentSha256: string;
	readonly operationId: string;
}

/** Main owns one instance per authenticated account lifetime. No path or key crosses IPC. */
export interface OfficeRecovery {
	readonly owner: OfficeOwner;
	save(operation: OfficeOperation, bytes: Uint8Array, signal: AbortSignal): Promise<void>;
	pending(scope: OfficeScope): Promise<OfficeOperation[]>;
	read(scope: OfficeScope, operation: OfficeOperation): Promise<Uint8Array | null>;
	settle(operation: OfficeOperation): Promise<void>;
	/** Omit the document only for account revocation. */
	purge(scope?: OfficeScope): Promise<void>;
}

export interface OfficeRecoverySecurity {
	/** Native authenticated protection with persistent key custody. No plaintext fallback. */
	protect(clear: Uint8Array): Promise<Uint8Array>;
	unprotect(sealed: Uint8Array): Promise<Uint8Array>;
	/** Revalidate the current owner, session and document before exposing a saved edit. */
	authorized(scope: OfficeScope): Promise<boolean>;
	/** On Windows main must check the ACL and all reparse tags, including ancestors. */
	privatePath?(target: string): Promise<boolean>;
}

const MAX_EDIT = 64 * 1024 * 1024;
const MAX_SEALED = 2 * MAX_EDIT + 4096;
const MAX_ENTRIES = 1024;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;

function requireSafe(ok: boolean): asserts ok {
	if (!ok) throw new Error("Office recovery unavailable");
}

function missing(error: unknown): boolean {
	return (error as NodeJS.ErrnoException)?.code === "ENOENT";
}

function checkOwner({ serverOrigin, accountId }: OfficeOwner) {
	requireSafe(
		validOrigin(serverOrigin) &&
			typeof accountId === "string" &&
			/^[1-9][0-9]{0,15}$/.test(accountId) &&
			validId(Number(accountId)),
	);
}

export function checkOfficeScope(owner: OfficeOwner, scope: OfficeScope) {
	checkOwner(owner);
	requireSafe(
		scope.serverOrigin === owner.serverOrigin &&
			scope.accountId === owner.accountId &&
			validId(scope.spaceId) &&
			validId(scope.nodeId),
	);
}

function sameDocument(a: OfficeScope, b: OfficeScope) {
	return a.spaceId === b.spaceId && a.nodeId === b.nodeId;
}

// Only canonical numeric IDs, digests and main-minted UUIDs become path components.
// The name is also the restart index. Bind it to the sealed bytes to detect substitution.
function leaf(op: OfficeOperation) {
	requireSafe(
		validId(op.baseVersionId) &&
			validDigest(op.baseSha256) &&
			validDigest(op.contentSha256) &&
			typeof op.operationId === "string" &&
			UUID.test(op.operationId),
	);
	return [
		op.spaceId,
		op.nodeId,
		op.baseVersionId,
		op.baseSha256,
		op.contentSha256,
		op.operationId,
		"sj1",
	].join(".");
}

function binding(owner: OfficeOwner, name: string) {
	return createHash("sha256")
		.update(JSON.stringify(["office-v1", owner.serverOrigin, owner.accountId, name]))
		.digest();
}

function sameFile(a: BigIntStats, b: BigIntStats) {
	return a.ino === b.ino && a.dev === b.dev && a.nlink === 1n && b.nlink === 1n;
}

/** Private profile supplied by main, outside user-selected roots. Serialize filesystem
 * transitions, including retries and revocation, without holding a lock across uploads. */
export class FileOfficeRecovery implements OfficeRecovery {
	readonly owner: OfficeOwner;
	readonly #profile: string;
	readonly #dir: string;
	readonly #security: OfficeRecoverySecurity;
	#tail = Promise.resolve();
	#retired = false;

	constructor(profile: string, owner: OfficeOwner, security: OfficeRecoverySecurity) {
		checkOwner(owner);
		requireSafe(
			path.resolve(profile) === profile &&
				path.parse(profile).root !== profile &&
				(process.platform !== "win32" || /^[A-Za-z]:\\/.test(profile)),
		);
		this.owner = Object.freeze({ serverOrigin: owner.serverOrigin, accountId: owner.accountId });
		this.#profile = profile;
		this.#dir = path.join(profile, "office-recovery-" + binding(owner, "").toString("hex"));
		this.#security = security;
	}

	#serialize<T>(work: () => Promise<T>) {
		const result = this.#tail.then(work);
		this.#tail = result.then(
			() => {},
			() => {},
		);
		return result;
	}

	async #check(target: string, directory: boolean) {
		const stat = await lstat(target, { bigint: true });
		requireSafe(!stat.isSymbolicLink());
		if (process.platform === "win32" || this.#security.privatePath) {
			requireSafe((await this.#security.privatePath?.(target)) === true);
		}
		requireSafe(
			(directory ? stat.isDirectory() : stat.isFile() && stat.nlink === 1n) &&
				(await realpath(target)) === target,
		);
		if (process.platform !== "win32") {
			requireSafe(stat.uid === BigInt(process.getuid?.() ?? -1) && (stat.mode & 0o077n) === 0n);
		}
		return stat;
	}

	async #directory(create = false) {
		await this.#check(this.#profile, true);
		if (create) {
			try {
				await mkdir(this.#dir, { mode: 0o700 });
				await this.#syncDirectory(this.#profile);
			} catch (error) {
				if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
			}
		}
		try {
			await this.#check(this.#dir, true);
			return true;
		} catch (error) {
			if (!create && missing(error)) return false;
			throw error;
		}
	}

	async #syncDirectory(directory = this.#dir) {
		if (process.platform === "win32") return;
		const dir = await open(directory, constants.O_DIRECTORY | constants.O_NOFOLLOW);
		try {
			await dir.sync();
		} finally {
			await dir.close();
		}
	}

	async #entries() {
		const entries: { op: OfficeOperation; name: string; staged: boolean }[] = [];
		if (!(await this.#directory())) return entries;
		for await (const { name } of await opendir(this.#dir)) {
			requireSafe(entries.length < MAX_ENTRIES);
			const [space, node, base, baseSha256, contentSha256, operationId] = name.split(".");
			const op = Object.freeze({
				...this.owner,
				spaceId: Number(space),
				nodeId: Number(node),
				baseVersionId: Number(base),
				baseSha256,
				contentSha256,
				operationId,
			});
			checkOfficeScope(this.owner, op);
			const staged = name.endsWith(".part");
			requireSafe(name === leaf(op) + (staged ? ".part" : ""));
			entries.push({ op, name, staged });
		}
		return entries;
	}

	async #remove(name: string) {
		if (!(await this.#directory())) return;
		const file = path.join(this.#dir, name);
		try {
			await this.#check(file, false);
			await unlink(file);
		} catch (error) {
			if (!missing(error)) throw error;
		}
		await this.#syncDirectory();
	}

	save(operation: OfficeOperation, bytes: Uint8Array, signal: AbortSignal) {
		const op = { ...operation };
		return this.#serialize(async () => {
			checkOfficeScope(this.owner, op);
			const name = leaf(op);
			signal.throwIfAborted();
			requireSafe(
				!this.#retired &&
					bytes.byteLength <= MAX_EDIT &&
					createHash("sha256").update(bytes).digest("hex") === op.contentSha256,
			);
			await this.#directory(true);
			const entries = await this.#entries();
			const previous = entries.find((e) => e.op.operationId === op.operationId);
			if (previous) {
				// A directory flush may have failed after publication. Only accept an exact retry.
				requireSafe(previous.name === name);
				const stored = await this.#read(op);
				requireSafe(stored !== null);
				stored.fill(0);
				await this.#syncDirectory();
				return;
			}
			requireSafe(entries.length < MAX_ENTRIES);
			const clear = Buffer.concat([binding(this.owner, name), bytes]);
			let sealed: Uint8Array;
			try {
				sealed = await this.#security.protect(clear);
			} finally {
				clear.fill(0);
			}
			requireSafe(sealed.byteLength > 0 && sealed.byteLength <= MAX_SEALED);
			const staged = path.join(this.#dir, name + ".part");
			const file = path.join(this.#dir, name);
			await this.#directory(true);
			signal.throwIfAborted();
			requireSafe(!this.#retired);
			const handle = await open(staged, "wx", 0o600);
			try {
				let created: BigIntStats;
				try {
					created = await handle.stat({ bigint: true });
					requireSafe(sameFile(created, await this.#check(staged, false)));
					await handle.writeFile(sealed);
					await handle.sync();
				} finally {
					await handle.close();
				}
				const saved = await this.#check(staged, false);
				requireSafe(sameFile(created, saved) && saved.size === BigInt(sealed.byteLength));
				// A successful write alone does not prove the native envelope can be
				// reopened. Check the staged bytes before giving up the workspace.
				const verified = await this.#read(op, true);
				requireSafe(verified !== null);
				verified.fill(0);
				requireSafe(await this.#directory());
				const exists = await lstat(file).catch((error) => {
					if (!missing(error)) throw error;
					return null;
				});
				requireSafe(!exists);
				const current = await this.#check(staged, false);
				requireSafe(sameFile(saved, current) && saved.ctimeNs === current.ctimeNs);
				signal.throwIfAborted();
				requireSafe(!this.#retired);
				await rename(staged, file);
				await this.#syncDirectory();
			} catch (error) {
				await this.#remove(name + ".part");
				throw error;
			}
		});
	}

	async #read(op: OfficeOperation, staged = false) {
		const name = leaf(op);
		if (!(await this.#directory())) return null;
		const file = path.join(this.#dir, name + (staged ? ".part" : ""));
		const stat = await this.#check(file, false).catch((error) => {
			if (!missing(error)) throw error;
			return null;
		});
		if (!stat) return null;
		requireSafe(stat.size > 0n && stat.size <= BigInt(MAX_SEALED));
		const sealed = Buffer.alloc(Number(stat.size));
		const handle = await open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
		try {
			requireSafe(sameFile(stat, await handle.stat({ bigint: true })));
			for (let offset = 0; offset < sealed.length; ) {
				const { bytesRead } = await handle.read(sealed, offset, sealed.length - offset, offset);
				requireSafe(bytesRead > 0);
				offset += bytesRead;
			}
			const after = await this.#check(file, false);
			requireSafe(sameFile(stat, after) && stat.ctimeNs === after.ctimeNs);
		} finally {
			await handle.close();
		}
		const clear = await this.#security.unprotect(sealed);
		try {
			const bytes = clear.subarray(32);
			requireSafe(
				binding(this.owner, name).equals(clear.subarray(0, 32)) &&
					bytes.byteLength <= MAX_EDIT &&
					createHash("sha256").update(bytes).digest("hex") === op.contentSha256,
			);
			return Buffer.from(bytes);
		} finally {
			clear.fill(0);
		}
	}

	pending(scope: OfficeScope) {
		const target = { ...scope };
		return this.#serialize(async () => {
			checkOfficeScope(this.owner, target);
			requireSafe(!this.#retired && (await this.#security.authorized(target)) === true);
			const entries = await this.#entries();
			requireSafe((await this.#security.authorized(target)) === true && !this.#retired);
			return entries.filter((e) => !e.staged && sameDocument(target, e.op)).map((e) => e.op);
		});
	}

	read(scope: OfficeScope, operation: OfficeOperation) {
		const target = { ...scope };
		const op = { ...operation };
		return this.#serialize(async () => {
			checkOfficeScope(this.owner, target);
			checkOfficeScope(this.owner, op);
			requireSafe(sameDocument(target, op) && !this.#retired);
			requireSafe((await this.#security.authorized(target)) === true);
			const bytes = await this.#read(op);
			try {
				requireSafe((await this.#security.authorized(target)) === true && !this.#retired);
				return bytes;
			} catch (error) {
				bytes?.fill(0);
				throw error;
			}
		});
	}

	settle(operation: OfficeOperation) {
		const op = { ...operation };
		return this.#serialize(async () => {
			checkOfficeScope(this.owner, op);
			requireSafe(!this.#retired);
			await this.#remove(leaf(op));
		});
	}

	purge(scope?: OfficeScope) {
		const target = scope === undefined ? undefined : { ...scope };
		if (!target) this.#retired = true;
		return this.#serialize(async () => {
			if (target) checkOfficeScope(this.owner, target);
			for (const { op, name } of await this.#entries()) {
				if (!target || sameDocument(target, op)) await this.#remove(name);
			}
		});
	}
}
