import { createHash } from "node:crypto";
import { addAbortListener } from "node:events";
import { types } from "node:util";

export interface OfflineAttachmentCacheOptions {
	readonly enabled?: boolean;
	readonly maxFileBytes?: number;
	readonly maxTotalBytes?: number;
}

// Main holds complete objects only. Large downloads stay on the native range transport.
const MAX_FILE_BYTES = 8 * 1024 * 1024;
const MAX_TOTAL_BYTES = 64 * 1024 * 1024;
const MAX_ENTRIES = 1024;
const MAX_ACCOUNTS = 64;

function limits(options: OfflineAttachmentCacheOptions) {
	if (
		!options ||
		typeof options !== "object" ||
		types.isProxy(options) ||
		Object.getPrototypeOf(options) !== Object.prototype ||
		Object.getOwnPropertyDescriptor(options, "enabled")?.value !== true
	) {
		return null;
	}
	let maxFileBytes = MAX_FILE_BYTES;
	let maxTotalBytes = MAX_TOTAL_BYTES;
	for (const key of Reflect.ownKeys(options)) {
		if (key === "enabled") continue;
		const value = Object.getOwnPropertyDescriptor(options, key)?.value;
		if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0) return null;
		if (key === "maxFileBytes" && value <= MAX_FILE_BYTES) maxFileBytes = value;
		else if (key === "maxTotalBytes" && value <= MAX_TOTAL_BYTES) maxTotalBytes = value;
		else return null;
	}
	return { maxFileBytes, maxTotalBytes };
}

function validId(id: string): boolean {
	return (
		typeof id === "string" &&
		id.length <= 19 &&
		/^[1-9][0-9]*$/.test(id) &&
		(id.length < 19 || id <= "9223372036854775807")
	);
}

function validHash(sha256: string): boolean {
	return typeof sha256 === "string" && sha256.length === 64 && /^[0-9a-f]{64}$/.test(sha256);
}

function liveSignal(signal: AbortSignal): boolean {
	try {
		// The native getter checks internal state even if a forged signal shadows aborted.
		return (
			!types.isProxy(signal) &&
			signal instanceof AbortSignal &&
			Reflect.get(AbortSignal.prototype, "aborted", signal) === false
		);
	} catch {
		return false;
	}
}

function digest(bytes: Uint8Array): string {
	return createHash("sha256").update(bytes).digest("hex");
}

const passiveTypes = new Set(["text/plain", "image/jpeg", "image/png", "image/gif", "image/webp"]);

function downloadHeaders(mime: string) {
	const type = mime.split(";", 1)[0].trim().toLowerCase();
	return Object.freeze({
		"Content-Type": passiveTypes.has(type) ? type : "application/octet-stream",
		"Content-Disposition": "attachment",
		"X-Content-Type-Options": "nosniff",
		"Content-Security-Policy": "default-src 'none'; sandbox",
		"Cache-Control": "no-store",
	});
}

interface Entry {
	readonly bytes: Uint8Array;
	readonly headers: ReturnType<typeof downloadHeaders>;
}

interface Account {
	readonly signal: AbortSignal;
	readonly entries: Map<string, Entry>;
	readonly listener: ReturnType<typeof addAbortListener>;
}

/**
 * ADR-013 main-process only, one guard per enrolled origin. Main binds authorized
 * mailboxes to the login's signal before fetching. Never expose the guard, put,
 * or raw bytes on the renderer bridge. No filenames or filesystem paths are accepted.
 */
export function createOfflineAttachmentCacheGuard(
	options: OfflineAttachmentCacheOptions = { enabled: false },
) {
	const policy = limits(options);
	const accounts = new Map<string, Account>();
	// Explicit revocation can precede abort. Never reuse that login to open another handle.
	const boundLogins = new WeakSet<AbortSignal>();
	let totalBytes = 0;
	let count = 0;

	function discard(account: Account, key: string, entry: Entry) {
		account.entries.delete(key);
		totalBytes -= entry.bytes.byteLength;
		count--;
		entry.bytes.fill(0);
	}

	function revokeAccount(accountId: string) {
		const account = accounts.get(accountId);
		if (!account) return;
		accounts.delete(accountId);
		account.listener[Symbol.dispose]();
		for (const [key, entry] of account.entries) discard(account, key, entry);
	}

	function bindAccount(accountId: string, signal: AbortSignal) {
		const current = accounts.get(accountId);
		if (current) return current.signal === signal ? current : null;
		if (accounts.size >= MAX_ACCOUNTS || boundLogins.has(signal)) return null;
		const account: Account = {
			signal,
			entries: new Map(),
			listener: addAbortListener(signal, () => {
				if (accounts.get(accountId) === account) revokeAccount(accountId);
			}),
		};
		boundLogins.add(signal);
		accounts.set(accountId, account);
		return account;
	}

	function openMailbox(accountId: string, mailboxId: string, signal: AbortSignal) {
		if (
			!policy ||
			!validId(accountId) ||
			!Number.isSafeInteger(Number(accountId)) ||
			!validId(mailboxId) ||
			!liveSignal(signal)
		) {
			return null;
		}
		const account = bindAccount(accountId, signal);
		if (!account) return null;
		const { maxFileBytes, maxTotalBytes } = policy;
		// A late download must stay fenced even after the same account signs back in.
		const active = () => liveSignal(signal) && accounts.get(accountId) === account;

		const put = (...args: [sha256: string, bytes: Uint8Array, mime: string]): boolean => {
			const [sha256, bytes, mime] = args;
			if (
				args.length !== 3 ||
				!active() ||
				!validHash(sha256) ||
				!types.isUint8Array(bytes) ||
				typeof mime !== "string" ||
				mime.length > 255 ||
				!/^[ -~]+$/.test(mime)
			) {
				return false;
			}
			// Use intrinsic view bounds. A growable shared view could change size mid-copy.
			if (types.isSharedArrayBuffer(Reflect.get(Uint8Array.prototype, "buffer", bytes))) {
				return false;
			}
			const size: number = Reflect.get(Uint8Array.prototype, "byteLength", bytes);
			if (size === 0 || size > maxFileBytes) return false;
			const key = `${mailboxId}:${sha256}`;
			const existing = account.entries.get(key);
			if (!existing && (count >= MAX_ENTRIES || size > maxTotalBytes - totalBytes)) return false;

			// Hash the owned snapshot, including on retries. Never retain a pooled backing buffer.
			const copy = new Uint8Array(bytes);
			if (digest(copy) !== sha256) return false;
			const headers = downloadHeaders(mime);
			if (existing) return existing.headers["Content-Type"] === headers["Content-Type"];
			account.entries.set(key, { bytes: copy, headers });
			totalBytes += size;
			count++;
			return true;
		};

		const get = (...args: [sha256: string]): Entry | null => {
			const [sha256] = args;
			if (args.length !== 1 || !active() || !validHash(sha256)) return null;
			const key = `${mailboxId}:${sha256}`;
			const entry = account.entries.get(key);
			if (!entry) return null;
			if (digest(entry.bytes) !== sha256) {
				discard(account, key, entry);
				return null;
			}
			return { bytes: entry.bytes.slice(), headers: entry.headers };
		};

		return Object.freeze({ put, get });
	}

	return Object.freeze({ openMailbox, revokeAccount });
}
