import { createHash } from "node:crypto";
import { addAbortListener } from "node:events";
import { types } from "node:util";

export const MAX_CHECKPOINT_ACCOUNTS = 64;
export const MAX_CHECKPOINT_STREAMS = 64;
export const MAX_CURSOR_BYTES = 4096;
export const MAX_ACCOUNT_CURSOR_BYTES = 64 * 1024;
export const MAX_ACCOUNT_CHECKPOINTS = 4096;

export interface OfflineSyncCheckpointReceipt {
	readonly sequence: number;
}

interface Stream {
	head: OfflineSyncCheckpointReceipt;
	cursor: Buffer | null;
	readonly history: Buffer[];
}

function validAccount(id: string): boolean {
	return (
		typeof id === "string" &&
		/^[1-9][0-9]{0,15}$/.test(id) &&
		Number.isSafeInteger(Number(id))
	);
}

function validStream(name: string): boolean {
	return typeof name === "string" && /^[a-z][a-z0-9._:-]{0,63}$/.test(name);
}

function liveLogin(signal: AbortSignal): boolean {
	try {
		return (
			!types.isProxy(signal) &&
			Object.getPrototypeOf(signal) === AbortSignal.prototype &&
			!Object.hasOwn(signal, "aborted") &&
			!Object.hasOwn(signal, "addEventListener") &&
			!Object.hasOwn(signal, "removeEventListener") &&
			Reflect.get(AbortSignal.prototype, "aborted", signal) === false
		);
	} catch {
		return false;
	}
}

/**
 * ADR-013 main only, one in-memory guard per enrolled origin. Bind the authenticated
 * account and login in main. Keep lifecycle, receipts and cursor reads off IPC.
 * Capture the stream head before sync. Publish only committed pages with a trusted
 * increasing sequence, since opaque server cursors have no intrinsic ordering.
 */
export function createOfflineSyncCheckpointGuard(options: { enabled?: boolean } = {}) {
	const enabled =
		typeof options === "object" &&
		options !== null &&
		!types.isProxy(options) &&
		Object.getPrototypeOf(options) === Object.prototype &&
		Reflect.ownKeys(options).length === 1 &&
		Object.getOwnPropertyDescriptor(options, "enabled")?.value === true;
	const accounts = new Map<string, () => void>();
	const logins = new WeakSet<AbortSignal>();

	function openAccount(...args: [id: string, login: AbortSignal]) {
		const [id, login] = args;
		if (
			args.length !== 2 ||
			!enabled ||
			!validAccount(id) ||
			accounts.size >= MAX_CHECKPOINT_ACCOUNTS ||
			accounts.has(id) ||
			logins.has(login) ||
			!liveLogin(login)
		) {
			return null;
		}

		const streams = new Map<string, Stream>();
		let bytes = 0;
		let checkpoints = 0;
		let listener: ReturnType<typeof addAbortListener>;
		const active = () => accounts.get(id) === logout && liveLogin(login);

		function logout() {
			if (accounts.get(id) !== logout) return;
			accounts.delete(id);
			for (const stream of streams.values()) {
				stream.cursor?.fill(0);
				for (const digest of stream.history) digest.fill(0);
			}
			streams.clear();
			bytes = 0;
			checkpoints = 0;
			try {
				listener[Symbol.dispose]();
			} catch {
				// A damaged listener cannot reopen this login or evict a successor.
			}
		}

		// Even the initial receipt is unique to this login and stream.
		function head(...input: [stream: string]): OfflineSyncCheckpointReceipt | null {
			const [name] = input;
			if (input.length !== 1 || !active() || !validStream(name)) return null;
			const current = streams.get(name);
			if (current) return current.head;
			if (streams.size >= MAX_CHECKPOINT_STREAMS) return null;
			const initial = Object.freeze({ sequence: 0 });
			streams.set(name, { head: initial, cursor: null, history: [] });
			return initial;
		}

		function read(...input: [stream: string, receipt: OfflineSyncCheckpointReceipt]) {
			const [name, receipt] = input;
			if (input.length !== 2 || !active() || !validStream(name)) return null;
			const stream = streams.get(name);
			if (!stream || stream.head !== receipt) return null;
			return stream.cursor?.toString() ?? null;
		}

		function advance(
			...input: [
				stream: string,
				prior: OfflineSyncCheckpointReceipt,
				sequence: number,
				cursor: string,
			]
		): OfflineSyncCheckpointReceipt | null {
			const [name, prior, sequence, cursor] = input;
			if (input.length !== 4 || !active() || !validStream(name)) return null;
			const stream = streams.get(name);
			if (
				!stream ||
				stream.head !== prior ||
				!Number.isSafeInteger(sequence) ||
				sequence <= prior.sequence ||
				typeof cursor !== "string" ||
				!cursor.length ||
				cursor.length > MAX_CURSOR_BYTES ||
				cursor.trim() !== cursor ||
				/[\p{Cc}\p{Cf}\p{Cs}\u2028\u2029]/u.test(cursor)
			) {
				return null;
			}

			const size = Buffer.byteLength(cursor);
			const nextBytes = bytes - (stream.cursor?.length ?? 0) + size;
			// Never discard a replay fence to admit another page.
			if (
				size > MAX_CURSOR_BYTES ||
				nextBytes > MAX_ACCOUNT_CURSOR_BYTES ||
				checkpoints >= MAX_ACCOUNT_CHECKPOINTS
			) {
				return null;
			}
			let digest: Buffer;
			try {
				digest = createHash("sha256").update(cursor).digest();
			} catch {
				// Never forward native diagnostics or advance without replay protection.
				return null;
			}
			if (stream.history.some((seen) => seen.equals(digest))) {
				digest.fill(0);
				return null;
			}

			// Keep the cursor off Node's shared buffer pool.
			const next = Buffer.alloc(size);
			next.write(cursor);
			stream.cursor?.fill(0);
			stream.cursor = next;
			stream.history.push(digest);
			stream.head = Object.freeze({ sequence });
			bytes = nextBytes;
			checkpoints++;
			return stream.head;
		}

		try {
			listener = addAbortListener(login, logout);
		} catch {
			return null;
		}
		logins.add(login);
		accounts.set(id, logout);
		return Object.freeze({ head, read, advance, logout });
	}

	function revokeAccount(...args: [id: string]) {
		const [id] = args;
		if (args.length !== 1 || !validAccount(id)) return false;
		const logout = accounts.get(id);
		if (!logout) return false;
		logout();
		return true;
	}

	return Object.freeze({ openAccount, revokeAccount });
}
