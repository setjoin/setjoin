import { addAbortListener } from "node:events";
import { types } from "node:util";
import { markAsUntransferable } from "node:worker_threads";

const MAX_ACCOUNTS = 64;
const MAX_TOKEN_BYTES = 16 * 1024;

/** Main must synchronously zero just this account's native material and confirm with true. */
export type OfflineCredentialWiper = (accountId: string, target: "tokens" | "keys") => boolean;

export interface OfflineCredentialWipeReceipt {
	readonly cancelled: boolean;
	readonly tokensWiped: boolean;
	readonly keysWiped: boolean;
}

type TokenSlot = "access" | "refresh";

function validAccount(id: string): boolean {
	return (
		typeof id === "string" &&
		/^[1-9][0-9]{0,15}$/.test(id) &&
		Number.isSafeInteger(Number(id))
	);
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
 * ADR-013 main only, one guard per enrolled origin. Never expose lifecycle methods
 * over IPC. Keys stay native. Pass the session signal to every transport and check
 * isActive() immediately before committing work that can outlive cancellation.
 */
export function createOfflineCredentialEvictGuard(
	wipeNative: OfflineCredentialWiper,
	options: { enabled?: boolean } = {},
) {
	const enabled =
		typeof wipeNative === "function" &&
		!types.isProxy(wipeNative) &&
		!types.isAsyncFunction(wipeNative) &&
		typeof options === "object" &&
		options !== null &&
		!types.isProxy(options) &&
		Object.getPrototypeOf(options) === Object.prototype &&
		Reflect.ownKeys(options).length === 1 &&
		Object.getOwnPropertyDescriptor(options, "enabled")?.value === true;
	const accounts = new Map<string, () => OfflineCredentialWipeReceipt | null>();
	const completed = new Map<string, OfflineCredentialWipeReceipt>();
	const logins = new WeakSet<AbortSignal>();
	const buffers = new WeakSet<ArrayBuffer>();

	function confirm(id: string, target: "tokens" | "keys"): boolean {
		try {
			const result: unknown = wipeNative(id, target);
			// A misconfigured asynchronous adapter cannot confirm a synchronous wipe.
			if (types.isPromise(result)) void result.catch(() => {});
			return result === true;
		} catch {
			// Never attach, stringify or log a native exception.
			return false;
		}
	}

	function openAccount(...args: [id: string, login: AbortSignal]) {
		const [id, login] = args;
		if (
			args.length !== 2 ||
			!enabled ||
			!validAccount(id) ||
			accounts.size >= MAX_ACCOUNTS ||
			accounts.has(id) ||
			logins.has(login) ||
			!liveLogin(login)
		) {
			return null;
		}

		const lifetime = new AbortController();
		const tokens = new Map<TokenSlot, Uint8Array>();
		let listener: ReturnType<typeof addAbortListener>;
		let receipt: OfflineCredentialWipeReceipt | null = null;
		let wiping = false;
		const isActive = () => !wiping && !receipt && liveLogin(login);

		/** Take exclusive custody of a dedicated main-process token buffer on success. */
		function setToken(...input: [slot: TokenSlot, bytes: Uint8Array]): boolean {
			const [slot, bytes] = input;
			if (
				input.length !== 2 ||
				!isActive() ||
				(slot !== "access" && slot !== "refresh") ||
				!types.isUint8Array(bytes)
			) {
				return false;
			}
			// Use intrinsic bounds. Never wipe a pooled slab or alias another account's token.
			const buffer = Reflect.get(Uint8Array.prototype, "buffer", bytes);
			const size = Reflect.get(Uint8Array.prototype, "byteLength", bytes);
			if (
				size === 0 ||
				size > MAX_TOKEN_BYTES ||
				!types.isArrayBuffer(buffer) ||
				Reflect.get(ArrayBuffer.prototype, "resizable", buffer) ||
				Reflect.get(ArrayBuffer.prototype, "byteLength", buffer) !== size ||
				buffers.has(buffer)
			) {
				return false;
			}
			markAsUntransferable(buffer);
			buffers.add(buffer);
			tokens.get(slot)?.fill(0);
			tokens.set(slot, new Uint8Array(buffer));
			return true;
		}

		function evict(): OfflineCredentialWipeReceipt | null {
			if (wiping) return null;
			if (receipt?.cancelled && receipt.tokensWiped && receipt.keysWiped) return receipt;
			// Keep this account reserved through synchronous abort and native reentry.
			wiping = true;
			if (!receipt) {
				for (const bytes of tokens.values()) bytes.fill(0);
				tokens.clear();
				try {
					listener[Symbol.dispose]();
				} catch {
					// A damaged login listener cannot bypass native cleanup or reopen this session.
				}
			}
			let cancelled = receipt?.cancelled ?? false;
			if (!cancelled) {
				try {
					lifetime.abort("revoked");
					cancelled = true;
				} catch {
					// Even a damaged transport signal must not prevent either native wipe.
				}
			}
			const tokensWiped = receipt?.tokensWiped || confirm(id, "tokens");
			const keysWiped = receipt?.keysWiped || confirm(id, "keys");
			receipt = Object.freeze({ cancelled, tokensWiped, keysWiped });
			if (cancelled && tokensWiped && keysWiped) {
				accounts.delete(id);
				// Bound duplicate-event history without retaining old login handles.
				completed.set(id, receipt);
				const oldest = completed.keys().next();
				if (completed.size > MAX_ACCOUNTS && !oldest.done) completed.delete(oldest.value);
			}
			wiping = false;
			return receipt;
		}

		try {
			listener = addAbortListener(login, evict);
		} catch {
			return null;
		}
		logins.add(login);
		completed.delete(id);
		accounts.set(id, evict);
		return Object.freeze({ signal: lifetime.signal, isActive, setToken, logout: evict });
	}

	/** Authoritative account-wide revocation. Use the captured logout for a single login. */
	function revokeAccount(...args: [id: string]) {
		const [id] = args;
		if (args.length !== 1 || !validAccount(id)) return null;
		return accounts.get(id)?.() ?? completed.get(id) ?? null;
	}

	return Object.freeze({ openAccount, revokeAccount });
}
