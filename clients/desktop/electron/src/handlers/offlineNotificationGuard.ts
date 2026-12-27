import { isProxy } from "node:util/types";

export const MAX_NOTIFICATIONS_PER_MINUTE = 5;
export const MAX_PENDING_NOTIFICATIONS = 16;
export const MAX_NOTIFICATION_FIELD_BYTES = 512;
const MAX_RATE_ACCOUNTS = 64;
const MINUTE_MS = 60_000;
const REDACTED = Object.freeze({ title: "SetJoin", body: "" });

interface NotificationHandle {
	once(event: "click" | "close" | "failed", listener: () => void): void;
	show(): void;
	close(): void;
}

export interface OfflineNotificationDeps {
	/** Construct an unshown native notification using only these display fields. */
	create(display: Readonly<{ title: string; body: string }>): NotificationHandle;
	/** Navigate inside the authenticated app for this account only. */
	openInbox(accountId: string, route: string): void | Promise<void>;
	now?: () => number;
}

function plain(value: unknown, size: number): value is object {
	return (
		typeof value === "object" &&
		value !== null &&
		!isProxy(value) &&
		Object.getPrototypeOf(value) === Object.prototype &&
		Reflect.ownKeys(value).length === size
	);
}

function own(record: object, key: string): unknown {
	return Object.getOwnPropertyDescriptor(record, key)?.value;
}

function clean(value: unknown): string | null {
	if (
		typeof value !== "string" ||
		value.length > MAX_NOTIFICATION_FIELD_BYTES ||
		Buffer.byteLength(value) > MAX_NOTIFICATION_FIELD_BYTES ||
		/\p{Cs}/u.test(value)
	) {
		return null;
	}
	return value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, "").trim();
}

// Match the native push deep link literally. No URL parsing, decoding or external opener.
function project(input: unknown, accountId: string, locked: boolean) {
	if (!plain(input, 5) || own(input, "accountId") !== accountId) return null;
	const route = own(input, "route");
	if (typeof route !== "string" || !/^\/inbox(?:\?t=[A-Za-z0-9_-]{1,256})?$/.test(route)) {
		return null;
	}
	const sender = clean(own(input, "sender"));
	const subject = clean(own(input, "subject"));
	const preview = clean(own(input, "preview"));
	if (sender === null || subject === null || preview === null) return null;
	const display = locked
		? REDACTED
		: Object.freeze({
				title: sender || REDACTED.title,
				body: [subject, preview].filter(Boolean).join(" — "),
			});
	return { route, display };
}

// Keep the rolling budget across re-login. Never evict a live account to admit another.
function rateLimit(now: () => number) {
	const attempts = new Map<string, number[]>();
	let last = 0;
	return (accountId: string) => {
		const at = now();
		if (!Number.isFinite(at) || at < last) return false;
		last = at;
		for (const [id, times] of attempts) {
			while (times.length && at - times[0] >= MINUTE_MS) times.shift();
			if (!times.length) attempts.delete(id);
		}
		const times = attempts.get(accountId);
		if (times) {
			if (times.length >= MAX_NOTIFICATIONS_PER_MINUTE) return false;
			times.push(at);
		} else {
			if (attempts.size >= MAX_RATE_ACCOUNTS) return false;
			attempts.set(accountId, [at]);
		}
		return true;
	};
}

function close(handle: NotificationHandle) {
	try {
		handle.close();
	} catch {
		// A native failure must neither expose its details nor block the remaining closes.
	}
}

function createSession(
	accountId: string,
	deps: OfflineNotificationDeps,
	admit: (accountId: string) => boolean,
) {
	let active = true;
	let locked = true;
	let generation = Symbol();
	const pending = new Map<symbol, { handle: NotificationHandle; route: string }>();

	function clear() {
		// Invalidate every click before calling out. Native close may reenter synchronously.
		const handles = Array.from(pending.values(), (entry) => entry.handle);
		pending.clear();
		generation = Symbol();
		for (const handle of handles) close(handle);
	}

	function revoke() {
		active = false;
		clear();
	}

	function setLocked(state: boolean) {
		locked = state !== false;
		if (locked) clear();
	}

	function click(id: symbol) {
		const entry = pending.get(id);
		if (!entry) return;
		// A close listener may unlock, lock or revoke before navigation.
		const authorized = locked ? null : generation;
		pending.delete(id);
		close(entry.handle);
		if (!active || authorized !== generation) return;
		try {
			void Promise.resolve(deps.openInbox(accountId, entry.route)).catch(() => {});
		} catch {
			// Consume the click even if the authenticated window has gone away.
		}
	}

	/** Main supplies exactly accountId, route, sender, subject and preview from an owner-scoped read. */
	function notify(input: unknown): boolean {
		if (!active || pending.size >= MAX_PENDING_NOTIFICATIONS) return false;
		const current = generation;
		const item = project(input, accountId, locked);
		if (!item) return false;
		const id = Symbol();
		let handle: NotificationHandle | undefined;
		try {
			if (!admit(accountId) || current !== generation) return false;
			handle = deps.create(item.display);
			handle.once("click", () => click(id));
			handle.once("close", () => pending.delete(id));
			handle.once("failed", () => pending.delete(id));
			// Construction can reenter a lock, logout or account switch.
			if (current !== generation || pending.size >= MAX_PENDING_NOTIFICATIONS) {
				close(handle);
				return false;
			}
			pending.set(id, { handle, route: item.route });
			handle.show();
			return pending.has(id);
		} catch {
			pending.delete(id);
			if (handle) close(handle);
			return false;
		}
	}

	return Object.freeze({
		notify,
		revoke,
		setLocked,
		get pendingCount() {
			return pending.size;
		},
	});
}

/**
 * ADR-013: main owns login, screen state and revocation. Keep the guard behind
 * sender validation. Bind each producer and OS lock listener to its original session.
 */
export function createOfflineNotificationGuard(
	deps: OfflineNotificationDeps,
	options: { enabled?: boolean } = { enabled: false },
) {
	const enabled = plain(options, 1) && own(options, "enabled") === true;
	const admit = rateLimit(() => (deps.now ? deps.now() : performance.now()));
	let session: ReturnType<typeof createSession> | null = null;

	function switchAccount(accountId: string | null) {
		const previous = session;
		const next =
			enabled &&
			typeof deps.create === "function" &&
			typeof deps.openInbox === "function" &&
			typeof accountId === "string" &&
			/^[1-9][0-9]{0,15}$/.test(accountId) &&
			Number.isSafeInteger(Number(accountId))
				? createSession(accountId, deps, admit)
				: null;
		session = next;
		previous?.revoke();
		return session === next ? next : null;
	}

	return Object.freeze({ switchAccount, logout: () => switchAccount(null) });
}
