import { createHash } from "node:crypto";
import { types } from "node:util";
import { MAX_MAIL_BODY_BYTES, MAX_PENDING_MAIL } from "./mailOutbox";

export const MAX_DRAFT_RECIPIENTS = 100;
export const MAX_DRAFT_RECIPIENT_BYTES = 254;
export const MAX_DRAFT_RECIPIENTS_BYTES = 8 * 1024;
export const MAX_DRAFT_QUEUE_BYTES = 8 * 1024 * 1024;
export const MAX_DRAFT_KEYS = 4096;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function failure(message: string): Error {
	const error = new Error(message);
	error.stack = undefined;
	return error;
}

function bounded(value: unknown, bytes: number): value is string {
	return (
		typeof value === "string" &&
		value.length <= bytes &&
		Buffer.byteLength(value) <= bytes &&
		!/\p{Cs}/u.test(value)
	);
}

// Snapshot dense data properties only. Never invoke a renderer-supplied iterator or accessor.
function recipientList(value: unknown): string | null {
	if (
		types.isProxy(value) ||
		!Array.isArray(value) ||
		Object.getPrototypeOf(value) !== Array.prototype ||
		value.length > MAX_DRAFT_RECIPIENTS ||
		Reflect.ownKeys(value).length !== value.length + 1
	) {
		return null;
	}
	const addresses: string[] = [];
	let bytes = 0;
	for (let i = 0; i < value.length; i++) {
		const address: unknown = Object.getOwnPropertyDescriptor(value, i)?.value;
		if (
			!bounded(address, MAX_DRAFT_RECIPIENT_BYTES) ||
			!/^[^@\s,;<>\p{Cc}\p{Cf}]+@[^@\s,;<>\p{Cc}\p{Cf}]+$/u.test(address)
		) {
			return null;
		}
		bytes += Buffer.byteLength(address);
		if (bytes > MAX_DRAFT_RECIPIENTS_BYTES) return null;
		addresses.push(address);
	}
	return addresses.join("\0");
}

type Head = Readonly<{
	accountId: string;
	draftId: string;
	revision: number;
	idempotencyKey: string;
}>;

type Pending = { head: Head; recipients: Buffer; body: Buffer };

function createSession(accountId: string) {
	const pending = new Map<string, Pending>();
	const revisions = new Map<string, number>();
	const receipts = new Map<string, Buffer>();
	let used = 0;
	let revoked = false;

	function wipe(item: Pending) {
		item.recipients.fill(0);
		item.body.fill(0);
		used -= item.recipients.length + item.body.length;
	}

	function revoke() {
		revoked = true;
		for (const item of pending.values()) wipe(item);
		for (const digest of receipts.values()) digest.fill(0);
		pending.clear();
		revisions.clear();
		receipts.clear();
	}

	/**
	 * Accept (draftId, revision, idempotencyKey, recipients, body) positionally.
	 * False is an exact replay, even after replacement or acknowledgement.
	 */
	function enqueue(...args: unknown[]): boolean {
		if (revoked) throw failure("Offline draft queue revoked");
		const [draftId, revision, key, to, body] = args;
		if (
			args.length !== 5 ||
			!bounded(draftId, 256) ||
			!draftId.length ||
			draftId.trim() !== draftId ||
			/[\p{Cc}\p{Cf}\u2028\u2029/\\]/u.test(draftId) ||
			typeof revision !== "number" ||
			!Number.isSafeInteger(revision) ||
			revision < 1 ||
			typeof key !== "string" ||
			key.length !== 36 ||
			!UUID.test(key) ||
			!bounded(body, MAX_MAIL_BODY_BYTES) ||
			body.includes("\0")
		) {
			throw failure("Invalid offline draft");
		}
		const recipients = recipientList(to);
		// A draft may still be missing its addressees or its body.
		if (recipients === null || (!recipients && !body)) throw failure("Invalid offline draft");

		const idempotencyKey = key.toLowerCase();
		const digest = createHash("sha256")
			.update(JSON.stringify([draftId, revision, recipients]))
			.update(body)
			.digest();
		const prior = receipts.get(idempotencyKey);
		if (prior) {
			if (!prior.equals(digest)) throw failure("Offline draft idempotency conflict");
			return false;
		}
		if (revision <= (revisions.get(draftId) ?? 0)) {
			throw failure("Offline draft revision conflict");
		}

		// Never evict a replay or revision fence to admit a new edit.
		const old = pending.get(draftId);
		const released = old ? old.recipients.length + old.body.length : 0;
		const size = Buffer.byteLength(recipients) + Buffer.byteLength(body);
		if (
			receipts.size >= MAX_DRAFT_KEYS ||
			(!old && pending.size >= MAX_PENDING_MAIL) ||
			used - released + size > MAX_DRAFT_QUEUE_BYTES
		) {
			throw failure("Offline draft queue full");
		}
		const head = Object.freeze({ accountId, draftId, revision, idempotencyKey });
		const item = { head, recipients: Buffer.from(recipients), body: Buffer.from(body) };
		if (old) wipe(old);
		used += size;
		pending.set(draftId, item);
		revisions.set(draftId, revision);
		receipts.set(idempotencyKey, digest);
		return true;
	}

	// Only the exact current head can be read or settled, including across same-account logins.
	function first() {
		return pending.values().next().value;
	}

	function read(head: Head) {
		const item = first();
		if (!item || item.head !== head) return null;
		return {
			recipients: item.recipients.length ? item.recipients.toString().split("\0") : [],
			body: item.body.toString(),
		};
	}

	function acknowledge(head: Head) {
		const item = first();
		if (!item || item.head !== head) return false;
		pending.delete(head.draftId);
		wipe(item);
		return true;
	}

	return Object.freeze({
		enqueue,
		peek: () => first()?.head ?? null,
		read,
		acknowledge,
		revoke,
		get pendingCount() {
			return pending.size;
		},
	});
}

/**
 * Main binds the authenticated account. Only enqueue belongs behind ADR-013 sender
 * validation. Keep lifecycle, queue heads and decoded draft copies in main.
 */
export function createOfflineDraftQueueGuard(options: { enabled?: boolean } = { enabled: false }) {
	const enabled =
		typeof options === "object" &&
		options !== null &&
		!types.isProxy(options) &&
		Object.getPrototypeOf(options) === Object.prototype &&
		Reflect.ownKeys(options).length === 1 &&
		Object.getOwnPropertyDescriptor(options, "enabled")?.value === true;
	let session: ReturnType<typeof createSession> | null = null;

	function switchAccount(accountId: string | null) {
		session?.revoke();
		session =
			enabled &&
			typeof accountId === "string" &&
			/^[1-9][0-9]{0,15}$/.test(accountId) &&
			Number.isSafeInteger(Number(accountId))
				? createSession(accountId)
				: null;
		return session;
	}

	return Object.freeze({ switchAccount, logout: () => switchAccount(null) });
}
