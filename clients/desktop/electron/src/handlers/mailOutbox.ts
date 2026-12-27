import { createHash } from "node:crypto";
import {
	DEFAULT_SYNC_BUDGET_BYTES,
	DEFAULT_SYNC_BUDGET_RECORDS,
} from "../../../../../webmail/src/lib/sync/core/types.js";
import { computeBackoffCeilingMs } from "../../../../../webmail/src/lib/ws/backoff.js";

export const MAX_PENDING_MAIL = DEFAULT_SYNC_BUDGET_RECORDS;
export const MAX_MAIL_BODY_BYTES = DEFAULT_SYNC_BUDGET_BYTES;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function canonicalId(value: string): string {
	if (typeof value !== "string" || !UUID.test(value)) throw new Error("invalid mail client UUID");
	return value.toLowerCase();
}

type State = "queued" | "sending" | "retry" | "sent" | "cancelled";

/** Account-local event stream. Toast codes are for localization by the UI. */
export type MailOutboxEvent =
	| {
			type: "status";
			state: State;
			clientId: string;
			attempts: number;
			dueAt: number | null;
			pending: number;
	  }
	| { type: "status"; state: "purged"; pending: 0 }
	| { type: "toast"; code: Exclude<State, "sending">; clientId: string };

export interface MailOutboxOptions {
	/** From the authenticated main-process session, never from the queued message. */
	accountId: string;
	/** Abort on account switch, logout or revocation. */
	signal: AbortSignal;
	/** Number of recent sent/cancelled fingerprints to retain. Zero disables completed history. */
	maxTombstones?: number;
	now?: () => number;
	onEvent?: (event: MailOutboxEvent) => void;
}

/** Only the winner of markSending receives the payload. Pass this exact claim back to settle. */
export interface MailSendClaim {
	readonly accountId: string;
	/** Reuse as the transport idempotency key on every attempt. */
	readonly clientId: string;
	readonly body: string;
	readonly attempt: number;
	readonly signal: AbortSignal;
}

interface PendingMail {
	clientId: string;
	body: string;
	digest: string;
	attempts: number;
	dueAt: number;
	claim: MailSendClaim | null;
}

/**
 * One in-memory queue per authenticated session. The managed mail store reserves
 * durable outbox writes for native A02, which NativeBinding does not expose yet.
 * No timers, network calls, headers or credentials cross this boundary.
 */
export function createMailOutbox({
	accountId,
	signal,
	maxTombstones = 1_024,
	now = Date.now,
	onEvent,
}: MailOutboxOptions) {
	if (typeof accountId !== "string" || !accountId.trim()) throw new Error("missing mail account");
	if (!Number.isSafeInteger(maxTombstones) || maxTombstones < 0) {
		throw new Error("invalid mail tombstone limit");
	}

	const pending = new Map<string, PendingMail>();
	// Map insertion order tracks completion order. Pending digests never enter this FIFO.
	const tombstones = new Map<string, string>();
	const lifetime = new AbortController();

	// An earlier session abort listener can run before purgeAccount clears the maps.
	function inactive(): boolean {
		return signal.aborted || lifetime.signal.aborted;
	}

	function emit(event: MailOutboxEvent): void {
		try {
			onEvent?.(event);
		} catch {
			// A UI failure must never turn a committed transition into a send retry.
		}
	}

	function notify(item: PendingMail, state: State): void {
		const { clientId, attempts, dueAt } = item;
		emit({
			type: "status",
			state,
			clientId,
			attempts,
			dueAt: state === "queued" || state === "retry" ? dueAt : null,
			pending: pending.size,
		});
		if (state !== "sending" && !lifetime.signal.aborted) {
			emit({ type: "toast", code: state, clientId });
		}
	}

	/** Terminal for this instance, including outstanding claims and late callbacks. */
	function purgeAccount(): void {
		if (lifetime.signal.aborted) return;
		signal.removeEventListener("abort", purgeAccount);
		pending.clear();
		tombstones.clear();
		lifetime.abort();
		emit({ type: "status", state: "purged", pending: 0 });
	}

	if (signal.aborted) purgeAccount();
	else signal.addEventListener("abort", purgeAccount, { once: true });

	/** False means an exact replay of pending mail or a retained completion. */
	function enqueue(id: string, body: string): boolean {
		if (inactive()) throw new Error("mail account inactive");
		const clientId = canonicalId(id);
		if (typeof body !== "string" || !body.length || Buffer.byteLength(body) > MAX_MAIL_BODY_BYTES) {
			throw new Error("invalid mail body size");
		}
		const digest = createHash("sha256").update(body).digest("hex");
		const existing = pending.get(clientId)?.digest ?? tombstones.get(clientId);
		if (existing !== undefined) {
			if (existing !== digest) throw new Error("mail client UUID conflict");
			return false;
		}
		if (pending.size >= MAX_PENDING_MAIL) throw new Error("mail outbox full");
		const item = { clientId, body, digest, attempts: 0, dueAt: now(), claim: null };
		pending.set(clientId, item);
		notify(item, "queued");
		return true;
	}

	/** Earliest due first, with Map insertion order breaking ties. Never exposes the body. */
	function peekDue() {
		if (inactive()) return null;
		const time = now();
		let next: PendingMail | undefined;
		for (const item of pending.values()) {
			if (!item.claim && item.dueAt <= time && (!next || item.dueAt < next.dueAt)) next = item;
		}
		if (!next) return null;
		return { clientId: next.clientId, attempts: next.attempts, dueAt: next.dueAt };
	}

	function markSending(id: string): MailSendClaim | null {
		if (inactive()) return null;
		const item = pending.get(canonicalId(id));
		if (!item || item.claim || item.dueAt > now()) return null;
		item.attempts++;
		item.claim = Object.freeze({
			accountId,
			clientId: item.clientId,
			body: item.body,
			attempt: item.attempts,
			signal: lifetime.signal,
		});
		notify(item, "sending");
		return lifetime.signal.aborted ? null : item.claim;
	}

	function complete(item: PendingMail, state: "sent" | "cancelled"): void {
		pending.delete(item.clientId);
		tombstones.set(item.clientId, item.digest);
		if (tombstones.size > maxTombstones) {
			const oldest = tombstones.keys().next();
			if (!oldest.done) tombstones.delete(oldest.value);
		}
		notify(item, state);
	}

	function markSent(claim: MailSendClaim): boolean {
		if (inactive()) return false;
		const item = pending.get(claim.clientId);
		if (!item || item.claim !== claim) return false;
		complete(item, "sent");
		return true;
	}

	/** Only for known non-submission. A lost response stays claimed pending receipt lookup. */
	function markRetry(claim: MailSendClaim): number | null {
		if (inactive()) return null;
		const item = pending.get(claim.clientId);
		if (!item || item.claim !== claim) return null;
		item.dueAt = now() + computeBackoffCeilingMs(item.attempts - 1);
		item.claim = null;
		notify(item, "retry");
		return item.dueAt;
	}

	function cancel(id: string): boolean {
		if (inactive()) return false;
		const item = pending.get(canonicalId(id));
		if (!item || item.claim) return false;
		complete(item, "cancelled");
		return true;
	}

	return { enqueue, peekDue, markSending, markSent, markRetry, cancel, purgeAccount };
}
