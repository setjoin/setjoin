import {
	DEFAULT_RETRY_POLICY,
	resolveRetryDelayMs,
} from "../../../../../../webmail/src/lib/drive/sync/resume.js";
import {
	type DocumentScope,
	type Grant,
	hasAccess,
	sameScope,
	validDigest,
	validId,
	validTime,
} from "./scope.js";

/** One sealed, ordered batch against one immutable Drive base. Main verifies
 * the journal and materialized snapshot, retaining bytes in managed storage. */
export interface OfflineBatch {
	readonly scope: DocumentScope;
	readonly baseVersionId: number;
	readonly baseSha256: string;
	readonly operationId: string;
	readonly contentSha256: string;
	readonly pending: readonly string[]; // Ordered delta digests, including repeated edits.
}

export interface OfflineGrant extends Grant {
	readonly offlineAllowed: boolean;
}

export interface Head {
	readonly scope: DocumentScope;
	readonly versionId: number;
	readonly contentSha256: string;
}

type Action = "append" | "lookup";

/** Capture this with the request. A lookup uses the original idempotency key. */
export interface Attempt extends Omit<OfflineBatch, "pending"> {
	readonly action: Action;
	readonly sequence: number;
}

type Phase =
	| { kind: "waiting"; action: Action; dueMs: number }
	| { kind: "in-flight"; attempt: Attempt }
	| { kind: "conflict"; remote: Head | null }
	| { kind: "blocked"; reason: "storage" | "budget" | "invalid-delay" };

interface Active extends OfflineBatch {
	readonly kind: "active";
	readonly phase: Phase;
	readonly checkedAtMs: number;
	readonly expiresAtMs: number;
	readonly writes: number;
	readonly lookups: number;
}

export type Recovery =
	| Active
	| { readonly kind: "revoked"; readonly pending: readonly [] }
	| { readonly kind: "synced"; readonly versionId: number; readonly pending: readonly [] };

type Outcome =
	| { kind: "committed"; child: Head; parentVersionId: number }
	| { kind: "conflict"; remote: Head | null }
	| { kind: "throttled"; retryAfterMs: number }
	| { kind: "offline" } // Definitively never sent.
	| { kind: "absent" } // Authoritative read after the write settled.
	| { kind: "unknown" | "lost-receipt" | "storage-full" | "revoked" };

export type RecoveryEvent =
	| { kind: "resume"; head: Head | null }
	| { kind: "result"; attempt: Attempt; outcome: Outcome }
	| { kind: "revoke" };

export interface Step {
	readonly state: Recovery;
	/** Persist state before dispatch. Never dispatch directly from stored state. */
	readonly request?: Attempt;
}

function revoked(): Recovery {
	return { kind: "revoked", pending: [] };
}

function allowed(
	scope: DocumentScope,
	grant: OfflineGrant | null,
	nowMs: number,
): grant is OfflineGrant {
	return hasAccess(scope, grant, nowMs) && grant.access === "write" && grant.offlineAllowed === true;
}

/** Start only for a newly sealed batch. Restore the last persisted Recovery
 * after interruption so an unacknowledged append cannot become a fresh write.
 * A damaged batch stays with the host for recovery and cannot be dispatched. */
export function prepareRecovery(
	batch: OfflineBatch,
	grant: OfflineGrant | null,
	nowMs: number,
): Recovery | null {
	if (!allowed(batch.scope, grant, nowMs)) return revoked();
	if (
		!validId(batch.baseVersionId) ||
		typeof batch.operationId !== "string" ||
		!/^[A-Za-z0-9_-]{1,128}$/.test(batch.operationId) ||
		!validDigest(batch.baseSha256) ||
		!validDigest(batch.contentSha256) ||
		!Array.isArray(batch.pending) ||
		batch.pending.length < 1 ||
		batch.pending.length > 65_536
	) return null;
	for (const digest of batch.pending) {
		if (!validDigest(digest)) return null;
	}
	return {
		kind: "active",
		scope: { ...batch.scope },
		baseVersionId: batch.baseVersionId,
		baseSha256: batch.baseSha256,
		operationId: batch.operationId,
		contentSha256: batch.contentSha256,
		pending: [...batch.pending],
		checkedAtMs: nowMs,
		expiresAtMs: grant.expiresAtMs,
		writes: 0,
		lookups: 0,
		phase: { kind: "waiting", action: "append", dueMs: nowMs },
	};
}

function matches(a: Attempt, b: Attempt): boolean {
	return (
		!!b &&
		sameScope(a.scope, b.scope) &&
		a.baseVersionId === b.baseVersionId &&
		a.baseSha256 === b.baseSha256 &&
		a.operationId === b.operationId &&
		a.contentSha256 === b.contentSha256 &&
		a.sequence === b.sequence &&
		a.action === b.action
	);
}

function validHead(state: Active, head: Head | null): head is Head {
	return (
		!!head &&
		sameScope(state.scope, head.scope) &&
		validId(head.versionId) &&
		head.versionId >= state.baseVersionId &&
		validDigest(head.contentSha256)
	);
}

function retry(state: Active, action: Action, retryAfterMs = 0): Phase {
	const attempts = action === "append" ? state.writes : state.lookups;
	if (attempts >= DEFAULT_RETRY_POLICY.maxAttempts) return { kind: "blocked", reason: "budget" };
	const delay = resolveRetryDelayMs(Math.max(1, attempts), DEFAULT_RETRY_POLICY, retryAfterMs);
	// An excessive server floor requires intervention. Never shorten Retry-After.
	if (
		!validTime(retryAfterMs) ||
		delay === null ||
		delay > DEFAULT_RETRY_POLICY.maxDelayMs ||
		!validTime(state.checkedAtMs + delay)
	) return { kind: "blocked", reason: "invalid-delay" };
	return { kind: "waiting", action, dueMs: state.checkedAtMs + delay };
}

function settle(state: Active, attempt: Attempt, outcome: Outcome): Recovery {
	switch (outcome.kind) {
		case "committed": {
			const { child, parentVersionId } = outcome;
			if (
				validHead(state, child) &&
				parentVersionId === state.baseVersionId &&
				child.versionId > parentVersionId &&
				child.contentSha256 === state.contentSha256
			) return { kind: "synced", versionId: child.versionId, pending: [] };
			break;
		}
		case "conflict": {
			// A conflict alone stops replay, even when its head cannot be read.
			const remote = validHead(state, outcome.remote) ? outcome.remote : null;
			return { ...state, phase: { kind: "conflict", remote } };
		}
		case "storage-full":
			return { ...state, phase: { kind: "blocked", reason: "storage" } };
		case "throttled":
			return { ...state, phase: retry(state, attempt.action, outcome.retryAfterMs) };
		case "offline":
			return { ...state, phase: retry(state, attempt.action) };
		case "absent":
			if (attempt.action === "lookup") return { ...state, phase: retry(state, "append") };
			break;
		case "revoked":
			return revoked();
	}
	// Ambiguous replies (including mismatched evidence) can only trigger reads.
	return { ...state, phase: retry(state, "lookup") };
}

/** Serialize transitions per document. Supply a fresh grant on each step.
 * Resume an in-flight request only after interruption, never as a poll timer.
 * Drive still checks the pinned parent and rights atomically on append. */
export function advanceRecovery(
	previous: Recovery,
	grant: OfflineGrant | null,
	nowMs: number,
	event: RecoveryEvent,
): Step {
	if (previous.kind !== "active") return { state: previous };
	if (
		event.kind === "revoke" ||
		nowMs < previous.checkedAtMs ||
		nowMs >= previous.expiresAtMs ||
		!allowed(previous.scope, grant, nowMs)
	) return { state: revoked() };

	const state = {
		...previous,
		checkedAtMs: nowMs,
		expiresAtMs: Math.min(previous.expiresAtMs, grant.expiresAtMs),
	};
	const { phase } = state;
	if (event.kind === "result") {
		if (event.outcome.kind === "revoked" && sameScope(state.scope, event.attempt.scope)) {
			return { state: revoked() };
		}
		if (phase.kind !== "in-flight" || !matches(phase.attempt, event.attempt)) return { state };
		return { state: settle(state, phase.attempt, event.outcome) };
	}
	if (phase.kind === "blocked" || phase.kind === "conflict") return { state };
	if (phase.kind === "waiting" && nowMs < phase.dueMs) return { state };

	const action = phase.kind === "in-flight" ? "lookup" : phase.action;
	if (action === "append") {
		const { head } = event;
		if (!validHead(state, head)) return { state };
		if (head.versionId !== state.baseVersionId || head.contentSha256 !== state.baseSha256) {
			return { state: { ...state, phase: { kind: "conflict", remote: head } } };
		}
	}
	const writes = state.writes + Number(action === "append");
	const lookups = state.lookups + Number(action === "lookup");
	if (Math.max(writes, lookups) > DEFAULT_RETRY_POLICY.maxAttempts) {
		return { state: { ...state, phase: { kind: "blocked", reason: "budget" } } };
	}
	const request: Attempt = {
		action,
		sequence: writes + lookups,
		scope: state.scope,
		baseVersionId: state.baseVersionId,
		baseSha256: state.baseSha256,
		operationId: state.operationId,
		contentSha256: state.contentSha256,
	};
	return {
		state: { ...state, writes, lookups, phase: { kind: "in-flight", attempt: request } },
		request,
	};
}
