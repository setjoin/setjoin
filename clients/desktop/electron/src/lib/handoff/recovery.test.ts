import { describe, expect, it } from "vitest";
import {
	advanceRecovery,
	type Attempt,
	type Head,
	type OfflineBatch,
	type OfflineGrant,
	prepareRecovery,
	type Recovery,
	type RecoveryEvent,
	type Step,
} from "./recovery.js";

const scope = {
	originId: 1,
	accountId: 2,
	rootId: 3,
	spaceId: 4,
	nodeId: 5,
	sessionEpoch: 6,
	aclEpoch: 0,
};
const grant: OfflineGrant = { scope, access: "write", offlineAllowed: true, expiresAtMs: 100_000 };
const head: Head = { scope, versionId: 7, contentSha256: "a".repeat(64) };
const batch: OfflineBatch = {
	scope,
	baseVersionId: head.versionId,
	baseSha256: head.contentSha256,
	operationId: "edit-42",
	contentSha256: "b".repeat(64),
	pending: ["c".repeat(64), "d".repeat(64), "c".repeat(64)],
};
const child: Head = { ...head, versionId: 11, contentSha256: batch.contentSha256 };
const receipt = { kind: "committed", child, parentVersionId: head.versionId } as const;
const stopped = { state: { kind: "revoked", pending: [] } };

function prepared(): Recovery {
	const state = prepareRecovery(batch, grant, 0);
	if (state?.kind !== "active") throw new Error("Expected a valid batch");
	return state;
}

function resume(state: Recovery, nowMs: number, current: Head | null = head): Step {
	return advanceRecovery(state, grant, nowMs, { kind: "resume", head: current });
}

function request(step: Step): Attempt {
	if (!step.request) throw new Error("Expected a request");
	return step.request;
}

function result(
	step: Step,
	nowMs: number,
	outcome: Extract<RecoveryEvent, { kind: "result" }>["outcome"],
): Step {
	return advanceRecovery(step.state, grant, nowMs, {
		kind: "result",
		attempt: request(step),
		outcome,
	});
}

describe("Drive and Office offline edit recovery", () => {
	it("replays a sealed batch in order against its exact parent, without consuming it", () => {
		const before = prepared();
		const sent = resume(before, 1);
		expect(request(sent)).toStrictEqual({
			action: "append",
			sequence: 1,
			scope,
			baseVersionId: 7,
			baseSha256: batch.baseSha256,
			operationId: "edit-42",
			contentSha256: batch.contentSha256,
		});
		expect(sent.state.pending).toStrictEqual(batch.pending);
		expect(before).toStrictEqual(prepared());
		const saved = result(sent, 2, receipt);
		expect(saved).toStrictEqual({ state: { kind: "synced", versionId: 11, pending: [] } });
		expect(resume(saved.state, 3)).toStrictEqual(saved);
	});

	it("keeps the previous local journal intact on invalid input or storage failure", () => {
		const oversized = new Array<string>(65_537).fill(batch.baseSha256);
		for (const pending of [[], ["broken"], new Array<string>(2), oversized]) {
			expect(prepareRecovery({ ...batch, pending }, grant, 0)).toBeNull();
		}
		const blocked = result(resume(prepared(), 0), 1, { kind: "storage-full" });
		expect(resume(blocked.state, 2)).toMatchObject({
			state: { phase: { kind: "blocked", reason: "storage" }, pending: batch.pending },
		});
		expect(blocked.request).toBeUndefined();
	});

	it("never infers absence from a missing, stale or foreign scan", () => {
		const foreign = { ...head, scope: { ...scope, nodeId: 8 } };
		for (const current of [null, { ...head, versionId: 6 }, foreign]) {
			expect(resume(prepared(), 0, current)).toStrictEqual({ state: prepared() });
		}
	});

	it("freezes both versions across polls and a return to the old head", () => {
		const remote = { ...head, versionId: 8, contentSha256: "e".repeat(64) };
		const conflict = resume(prepared(), 0, remote);
		expect(conflict.request).toBeUndefined();
		expect(conflict.state).toMatchObject({ ...batch, phase: { kind: "conflict", remote } });
		expect(resume(conflict.state, 10).request).toBeUndefined();
		expect(result(resume(prepared(), 0), 1, { kind: "conflict", remote }).state).toMatchObject({
			...batch,
			phase: { kind: "conflict", remote },
		});
		const missing = result(resume(prepared(), 0), 1, { kind: "conflict", remote: null });
		expect(missing.state).toMatchObject({ ...batch, phase: { kind: "conflict", remote: null } });
		expect(resume(missing.state, 10_000).request).toBeUndefined();
	});

	it("recovers a crash after dispatch via readback, even if the head advanced", () => {
		const sent = resume(prepared(), 0);
		const lookup = resume(structuredClone(sent.state), 5, child);
		expect(request(lookup)).toStrictEqual({ ...request(sent), action: "lookup", sequence: 2 });
		expect(result(lookup, 6, receipt)).toStrictEqual({
			state: { kind: "synced", versionId: 11, pending: [] },
		});
	});

	it("requires definitive absence before retry and fences late replies from either attempt", () => {
		const sent = resume(prepared(), 0);
		const lost = result(sent, 0, { kind: "lost-receipt" });
		expect(resume(lost.state, 999).request).toBeUndefined();
		const lookup = resume(lost.state, 1_000, null);
		expect(request(lookup).action).toBe("lookup");
		const unknown = result(lookup, 1_000, { kind: "unknown" });
		const checked = resume(unknown.state, 2_000);
		expect(request(checked).action).toBe("lookup");
		const absent = result(checked, 2_000, { kind: "absent" });
		const retry = resume(absent.state, 3_000);
		expect(request(retry)).toStrictEqual({ ...request(sent), sequence: 4 });
		for (const stale of [sent, lookup, checked]) {
			expect(result({ ...stale, state: retry.state }, 3_000, receipt)).toStrictEqual({
				state: retry.state,
			});
		}
	});

	it("refuses mismatched receipts and absence claimed by a write", () => {
		const sent = resume(prepared(), 0);
		for (const outcome of [
			{ ...receipt, parentVersionId: 8 },
			{ ...receipt, child: { ...child, versionId: 7 } },
			{ ...receipt, child: { ...child, contentSha256: head.contentSha256 } },
			{ ...receipt, child: { ...child, scope: { ...scope, accountId: 9 } } },
			{ kind: "absent" } as const,
		]) {
			const pending = result(sent, 0, outcome);
			expect(pending.state.pending).toStrictEqual(batch.pending);
			expect(request(resume(pending.state, 1_000)).action).toBe("lookup");
		}
	});

	it("honors Retry-After for writes and lookups without replaying a throttled lookup", () => {
		const sent = resume(prepared(), 0);
		for (const step of [sent, resume(sent.state, 0)]) {
			const wait = result(step, 0, { kind: "throttled", retryAfterMs: 9_000 });
			expect(resume(wait.state, 8_999).request).toBeUndefined();
			expect(request(resume(wait.state, 9_000)).action).toBe(request(step).action);
		}
	});

	it.each([-1, 0.5, Number.NaN, Number.POSITIVE_INFINITY, 60_001])(
		"blocks unsafe server delay %s instead of retrying early",
		(retryAfterMs) => {
			const wait = result(resume(prepared(), 0), 0, { kind: "throttled", retryAfterMs });
			expect(wait.state).toMatchObject({ phase: { kind: "blocked", reason: "invalid-delay" } });
			expect(resume(wait.state, 70_000).request).toBeUndefined();
		},
	);

	it("bounds exponential retries and keeps edits at exhaustion", () => {
		let state = prepared();
		for (const due of [0, 1_000, 3_000, 7_000, 15_000]) {
			if (due > 0) expect(resume(state, due - 1).request).toBeUndefined();
			const sent = resume(state, due);
			expect(request(sent).operationId).toBe(batch.operationId);
			state = result(sent, due, { kind: "offline" }).state;
		}
		expect(state).toMatchObject({ ...batch, phase: { kind: "blocked", reason: "budget" } });
		expect(resume(state, 99_999).request).toBeUndefined();
	});

	it("clears the whole batch on revocation, including during lookup, backoff or conflict", () => {
		const sent = resume(prepared(), 0);
		for (const state of [
			prepared(),
			sent.state,
			resume(sent.state, 0).state,
			result(sent, 0, { kind: "offline" }).state,
			resume(prepared(), 0, child).state,
		]) {
			const stop = advanceRecovery(state, grant, 1, { kind: "revoke" });
			expect(stop).toStrictEqual(stopped);
			expect(result({ ...sent, state: stop.state }, 2, receipt)).toStrictEqual(stopped);
			expect(resume(stop.state, 3)).toStrictEqual(stopped);
		}
		expect(result(sent, 1, { kind: "revoked" })).toStrictEqual(stopped);
		const checking = resume(sent.state, 1);
		expect(result({ ...sent, state: checking.state }, 2, { kind: "revoked" })).toStrictEqual(stopped);
	});

	it("rechecks identity, rights, expiry and monotonic time before accepting success", () => {
		const sent = resume(prepared(), 10);
		const event = { kind: "result", attempt: request(sent), outcome: receipt } as const;
		const denied: (OfflineGrant | null)[] = [
			null,
			{ ...grant, access: "revoked" },
			{ ...grant, access: "read-only" },
			{ ...grant, offlineAllowed: false },
			{ ...grant, expiresAtMs: 10 },
			...Object.keys(scope).map((key) => ({ ...grant, scope: { ...scope, [key]: 99 } })),
		];
		for (const current of denied) {
			expect(advanceRecovery(sent.state, current, 10, event)).toStrictEqual(stopped);
		}
		expect(advanceRecovery(sent.state, grant, 9, event)).toStrictEqual(stopped);
		const renewed = { ...grant, expiresAtMs: 200_000 };
		expect(advanceRecovery(sent.state, renewed, 100_000, event)).toStrictEqual(stopped);
	});
});
