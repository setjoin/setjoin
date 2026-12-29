import { describe, expect, it } from 'vitest';
import {
	RECIPIENT_CAP, validateMailMerge, type MergeControls, type MergeSnapshot
} from './mailMerge';

const batch: MergeSnapshot = Object.freeze({
	sha256: 'a'.repeat(64), revision: 4, cursor: 0, recipientCount: 6,
	sender: 'office@example.org', policy: 'selfConfirm', approval: 'approved', delivery: 'unconfirmed'
});
const reviewed = Object.freeze({ draftOnly: false, reviewed: true });
const drafts = Object.freeze({ draftOnly: true, reviewed: false });
const checkpoint = Object.freeze({ sha256: batch.sha256, revision: 5, cursor: 2 });
const paused: MergeSnapshot = Object.freeze({ ...batch, ...checkpoint, delivery: 'paused', checkpoint });

function check(changes: Partial<MergeSnapshot>, controls: MergeControls = reviewed) {
	return validateMailMerge({ ...batch, ...changes }, controls);
}

describe('mail merge staging', () => {
	it('accepts one through 1,000 recipients and never truncates an oversized batch', () => {
		expect(RECIPIENT_CAP).toBe(1_000);
		for (const recipientCount of [1, 1_000]) {
			expect(check({ recipientCount })).toMatchObject({ ok: true, request: { recipientCount } });
		}
		for (const controls of [drafts, reviewed]) {
			expect(check({ recipientCount: 1_001 }, controls)).toEqual({ ok: false, reason: 'overCap' });
		}
	});

	it.each([0, -1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1])('rejects count %s', recipientCount => {
		expect(check({ recipientCount })).toEqual({ ok: false, reason: 'invalidCount' });
	});

	it('binds only the staging intent, recipient count and immutable position', () => {
		expect(validateMailMerge(batch, drafts)).toEqual({
			ok: true, request: { action: 'drafts', sha256: batch.sha256, revision: 4, cursor: 0, recipientCount: 6 }
		});
		expect(check({}, { ...reviewed, draftOnly: true })).toEqual(validateMailMerge(batch, drafts));
		expect(check({}, { ...reviewed, reviewed: false })).toEqual({ ok: false, reason: 'review' });
		expect(check({ approval: 'awaitingConfirmation' })).toMatchObject({ request: { action: 'confirm' } });
		expect(validateMailMerge(batch, reviewed)).toMatchObject({ request: { action: 'delivery' } });
	});

	it('requires the host decision for dual review and fails closed for unknown policy', () => {
		const dual = { policy: 'dualReview', reviewer: 'Lee' } as const;
		expect(check({ ...dual, approval: 'awaitingReview' })).toEqual({ ok: false, reason: 'waiting' });
		expect(check(dual)).toMatchObject({ request: { action: 'delivery' } });
		expect(check({ ...dual, reviewer: ' ' })).toEqual({ ok: false, reason: 'invalidPolicy' });
		expect(check({ policy: 'unknown' })).toEqual({ ok: false, reason: 'invalidPolicy' });
	});

	it('requires string evidence and explicit boolean consent for delivery and resume', () => {
		for (const snapshot of [batch, paused]) {
			expect(check({ ...snapshot, sha256: [snapshot.sha256] as unknown as string }))
				.toEqual({ ok: false, reason: 'invalidSnapshot' });
			expect(check({ ...snapshot, sender: null as unknown as string }))
				.toEqual({ ok: false, reason: 'invalidSnapshot' });
			expect(check({ ...snapshot, policy: 'dualReview', reviewer: 1 as unknown as string }))
				.toEqual({ ok: false, reason: 'invalidPolicy' });
			expect(check(snapshot, { draftOnly: false, reviewed: 'false' as unknown as boolean }))
				.toEqual({ ok: false, reason: 'review' });
		}
	});

	it('blocks invalid snapshots and prevents starting at a nonzero cursor', () => {
		for (const invalid of [
			{ sha256: 'A'.repeat(64) }, { sha256: '1'.repeat(63) }, { revision: 0 }, { revision: 1.2 },
			{ sender: '   ' }, { sender: 'a..b@example.org' }, { sender: 'a@example.org\n' }
		]) {
			expect(check(invalid, drafts)).toEqual({ ok: false, reason: 'invalidSnapshot' });
		}
		expect(check({ cursor: 1 })).toEqual({ ok: false, reason: 'stalePosition' });
	});

	it.each(['rejected', 'revoked', 'invalidated'] as const)('blocks %s approval, including resume', approval => {
		expect(check({ approval })).toEqual({ ok: false, reason: 'approvalBlocked' });
		expect(check({ ...paused, approval })).toEqual({ ok: false, reason: 'approvalBlocked' });
	});

	it('only pauses running work and never advances the cursor on resume', () => {
		const running: MergeSnapshot = { ...batch, delivery: 'running', cursor: 2 };
		expect(check(running, drafts)).toMatchObject({ request: { action: 'pause', cursor: 2 } });
		expect(check(running, { ...reviewed, readOnly: true })).toEqual({ ok: false, reason: 'readOnly' });
		expect(check(paused, drafts)).toEqual({ ok: false, reason: 'draftOnly' });
		expect(check(paused, { ...reviewed, reviewed: false })).toEqual({ ok: false, reason: 'review' });
		expect(validateMailMerge(paused, reviewed)).toEqual({
			ok: true, request: { action: 'resume', ...checkpoint, recipientCount: 6 }
		});
		expect(check({ ...paused, approval: 'awaitingConfirmation' })).toEqual({ ok: false, reason: 'deliveryBlocked' });
		for (const delivery of ['stopped', 'cancelled', 'blocked'] as const) {
			expect(check({ delivery })).toEqual({ ok: false, reason: 'deliveryBlocked' });
		}
	});

	it('rejects absent, foreign, stale, advanced or rewound checkpoints', () => {
		for (const saved of [
			undefined, { ...checkpoint, sha256: 'b'.repeat(64) }, { ...checkpoint, revision: 3 },
			{ ...checkpoint, cursor: 1 }, { ...checkpoint, cursor: 3 }
		]) {
			expect(check({ ...paused, checkpoint: saved })).toEqual({ ok: false, reason: 'stalePosition' });
		}
	});

	it('checks both controls against the last known position even if a stale checkpoint matches', () => {
		for (const latest of [
			{ ...checkpoint, revision: 6 }, { ...checkpoint, revision: 4, cursor: 3 },
			{ ...checkpoint, cursor: 1 }
		]) {
			for (const delivery of ['running', 'paused'] as const) {
				expect(check({ ...paused, delivery }, { ...reviewed, latest }))
					.toEqual({ ok: false, reason: 'stalePosition' });
			}
		}
		const other = { ...checkpoint, sha256: 'c'.repeat(64), revision: 9 };
		expect(check(paused, { ...reviewed, latest: other })).toMatchObject({ request: { action: 'resume' } });
	});

	it('rejects invalid or exhausted offsets even when the checkpoint matches', () => {
		for (const cursor of [-1, 1.5, Infinity, NaN, 7]) {
			expect(check({ ...paused, cursor, checkpoint: { ...checkpoint, cursor } }))
				.toEqual({ ok: false, reason: 'stalePosition' });
		}
		expect(check({ ...paused, cursor: 6, checkpoint: { ...checkpoint, cursor: 6 } }))
			.toEqual({ ok: false, reason: 'complete' });
	});
});
