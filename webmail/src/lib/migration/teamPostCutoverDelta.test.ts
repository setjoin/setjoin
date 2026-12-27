import { describe, expect, it } from 'vitest';
import {
	replayTeamPostCutoverDelta,
	reviewTeamRecovery,
	type TeamDeltaBatch,
	type TeamDeltaEvent,
	type TeamDeltaResult,
	type TeamRecoveryEvidence,
	type TeamRecoverySnapshot,
} from './teamPostCutoverDelta';

const owner = { cursor: 1, kind: 'join', userId: 11 } as const;
const member = { cursor: 2, kind: 'join', userId: 22 } as const;
const root = {
	cursor: 3, kind: 'message', messageId: 100, seq: 3, authorId: 11,
	parentMessageId: null, contentRef: 'fixture-root', readerIds: [11, 22],
} as const;
const prefix = [owner, member, root] as const;
const reply = {
	cursor: 4, kind: 'message', messageId: 101, seq: 4, authorId: 22,
	parentMessageId: 100, contentRef: 'fixture-reply', readerIds: [11, 22],
} as const;
const remove = { cursor: 5, kind: 'remove', userId: 22 } as const;
const deletion = { cursor: 6, kind: 'delete', messageId: 100 } as const;

function page(throughCursor: number, ...events: readonly TeamDeltaEvent[]): TeamDeltaBatch {
	return { enabled: true, targetPaused: true, channelId: 7, throughCursor, events };
}

function ready(result: TeamDeltaResult) {
	if (result.status !== 'ready') throw new Error(`Expected ready, received ${result.status}`);
	return result;
}

function cutover() {
	return ready(replayTeamPostCutoverDelta(page(3, ...prefix)));
}

describe('H11 synthetic team delta replay (#1196)', () => {
	it('defaults off and requires a paused target for every page', () => {
		expect(replayTeamPostCutoverDelta({
			channelId: 7, targetPaused: true, throughCursor: 3, events: prefix,
		})).toEqual({ status: 'disabled', cursor: 0 });
		const start = cutover();
		expect(start.advance({ ...page(4, reply), enabled: false })).toEqual({ status: 'disabled', cursor: 3 });
		expect(start.advance({ ...page(4, reply), targetPaused: false })).toEqual({
			status: 'blocked', reason: 'pause-required', cursor: 3,
		});
	});

	it('revokes existing and new reads immediately while preserving the reply and its author', () => {
		const start = cutover();
		const posted = ready(start.advance(page(4, reply)));
		expect(posted.snapshot.messages.map((row) => row.readerIds)).toEqual([[11, 22], [11, 22]]);
		const removed = ready(posted.advance(page(5, remove)));
		expect(removed.snapshot.messages.map((row) => row.readerIds)).toEqual([[11], [11]]);
		expect(removed.snapshot.intervals).toEqual([
			{ channelId: 7, userId: 11, joinedSeq: 1, leftSeq: null },
			{ channelId: 7, userId: 22, joinedSeq: 2, leftSeq: 5 },
		]);
		const after = ready(removed.advance(page(6, deletion)));
		expect(after.snapshot.deletedMessageIds).toEqual([100]);
		expect(after.snapshot.messages).toEqual([{
			messageId: 101, seq: 4, authorId: 22, parentMessageId: 100,
			contentRef: 'fixture-reply', readerIds: [11],
		}]);
		expect(after.snapshot.notify).toBe(false);
		expect(start.snapshot.messages.map((row) => row.readerIds)).toEqual([[11, 22]]);
	});

	it('silently backfills by original position and never extends the source audience on rejoin', () => {
		const removed = ready(cutover().advance(page(5, remove, reply)));
		const rejoin = { ...member, cursor: 6 };
		const late = { ...root, cursor: 7, messageId: 102, seq: 4 };
		const gap = { ...root, cursor: 8, messageId: 103, seq: 5, readerIds: [22] };
		const current = { ...root, cursor: 9, messageId: 104, seq: 6, readerIds: [22, 33, 22] };
		const result = ready(removed.advance(page(9, current, gap, late, rejoin)));
		expect(result.snapshot.messages.map((row) => [row.messageId, row.readerIds])).toEqual([
			[100, [11]], [101, [11]], [102, [11]], [103, []], [104, [22]],
		]);
		expect(result.snapshot.notify).toBe(false);
		expect(result.cursor).toBe(9);
	});

	it('keeps tombstones even when deletion arrives before the original message', () => {
		const first = ready(cutover().advance(page(4, { ...deletion, cursor: 4, messageId: 101 })));
		const after = ready(first.advance(page(6, { ...reply, cursor: 5 }, { ...reply, cursor: 6 })));
		expect(after.snapshot.deletedMessageIds).toEqual([101]);
		expect(after.snapshot.messages).toEqual(cutover().snapshot.messages);
		expect(after.cursor).toBe(6);
	});

	it('applies overlapping, reordered and duplicate pages once and never rewinds', () => {
		const batch = page(6, remove, root, deletion, reply, remove);
		const first = ready(cutover().advance(batch));
		const full = ready(replayTeamPostCutoverDelta(page(6, ...prefix, reply, remove, deletion)));
		expect(first.snapshot).toEqual(full.snapshot);
		for (const retry of [batch, page(3, ...prefix), page(6), page(6, reply, deletion)]) {
			const repeated = ready(first.advance(retry));
			expect(repeated.snapshot).toEqual(first.snapshot);
			expect(repeated.cursor).toBe(6);
		}
	});

	it('publishes no partial view or cursor on a gap, conflicting log position or changed message', () => {
		const start = cutover();
		expect(start.advance(page(5, remove))).toEqual({ status: 'blocked', reason: 'gap', cursor: 3 });
		expect(start.advance(page(5, reply))).toEqual({ status: 'blocked', reason: 'gap', cursor: 3 });
		for (const batch of [
			page(3, { ...root, readerIds: [22] }),
			page(4, reply, { ...remove, cursor: 4 }),
			page(5, reply, { ...root, cursor: 5, contentRef: 'changed' }),
		]) {
			expect(start.advance(batch)).toEqual({ status: 'blocked', reason: 'conflict', cursor: 3 });
		}
		expect(ready(start.advance(page(5, reply, remove))).cursor).toBe(5);
	});

	it('rejects ambiguous membership, invalid positions, identities and cross-channel continuation', () => {
		const start = cutover();
		for (const event of [{ ...member, cursor: 4 }, { ...remove, cursor: 4, userId: 33 }]) {
			expect(start.advance(page(4, event))).toEqual({
				status: 'blocked', reason: 'invalid-membership', cursor: 3,
			});
		}
		for (const batch of [
			{ ...page(4, reply), channelId: 8 }, page(Number.NaN), page(4, { ...reply, seq: 5 }),
			page(4, { ...reply, cursor: 3.5 }), page(4, { ...reply, authorId: 0 }),
			page(4, { ...reply, readerIds: [-1] }), page(4, { ...reply, parentMessageId: 101 }),
			page(4, { ...reply, contentRef: ' ' }), page(4, remove),
		]) {
			expect(start.advance(batch)).toEqual({ status: 'blocked', reason: 'invalid-log', cursor: 3 });
		}
	});

	it('freezes the projection and isolates the checkpoint from mutable inputs', () => {
		const readers = [22, 11];
		const event = { ...reply, readerIds: readers };
		const result = ready(cutover().advance(page(4, event)));
		readers.length = 0;
		event.readerIds = [33];
		const { snapshot } = result;
		for (const value of [
			result, result.advance, snapshot, snapshot.messages, snapshot.intervals, snapshot.deletedMessageIds,
			...snapshot.messages, ...snapshot.intervals, ...snapshot.messages.map((row) => row.readerIds),
		]) expect(Object.isFrozen(value)).toBe(true);
		expect(ready(result.advance(page(4, reply))).snapshot).toEqual(snapshot);
		expect(snapshot.messages.map((row) => row.readerIds)).toEqual([[11, 22], [11, 22]]);
	});
});

describe('H11 review before selecting a writer', () => {
	const result = ready(cutover().advance(page(6, reply, remove, deletion)));
	const retained = {
		messageId: 101, seq: 4, authorId: 22, parentMessageId: 100,
		contentRef: 'fixture-reply', readerIds: [11],
	} as const;
	const readback: TeamRecoverySnapshot = {
		channelId: 7, cursor: 6, notify: false, deletedMessageIds: [100], messages: [retained],
		intervals: [
			{ channelId: 7, userId: 11, joinedSeq: 1, leftSeq: null },
			{ channelId: 7, userId: 22, joinedSeq: 2, leftSeq: 5 },
		],
	};

	it('requires a matching return or approved read-only copy and an explicit writer', () => {
		const returned = { kind: 'returned', readback } as const;
		const copy = { kind: 'independent', readback, approvedReadOnly: true } as const;
		expect(reviewTeamRecovery(result, returned, 'source')).toBe('source');
		expect(reviewTeamRecovery(result, copy, 'target')).toBe('target');
		expect(reviewTeamRecovery(result, returned, null)).toBe('paused');
		expect(reviewTeamRecovery(result, null, 'source')).toBe('paused');
		expect(reviewTeamRecovery(result, { ...copy, approvedReadOnly: false }, 'target')).toBe('paused');
		expect(reviewTeamRecovery(result.advance(page(8)), returned, 'source')).toBe('paused');
	});

	it('keeps both sides paused on unexplained differences in either recovery path', () => {
		const differences: readonly Partial<TeamRecoveryEvidence['readback']>[] = [
			{ channelId: 8 }, { cursor: 5 }, { notify: true }, { deletedMessageIds: [] }, { messages: [] },
			{ messages: [{ ...retained, authorId: 11 }] }, { messages: [{ ...retained, readerIds: [11, 22] }] },
			{ messages: [{ ...retained, parentMessageId: null }] }, { messages: [{ ...retained, contentRef: 'other' }] },
			{ intervals: readback.intervals.map((row) => ({ ...row, leftSeq: null })) },
		];
		for (const difference of differences) {
			const actual = { ...readback, ...difference };
			expect(reviewTeamRecovery(result, { kind: 'returned', readback: actual }, 'source')).toBe('paused');
			expect(reviewTeamRecovery(result, {
				kind: 'independent', approvedReadOnly: true, readback: actual,
			}, 'target')).toBe('paused');
		}
	});
});
