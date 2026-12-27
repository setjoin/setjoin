import type { ChannelMembershipInterval } from '../collab/channelHistoryWindow';

// H11 Stage 0. One synthetic channel log, including its cutover prefix.
// Membership changes take effect at their log position. Late messages keep
// their original position and the source's upper bound on readers.
type Message = Readonly<{
	messageId: number;
	seq: number;
	authorId: number;
	parentMessageId: number | null;
	contentRef: string;
	readerIds: readonly number[];
}>;

export type TeamDeltaEvent = Readonly<{ cursor: number }> & (
	| Readonly<{ kind: 'join' | 'remove'; userId: number }>
	| Readonly<{ kind: 'delete'; messageId: number }>
	| (Readonly<{ kind: 'message' }> & Message)
);

export interface TeamDeltaBatch {
	readonly enabled?: boolean;
	readonly targetPaused: boolean;
	readonly channelId: number;
	readonly throughCursor: number;
	readonly events: readonly TeamDeltaEvent[];
}

/** Operator comparison data, including retained rows with no current readers. */
export interface TeamRecoverySnapshot {
	readonly channelId: number;
	readonly cursor: number;
	readonly intervals: readonly ChannelMembershipInterval[];
	readonly messages: readonly Message[];
	readonly deletedMessageIds: readonly number[];
	readonly notify: false;
}

type BlockReason = 'pause-required' | 'invalid-log' | 'gap' | 'conflict' | 'invalid-membership';

export type TeamDeltaResult =
	| Readonly<{ status: 'disabled'; cursor: number }>
	| Readonly<{ status: 'blocked'; cursor: number; reason: BlockReason }>
	| Readonly<{
			status: 'ready';
			cursor: number;
			snapshot: TeamRecoverySnapshot;
			advance: (batch: TeamDeltaBatch) => TeamDeltaResult;
	  }>;

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function sameMessage(a: Message, b: Message): boolean {
	return a.messageId === b.messageId && a.seq === b.seq && a.authorId === b.authorId
		&& a.parentMessageId === b.parentMessageId && a.contentRef === b.contentRef
		&& sameIds(a.readerIds, b.readerIds);
}

function sameIds(a: readonly number[], b: readonly number[]): boolean {
	return a.length === b.length && a.every((id, index) => id === b[index]);
}

function sameEvent(a: TeamDeltaEvent, b: TeamDeltaEvent): boolean {
	switch (a.kind) {
		case 'message': return b.kind === 'message' && sameMessage(a, b);
		case 'delete': return b.kind === 'delete' && a.messageId === b.messageId;
		default: return 'userId' in b && a.kind === b.kind && a.userId === b.userId;
	}
}

function copyEvent(event: TeamDeltaEvent): TeamDeltaEvent | null {
	if (!event || !positive(event.cursor)) return null;
	const { cursor, kind } = event;
	switch (kind) {
		case 'join':
		case 'remove':
			return positive(event.userId) ? Object.freeze({ cursor, kind, userId: event.userId }) : null;
		case 'delete':
			return positive(event.messageId) ? Object.freeze({ cursor, kind, messageId: event.messageId }) : null;
		case 'message': {
			const { messageId, seq, authorId, parentMessageId, contentRef, readerIds } = event;
			if (!positive(messageId) || !positive(seq) || seq > cursor || !positive(authorId)
				|| (parentMessageId !== null && (!positive(parentMessageId) || parentMessageId === messageId))
				|| typeof contentRef !== 'string' || !contentRef.trim() || !Array.isArray(readerIds)) return null;
			const readers = [...new Set<number>(readerIds)];
			if (!readers.every(positive)) return null;
			return Object.freeze({
				cursor, kind, messageId, seq, authorId, parentMessageId, contentRef,
				readerIds: Object.freeze(readers.sort((a, b) => a - b)),
			});
		}
		default: return null;
	}
}

interface Ledger {
	readonly channelId: number;
	readonly log: readonly TeamDeltaEvent[];
	readonly intervals: readonly ChannelMembershipInterval[];
	readonly active: ReadonlyMap<number, number>;
	readonly messages: ReadonlyMap<number, Message>;
	readonly deleted: ReadonlySet<number>;
}

function project(ledger: Ledger): TeamRecoverySnapshot {
	const { channelId, log, intervals, active, messages, deleted } = ledger;
	const rows: Message[] = [];
	for (const message of messages.values()) {
		const { messageId, seq, authorId, parentMessageId, contentRef, readerIds } = message;
		if (deleted.has(messageId)) continue;
		const readers = readerIds.filter((id) => {
			const index = active.get(id);
			return index !== undefined && intervals[index].joinedSeq <= seq;
		});
		rows.push(Object.freeze({
			messageId, seq, authorId, parentMessageId, contentRef, readerIds: Object.freeze(readers),
		}));
	}
	return Object.freeze({
		channelId, cursor: log.length, intervals,
		messages: Object.freeze(rows.sort((a, b) => a.seq - b.seq || a.messageId - b.messageId)),
		deletedMessageIds: Object.freeze([...deleted].sort((a, b) => a - b)),
		notify: false,
	});
}

/** Apply only the contiguous suffix. A failed page exposes no stale read view. */
function replay(batch: TeamDeltaBatch, previous?: Ledger): TeamDeltaResult {
	const cursor = previous?.log.length ?? 0;
	const blocked = (reason: BlockReason) =>
		Object.freeze({ status: 'blocked', cursor, reason } as const);
	if (batch.enabled !== true) return Object.freeze({ status: 'disabled', cursor });
	if (batch.targetPaused !== true) return blocked('pause-required');
	const { channelId, throughCursor, events } = batch;
	if (!positive(channelId) || (previous && previous.channelId !== channelId)
		|| !Number.isSafeInteger(throughCursor) || throughCursor < 0 || !Array.isArray(events)) {
		return blocked('invalid-log');
	}

	const pending = new Map<number, TeamDeltaEvent>();
	for (const input of events) {
		const event = copyEvent(input);
		if (!event || event.cursor > throughCursor) return blocked('invalid-log');
		const prior = previous?.log[event.cursor - 1] ?? pending.get(event.cursor);
		if (prior && !sameEvent(prior, event)) return blocked('conflict');
		if (!prior) pending.set(event.cursor, event);
	}
	if (pending.size !== Math.max(0, throughCursor - cursor)) return blocked('gap');

	const log = [...(previous?.log ?? [])];
	const intervals = [...(previous?.intervals ?? [])];
	const active = new Map<number, number>(previous?.active);
	const messages = new Map<number, Message>(previous?.messages);
	const deleted = new Set<number>(previous?.deleted);
	for (const event of [...pending.values()].sort((a, b) => a.cursor - b.cursor)) {
		log.push(event);
		switch (event.kind) {
			case 'join': {
				const { userId } = event;
				if (active.has(userId)) return blocked('invalid-membership');
				active.set(userId, intervals.length);
				intervals.push(Object.freeze({ channelId, userId, joinedSeq: event.cursor, leftSeq: null }));
				break;
			}
			case 'remove': {
				const index = active.get(event.userId);
				if (index === undefined) return blocked('invalid-membership');
				intervals[index] = Object.freeze({ ...intervals[index], leftSeq: event.cursor });
				active.delete(event.userId);
				break;
			}
			case 'delete':
				deleted.add(event.messageId);
				break;
			case 'message': {
				const prior = messages.get(event.messageId);
				if (prior && !sameMessage(prior, event)) return blocked('conflict');
				messages.set(event.messageId, event);
				break;
			}
		}
	}
	const ledger = { channelId, log, intervals: Object.freeze(intervals), active, messages, deleted };
	return Object.freeze({
		status: 'ready',
		cursor: log.length,
		snapshot: project(ledger),
		advance: Object.freeze((page: TeamDeltaBatch) => replay(page, ledger)),
	});
}

export function replayTeamPostCutoverDelta(batch: TeamDeltaBatch): TeamDeltaResult {
	return replay(batch);
}

type Readback = Omit<TeamRecoverySnapshot, 'notify'> & Readonly<{ notify: boolean }>;

export type TeamRecoveryEvidence = Readonly<{ readback: Readback }> & (
	| Readonly<{ kind: 'returned' }>
	| Readonly<{ kind: 'independent'; approvedReadOnly: boolean }>
);

/** A synthetic recommendation only. Neither replay nor review changes write access. */
export function reviewTeamRecovery(
	result: TeamDeltaResult,
	evidence: TeamRecoveryEvidence | null,
	writer: 'source' | 'target' | null,
): 'source' | 'target' | 'paused' {
	if (result.status !== 'ready' || !evidence || (writer !== 'source' && writer !== 'target')) return 'paused';
	if (evidence.kind !== 'returned' && (evidence.kind !== 'independent' || evidence.approvedReadOnly !== true)) {
		return 'paused';
	}
	const expected = result.snapshot;
	const actual = evidence.readback;
	if (!actual || actual.channelId !== expected.channelId || actual.cursor !== expected.cursor || actual.notify !== false
		|| !Array.isArray(actual.deletedMessageIds) || !Array.isArray(actual.messages) || !Array.isArray(actual.intervals)
		|| !sameIds(expected.deletedMessageIds, actual.deletedMessageIds)
		|| expected.messages.length !== actual.messages.length
		|| expected.intervals.length !== actual.intervals.length) return 'paused';
	for (const [index, row] of expected.messages.entries()) {
		const other = actual.messages[index];
		if (!other || !Array.isArray(other.readerIds) || !sameMessage(row, other)) return 'paused';
	}
	for (const [index, row] of expected.intervals.entries()) {
		const other = actual.intervals[index];
		if (!other || row.channelId !== other.channelId || row.userId !== other.userId
			|| row.joinedSeq !== other.joinedSeq || row.leftSeq !== other.leftSeq) return 'paused';
	}
	return writer;
}
