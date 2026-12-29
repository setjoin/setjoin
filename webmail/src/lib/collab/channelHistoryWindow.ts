import { SvelteMap, SvelteSet } from 'svelte/reactivity';

/** Synthetic channel positions share one order for admissions, removals and messages. */
export interface ChannelHistorySnapshot {
	readonly channelId: number;
	readonly userId: number;
	readonly throughSeq: number;
}

export interface ChannelMembershipInterval {
	readonly channelId: number;
	readonly userId: number;
	readonly joinedSeq: number;
	/** Exclusive. Only an explicit null represents current membership. */
	readonly leftSeq: number | null;
}

export interface ChannelHistoryMessage {
	readonly channelId: number;
	readonly messageId: number;
	readonly seq: number;
	readonly quotedMessageId: number | null;
	readonly parentMessageId: number | null;
	readonly attachmentIds: readonly number[];
}

const EMPTY: readonly ChannelHistoryMessage[] = Object.freeze([]);

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

/** Expect a chronological membership ledger for one internal user in one channel. */
function currentJoin(
	snapshot: ChannelHistorySnapshot,
	intervals: readonly ChannelMembershipInterval[],
): number | null {
	const { channelId, userId, throughSeq } = snapshot;
	if (!positive(channelId) || !positive(userId) || !positive(throughSeq)) return null;

	let previousLeave = 0;
	for (const [index, interval] of intervals.entries()) {
		if (!interval || interval.channelId !== channelId || interval.userId !== userId) return null;
		const { joinedSeq, leftSeq } = interval;
		if (!positive(joinedSeq) || joinedSeq < previousLeave || joinedSeq > throughSeq) return null;
		if (leftSeq === null) return index === intervals.length - 1 ? joinedSeq : null;
		if (!positive(leftSeq) || leftSeq <= joinedSeq || leftSeq > throughSeq) return null;
		previousLeave = leftSeq;
	}
	return null;
}

/**
 * Pure Stage 0 projection. Supply original message positions even for search,
 * summary and offline inputs. A fresh snapshot must accompany each read.
 * Only targets visible in this batch can supply quote or thread links.
 */
export function channelHistoryWindow(
	snapshot: ChannelHistorySnapshot,
	intervals: readonly ChannelMembershipInterval[] | null | undefined,
	messages: readonly ChannelHistoryMessage[],
): readonly ChannelHistoryMessage[] {
	if (!intervals) return EMPTY;
	const joinedSeq = currentJoin(snapshot, intervals);
	if (joinedSeq === null) return EMPTY;

	const seen = new SvelteSet<number>();
	const positions = new SvelteSet<number>();
	const visible = new SvelteMap<number, number>();
	const rows: ChannelHistoryMessage[] = [];
	for (const message of messages) {
		if (!message) return EMPTY;
		if (message.channelId !== snapshot.channelId) continue;
		const { messageId, seq } = message;
		if (!positive(messageId) || seen.has(messageId)) return EMPTY;
		seen.add(messageId);
		if (!positive(seq) || seq < joinedSeq || seq > snapshot.throughSeq) continue;
		if (positions.has(seq)) return EMPTY;
		positions.add(seq);
		visible.set(messageId, seq);
		rows.push(message);
	}

	function target(id: number | null, seq: number) {
		const position = id === null ? undefined : visible.get(id);
		return position !== undefined && position < seq ? id : null;
	}
	return Object.freeze(rows.map((row) => Object.freeze({
		channelId: row.channelId,
		messageId: row.messageId,
		seq: row.seq,
		quotedMessageId: target(row.quotedMessageId, row.seq),
		parentMessageId: target(row.parentMessageId, row.seq),
		attachmentIds: Object.freeze(row.attachmentIds.filter(positive)),
	})));
}
