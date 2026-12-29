import { describe, expect, it } from 'vitest';
import {
	channelHistoryWindow,
	type ChannelHistoryMessage,
	type ChannelMembershipInterval,
} from './channelHistoryWindow';

const member = { channelId: 7, userId: 42 } as const;
const first = { ...member, joinedSeq: 10, leftSeq: null } as const;
const exited = { ...first, leftSeq: 20 } as const;
const rejoined = { ...member, joinedSeq: 30, leftSeq: null } as const;
const ledger = [exited, rejoined] as const;

function message(seq: number, links: Partial<ChannelHistoryMessage> = {}): ChannelHistoryMessage {
	return {
		channelId: member.channelId,
		messageId: 100 + seq,
		seq,
		quotedMessageId: null,
		parentMessageId: null,
		attachmentIds: [200 + seq],
		...links,
	};
}

const retained = [
	message(9), message(10), message(19), message(20), message(25),
	message(30, { quotedMessageId: 119, parentMessageId: 125 }),
	message(31, { quotedMessageId: 130, parentMessageId: 130 }),
	message(32),
] as const;

function read(
	throughSeq: number,
	intervals: readonly ChannelMembershipInterval[] | null | undefined,
	rows: readonly ChannelHistoryMessage[] = retained,
) {
	return channelHistoryWindow({ ...member, throughSeq }, intervals, rows);
}

describe('channel history for an internal member (#1175)', () => {
	it('includes the first admission and stops at the snapshot, even with retained history', () => {
		expect(read(10, [first])).toEqual([message(10)]);
		expect(read(19, [first])).toEqual([message(10), message(19)]);
	});

	it('revokes the entire read on exit and never restores the previous interval or gap', () => {
		expect(read(20, [exited])).toEqual([]);
		expect(read(25, [exited])).toEqual([]);
		expect(read(30, ledger)).toEqual([message(30)]);
		expect(read(31, ledger).map((row) => row.seq)).toEqual([30, 31]);
	});

	it('lets removal win a race with a message and an offline refresh at the same position', () => {
		const cached = read(31, ledger);
		const removed = [exited, { ...rejoined, leftSeq: 32 }];
		expect(read(32, removed, [...cached, message(32)])).toEqual([]);
		expect(read(32, removed, retained)).toEqual([]);
	});

	it('resolves quote and thread targets against visible sources regardless of page order', () => {
		const rows = read(31, ledger, [...retained].reverse());
		expect(rows).toEqual([message(31, { quotedMessageId: 130, parentMessageId: 130 }), message(30)]);
		expect(read(31, ledger, [message(31, { quotedMessageId: 130, parentMessageId: 130 })]))
			.toEqual([message(31)]);
	});

	it('limits search hits, summary sources and attachments to the same offline recovery window', () => {
		const cached = read(19, [first]);
		const restored = read(31, ledger, [...cached, message(25), message(30), message(31)]);
		const hits = read(31, ledger, [message(25), message(31), message(9), message(19)]);
		expect(hits.map((row) => row.messageId)).toEqual([131]);
		expect(restored.map((row) => row.messageId)).toEqual([130, 131]);
		expect(restored.flatMap((row) => row.attachmentIds)).toEqual([230, 231]);
		const summarySources = read(31, ledger, retained);
		expect(summarySources.map((row) => row.messageId)).toEqual([130, 131]);
	});

	it('never treats an independent retention copy as a read grant', () => {
		const archive = retained.map((row) => ({ ...row, retained: true }));
		expect(read(31, null, archive)).toEqual([]);
		expect(read(31, [exited], archive)).toEqual([]);
		expect(read(31, ledger, archive)).toEqual(read(31, ledger));
	});

	it('denies missing, closed, overlapping, out-of-order or ambiguous membership', () => {
		for (const intervals of [
			null, undefined, [], [exited], [first, rejoined], [rejoined, exited],
			[{ ...exited, leftSeq: 31 }, rejoined], [{ ...exited, leftSeq: 9 }, rejoined],
			[{ ...rejoined, joinedSeq: 32 }], [{ ...rejoined, joinedSeq: NaN }],
			[{ ...rejoined, joinedSeq: 0 }], [{ ...rejoined, leftSeq: Infinity }],
		]) {
			expect(read(31, intervals)).toEqual([]);
		}
		expect(read(Number.MAX_SAFE_INTEGER + 1, ledger)).toEqual([]);
	});

	it('isolates membership and source identities and rejects conflicting message positions', () => {
		expect(read(31, [{ ...first, userId: 43 }])).toEqual([]);
		expect(read(31, [{ ...first, channelId: 8 }])).toEqual([]);
		expect(read(31, ledger, [
			message(30, { channelId: 8 }), message(31, { parentMessageId: 130 }),
			message(30.5, { messageId: 201 }), message(NaN, { messageId: 202 }),
		])).toEqual([message(31)]);
		expect(read(31, ledger, [message(9), message(30, { messageId: 109 })])).toEqual([]);
		expect(read(31, ledger, [message(30), message(30, { messageId: 131 })])).toStrictEqual([]);
		const incomplete = [message(30)];
		incomplete.length = 2;
		expect(read(31, ledger, incomplete)).toStrictEqual([]);
	});

	it('freezes owned metadata and drops embedded previews and retention fields', () => {
		const attachmentIds = [230];
		const source = { ...message(30), attachmentIds, retained: true, preview: 'old quote' };
		const rows = read(31, ledger, [source]);
		attachmentIds.push(231);
		expect(rows).toEqual([message(30)]);
		expect(Object.isFrozen(rows)).toBe(true);
		expect(Object.isFrozen(rows[0])).toBe(true);
		expect(Object.isFrozen(rows[0].attachmentIds)).toBe(true);
		expect(Object.isFrozen(read(31, null))).toBe(true);
	});

	it('drops self and forward links without losing an earlier target on a reversed page', () => {
		const earlier = message(30, { quotedMessageId: 130, parentMessageId: 131 });
		const later = message(31, { quotedMessageId: 130, parentMessageId: 130 });
		expect(read(31, ledger, [later, earlier])).toStrictEqual([later, message(30)]);
	});
});
