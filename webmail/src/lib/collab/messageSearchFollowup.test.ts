import { describe, expect, it } from 'vitest';
import {
	planMessageMark,
	projectMessageFollowup,
	type ChannelAccess,
	type MessageAccess,
	type MessageReference,
	type MessageSnapshot,
	type SearchMessage,
} from './messageSearchFollowup';

const viewer = { userId: 7, sessionGeneration: 3 } as const;
const joinedAtMs = Date.parse('2024-06-15T00:00:00Z');
const channel: ChannelAccess = {
	channelId: 20, membershipGeneration: 4, canRead: true, canPin: false,
	historyFloorSeq: 10, joinedAtMs,
};
const access: MessageAccess = { ...viewer, channels: [channel, { ...channel, channelId: 21, canPin: true }] };
const row: SearchMessage = {
	channelId: 20, membershipGeneration: 4, messageId: 100, seq: 11,
	authorId: 8, createdAtMs: joinedAtMs, body: 'Draft', hasAttachment: true,
	parentMessageId: null, quotedMessageId: null, deletedAt: null,
	readable: true, spamQuarantined: false, flagged: true, pinned: true, notified: true,
};
const ref: MessageReference = { ...viewer, channelId: 20, membershipGeneration: 4, messageId: 100, seq: 11 };
const query = { keyword: 'draft' };
const empty = { total: 0, hits: [], flags: [], pins: [], notifications: [], selected: null };

function snapshot(...messages: readonly SearchMessage[]): MessageSnapshot {
	return { ...viewer, messages };
}

describe('G12 synthetic message search', () => {
	it('combines channel, sender, global cursor and attachment filters before matching', () => {
		const data = snapshot(
			row,
			{ ...row, messageId: 101, channelId: 21 },
			{ ...row, messageId: 102, seq: 12, authorId: null },
			{ ...row, messageId: 103, seq: 13, hasAttachment: false },
			{ ...row, messageId: 104, seq: 14 },
		);
		const all = projectMessageFollowup(access, data, query);
		expect(all.hits.map(hit => hit.target.messageId)).toEqual([104, 103, 102, 101, 100]);
		const filtered = projectMessageFollowup(access, data, {
			...query, in: 20, from: 8, before: 104, has: 'attachment',
		});
		expect(filtered.total).toBe(1);
		expect(filtered.hits[0].target).toEqual(ref);
		expect(projectMessageFollowup(access, data, { ...query, has: 'unknown' }).total).toBe(0);
		expect(projectMessageFollowup(access, data, { keyword: '  ' }).total).toBe(0);
	});

	it('highlights literal, repeated Unicode text in a bounded plain-text excerpt', () => {
		const body = 'x'.repeat(60) + '😀' + 'y'.repeat(47) + '计划[A]+ <b>计划[a]+</b>';
		const { hits } = projectMessageFollowup(access, snapshot({ ...row, body }), { keyword: ' 计划[a]+ ' });
		expect(hits[0].snippet).toEqual([
			{ text: 'y'.repeat(47), highlighted: false },
			{ text: '计划[A]+', highlighted: true },
			{ text: ' <b>', highlighted: false },
			{ text: '计划[a]+', highlighted: true },
			{ text: '</b>', highlighted: false },
		]);
	});

	it('never reads denied bodies or reveals their existence through counts, links or lists', () => {
		function denied(change: Partial<SearchMessage>): SearchMessage {
			return { ...row, ...change, get body(): string { throw new Error('hidden body read'); } };
		}
		const hidden = [
			denied({ channelId: 99 }), denied({ readable: false }), denied({ seq: 10 }),
			denied({ createdAtMs: joinedAtMs - 1 }), denied({ spamQuarantined: true }),
			denied({ deletedAt: '2024-06-16' }), denied({ membershipGeneration: 3 }),
			denied({ parentMessageId: 99 }),
		];
		for (const message of hidden) {
			expect(projectMessageFollowup(access, snapshot(message), query, ref)).toEqual(empty);
		}
		const allowed = { ...row, messageId: 110, seq: 21 };
		expect(projectMessageFollowup(access, snapshot(...hidden, allowed), query))
			.toEqual(projectMessageFollowup(access, snapshot(allowed), query));
	});

	it('resolves replies and quotes outside the query but only in the same readable channel', () => {
		const reply = { ...row, messageId: 102, seq: 13, parentMessageId: 100, quotedMessageId: 101 };
		const parent = { ...row, body: 'Earlier' };
		const quote = { ...row, messageId: 101, seq: 12, body: 'Context' };
		const data = snapshot(reply, parent, quote);
		const { hits, total } = projectMessageFollowup(access, data, query);
		expect(total).toBe(1);
		expect(hits[0].replyTo).toEqual(ref);
		expect(hits[0].quote).toEqual({ ...ref, messageId: 101, seq: 12 });
		expect(projectMessageFollowup(access, data, query, hits[0].quote).selected?.target).toEqual(hits[0].quote);
		for (const change of [{ readable: false }, { channelId: 21 }]) {
			const noQuote = snapshot(reply, parent, { ...quote, ...change });
			expect(projectMessageFollowup(access, noQuote, query).hits[0].quote).toBeNull();
			const noParent = snapshot(reply, { ...parent, ...change }, quote);
			expect(projectMessageFollowup(access, noParent, query, hits[0].target).selected).toBeNull();
			expect(projectMessageFollowup(access, noParent, query).total).toBe(0);
		}
	});
});

describe('G12 follow-up references', () => {
	const data = snapshot(row);

	it('rechecks all entry points and freezes the view without retaining input objects', () => {
		const view = projectMessageFollowup(access, data, query, ref);
		for (const source of [view.hits[0].target, view.flags[0], view.pins[0], view.notifications[0]]) {
			expect(source).toEqual(ref);
			expect(projectMessageFollowup(access, data, query, source).selected?.target).toEqual(ref);
		}
		for (const value of [view, view.hits, view.hits[0], view.hits[0].snippet, view.hits[0].snippet[0],
			view.flags, view.pins, view.notifications, view.selected, view.selected?.target]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
		expect(view.selected?.target).not.toBe(ref);
		expect(view.flags[0]).not.toHaveProperty('body');
	});

	it('derives private ownership from the viewer and checks the exact channel for pin and unpin', () => {
		const manager = { ...viewer, channels: [{ ...channel, canPin: true }] };
		for (const active of [true, false]) {
			const flag = planMessageMark(access, data, ref, 'flag', active);
			expect(flag).toEqual({ kind: 'flag', ownerId: 7, target: ref, active });
			expect(Object.isFrozen(flag)).toBe(true);
			expect(planMessageMark(access, data, ref, 'pin', active)).toBeNull();
			expect(planMessageMark(manager, data, ref, 'pin', active))
				.toEqual({ kind: 'pin', channelId: 20, target: ref, active });
		}
	});

	it('clears results, marks, notifications and selection on revocation or viewer change', () => {
		for (const current of [
			null, { ...viewer, channels: [] }, { ...viewer, channels: [{ ...channel, canRead: false }] },
			{ ...access, userId: 9 }, { ...access, sessionGeneration: 4 },
			{ ...access, channels: [channel, { ...channel, canPin: true }] },
		]) {
			expect(projectMessageFollowup(current, data, query, ref)).toEqual(empty);
			expect(planMessageMark(current, data, ref, 'flag', true)).toBeNull();
			expect(planMessageMark(current, data, ref, 'pin', false)).toBeNull();
		}
	});

	it('clears all references and refuses marks on incomplete channel or message lists', () => {
		const channels = [channel];
		const messages = [row];
		channels.length = 2;
		messages.length = 2;
		for (const [current, observed] of [
			[{ ...access, channels }, data],
			[access, { ...data, messages }],
		] as const) {
			expect(projectMessageFollowup(current, observed, query, ref)).toStrictEqual(empty);
			expect(planMessageMark(current, observed, ref, 'flag', true)).toBeNull();
		}
	});

	it('rejects old snapshots and references on rejoin even when IDs are reused', () => {
		const rejoined = { ...viewer, channels: [{ ...channel, membershipGeneration: 5, canPin: true }] };
		expect(projectMessageFollowup(rejoined, data, query, ref)).toEqual(empty);
		const fresh = snapshot({ ...row, membershipGeneration: 5, flagged: false, notified: false });
		const view = projectMessageFollowup(rejoined, fresh, query, ref);
		expect(view.total).toBe(1);
		expect(view.selected).toBeNull();
		expect(view.flags).toEqual([]);
		expect(view.notifications).toEqual([]);
		expect(planMessageMark(rejoined, fresh, ref, 'pin', true)).toBeNull();
		const restricted = { ...viewer, channels: [{ ...channel, membershipGeneration: 5, historyFloorSeq: 11 }] };
		expect(projectMessageFollowup(restricted, fresh, query, view.pins[0])).toEqual(empty);
	});

	it('rejects mismatched targets, ambiguous message IDs and ambiguous channel positions', () => {
		for (const change of [{ userId: 9 }, { sessionGeneration: 2 }, { seq: 12 }, { channelId: 21 }]) {
			const stale = { ...ref, ...change };
			expect(projectMessageFollowup(access, data, query, stale).selected).toBeNull();
			expect(planMessageMark(access, data, stale, 'flag', true)).toBeNull();
		}
		expect(projectMessageFollowup(access, snapshot(row, { ...row, seq: 12 }), query, ref)).toEqual(empty);
		expect(projectMessageFollowup(access, snapshot(row, { ...row, messageId: 101 }), query, ref)).toEqual(empty);
	});
});
