import { describe, expect, it } from 'vitest';
import {
	channelHistoryImportSilent,
	readImportedChannelHistory,
	type ChannelHistoryArchive,
	type ChannelHistoryImportRequest,
	type HistoricalMessage,
} from './channelHistoryImportSilent';

const channel = { sourceId: 'synthetic-h06', teamId: 5, channelId: 7 } as const;
const silent = { push: 0, email: 0, mention: 0 } as const;
const root: HistoricalMessage = {
	channelId: 7, messageId: 101, seq: 10, originalAuthorId: 11,
	sentAt: '2024-06-15', editedAt: null, deletedAt: null,
	body: 'Earlier post', parentMessageId: null, quotedMessageId: null, attachmentIds: [1],
};
const gap: HistoricalMessage = {
	...root, messageId: 102, seq: 20, body: 'During absence', attachmentIds: [2],
};
const reply: HistoricalMessage = {
	...root, messageId: 103, seq: 30, originalAuthorId: 12,
	sentAt: '2024-06-15T10:15:03.123Z', editedAt: '2024-06-15T10:16:00Z',
	body: '@team historical mention', parentMessageId: 101, quotedMessageId: 102,
	attachmentIds: [3, 4, 5],
};
const deleted: HistoricalMessage = {
	...reply, messageId: 104, seq: 31, deletedAt: '2024-06-16',
	parentMessageId: 103, quotedMessageId: null, body: 'Removed content',
};
const approved = {
	...channel, enabled: true, channelAdminApproved: true, isolatedTarget: true,
	mode: 'restore', messages: [deleted, reply, gap, root],
} as const;
const request = { ...approved, suppressNotifications: true } as const;
const member = { channelId: channel.channelId, userId: 42 } as const;
const first = { ...member, joinedSeq: 10, leftSeq: 20 } as const;
const rejoined = { ...member, joinedSeq: 30, leftSeq: null } as const;
const reader = {
	...channel, userId: member.userId, throughSeq: 31, intervals: [first, rejoined],
	sourceReadableAttachmentIds: [1, 2, 3, 4], targetReadableAttachmentIds: [1, 2, 3, 5],
} as const;

function restore(input: ChannelHistoryImportRequest = request, previous?: ChannelHistoryArchive) {
	const result = channelHistoryImportSilent(input, previous);
	if (result.status !== 'restored') throw new Error(`Unexpected import status ${result.status}`);
	expect(result.notifications).toEqual(silent);
	return result;
}

describe('silent channel history import (H06, #1184)', () => {
	it('defaults off and requires separate approval and an isolated restoration target', () => {
		for (const [input, reason] of [
			[{ ...channel, mode: 'preview', messages: [root] }, 'disabled'],
			[{ ...request, channelAdminApproved: false }, 'approval-required'],
			[{ ...request, isolatedTarget: false }, 'isolation-required'],
		] as const) {
			expect(channelHistoryImportSilent(input)).toEqual({ status: 'blocked', reason, notifications: silent });
		}
	});

	it('refuses missing or false suppression even on preview and exact retries', () => {
		const { archive } = restore();
		for (const mode of ['preview', 'restore'] as const) {
			for (const input of [{ ...approved, mode }, { ...approved, mode, suppressNotifications: false }]) {
				for (const previous of [undefined, archive]) {
					expect(channelHistoryImportSilent(input, previous)).toEqual({
						status: 'blocked', reason: 'suppression-required', notifications: silent,
					});
				}
			}
		}
	});

	it('previews counts without returning target state or modifying the previous archive', () => {
		const { archive } = restore({ ...request, messages: [root] });
		const preview = channelHistoryImportSilent({ ...request, mode: 'preview', isolatedTarget: false }, archive);
		expect(preview).toEqual({ status: 'preview', wouldCreate: 3, duplicates: 1, notifications: silent });
		expect(archive.messages).toEqual([root]);
		expect(Object.isFrozen(preview)).toBe(true);
	});

	it('keeps original authors, times and links while stripping delivery instructions and deleted content', () => {
		const legacy = { ...reply, senderId: 99, push: true, email: true, mentionIds: [42] };
		const { archive } = restore({ ...request, messages: [deleted, legacy, gap, root] });
		expect(archive).toEqual({
			...channel, kind: 'imported-history', suppressNotifications: true,
			messages: [root, gap, reply, { ...deleted, body: null, attachmentIds: [] }],
		});
	});

	it('deduplicates within a batch and across retries and blocks conflicting identities atomically', () => {
		const firstRun = restore({ ...request, messages: [root, root, gap] });
		expect(firstRun.created).toBe(2);
		expect(firstRun.duplicates).toBe(1);
		const resumed = restore(request, firstRun.archive);
		expect(resumed.created).toBe(2);
		const retry = restore(request, resumed.archive);
		expect(retry.created).toBe(0);
		expect(retry.duplicates).toBe(4);
		expect(retry.archive).toEqual(resumed.archive);
		for (const changed of [{ ...root, seq: 32 }, { ...root, originalAuthorId: 99 }, { ...root, body: 'changed' }]) {
			const conflict = { ...request, messages: [reply, root, changed] };
			expect(channelHistoryImportSilent(conflict, firstRun.archive)).toEqual({
				status: 'blocked', reason: 'message-conflict', notifications: silent,
			});
		}
		expect(firstRun.archive.messages).toEqual([root, gap]);
	});

	it('rejects different message IDs at one position within a batch, across imports or in prior state', () => {
		const collision = { ...gap, seq: root.seq };
		const { archive } = restore({ ...request, messages: [root] });
		for (const mode of ['preview', 'restore'] as const) {
			const input = { ...request, mode, messages: [reply, collision] };
			const conflict = { status: 'blocked', reason: 'message-conflict', notifications: silent };
			expect(channelHistoryImportSilent({ ...input, messages: [root, collision] })).toEqual(conflict);
			expect(channelHistoryImportSilent(input, archive)).toEqual(conflict);
			const invalid = { ...archive, messages: [root, collision] };
			expect(channelHistoryImportSilent({ ...input, messages: [] }, invalid)).toEqual({
				status: 'blocked', reason: 'invalid-source', notifications: silent,
			});
		}
		expect(archive.messages).toEqual([root]);
	});

	it('never replaces an unreadable prior archive with a fresh batch', () => {
		const previous = { ...restore().archive };
		Reflect.deleteProperty(previous, 'messages');
		for (const mode of ['preview', 'restore'] as const) {
			expect(channelHistoryImportSilent({ ...request, mode }, previous)).toStrictEqual({
				status: 'blocked', reason: 'invalid-source', notifications: silent,
			});
		}
	});

	it('keeps the first occurrence of each attachment ID before comparing retries', () => {
		const message = { ...reply, attachmentIds: [3, 1, 3, 1] };
		const { archive } = restore({ ...request, messages: [message] });
		const unique = { ...reply, attachmentIds: [3, 1] };
		expect(archive.messages).toEqual([unique]);
		expect(restore({ ...request, messages: [unique] }, archive).duplicates).toBe(1);
		expect(readImportedChannelHistory(archive, reader).map((row) => row.attachmentIds)).toEqual([[3, 1]]);
	});

	it('rejects empty or padded source IDs even on the first import', () => {
		for (const sourceId of ['', ' ', ' synthetic-h06', 'synthetic-h06\t']) {
			expect(channelHistoryImportSilent({ ...request, sourceId })).toEqual({
				status: 'blocked', reason: 'invalid-source', notifications: silent,
			});
		}
	});

	it('rejects invalid provenance, positions and event chronology without a partial import', () => {
		const { archive } = restore({ ...request, messages: [root] });
		for (const input of [
			{ ...request, sourceId: 'another-source' }, { ...request, teamId: 6 },
			...[
				{ channelId: 8 }, { originalAuthorId: 0 }, { seq: NaN }, { messageId: -1 },
				{ attachmentIds: Array<number>(1) },
				{ sentAt: '2024-02-30' }, { editedAt: '2024-06-14' }, { deletedAt: '2024-06-15' },
			].map((change) => ({ ...request, messages: [gap, { ...reply, ...change }] })),
		]) {
			expect(channelHistoryImportSilent(input, archive)).toEqual({
				status: 'blocked', reason: 'invalid-source', notifications: silent,
			});
		}
	});

	it('rechecks the current interval and hides earlier posts, gap references and unreadable attachments', () => {
		const { archive } = restore();
		const visibleReply = {
			...reply, sourceId: channel.sourceId, parentMessageId: null, quotedMessageId: null, attachmentIds: [3],
		};
		expect(readImportedChannelHistory(archive, reader)).toEqual([
			visibleReply, { ...deleted, sourceId: channel.sourceId, body: null, attachmentIds: [] },
		]);
		expect(readImportedChannelHistory(archive, { ...reader, throughSeq: 30 })).toEqual([visibleReply]);
		for (const change of [{ sourceReadableAttachmentIds: [] }, { targetReadableAttachmentIds: [] }]) {
			expect(readImportedChannelHistory(archive, { ...reader, ...change, throughSeq: 30 }))
				.toEqual([{ ...visibleReply, attachmentIds: [] }]);
		}
		for (const change of [
			{ intervals: null }, { intervals: [first] }, { userId: 43 },
			{ intervals: [first, { ...rejoined, leftSeq: 31 }] },
			{ sourceId: 'different' }, { teamId: 6 }, { channelId: 8 },
		]) {
			expect(readImportedChannelHistory(archive, { ...reader, ...change })).toEqual([]);
		}
	});

	it('requires explicit suppression and valid identities even when archive and reader agree', () => {
		const { archive } = restore();
		for (const value of [false, undefined, 1]) {
			const altered = { ...archive };
			Reflect.set(altered, 'suppressNotifications', value);
			expect(readImportedChannelHistory(altered, reader)).toEqual([]);
		}
		for (const change of [
			{ teamId: 0 }, { teamId: 1.5 }, { teamId: Number.MAX_SAFE_INTEGER + 1 },
			{ sourceId: '' }, { sourceId: ' ' }, { sourceId: ' synthetic-h06' }, { sourceId: 'synthetic-h06 ' },
		]) {
			expect(readImportedChannelHistory({ ...archive, ...change }, { ...reader, ...change })).toEqual([]);
		}
	});

	it('scrubs deleted content on read even when the archive retains a readable attachment', () => {
		const { archive } = restore();
		const retained = { ...archive, messages: [deleted] };
		const visible = readImportedChannelHistory(retained, reader);
		expect(visible).toEqual([{
			...deleted, sourceId: channel.sourceId, parentMessageId: null, body: null, attachmentIds: [],
		}]);
		for (const row of visible) expect(Object.isFrozen(row.attachmentIds)).toBe(true);
	});

	it('owns and freezes nested output without freezing or retaining caller arrays', () => {
		const attachmentIds = [3];
		const messages = [{ ...reply, attachmentIds }];
		const result = restore({ ...request, messages });
		attachmentIds.push(4);
		messages.length = 0;
		const visible = readImportedChannelHistory(result.archive, reader);
		expect(visible.map((row) => row.attachmentIds)).toEqual([[3]]);
		for (const value of [result, result.notifications, result.archive, result.archive.messages, visible]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
		for (const row of [...result.archive.messages, ...visible]) {
			expect(Object.isFrozen(row)).toBe(true);
			expect(Object.isFrozen(row.attachmentIds)).toBe(true);
		}
	});
});
