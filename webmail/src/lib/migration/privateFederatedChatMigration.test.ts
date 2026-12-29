import { describe, expect, it } from 'vitest';
import {
	previewPrivateFederatedChatMigration as preview,
	type PrivateChatMigrationSnapshot,
} from './privateFederatedChatMigration';

const first = {
	organizationId: 1, userId: 7, existingTargetId: 107, currentJoinSeq: 1,
	confirmed: true, authorized: true,
} as const;
const second = { ...first, userId: 8, existingTargetId: 108 } as const;
const third = { ...first, userId: 9, existingTargetId: 109 } as const;
const external = { ...first, organizationId: 2, existingTargetId: 207 } as const;
const file = { attachmentId: 41, approved: true, readers: [first] } as const;
const message = {
	chatId: 12, messageId: 31, sentSeq: 2, approved: true,
	readers: [first, second], attachments: [file],
} as const;
const unapproved: PrivateChatMigrationSnapshot = {
	chatId: 12, kind: 'dm', homeOrganizationId: 1, throughSeq: 5,
	sourceReadOnlyApproved: true,
	participants: [first, second], messages: [message],
};
const direct = { ...unapproved, privateChatApproved: true } as const;
const noEffects = { targetWrites: 0, shadowMembers: 0, newMessages: 0 };
const invalidRoster = {
	disposition: 'blocked', reason: 'invalid-roster', participants: [], effects: noEffects,
} as const;

describe('private chat migration preview (#1192)', () => {
	it('keeps channels out and accepts neither channel nor mailbox approval for a private chat', () => {
		expect(preview({ ...direct, kind: 'channel' })).toMatchObject({
			disposition: 'out-of-scope', reason: 'channel', participants: [], effects: noEffects,
		});
		const unrelated = { ...unapproved, channelApproved: true, mailboxApproved: true };
		expect(preview(unrelated)).toMatchObject({
			disposition: 'source-read-only', reason: 'private-approval-required', participants: [],
		});
	});

	it('requires separate confirmation and authorization for every participant', () => {
		expect(preview({ ...direct, participants: [first, { ...second, confirmed: false }] }))
			.toMatchObject({ reason: 'participant-unconfirmed', participants: [] });
		expect(preview({
			...direct, kind: 'group_dm', participants: [first, second, { ...third, authorized: false }],
		})).toMatchObject({ reason: 'participant-unauthorized', participants: [], effects: noEffects });
	});

	it('rejects wrong cardinality, duplicate sources, merged targets and invalid admissions', () => {
		for (const participants of [
			[first], [first, second, third], [first, { ...first, existingTargetId: 108 }],
			[first, { ...second, currentJoinSeq: 6 }], [first, { ...second, currentJoinSeq: 0 }],
		]) {
			expect(preview({ ...direct, participants })).toEqual(invalidRoster);
		}
		expect(preview({ ...direct, kind: 'group_dm' })).toEqual(invalidRoster);
		expect(preview({ ...direct, participants: [first, { ...second, existingTargetId: 107 }] }))
			.toMatchObject({ reason: 'ambiguous-mapping', participants: [] });
		expect(preview({ ...direct, participants: [first, { ...second, existingTargetId: null }] }))
			.toMatchObject({ reason: 'unmapped-internal', participants: [] });
	});

	it('blocks an all-external roster even with federation and read-only retention approved', () => {
		expect(preview({ ...direct, homeOrganizationId: 2, federationApproved: true })).toEqual(invalidRoster);
	});

	it('defaults federation off and distinguishes identical user IDs across organizations', () => {
		const crossOrg = {
			...direct, participants: [first, external],
			messages: [message, { ...message, messageId: 32, sentSeq: 3, readers: [external], attachments: [] }],
		};
		expect(preview(crossOrg)).toMatchObject({
			disposition: 'source-read-only', reason: 'federation-off', participants: [], effects: noEffects,
		});
		expect(preview({ ...crossOrg, federationApproved: true })).toMatchObject({
			disposition: 'preview', effects: noEffects,
			participants: [
				{ targetId: 107, history: [{ messageId: 31, attachmentIds: [41] }] },
				{ targetId: 207, history: [{ messageId: 32, attachmentIds: [] }] },
			],
		});
	});

	it('never drops or provisions an unmapped external member to salvage a group', () => {
		const unmapped: PrivateChatMigrationSnapshot = {
			...direct, kind: 'group_dm', federationApproved: true,
			participants: [first, second, { ...external, existingTargetId: null }],
		};
		expect(preview(unmapped)).toEqual({
			disposition: 'source-read-only', reason: 'unmapped-external', participants: [], effects: noEffects,
		});
		expect(preview({ ...unmapped, sourceReadOnlyApproved: false })).toMatchObject({
			disposition: 'blocked', reason: 'unmapped-external', participants: [], effects: noEffects,
		});
	});

	it('intersects membership, original message readers and independent file grants', () => {
		const later = {
			...message, messageId: 32, sentSeq: 5, readers: [first, second, third, external],
			attachments: [{ ...file, attachmentId: 42, readers: [second, third, external] }],
		};
		const result = preview({
			...direct, kind: 'group_dm', messages: [message, later],
			participants: [first, { ...second, currentJoinSeq: 5 }, { ...third, currentJoinSeq: null }],
		});
		expect(result).toMatchObject({
			disposition: 'preview', effects: noEffects,
			participants: [
				{ targetId: 107, history: [
					{ messageId: 31, attachmentIds: [41] }, { messageId: 32, attachmentIds: [] },
				] },
				{ targetId: 108, history: [{ messageId: 32, attachmentIds: [42] }] },
				{ targetId: 109, history: [] },
			],
		});
	});

	it('excludes unauthorized records and orphan files only with an approved read-only source', () => {
		const mixed = {
			...direct, messages: [
				{ ...message, approved: false },
				{ ...message, messageId: 32, sentSeq: 3, readers: [first], attachments: [
					{ ...file, attachmentId: 42, approved: false },
					{ ...file, attachmentId: 43, readers: [second] },
				] },
			],
		};
		const result = preview(mixed);
		if (result.disposition !== 'partial') throw new Error('Expected a partial preview');
		expect(result.excludedMessages).toBe(1);
		expect(result.excludedAttachments).toBe(3);
		expect(result.participants.map((p) => p.history)).toEqual([[{ messageId: 32, attachmentIds: [] }], []]);
		expect(preview({ ...mixed, sourceReadOnlyApproved: false })).toMatchObject({
			disposition: 'blocked', reason: 'excluded-records', participants: [], effects: noEffects,
		});
		expect(preview({ ...direct, messages: [{ ...message, readers: [third] }] }))
			.toMatchObject({ disposition: 'source-read-only', reason: 'excluded-records', participants: [] });
	});

	it('withholds all histories on gaps in the roster, attachments or reader evidence', () => {
		const participants = [first];
		participants.length = 2;
		expect(preview({ ...direct, participants })).toStrictEqual(invalidRoster);
		for (const patch of [
			{ attachments: Array<typeof file>(1) },
			{ readers: participants },
			{ attachments: [{ ...file, readers: participants }] },
		]) {
			expect(preview({ ...direct, messages: [{ ...message, ...patch }] })).toStrictEqual({
				disposition: 'blocked', reason: 'invalid-history', participants: [], effects: noEffects,
			});
		}
	});

	it('withholds the entire projection for mixed, ambiguous or future history', () => {
		for (const messages of [
			[message, { ...message, chatId: 13, messageId: 32 }],
			[message, message], [{ ...message, sentSeq: 6 }], [{ ...message, attachments: [file, file] }],
		]) {
			expect(preview({ ...direct, messages })).toMatchObject({
				disposition: 'blocked', reason: 'invalid-history', participants: [], effects: noEffects,
			});
		}
	});

	it('returns detached, deeply frozen metadata on each dry run', () => {
		const readers = [first];
		const input = { ...direct, messages: [{ ...message, attachments: [{ ...file, readers }] }] };
		const result = preview(input);
		expect(preview(input)).toEqual(result);
		if (result.disposition !== 'preview') throw new Error('Expected a complete preview');
		const [participant] = result.participants;
		if (!participant) throw new Error('Missing participant');
		const [item] = participant.history;
		if (!item) throw new Error('Missing history');
		for (const value of [result, result.effects, result.participants, participant,
			participant.history, item, item.attachmentIds]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
		readers.pop();
		expect(item.attachmentIds).toEqual([41]);
		expect(preview(input).disposition).toBe('partial');
	});
});
