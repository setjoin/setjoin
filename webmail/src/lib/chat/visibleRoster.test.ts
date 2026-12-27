import { describe, expect, it } from 'vitest';
import type { Conversation, RosterMember } from './api';
import type { Participant } from './participants';
import { visibleRoster } from './visibleRoster';

const SELF = 101;

function conversation(overrides: Partial<Conversation> = {}): Conversation {
	return {
		channelId: 9001,
		kind: 'dm',
		name: null,
		topic: null,
		changeSeq: 1,
		lastReadSeq: 0,
		unreadCount: 0,
		hasMention: false,
		hasExternalMembers: false,
		lastMessagePreview: null,
		memberIds: [SELF, 102],
		...overrides,
	};
}

function rosterMember(
	userId: number,
	displayName: string,
	overrides: Partial<RosterMember> = {},
): RosterMember {
	return {
		userId,
		displayName,
		avatarSha256: null,
		role: 'member',
		external: false,
		removed: false,
		...overrides,
	};
}

const selfMember = rosterMember(SELF, 'Avery Stone');
const blair = rosterMember(102, 'Blair Chen');
const casey = rosterMember(103, 'Casey Rivera');
const devon = rosterMember(104, 'Devon Patel');

function person(id: number, name: string): Participant {
	return { id, name };
}

// #901 T22. The active chat_conversation_list and chat_channel_roster must agree.
describe('visibleRoster', () => {
	it('returns an empty list without a conversation', () => {
		expect(visibleRoster(null, [selfMember, blair], SELF)).toEqual([]);
	});

	it('requires a positive safe integer self present in both projections', () => {
		const dm = conversation({ kind: 'dm' });
		for (const self of [0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
			expect(visibleRoster(dm, [selfMember, blair], self)).toEqual([]);
		}
		expect(visibleRoster(dm, [selfMember, blair], 999)).toEqual([]);
		expect(visibleRoster(dm, [blair], SELF)).toEqual([]);
		expect(visibleRoster(dm, [selfMember], SELF)).toEqual([]);
	});

	it('returns verified members in memberIds order including self', () => {
		expect(
			visibleRoster(
				conversation({ kind: 'group_dm', memberIds: [103, SELF, 102] }),
				[blair, casey, selfMember],
				SELF,
			),
		).toEqual([person(103, 'Casey Rivera'), person(SELF, 'Avery Stone'), person(102, 'Blair Chen')]);
	});

	it('supports dm, group_dm and channel conversations', () => {
		expect(
			visibleRoster(conversation({ kind: 'dm', memberIds: [SELF, 102] }), [selfMember, blair], SELF),
		).toEqual([person(SELF, 'Avery Stone'), person(102, 'Blair Chen')]);
		expect(
			visibleRoster(conversation({ kind: 'channel', memberIds: [SELF, 102] }), [selfMember, blair], SELF),
		).toEqual([person(SELF, 'Avery Stone'), person(102, 'Blair Chen')]);
	});

	it('rejects federated and removed conversations', () => {
		expect(
			visibleRoster(conversation({ federatedPeerDomain: 'peer.example' }), [selfMember, blair], SELF),
		).toEqual([]);
		expect(
			visibleRoster(conversation({ federatedRoomId: 'room-1' }), [selfMember, blair], SELF),
		).toEqual([]);
		expect(
			visibleRoster(conversation({ federatedRoomRemoved: true }), [selfMember, blair], SELF),
		).toEqual([]);
	});

	it('rejects duplicate or unsafe ids in memberIds and roster', () => {
		expect(
			visibleRoster(conversation({ memberIds: [SELF, 102, 102] }), [selfMember, blair], SELF),
		).toEqual([]);
		expect(
			visibleRoster(
				conversation({ memberIds: [SELF, 0] }),
				[selfMember, rosterMember(0, 'Zoe Hart')],
				SELF,
			),
		).toEqual([]);
		expect(
			visibleRoster(
				conversation({ memberIds: [SELF, 102] }),
				[selfMember, blair, rosterMember(102, 'Duplicate Blair')],
				SELF,
			),
		).toEqual([]);
	});

	it('requires roster ids to match conversation memberIds exactly', () => {
		const dm = conversation({ kind: 'dm' });
		expect(visibleRoster(dm, [selfMember, blair, casey], SELF)).toEqual([]);
		expect(visibleRoster(dm, [selfMember], SELF)).toEqual([]);
		expect(visibleRoster(dm, [selfMember, rosterMember(103, 'Blair Chen')], SELF)).toEqual([]);
	});

	it('rejects any unsuitable member in dm and group_dm', () => {
		for (const kind of ['dm', 'group_dm'] as const) {
			expect(
				visibleRoster(
					conversation({ kind }),
					[selfMember, rosterMember(102, 'Blair Chen', { external: true })],
					SELF,
				),
			).toEqual([]);
			expect(
				visibleRoster(
					conversation({ kind }),
					[selfMember, rosterMember(102, 'Blair Chen', { removed: true })],
					SELF,
				),
			).toEqual([]);
			expect(
				visibleRoster(
					conversation({ kind }),
					[selfMember, rosterMember(102, '   ')],
					SELF,
				),
			).toEqual([]);
		}
	});

	it('omits unsuitable other candidates in channel but keeps eligible self', () => {
		const channel = conversation({ kind: 'channel', memberIds: [SELF, 102, 103, 104, 105] });
		const roster = [
			selfMember,
			rosterMember(102, 'Blair Chen', { external: true }),
			rosterMember(103, 'Casey Rivera', { removed: true }),
			rosterMember(104, ''),
			rosterMember(105, 'Samira Khan'),
		];
		expect(visibleRoster(channel, roster, SELF)).toEqual([
			person(SELF, 'Avery Stone'),
			person(105, 'Samira Khan'),
		]);
	});

	it('returns an empty list when self is not an eligible roster member', () => {
		expect(
			visibleRoster(
				conversation({ kind: 'channel' }),
				[rosterMember(SELF, 'Avery Stone', { external: true }), blair],
				SELF,
			),
		).toEqual([]);
		expect(
			visibleRoster(
				conversation({ kind: 'channel' }),
				[rosterMember(SELF, 'Avery Stone', { removed: true }), blair],
				SELF,
			),
		).toEqual([]);
		expect(
			visibleRoster(conversation({ kind: 'channel' }), [rosterMember(SELF, ''), blair], SELF),
		).toEqual([]);
		expect(
			visibleRoster(conversation({ kind: 'channel' }), [rosterMember(SELF, '   '), blair], SELF),
		).toEqual([]);
	});

	it('rejects normalized duplicate names for other members', () => {
		const memberIds = [SELF, 102, 103, 104];
		const roster = [
			selfMember,
			rosterMember(102, 'Blair Chen'),
			rosterMember(103, '  blair   chen  '),
			devon,
		];
		expect(visibleRoster(conversation({ kind: 'dm', memberIds }), roster, SELF)).toEqual([]);
		expect(visibleRoster(conversation({ kind: 'group_dm', memberIds }), roster, SELF)).toEqual([]);
		expect(visibleRoster(conversation({ kind: 'channel', memberIds }), roster, SELF)).toEqual([
			person(SELF, 'Avery Stone'),
			person(104, 'Devon Patel'),
		]);
	});

	it('does not use a matching display name as proof of id', () => {
		const roster = [selfMember, rosterMember(103, 'Blair Chen')];
		expect(
			visibleRoster(conversation({ kind: 'dm', memberIds: [SELF, 102] }), roster, SELF),
		).toEqual([]);
		expect(
			visibleRoster(conversation({ kind: 'channel', memberIds: [SELF, 102] }), roster, SELF),
		).toEqual([]);
	});
});
