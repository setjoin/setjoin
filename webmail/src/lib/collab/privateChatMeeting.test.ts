import { describe, expect, it } from 'vitest';
import {
	applyPrivateChatMeetingAction as apply,
	privateChatMeetingAccess as access,
	startPrivateChatMeeting as start,
} from './privateChatMeeting';

const dm = { channelId: 10, kind: 'dm', memberIds: [1, 2] } as const;
const meetingId = 20;
const invite = { kind: 'invite', meetingId, actorId: 1, userId: 3 } as const;
const revoke = { kind: 'revoke', meetingId, actorId: 2, userId: 3 } as const;
const join = { kind: 'join', meetingId, actorId: 3, sessionId: 31 } as const;
const leave = { ...join, kind: 'leave' } as const;

function accepted<T>(result: T | null): T {
	if (result === null) throw new Error('Expected the synthetic operation to succeed');
	return result;
}

describe('private chat meeting (#1177)', () => {
	it('lets either DM member start and both join without an invitation', () => {
		for (const actorId of dm.memberIds) {
			const meeting = accepted(start(dm, meetingId, actorId));
			for (const userId of dm.memberIds) {
				expect(access(meeting, meetingId, userId)).toMatchObject({
					canJoin: true, canInvite: true, canReadChat: true, canForwardLink: false,
				});
				expect(apply(meeting, { ...join, actorId: userId })).not.toBeNull();
			}
		}
	});

	it('requires an exact pair of distinct verified IDs and a member as starter', () => {
		expect(start(dm, meetingId, 3)).toBeNull();
		expect(start({ ...dm, kind: 'group_dm' }, meetingId, 1)).toBeNull();
		expect(start({ ...dm, kind: 'channel' }, meetingId, 1)).toBeNull();
		for (const memberIds of [[], [1], [1, 1], [1, 2, 3]]) {
			expect(start({ ...dm, memberIds }, meetingId, 1)).toBeNull();
		}
		const meeting = accepted(start(dm, meetingId, 1));
		for (const id of [0, -1, 1.5, NaN, Number.MAX_SAFE_INTEGER + 1]) {
			expect(start({ ...dm, channelId: id }, meetingId, 1)).toBeNull();
			expect(start({ ...dm, memberIds: [1, id] }, meetingId, 1)).toBeNull();
			expect(start(dm, id, 1)).toBeNull();
			expect(apply(meeting, { ...invite, userId: id })).toBeNull();
			expect(apply(meeting, { ...join, actorId: 1, sessionId: id })).toBeNull();
		}
	});

	it('denies a forwarded link and grants only meeting access to the exact invitee', () => {
		const meeting = accepted(start(dm, meetingId, 1));
		expect(access(meeting, meetingId, null).canJoin).toBe(false);
		expect(apply(meeting, join)).toBeNull();
		const invited = accepted(apply(meeting, invite)).meeting;
		expect(access(invited, meetingId, 3)).toEqual({
			canJoin: true, canInvite: false, canForwardLink: false,
			canReadChat: false, grantsFileDownload: false, grantsRecording: false,
		});
		expect(apply(invited, { ...join, actorId: 30 })).toBeNull();
		expect(apply(invited, { ...join, meetingId: 21 })).toBeNull();
		expect(apply(invited, { ...invite, actorId: 3, userId: 4 })).toBeNull();
		expect(apply(invited, { ...revoke, actorId: 3 })).toBeNull();
		expect(apply(invited, { ...revoke, meetingId: 21 })).toBeNull();
		expect(apply(invited, invite)).toBeNull();
		expect(apply(invited, { ...invite, userId: 2 })).toBeNull();
		expect(apply(invited, { ...revoke, userId: 1 })).toBeNull();
	});

	it('revokes every matching device immediately and keeps other participants connected', () => {
		const meeting = accepted(start(dm, meetingId, 1));
		const invited = accepted(apply(meeting, invite)).meeting;
		const both = accepted(apply(invited, { ...invite, actorId: 2, userId: 4 })).meeting;
		const member = accepted(apply(both, { ...join, actorId: 1, sessionId: 11 })).meeting;
		const first = accepted(apply(member, join)).meeting;
		const other = accepted(apply(first, { ...join, actorId: 4, sessionId: 41 })).meeting;
		const live = accepted(apply(other, { ...join, sessionId: 32 })).meeting;

		const result = accepted(apply(live, revoke));
		expect(result.disconnectSessionIds).toEqual([31, 32]);
		expect(result.meeting.sessions).toEqual([{ userId: 1, sessionId: 11 }, { userId: 4, sessionId: 41 }]);
		expect(result.meeting.inviteeIds).toEqual([4]);
		expect(result.meeting.chatMemberIds).toEqual([1, 2]);
		expect(access(result.meeting, meetingId, 3)).toMatchObject({ canJoin: false, canReadChat: false });
		expect(access(result.meeting, meetingId, 4).canJoin).toBe(true);
		expect(apply(result.meeting, { ...join, sessionId: 33 })).toBeNull();
		expect(apply(result.meeting, revoke)).toBeNull();
		expect(live.sessions).toHaveLength(4);
		expect(live.inviteeIds).toEqual([3, 4]);
	});

	it('blocks a pending join after revocation without inventing a disconnect', () => {
		const meeting = accepted(start(dm, meetingId, 1));
		const invited = accepted(apply(meeting, invite)).meeting;
		const removed = accepted(apply(invited, revoke));
		expect(removed.disconnectSessionIds).toEqual([]);
		expect(apply(removed.meeting, join)).toBeNull();
	});

	it('leaves only the owned session and preserves DM membership and independent invitations', () => {
		const meeting = accepted(start(dm, meetingId, 1));
		const invited = accepted(apply(meeting, invite)).meeting;
		const first = accepted(apply(invited, join)).meeting;
		const live = accepted(apply(first, { ...join, sessionId: 32 })).meeting;
		expect(apply(live, { ...join, actorId: 2 })).toBeNull();
		expect(apply(live, { ...leave, actorId: 2 })).toBeNull();
		const left = accepted(apply(live, leave));
		expect(left.disconnectSessionIds).toEqual([]);
		expect(left.meeting.sessions).toEqual([{ userId: 3, sessionId: 32 }]);
		expect(access(left.meeting, meetingId, 3).canJoin).toBe(true);

		const member = accepted(apply(left.meeting, { ...join, actorId: 2, sessionId: 21 })).meeting;
		const after = accepted(apply(member, { ...leave, actorId: 2, sessionId: 21 })).meeting;
		expect(after).toEqual(left.meeting);
		expect(access(after, meetingId, 2).canReadChat).toBe(true);
	});

	it('copies roster input and freezes snapshots, grants, sessions and eviction instructions', () => {
		const memberIds = [1, 2];
		const meeting = accepted(start({ ...dm, memberIds }, meetingId, 1));
		memberIds[1] = 3;
		expect(meeting.chatMemberIds).toEqual([1, 2]);
		const invited = accepted(apply(meeting, invite)).meeting;
		const live = accepted(apply(invited, join)).meeting;
		const removed = accepted(apply(live, revoke));
		for (const value of [
			meeting, meeting.chatMemberIds, meeting.inviteeIds, meeting.sessions,
			access(live, meetingId, 3), live, live.inviteeIds, live.sessions, live.sessions[0],
			removed, removed.meeting, removed.disconnectSessionIds,
		]) expect(Object.isFrozen(value)).toBe(true);
	});
});
