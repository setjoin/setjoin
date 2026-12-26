import { describe, expect, it } from 'vitest';
import {
	applyChannelMeetingAction, channelMeetingAccess, revokeMeetingGrant, scheduleChannelMeeting,
	type ChannelMeeting, type ChannelMeetingAction,
} from './channelMeetingRoles';

const link = { channelId: 42, meetingId: 7 } as const;
const join = { kind: 'join', link } as const;
const schedule = {
	...link, organizerId: 1, startsAtMs: Date.parse('2024-06-15T09:00:00Z'),
	internalUserIds: [1, 2, 3, 4, 5], channelMemberIds: [1, 2, 3, 4],
} as const;
const presenter = { kind: 'invite', userId: 2, source: 'channel', role: 'presenter' } as const;
const observer = { kind: 'invite', userId: 2, source: 'independent', role: 'observer' } as const;
const lock = { kind: 'lock', locked: true } as const;
const remove = { kind: 'remove', userId: 2 } as const;

function scheduled(): ChannelMeeting {
	const meeting = scheduleChannelMeeting(schedule);
	if (!meeting) throw new Error('Expected a valid synthetic schedule');
	return meeting;
}

function apply(meeting: ChannelMeeting, actorId: number, action: ChannelMeetingAction): ChannelMeeting {
	const result = applyChannelMeetingAction(meeting, actorId, action);
	expect(Object.isFrozen(result)).toBe(true);
	if (result.kind !== 'applied') throw new Error(result.reason);
	return result.meeting;
}

function expectDenied(meeting: ChannelMeeting, actorId: number, action: ChannelMeetingAction, reason: string) {
	const result = applyChannelMeetingAction(meeting, actorId, action);
	expect(result).toEqual({ kind: 'denied', reason });
	expect(Object.isFrozen(result)).toBe(true);
}

function expectDisconnected(meeting: ChannelMeeting, userId: number) {
	expect(channelMeetingAccess(meeting, userId)).toEqual({
		role: null, canJoin: false, canInvite: false, canLock: false, canRemove: false,
		canReceiveMedia: false, canReadRealtime: false, canPublishMedia: false, canPresent: false,
	});
}

describe('G10 synthetic internal channel meetings', () => {
	it('requires an unambiguous internal channel roster and a member organizer', () => {
		for (const invalid of [
			{ organizerId: 5 }, { channelId: 0 }, { meetingId: Number.MAX_SAFE_INTEGER + 1 },
			{ startsAtMs: NaN }, { internalUserIds: [1, 2, 3, 4, 4] }, { channelMemberIds: [1, 99] },
		]) {
			expect(scheduleChannelMeeting({ ...schedule, ...invalid })).toBeNull();
		}
	});

	it('freezes snapshots and keeps schedule inputs and earlier invitations isolated', () => {
		const ids = [...schedule.internalUserIds];
		const original = scheduleChannelMeeting({ ...schedule, internalUserIds: ids });
		if (!original) throw new Error('Expected a valid synthetic schedule');
		ids.length = 0;
		const invited = apply(original, 1, presenter);
		expectDisconnected(original, 2);
		expect(invited.startsAtMs).toBe(schedule.startsAtMs);
		const access = channelMeetingAccess(invited, 2);
		expect(access).toMatchObject({ role: 'presenter', canJoin: true, canReceiveMedia: false, canReadRealtime: false });
		for (const item of [invited, invited.participants, ...invited.participants, access]) {
			expect(Object.isFrozen(item)).toBe(true);
		}
	});

	it('checks the actor, invitation source and meeting scope on entry', () => {
		const meeting = scheduled();
		expectDenied(meeting, 1, lock, 'forbidden');
		expectDenied(meeting, 2, join, 'forbidden');
		expectDenied(meeting, 1, { ...presenter, userId: 5 }, 'invalid-invite');
		expectDenied(meeting, 1, { ...observer, userId: 99 }, 'forbidden');
		expectDenied(meeting, 1, { ...presenter, role: 'organizer' } as unknown as ChannelMeetingAction, 'invalid-invite');
		const invited = apply(meeting, 1, { ...observer, userId: 5 });
		for (const other of [{ ...link, channelId: 43 }, { ...link, meetingId: 8 }]) {
			expectDenied(invited, 5, { kind: 'join', link: other }, 'wrong-meeting');
		}
		expect(channelMeetingAccess(apply(invited, 5, join), 5).role).toBe('observer');
	});

	it('limits moderation to the organizer, presentation to speakers with that role and observers to reception', () => {
		let meeting = apply(scheduled(), 1, join);
		meeting = apply(meeting, 1, presenter);
		meeting = apply(meeting, 1, { ...presenter, userId: 3, role: 'attendee' });
		meeting = apply(meeting, 1, { ...presenter, userId: 4, role: 'observer' });
		for (const id of [2, 3, 4]) meeting = apply(meeting, id, join);
		for (const [id, role, moderate, publish, present] of [
			[1, 'organizer', true, true, true],
			[2, 'presenter', false, true, true],
			[3, 'attendee', false, true, false],
			[4, 'observer', false, false, false],
		] as const) {
			expect(channelMeetingAccess(meeting, id)).toEqual({
				role, canJoin: false, canInvite: moderate, canLock: moderate, canRemove: moderate,
				canReceiveMedia: true, canReadRealtime: true, canPublishMedia: publish, canPresent: present,
			});
			if (!moderate) {
				expectDenied(meeting, id, lock, 'forbidden');
				expectDenied(meeting, id, { ...remove, userId: id === 2 ? 3 : 2 }, 'forbidden');
				expectDenied(meeting, id, { ...observer, userId: 5 }, 'forbidden');
			}
		}
		expectDenied(meeting, 1, { ...remove, userId: 1 }, 'forbidden');
	});

	it('locks new entry and re-entry without evicting live participants or erasing grants on leave', () => {
		let meeting = apply(scheduled(), 1, join);
		meeting = apply(meeting, 1, presenter);
		meeting = apply(meeting, 1, { ...observer, userId: 5 });
		meeting = apply(apply(meeting, 2, join), 1, lock);
		expectDenied(meeting, 5, join, 'locked');
		expect(channelMeetingAccess(meeting, 2).canPresent).toBe(true);
		meeting = apply(meeting, 2, { kind: 'leave' });
		expect(channelMeetingAccess(meeting, 2)).toMatchObject({ canReceiveMedia: false, canReadRealtime: false });
		expectDenied(meeting, 2, join, 'locked');
		meeting = apply(meeting, 1, { ...lock, locked: false });
		expect(channelMeetingAccess(apply(meeting, 2, join), 2).canPresent).toBe(true);
	});

	it('cuts both live paths on channel loss and prevents the old invitation from restoring access', () => {
		const live = apply(apply(scheduled(), 1, presenter), 2, join);
		const revoked = revokeMeetingGrant(live, 2, 'channel');
		expectDisconnected(revoked, 2);
		expectDenied(revoked, 2, join, 'forbidden');
		expectDenied(revoked, 1, presenter, 'invalid-invite');
		const reinvited = apply(revoked, 1, observer);
		expect(channelMeetingAccess(reinvited, 2)).toMatchObject({ canJoin: true, canReadRealtime: false });
	});

	it('drops only the revoked role and stops publishing immediately on downgrade', () => {
		const invited = apply(apply(scheduled(), 1, presenter), 1, observer);
		const live = apply(invited, 2, join);
		expect(channelMeetingAccess(live, 2).canPresent).toBe(true);
		const downgraded = revokeMeetingGrant(live, 2, 'channel');
		expect(channelMeetingAccess(downgraded, 2)).toMatchObject({
			role: 'observer', canReceiveMedia: true, canReadRealtime: true, canPublishMedia: false, canPresent: false,
		});
		expectDisconnected(revokeMeetingGrant(downgraded, 2, 'independent'), 2);
		expect(channelMeetingAccess(revokeMeetingGrant(live, 2, 'independent'), 2).canPresent).toBe(true);
	});

	it('keeps a meeting removal binding across unlock, grant changes and replay of the original link', () => {
		let meeting = apply(scheduled(), 1, join);
		meeting = apply(apply(meeting, 1, presenter), 1, observer);
		meeting = apply(apply(meeting, 2, join), 1, lock);
		meeting = apply(meeting, 1, remove);
		expectDisconnected(meeting, 2);
		expectDenied(meeting, 2, join, 'removed');
		meeting = apply(meeting, 1, { ...lock, locked: false });
		meeting = revokeMeetingGrant(meeting, 2, 'channel');
		expectDenied(meeting, 1, observer, 'removed');
		expectDenied(meeting, 2, join, 'removed');
	});

	it('withdraws organizer controls with channel membership', () => {
		const revoked = revokeMeetingGrant(apply(scheduled(), 1, join), 1, 'channel');
		expectDisconnected(revoked, 1);
		expectDenied(revoked, 1, presenter, 'forbidden');
		expectDenied(revoked, 1, lock, 'forbidden');
	});
});
