// G10 static model. Only synthetic schedules and their successor snapshots are inputs.
// The caller supplies the internal directory and actor identity separately from link data.
import { SvelteDate, SvelteSet } from 'svelte/reactivity';

type InviteRole = 'presenter' | 'attendee' | 'observer';
export type ChannelMeetingRole = 'organizer' | InviteRole;

interface MeetingRef {
	readonly meetingId: number;
	readonly channelId: number;
}

interface Schedule extends MeetingRef {
	readonly organizerId: number;
	readonly startsAtMs: number;
	readonly internalUserIds: readonly number[];
	readonly channelMemberIds: readonly number[];
}

interface Participant {
	readonly userId: number;
	readonly channelMember: boolean;
	readonly channelRole: InviteRole | null;
	readonly independentRole: InviteRole | null;
	readonly joined: boolean;
	readonly removed: boolean;
}

export interface ChannelMeeting extends MeetingRef {
	readonly organizerId: number;
	readonly startsAtMs: number;
	readonly locked: boolean;
	readonly participants: readonly Participant[];
}

export type ChannelMeetingAction =
	| { readonly kind: 'invite'; readonly userId: number; readonly source: 'channel' | 'independent'; readonly role: InviteRole }
	| { readonly kind: 'join'; readonly link: MeetingRef }
	| { readonly kind: 'leave' }
	| { readonly kind: 'lock'; readonly locked: boolean }
	| { readonly kind: 'remove'; readonly userId: number };

function validId(id: number): boolean {
	return Number.isSafeInteger(id) && id > 0;
}

export function scheduleChannelMeeting(input: Schedule): ChannelMeeting | null {
	const { meetingId, channelId, organizerId, startsAtMs, internalUserIds, channelMemberIds } = input;
	if (!validId(meetingId) || !validId(channelId) || !validId(organizerId)
		|| !Number.isSafeInteger(startsAtMs) || !Number.isFinite(new SvelteDate(startsAtMs).getTime())
		|| !Array.isArray(internalUserIds) || !Array.isArray(channelMemberIds)) return null;

	const users = new SvelteSet<number>(internalUserIds);
	const members = new SvelteSet<number>(channelMemberIds);
	if (users.size !== internalUserIds.length || members.size !== channelMemberIds.length
		|| !members.has(organizerId)) return null;
	for (const id of users) if (!validId(id)) return null;
	for (const id of members) if (!users.has(id)) return null;

	const participants = [...users].map((userId) => Object.freeze({
		userId, channelMember: members.has(userId), channelRole: null, independentRole: null,
		joined: false, removed: false,
	}));
	return Object.freeze({
		meetingId, channelId, organizerId, startsAtMs, locked: false,
		participants: Object.freeze(participants),
	});
}

function effectiveRole(meeting: ChannelMeeting, person: Participant): ChannelMeetingRole | null {
	if (person.removed) return null;
	if (person.userId === meeting.organizerId) return person.channelMember ? 'organizer' : null;
	const channel = person.channelMember ? person.channelRole : null;
	const independent = person.independentRole;
	for (const role of ['presenter', 'attendee', 'observer'] as const) {
		if (channel === role || independent === role) return role;
	}
	return null;
}

/** Media and live reads derive from this same snapshot, with no cached session role. */
export function channelMeetingAccess(meeting: ChannelMeeting, userId: number) {
	const person = meeting.participants.find((entry) => entry.userId === userId);
	const role = person ? effectiveRole(meeting, person) : null;
	const live = role !== null && person?.joined === true;
	const organizer = role === 'organizer';
	return Object.freeze({
		role,
		canJoin: role !== null && !live && (!meeting.locked || organizer),
		canInvite: organizer,
		canLock: live && organizer,
		canRemove: live && organizer,
		canReceiveMedia: live,
		canReadRealtime: live,
		canPublishMedia: live && role !== 'observer',
		canPresent: live && (organizer || role === 'presenter'),
	});
}

function replaceParticipant(meeting: ChannelMeeting, person: Participant): ChannelMeeting {
	const updated = Object.freeze(person);
	const participants = meeting.participants.map((entry) => entry.userId === updated.userId ? updated : entry);
	return Object.freeze({ ...meeting, participants: Object.freeze(participants) });
}

/** A membership/grant event, never a command available to an invitee. */
export function revokeMeetingGrant(
	meeting: ChannelMeeting, userId: number, source: 'channel' | 'independent',
): ChannelMeeting {
	const person = meeting.participants.find((entry) => entry.userId === userId);
	if (!person) return meeting;
	const remaining = source === 'channel'
		? { ...person, channelMember: false, channelRole: null }
		: { ...person, independentRole: null };
	return replaceParticipant(meeting, {
		...remaining, joined: person.joined && effectiveRole(meeting, remaining) !== null,
	});
}

type Refusal = 'forbidden' | 'wrong-meeting' | 'locked' | 'removed' | 'invalid-invite';

function denied(reason: Refusal) {
	return Object.freeze({ kind: 'denied' as const, reason });
}

function applied(meeting: ChannelMeeting) {
	return Object.freeze({ kind: 'applied' as const, meeting });
}

export function applyChannelMeetingAction(
	meeting: ChannelMeeting, actorId: number, action: ChannelMeetingAction,
) {
	const actor = meeting.participants.find((entry) => entry.userId === actorId);
	if (!actor) return denied('forbidden');
	if (actor.removed) return denied('removed');
	const access = channelMeetingAccess(meeting, actorId);
	switch (action.kind) {
		case 'join':
			// A forwarded or saved link locates a meeting. Only current grants confer a role.
			if (action.link?.meetingId !== meeting.meetingId || action.link.channelId !== meeting.channelId) {
				return denied('wrong-meeting');
			}
			if (!access.canJoin) return denied(access.role && !actor.joined ? 'locked' : 'forbidden');
			return applied(replaceParticipant(meeting, { ...actor, joined: true }));
		case 'leave':
			if (!actor.joined) return denied('forbidden');
			return applied(replaceParticipant(meeting, { ...actor, joined: false }));
		case 'lock':
			if (!access.canLock || typeof action.locked !== 'boolean') return denied('forbidden');
			return applied(Object.freeze({ ...meeting, locked: action.locked }));
		case 'remove':
		case 'invite': {
			if (action.kind === 'remove' ? !access.canRemove : !access.canInvite) return denied('forbidden');
			const target = meeting.participants.find((entry) => entry.userId === action.userId);
			if (!target || target.userId === actorId) return denied('forbidden');
			if (target.removed) return denied('removed');
			if (action.kind === 'remove') {
				if (!effectiveRole(meeting, target)) return denied('forbidden');
				return applied(replaceParticipant(meeting, {
					...target, removed: true, joined: false, channelRole: null, independentRole: null,
				}));
			}
			const { role, source } = action;
			if (role !== 'presenter' && role !== 'attendee' && role !== 'observer') return denied('invalid-invite');
			if (source === 'channel' && target.channelMember) {
				return applied(replaceParticipant(meeting, { ...target, channelRole: role }));
			}
			if (source === 'independent') {
				return applied(replaceParticipant(meeting, { ...target, independentRole: role }));
			}
			return denied('invalid-invite');
		}
		default:
			return denied('forbidden');
	}
}
