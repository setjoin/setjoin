/** G09 synthetic model only. The server must verify the DM roster and actor. */
type DirectChat = Readonly<{
	channelId: number;
	kind: 'dm' | 'group_dm' | 'channel';
	memberIds: readonly number[];
}>;

type MediaSession = Readonly<{ userId: number; sessionId: number }>;

export type PrivateChatMeeting = Readonly<{
	meetingId: number;
	channelId: number;
	chatMemberIds: readonly [number, number];
	inviteeIds: readonly number[];
	sessions: readonly MediaSession[];
}>;

function positiveId(id: number): boolean {
	return Number.isSafeInteger(id) && id > 0;
}

export function startPrivateChatMeeting(
	chat: DirectChat,
	meetingId: number,
	actorId: number,
): PrivateChatMeeting | null {
	if (chat.kind !== 'dm' || !positiveId(chat.channelId) || !positiveId(meetingId) ||
		!Array.isArray(chat.memberIds) || chat.memberIds.length !== 2) return null;
	const [first, second] = chat.memberIds;
	if (!positiveId(first) || !positiveId(second) || first === second ||
		(actorId !== first && actorId !== second)) return null;

	return Object.freeze({
		meetingId,
		channelId: chat.channelId,
		chatMemberIds: Object.freeze([first, second] as const),
		inviteeIds: Object.freeze([]),
		sessions: Object.freeze([]),
	});
}

/** A link can select a meeting. Only the authenticated actor can match a grant. */
export function privateChatMeetingAccess(
	meeting: PrivateChatMeeting,
	meetingId: number,
	actorId: number | null,
) {
	const inScope = meetingId === meeting.meetingId && actorId !== null && positiveId(actorId);
	const member = inScope && meeting.chatMemberIds.includes(actorId);
	const invited = inScope && meeting.inviteeIds.includes(actorId);
	return Object.freeze({
		canJoin: member || invited,
		canInvite: member,
		canForwardLink: false,
		// Existing DM membership is separate from rights granted by this meeting.
		canReadChat: member,
		grantsFileDownload: false,
		grantsRecording: false,
	});
}

type MeetingAction = Readonly<{
	meetingId: number;
	actorId: number;
} & (
	| { kind: 'invite' | 'revoke'; userId: number }
	| { kind: 'join' | 'leave'; sessionId: number }
)>;

type MeetingChange = Readonly<{
	meeting: PrivateChatMeeting;
	disconnectSessionIds: readonly number[];
}>;

/** Apply to the latest snapshot. A refusal yields null and no media instruction. */
export function applyPrivateChatMeetingAction(
	meeting: PrivateChatMeeting,
	action: MeetingAction,
): MeetingChange | null {
	const { actorId, meetingId } = action;
	const access = privateChatMeetingAccess(meeting, meetingId, actorId);
	if (!access.canJoin) return null;

	let { inviteeIds, sessions } = meeting;
	let disconnectSessionIds: readonly number[] = [];
	switch (action.kind) {
		case 'invite':
		case 'revoke': {
			const { userId } = action;
			if (!access.canInvite || !positiveId(userId) || meeting.chatMemberIds.includes(userId)) return null;
			if (action.kind === 'invite') {
				if (inviteeIds.includes(userId)) return null;
				inviteeIds = Object.freeze([...inviteeIds, userId]);
			} else {
				if (!inviteeIds.includes(userId)) return null;
				inviteeIds = Object.freeze(inviteeIds.filter(id => id !== userId));
				// Revoke admission and disconnect every device in the same transition.
				disconnectSessionIds = sessions.filter(s => s.userId === userId).map(s => s.sessionId);
				sessions = Object.freeze(sessions.filter(s => s.userId !== userId));
			}
			break;
		}
		case 'join':
		case 'leave': {
			const { sessionId } = action;
			if (!positiveId(sessionId)) return null;
			const existing = sessions.find(session => session.sessionId === sessionId);
			if (action.kind === 'join') {
				if (existing) return null;
				const session = Object.freeze({ userId: actorId, sessionId });
				sessions = Object.freeze([...sessions, session]);
			} else {
				if (existing?.userId !== actorId) return null;
				sessions = Object.freeze(sessions.filter(session => session !== existing));
			}
			break;
		}
		default:
			return null;
	}
	return Object.freeze({
		meeting: Object.freeze({ ...meeting, inviteeIds, sessions }),
		disconnectSessionIds: Object.freeze(disconnectSessionIds),
	});
}
