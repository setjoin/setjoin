import type { Conversation, RosterMember } from './api';
import type { Participant } from './participants';

function positiveId(id: number): boolean {
	return Number.isSafeInteger(id) && id > 0;
}

/** Only the current chat_channel_roster, paired with the same active
 * chat_conversation_list membership, may supply roster-only identities. */
export function visibleRoster(
	conversation: Conversation | null,
	roster: readonly RosterMember[],
	self: number,
): Participant[] {
	if (!conversation || !positiveId(conversation.channelId) || !positiveId(self) ||
		!['channel', 'dm', 'group_dm'].includes(conversation.kind) ||
		conversation.federatedRemoteId != null || conversation.federatedPeerDomain != null ||
		conversation.federatedRoomId != null || conversation.federatedRoomRemoved || conversation.isFederatedRoomHub ||
		('archived' in conversation && conversation.archived) || ('removed' in conversation && conversation.removed)) return [];
	const { memberIds } = conversation;
	const dm = conversation.kind !== 'channel';
	if (!Array.isArray(memberIds) || !Array.isArray(roster) || memberIds.length !== roster.length ||
		new Set(memberIds).size !== memberIds.length || !memberIds.includes(self) ||
		(dm && (conversation.hasExternalMembers !== false || memberIds.length < 2))) return [];

	const byId = new Map<number, RosterMember>();
	const counts = new Map<string, number>();
	const key = (name: string) => name.trim().replace(/\s+/g, ' ').toLowerCase();
	for (const row of roster) {
		if (!row || !positiveId(row.userId) || byId.has(row.userId) || typeof row.displayName !== 'string') return [];
		byId.set(row.userId, row);
		const name = key(row.displayName);
		counts.set(name, (counts.get(name) ?? 0) + 1);
	}

	const people: Participant[] = [];
	for (const id of memberIds) {
		const member = byId.get(id);
		if (!member) return [];
		const name = key(member.displayName);
		if (member.external !== false || member.removed !== false || !name || (id !== self && counts.get(name) !== 1)) {
			if (dm || id === self) return [];
			continue;
		}
		people.push({ id, name: member.displayName });
	}
	return people;
}
