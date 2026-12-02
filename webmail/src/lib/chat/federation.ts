import type { Conversation } from './api';

type ConversationFederationFields = Pick<
	Conversation,
	'federatedPeerDomain' | 'federatedRemoteId' | 'federatedRoomId'
>;

/**
 * True when a conversation is a federated DM or federated room.
 * Local presence must be structurally omitted on federated conversations.
 */
export function isFederatedConversation(
	conv: ConversationFederationFields | null | undefined,
): boolean {
	return Boolean(
		conv?.federatedPeerDomain || conv?.federatedRemoteId || conv?.federatedRoomId,
	);
}
