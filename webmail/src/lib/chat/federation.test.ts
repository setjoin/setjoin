import { describe, it, expect } from 'vitest';
import { isFederatedConversation } from './federation';

describe('isFederatedConversation', () => {
	it('returns false for null, undefined, or local conversations', () => {
		expect(isFederatedConversation(null)).toBe(false);
		expect(isFederatedConversation(undefined)).toBe(false);
		expect(
			isFederatedConversation({
				federatedPeerDomain: null,
				federatedRemoteId: null,
				federatedRoomId: null,
			}),
		).toBe(false);
	});

	it('returns true when any federation marker is present', () => {
		expect(isFederatedConversation({ federatedPeerDomain: 'partner.example' })).toBe(true);
		expect(isFederatedConversation({ federatedRemoteId: 'alice@partner.example' })).toBe(true);
		expect(isFederatedConversation({ federatedRoomId: 'room-123' })).toBe(true);
	});
});
