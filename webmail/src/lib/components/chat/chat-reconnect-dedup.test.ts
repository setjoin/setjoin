import { afterEach, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import * as api from '$lib/chat/api';
import { chatStore } from '$lib/chat/store.svelte';
import { user } from '$lib/stores/auth';
import { getWebmailSyncCoordinator } from '$lib/sync/webmail/runtime.svelte';
import ChatApp from './ChatApp.svelte';

vi.mock('$lib/jmap/websocket', () => ({ subscribeEvent: () => () => {} }));

const message: api.ChatMessage = {
	messageId: 71, channelId: 7, seq: 2, authorId: 42,
	authorExternal: false, authorRemoved: false, parentMessageId: null,
	msgType: 'text', broadcast: null, body: 'Review complete',
	editedAt: null, deletedAt: null, createdAt: '2026-07-20T00:00:00Z',
	reactions: [], mentionsMe: false, replyCount: 0, lastReplyAt: null,
};

afterEach(() => {
	chatStore.reset();
	user.set(null);
	vi.restoreAllMocks();
});

it('replays a message after a lost send receipt without posting again on reconnect', async () => {
	user.set({ email: 'me@example.test', userId: 42, isAdmin: false, hasMailbox: true, accountType: 'member' });
	vi.spyOn(api, 'listConversations').mockResolvedValue({
		conversations: [{
			channelId: 7, kind: 'channel', name: 'Planning', topic: null, changeSeq: 1,
			lastReadSeq: 1, unreadCount: 0, hasMention: false, hasExternalMembers: false,
			lastMessagePreview: null, memberIds: [],
		}],
		attachmentsEnabled: false,
	});
	vi.spyOn(api, 'listMembers').mockResolvedValue([]);
	vi.spyOn(api, 'listScheduled').mockResolvedValue([]);
	vi.spyOn(api, 'getPresence').mockResolvedValue({});
	vi.spyOn(api, 'getFederationRoomRoster').mockRejectedValue(new Error('Local channel'));
	vi.spyOn(api, 'markRead').mockResolvedValue(undefined);
	vi.spyOn(api, 'listMessages').mockResolvedValue([{ ...message, messageId: 70, seq: 1, body: 'Ready?' }]);
	const send = vi.spyOn(api, 'sendMessage').mockRejectedValue(new TypeError('Connection lost'));
	const replay = vi.spyOn(api, 'sinceMessages')
		.mockResolvedValueOnce({ messages: [message], cursor: 2 })
		.mockResolvedValueOnce({ messages: [{ ...message, replyCount: 1 }], cursor: 3 });

	render(ChatApp);
	await fireEvent.click(await screen.findByText('Planning'));
	await screen.findByText('Ready?');
	await expect(chatStore.send(message.body)).rejects.toThrow('Connection lost');
	expect(chatStore.messagesByChannel[7].at(-1)?.status).toBe('failed');

	const coordinator = getWebmailSyncCoordinator('member');
	coordinator.handleReconnect();
	await coordinator.flush();
	expect(chatStore.getReplayCursor(7)).toBe(2);
	expect(chatStore.messagesByChannel[7]).toContainEqual(expect.objectContaining({
		messageId: 71, status: 'sent', body: message.body, replyCount: 0,
	}));
	expect(send).toHaveBeenCalledOnce();

	// The wire has no client ID. A later update must merge by server ID,
	// independently of the failed local row and its synthetic sequence.
	coordinator.handleReconnect();
	await coordinator.flush();
	expect(replay.mock.calls.map(([id, since]) => [id, since])).toEqual([[7, 1], [7, 2]]);
	expect(chatStore.messagesByChannel[7].filter(row => row.status === 'sent')).toMatchObject([
		{ messageId: 70 }, { messageId: 71, replyCount: 1 },
	]);
	expect(chatStore.getReplayCursor(7)).toBe(3);
	expect(send).toHaveBeenCalledOnce();
	expect(send.mock.calls[0].slice(0, 2)).toEqual([7, message.body]);
});
