import { afterEach, describe, expect, it, vi } from 'vitest';
import { sinceMessages, type ChatMessage } from './api';

function message(seq: number): ChatMessage {
	return {
		messageId: seq,
		channelId: 10,
		seq,
		authorId: 1,
		authorExternal: false,
		authorRemoved: false,
		parentMessageId: null,
		msgType: 'text',
		broadcast: null,
		body: `message ${seq}`,
		editedAt: null,
		deletedAt: null,
		createdAt: '2026-07-20T00:00:00Z',
		reactions: [],
		mentionsMe: false,
		replyCount: 0,
		lastReplyAt: null,
	};
}

describe('chat replay cursor', () => {
	afterEach(() => vi.unstubAllGlobals());

	it('keeps the message-array HTTP body internal while lifting the cursor header into the client envelope', async () => {
		const fetchMock = vi.fn().mockResolvedValue(
			new Response(JSON.stringify([]), {
				status: 200,
				headers: { 'Content-Type': 'application/json', 'X-Setjoin-Chat-Cursor': '6' },
			}),
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(sinceMessages(10, 5)).resolves.toEqual({ messages: [], cursor: 6 });
		expect(fetchMock).toHaveBeenCalledWith('/api/chat/channels/10/messages/since?seq=5', expect.any(Object));
	});

	it('requests a bounded prefix and rejects a partial response that skips an unapplied row', async () => {
		const body = JSON.stringify([message(7)]);
		const response = (cursor: string) => new Response(body, { headers: {
			'X-Setjoin-Chat-More': '1', 'X-Setjoin-Chat-Cursor': cursor,
		} });
		const fetchMock = vi.fn().mockResolvedValueOnce(response('7')).mockResolvedValueOnce(response('8'));
		vi.stubGlobal('fetch', fetchMock);
		const budget = { maxRecords: 1, maxBytes: 4096 };
		const page = await sinceMessages(10, 5, undefined, budget);
		expect(page).toMatchObject({ messages: [message(7)], cursor: 7, hasMore: true, bytes: body.length });
		expect(fetchMock).toHaveBeenCalledWith('/api/chat/channels/10/messages/since?seq=5&limit=1&maxBytes=4096', expect.any(Object));
		await expect(sinceMessages(10, 5, undefined, budget)).rejects.toThrow('cursor');
	});

	it('falls back monotonically to the largest safe row cursor when an older gateway omits the header', async () => {
		vi.stubGlobal(
			'fetch',
			vi.fn().mockResolvedValue(
				new Response(JSON.stringify([message(7)]), {
					status: 200,
					headers: { 'Content-Type': 'application/json' },
				}),
			),
		);

		await expect(sinceMessages(10, 5)).resolves.toEqual({ messages: [message(7)], cursor: 7 });
	});
});
