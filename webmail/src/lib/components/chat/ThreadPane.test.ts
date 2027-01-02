import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import ThreadPane from './ThreadPane.svelte';
import { chatStore, type StoreMessage } from '$lib/chat/store.svelte';
import { reset as endLogin } from '$lib/stores/auth';
import type { ChatMessage } from '$lib/chat/api';

const threadMessages = vi.fn();
// A3 QoL Task 15: ThreadPane's own Composer instance calls
// chatStore.loadScheduled() on mount (the "N scheduled" chip) — stub it so
// that never fires an unstubbed network call in this suite.
const listScheduled = vi.fn();

vi.mock('$lib/chat/api', async () => {
	const actual = await vi.importActual<typeof import('$lib/chat/api')>('$lib/chat/api');
	return {
		...actual,
		threadMessages: (...a: unknown[]) => threadMessages(...a),
		sendTyping: vi.fn().mockResolvedValue(undefined),
		listScheduled: (...a: unknown[]) => listScheduled(...a),
	};
});

function msg(over: Partial<ChatMessage> = {}): StoreMessage {
	return {
		messageId: 1,
		channelId: 1,
		seq: 1,
		authorId: 99,
		authorExternal: false,
		authorRemoved: false,
		parentMessageId: null,
		msgType: 'text',
		broadcast: null,
		body: 'hello',
		editedAt: null,
		deletedAt: null,
		createdAt: '2026-07-11T00:00:00Z',
		reactions: [],
		mentionsMe: false,
		replyCount: 0,
		lastReplyAt: null,
		status: 'sent',
		...over,
	};
}

beforeEach(() => {
	threadMessages.mockReset();
	threadMessages.mockResolvedValue([]);
	listScheduled.mockReset();
	listScheduled.mockResolvedValue([]);
	chatStore.messagesByChannel = {};
	chatStore.activeChannelId = 1;
});

afterEach(() => {
	vi.clearAllMocks();
});

describe('ThreadPane', () => {
	it('drops the draft and late thread response when a login ends with the same channel and parent IDs', async () => {
		const first = Promise.withResolvers<StoreMessage[]>();
		threadMessages.mockReturnValueOnce(first.promise);
		render(ThreadPane, { parentId: 1, channelId: 1, onClose: vi.fn() });
		await fireEvent.input(screen.getByTestId('composer-input'), { target: { value: 'private draft' } });
		expect(threadMessages).toHaveBeenCalledExactlyOnceWith(1);
		endLogin();
		await tick();
		first.resolve([msg({ body: 'late reply', messageId: 2, parentMessageId: 1 })]);
		await first.promise;
		await tick();
		expect(threadMessages).toHaveBeenCalledTimes(1);
		expect(screen.queryByText('late reply')).toBeNull();
		expect(screen.getByTestId('composer-input')).toHaveValue('');
	});

	it('drops the prior seed immediately and ignores late replies after switching threads', async () => {
		const pending = Promise.withResolvers<StoreMessage[]>();
		threadMessages.mockResolvedValueOnce([msg({ body: 'first root' })])
			.mockReturnValueOnce(pending.promise)
			.mockResolvedValueOnce([
				msg({ messageId: 3, body: 'current root' }),
				msg({ messageId: 4, parentMessageId: 3, channelId: 2, body: 'other channel' }),
				msg({ messageId: 5, parentMessageId: 1, body: 'other thread' }),
			]);
		const view = render(ThreadPane, { parentId: 1, channelId: 1, onClose: vi.fn() });
		await screen.findByText('first root');
		await view.rerender({ parentId: 2 });
		expect(screen.queryByText('first root')).toBeNull();
		await view.rerender({ parentId: 3 });
		await screen.findByText('current root');
		pending.resolve([msg({ messageId: 2, body: 'late root' })]);
		await pending.promise;
		await tick();
		expect(screen.getByText('current root')).toBeTruthy();
		expect(screen.queryByText(/late root|other channel|other thread/)).toBeNull();
	});

	it('rejects a reply posing as the root and live rows from another channel', async () => {
		threadMessages.mockResolvedValue([
			msg({ messageId: 3, parentMessageId: 1, body: 'wrong root' }),
			msg({ messageId: 4, parentMessageId: 3, body: 'valid reply' }),
		]);
		render(ThreadPane, { parentId: 3, channelId: 1, onClose: vi.fn() });
		await screen.findByText('valid reply');
		expect(screen.queryByText('wrong root')).toBeNull();
		chatStore.messagesByChannel[1] = [
			msg({ messageId: 3, parentMessageId: 3, body: 'self parent' }),
			msg({ messageId: 4, parentMessageId: 3, channelId: 2, seq: 2, body: 'wrong channel' }),
		];
		await tick();
		expect(screen.getByText('valid reply')).toBeTruthy();
		expect(screen.queryByText(/self parent|wrong channel/)).toBeNull();
	});

	it('does not grant author actions to a remote sender when self is unresolved', async () => {
		threadMessages.mockResolvedValue([msg({ authorId: null, federatedSenderAddr: 'peer@example.test' })]);
		render(ThreadPane, { parentId: 1, channelId: 1, onClose: vi.fn() });
		await fireEvent.click(await screen.findByLabelText('More actions'));
		expect(screen.queryByText('Edit')).toBeNull();
		expect(screen.queryByText('Delete')).toBeNull();
	});

	it('fetches and renders root + replies ascending; the close button calls onClose', async () => {
		threadMessages.mockResolvedValue([msg({ messageId: 1, seq: 1, body: 'root' }), msg({ messageId: 2, seq: 2, body: 'a reply', parentMessageId: 1 })]);
		const onClose = vi.fn();
		render(ThreadPane, { parentId: 1, channelId: 1, onClose });

		await waitFor(() => expect(threadMessages).toHaveBeenCalledWith(1));
		await waitFor(() => expect(screen.getByText('root')).toBeTruthy());
		expect(screen.getByText('a reply')).toBeTruthy();

		await fireEvent.click(screen.getByLabelText('Close thread'));
		expect(onClose).toHaveBeenCalled();
	});

	it('renders its own composer defaulting parentId (thread placeholder text)', async () => {
		render(ThreadPane, { parentId: 1, channelId: 1, onClose: vi.fn() });
		await waitFor(() => expect(threadMessages).toHaveBeenCalled());
		expect(screen.getByPlaceholderText('Reply in thread…')).toBeTruthy();
	});

	it('keeps newer thread edits and deletions until channel replay catches up', async () => {
		const root = msg({ body: 'old root' });
		const reply = msg({ messageId: 2, parentMessageId: 1, seq: 2, body: 'old reply' });
		chatStore.messagesByChannel[1] = [root, reply];
		threadMessages.mockResolvedValue([
			{ ...root, seq: 3, body: 'edited root', editedAt: '2026-07-11T00:01:00Z' },
			{ ...reply, seq: 4, body: '', deletedAt: '2026-07-11T00:02:00Z' },
		]);
		render(ThreadPane, { parentId: 1, channelId: 1, onClose: vi.fn() });
		await screen.findByText('Message deleted');
		expect(screen.getByTestId('msg-1')).toHaveTextContent('edited root');
		expect(screen.queryByText(/old root|old reply/)).toBeNull();

		chatStore.messagesByChannel[1][0] = {
			...root, seq: 5, body: 'latest root', editedAt: '2026-07-11T00:03:00Z',
		};
		await tick();
		expect(screen.getByTestId('msg-1')).toHaveTextContent('latest root');
		expect(screen.getByTestId('msg-2')).toHaveTextContent('Message deleted');
	});

	it('a new reply landing in the store (live push) appears without a re-fetch', async () => {
		threadMessages.mockResolvedValue([msg({ messageId: 1, seq: 1, body: 'root' })]);
		render(ThreadPane, { parentId: 1, channelId: 1, onClose: vi.fn() });
		await waitFor(() => expect(screen.getByText('root')).toBeTruthy());
		expect(threadMessages).toHaveBeenCalledTimes(1);

		chatStore.messagesByChannel[1] = [
			{ ...msg({ messageId: 1, seq: 1, body: 'root' }), status: 'sent' },
			{ ...msg({ messageId: 2, seq: 2, body: 'live reply', parentMessageId: 1 }), status: 'sent' },
		];
		await tick();

		expect(screen.getByText('live reply')).toBeTruthy();
		expect(threadMessages).toHaveBeenCalledTimes(1);
	});

	it('Chat A2 Task 8 parity: a reply carrying an attachment renders through MessageRow unmodified (no ThreadPane-side wiring needed)', async () => {
		threadMessages.mockResolvedValue([
			msg({ messageId: 1, seq: 1, body: 'root' }),
			msg({
				messageId: 2,
				seq: 2,
				body: 'see attached',
				parentMessageId: 1,
				attachments: [{ id: 1, fileNodeId: 5, filename: 'notes.pdf', contentType: 'application/pdf', sizeBytes: 1024 }],
			}),
		]);
		render(ThreadPane, { parentId: 1, channelId: 1, onClose: vi.fn() });
		await waitFor(() => expect(screen.getByText('notes.pdf')).toBeTruthy());
	});

	it('re-fetches when parentId changes', async () => {
		threadMessages.mockResolvedValue([msg({ messageId: 1, seq: 1, body: 'root one' })]);
		const { rerender } = render(ThreadPane, { parentId: 1, channelId: 1, onClose: vi.fn() });
		await waitFor(() => expect(screen.getByText('root one')).toBeTruthy());

		threadMessages.mockResolvedValue([msg({ messageId: 5, seq: 5, body: 'root two' })]);
		await rerender({ parentId: 5, channelId: 1, onClose: vi.fn() });

		await waitFor(() => expect(threadMessages).toHaveBeenCalledWith(5));
		await waitFor(() => expect(screen.getByText('root two')).toBeTruthy());
	});
});
