import { describe, it, expect, vi, afterEach } from 'vitest';
import { tick } from 'svelte';
import { render, screen, fireEvent, waitFor } from '@testing-library/svelte/svelte5';
import SearchView from './SearchView.svelte';
import { chatStore } from '$lib/chat/store.svelte';
import { toasts, clearToasts } from '$lib/components/ui';
import type { ChatMessage, Conversation } from '$lib/chat/api';

const searchMessages = vi.fn();

vi.mock('$lib/chat/api', async () => {
	const actual = await vi.importActual<typeof import('$lib/chat/api')>('$lib/chat/api');
	return {
		...actual,
		searchMessages: (...a: unknown[]) => searchMessages(...a),
	};
});

function msg(over: Partial<ChatMessage> = {}): ChatMessage {
	return {
		messageId: 1,
		channelId: 5,
		seq: 10,
		authorId: 2,
		authorExternal: false,
		authorRemoved: false,
		parentMessageId: null,
		msgType: 'text',
		broadcast: null,
		body: 'deploy the change',
		editedAt: null,
		deletedAt: null,
		createdAt: '2026-07-12T00:00:00Z',
		reactions: [],
		mentionsMe: false,
		replyCount: 0,
		lastReplyAt: null,
		...over,
	};
}

function conv(over: Partial<Conversation> = {}): Conversation {
	return {
		channelId: 5,
		kind: 'channel',
		name: 'eng',
		topic: null,
		changeSeq: 1,
		lastReadSeq: 1,
		unreadCount: 0,
		hasMention: false,
		hasExternalMembers: false,
		lastMessagePreview: null,
		memberIds: [],
		...over,
	};
}

const noop = vi.fn();

afterEach(() => {
	vi.clearAllMocks();
	chatStore.conversations = [];
	clearToasts();
});

describe('SearchView', () => {
	it('withholds quarantined and deleted message bodies from previews', async () => {
		searchMessages.mockResolvedValueOnce([
			msg({ authorId: null, federatedSenderAddr: 'pat@bravo.test', spamQuarantined: true, body: 'hidden spam' }),
			msg({ messageId: 2, deletedAt: '2026-07-13T00:00:00Z', body: 'hidden text' }),
		]);
		render(SearchView, { initialQuery: 'hidden', onJump: noop });
		expect(await screen.findByText('Possible spam — from bravo.test')).toBeTruthy();
		expect(screen.getByText('Message deleted')).toBeTruthy();
		expect(screen.queryByText(/hidden spam|hidden text/)).toBeNull();
	});

	it.each(['resolve', 'reject'])('ignores a superseded search on late %s', async (outcome) => {
		const first = Promise.withResolvers<ChatMessage[]>();
		searchMessages.mockReturnValueOnce(first.promise).mockResolvedValueOnce([msg({ body: 'current result' })]);
		render(SearchView, { onJump: noop, initialQuery: 'old' });
		expect(searchMessages).toHaveBeenCalledWith('old', {});
		const input = screen.getByPlaceholderText('Search messages');
		await fireEvent.input(input, { target: { value: 'current' } });
		await fireEvent.keyDown(input, { key: 'Enter', isComposing: true });
		expect(searchMessages).toHaveBeenCalledTimes(1);
		await fireEvent.keyDown(input, { key: 'Enter' });
		await screen.findByText('current result');
		if (outcome === 'resolve') first.resolve([msg({ body: 'old result' })]);
		else first.reject(new Error('network'));
		await first.promise.catch(() => undefined);
		await tick();
		expect(screen.getByText('current result')).toBeTruthy();
		expect(screen.queryByText('old result')).toBeNull();
		expect(screen.queryByText('Search failed')).toBeNull();
	});

	it('preserves unsent edits and a pending search when only the jump callback changes', async () => {
		const pending = Promise.withResolvers<ChatMessage[]>();
		searchMessages.mockReturnValueOnce(pending.promise);
		const view = render(SearchView, { initialQuery: 'deploy', initialChannelId: 5, onJump: noop });
		const input = screen.getByPlaceholderText('Search messages');
		await fireEvent.input(input, { target: { value: 'next' } });
		const onJump = vi.fn();
		await view.rerender({ onJump });
		expect(input).toHaveValue('next');
		expect(searchMessages).toHaveBeenCalledExactlyOnceWith('deploy', { in: 5 });
		pending.resolve([msg()]);
		await fireEvent.click(await screen.findByText('deploy the change'));
		expect(onJump).toHaveBeenCalledExactlyOnceWith(5, 10);
	});

	it('pages the submitted query and discards a late page after changing scope', async () => {
		const next = Promise.withResolvers<ChatMessage[]>();
		searchMessages.mockResolvedValueOnce(Array.from({ length: 50 }, (_, i) => msg({ messageId: i + 2 })))
			.mockReturnValueOnce(next.promise).mockResolvedValueOnce([msg({ body: 'new hit' })]);
		render(SearchView, { onJump: noop, initialQuery: 'deploy', initialChannelId: 5 });
		const more = await screen.findByText('Load more');
		await fireEvent.input(screen.getByPlaceholderText('Search messages'), { target: { value: 'new' } });
		await fireEvent.click(more);
		expect(searchMessages).toHaveBeenLastCalledWith('deploy', { in: 5, before: 2 });
		await fireEvent.click(screen.getByLabelText('This channel only'));
		await screen.findByText('new hit');
		expect(searchMessages).toHaveBeenLastCalledWith('new', {});
		next.resolve([msg({ messageId: 70, body: 'stale hit' })]);
		await next.promise;
		await tick();
		expect(screen.queryByText('stale hit')).toBeNull();
		expect(screen.getByText('new hit')).toBeTruthy();
	});

	it.each([
		{ messageId: 2, channelId: 6 },
		{ messageId: 1, channelId: 5 },
		{ messageId: 2, channelId: 5, seq: 1.5 },
	])('rejects the entire scoped page on a mismatched or ambiguous hit %o', async (hit) => {
		searchMessages.mockResolvedValueOnce([msg(), msg({ ...hit, body: 'invalid hit' })]);
		render(SearchView, { initialQuery: 'deploy', initialChannelId: 5, onJump: noop });
		expect(await screen.findByText('Search failed')).toBeTruthy();
		expect(screen.queryByText('invalid hit')).toBeNull();
		expect(screen.queryByText('deploy the change')).toBeNull();
	});

	it('retains the previous page and cursor when a later page overlaps it', async () => {
		const page = Array.from({ length: 50 }, (_, i) => msg({ messageId: 52 - i, body: `hit ${i}` }));
		searchMessages.mockResolvedValueOnce(page)
			.mockResolvedValueOnce([msg({ messageId: 3, body: 'repeated' }), msg({ messageId: 2, body: 'older' })])
			.mockResolvedValueOnce([msg({ messageId: 2, body: 'older' })]);
		render(SearchView, { initialQuery: 'deploy', onJump: noop });
		await fireEvent.click(await screen.findByText('Load more'));
		await waitFor(() => expect(toasts.at(-1)?.message).toBe('Search failed'));
		expect(screen.getByText('hit 49')).toBeTruthy();
		expect(screen.queryByText('older')).toBeNull();
		await fireEvent.click(screen.getByText('Load more'));
		expect(searchMessages).toHaveBeenNthCalledWith(3, 'deploy', { before: 3 });
		expect(await screen.findByText('older')).toBeTruthy();
	});

	it('shows a prompt before any search has run', () => {
		render(SearchView, { onJump: noop });
		expect(screen.getByText('Search across your channels and direct messages')).toBeTruthy();
	});

	it('submits the query on Enter and renders results grouped by channel', async () => {
		chatStore.conversations = [conv({ channelId: 5, name: 'eng' })];
		searchMessages.mockResolvedValue([msg({ channelId: 5, body: 'deploy the change' })]);
		render(SearchView, { onJump: noop });
		const input = screen.getByPlaceholderText('Search messages');
		await fireEvent.input(input, { target: { value: 'deploy' } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		await waitFor(() => expect(searchMessages).toHaveBeenCalledWith('deploy', {}));
		await waitFor(() => expect(screen.getByText('deploy the change')).toBeTruthy());
		expect(screen.getByText('eng')).toBeTruthy();
	});

	it('shows an empty state for zero results', async () => {
		searchMessages.mockResolvedValue([]);
		render(SearchView, { onJump: noop });
		const input = screen.getByPlaceholderText('Search messages');
		await fireEvent.input(input, { target: { value: 'nothing' } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		await waitFor(() => expect(screen.getByText('No results')).toBeTruthy());
	});

	// [UX #7/#14, whole-pipeline review] a fetch failure used to render
	// identically to "zero results" — distinguish the two, with a retry.
	it('shows a distinct error state (not the empty state) when the search fails, and Retry re-runs it', async () => {
		searchMessages.mockRejectedValueOnce(new Error('network'));
		render(SearchView, { onJump: noop });
		const input = screen.getByPlaceholderText('Search messages');
		await fireEvent.input(input, { target: { value: 'deploy' } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		await waitFor(() => expect(screen.getByText('Search failed')).toBeTruthy());
		expect(screen.queryByText('No results')).toBeNull();

		searchMessages.mockResolvedValueOnce([msg({ body: 'deploy the change' })]);
		await fireEvent.click(screen.getByText('Retry'));
		await waitFor(() => expect(screen.getByText('deploy the change')).toBeTruthy());
	});

	it('a failed load-more toasts instead of blowing away the already-visible results', async () => {
		const page = Array.from({ length: 50 }, (_, i) => msg({ messageId: i + 1, body: `hit ${i}` }));
		searchMessages.mockResolvedValueOnce(page);
		render(SearchView, { onJump: noop });
		const input = screen.getByPlaceholderText('Search messages');
		await fireEvent.input(input, { target: { value: 'deploy' } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		await waitFor(() => expect(screen.getByText('Load more')).toBeTruthy());

		searchMessages.mockRejectedValueOnce(new Error('network'));
		await fireEvent.click(screen.getByText('Load more'));
		await waitFor(() => expect(toasts.at(-1)?.message).toBe('Search failed'));
		expect(toasts.at(-1)?.variant).toBe('danger');
		expect(screen.getByText('hit 0')).toBeTruthy(); // existing results untouched
		searchMessages.mockResolvedValueOnce([]);
		await fireEvent.click(screen.getByText('Load more'));
		expect(searchMessages).toHaveBeenNthCalledWith(3, 'deploy', { before: 1 });
	});

	it('clicking a result jumps to its channel + seq', async () => {
		chatStore.conversations = [conv({ channelId: 5, name: 'eng' })];
		searchMessages.mockResolvedValue([msg({ channelId: 5, seq: 55, body: 'deploy the change' })]);
		const onJump = vi.fn();
		render(SearchView, { onJump });
		const input = screen.getByPlaceholderText('Search messages');
		await fireEvent.input(input, { target: { value: 'deploy' } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		await waitFor(() => expect(screen.getByText('deploy the change')).toBeTruthy());
		await fireEvent.click(screen.getByText('deploy the change'));
		expect(onJump).toHaveBeenCalledWith(5, 55);
	});

	it('pre-scopes to a channel when initialChannelId is provided, with a checkbox to broaden', async () => {
		chatStore.conversations = [conv({ channelId: 5, name: 'eng' })];
		searchMessages.mockResolvedValue([]);
		render(SearchView, { onJump: noop, initialChannelId: 5 });
		const input = screen.getByPlaceholderText('Search messages');
		await fireEvent.input(input, { target: { value: 'deploy' } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		await waitFor(() => expect(searchMessages).toHaveBeenCalledWith('deploy', { in: 5 }));

		await fireEvent.click(screen.getByLabelText('This channel only'));
		await fireEvent.keyDown(input, { key: 'Enter' });
		await waitFor(() => expect(searchMessages).toHaveBeenLastCalledWith('deploy', {}));
	});

	it('an initialQuery pre-fills and auto-runs the search', async () => {
		chatStore.conversations = [conv({ channelId: 5, name: 'eng' })];
		searchMessages.mockResolvedValue([msg({ channelId: 5, body: 'deploy the change' })]);
		render(SearchView, { onJump: noop, initialQuery: 'deploy' });
		await waitFor(() => expect(searchMessages).toHaveBeenCalledWith('deploy', {}));
		await waitFor(() => expect(screen.getByText('deploy the change')).toBeTruthy());
	});
});
