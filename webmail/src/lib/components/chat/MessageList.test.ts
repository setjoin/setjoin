import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import MessageList from './MessageList.svelte';
import { chatStore, type StoreMessage } from '$lib/chat/store.svelte';
import type { ChatMessage, Conversation } from '$lib/chat/api';

const listMessages = vi.fn();

vi.mock('$lib/chat/api', async () => {
	const actual = await vi.importActual<typeof import('$lib/chat/api')>('$lib/chat/api');
	return {
		...actual,
		listMessages: (...a: unknown[]) => listMessages(...a),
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

function conv(over: Partial<Conversation> = {}): Conversation {
	return {
		channelId: 1,
		kind: 'channel',
		name: 'eng',
		topic: null,
		changeSeq: 5,
		lastReadSeq: 0,
		unreadCount: 0,
		hasMention: false,
		hasExternalMembers: false,
		lastMessagePreview: null,
		memberIds: [],
		...over,
	};
}

/** jsdom never computes real layout, so scrollHeight/clientHeight are inert
 *  0-returning getters. scrollHeight is stubbed as a LIVE getter keyed off
 *  the rendered row count (100px/row) rather than a fixed number, so it
 *  tracks DOM growth the same way a real browser's reflow would — the
 *  component's post-await reads then see accurate "new" values without the
 *  test racing to hand-patch the stub between microtasks. */
function stubScrollMetrics(el: HTMLElement, opts: { clientHeight: number; scrollTop?: number }) {
	Object.defineProperty(el, 'scrollHeight', {
		configurable: true,
		get: () => el.querySelectorAll('.ml__row').length * 100,
	});
	Object.defineProperty(el, 'clientHeight', { value: opts.clientHeight, configurable: true });
	if (opts.scrollTop != null) el.scrollTop = opts.scrollTop;
}

beforeEach(() => {
	listMessages.mockReset();
	// Safe default: the prepend path (maybeLoadOlder) can fire incidentally off
	// any scroll event whose scrollTop happens to land near 0 — tests that
	// don't care about pagination shouldn't have to know that.
	listMessages.mockResolvedValue([]);
	chatStore.reset();
});

afterEach(() => {
	chatStore.reset();
	vi.clearAllMocks();
});

describe('MessageList', () => {
	it('omits a message whose channel disagrees with the active timeline', () => {
		chatStore.messagesByChannel[1] = [msg(), msg({ messageId: 2, channelId: 2, body: 'other channel' })];
		render(MessageList, { channelId: 1 });
		expect(screen.getByText('hello')).toBeTruthy();
		expect(screen.queryByText('other channel')).toBeNull();
	});

	it('skips an invalid timestamp without losing the message or formatting a divider', () => {
		chatStore.messagesByChannel[1] = [msg({ createdAt: 'invalid' })];
		const { container } = render(MessageList, { channelId: 1 });
		expect(screen.getByText('hello')).toBeTruthy();
		expect(screen.queryByTestId('date-divider')).toBeNull();
		expect(container.querySelector('.ml__time')?.textContent).toBe('');
	});

	it('leaves arrow keys to the inline editor', async () => {
		chatStore.messagesByChannel[1] = [msg()];
		render(MessageList, { channelId: 1, selfUserId: 99 });
		await fireEvent.click(screen.getByLabelText('More actions'));
		await fireEvent.click(screen.getByText('Edit'));
		const key = new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true, cancelable: true });
		await fireEvent(screen.getByRole('textbox'), key);
		expect(key.defaultPrevented).toBe(false);
		expect(screen.getByTestId('msg-1')).not.toHaveClass('ml__row--focused');
	});

	it('does not exhaust the new channel when an earlier history read finishes empty', async () => {
		const page = Promise.withResolvers<number>();
		const load = vi.spyOn(chatStore, 'loadOlderMessages').mockReturnValueOnce(page.promise).mockResolvedValue(0);
		try {
			chatStore.messagesByChannel[1] = [msg({ seq: 5 })];
			chatStore.messagesByChannel[2] = [msg({ channelId: 2, messageId: 7, seq: 7 })];
			const view = render(MessageList, { channelId: 1 });
			const log = screen.getByTestId('message-list-scroll');
			await fireEvent.scroll(log);
			expect(load).toHaveBeenCalledWith(1, 5);
			await view.rerender({ channelId: 2 });
			page.resolve(0);
			await page.promise;
			await tick();
			await fireEvent.scroll(log);
			expect(load).toHaveBeenCalledWith(2, 7);
		} finally {
			load.mockRestore();
		}
	});

	it('keeps remote senders distinct and grants neither ownership when self is unknown', async () => {
		chatStore.messagesByChannel[1] = [
			msg({ authorId: null, federatedSenderAddr: 'one@example.test' }),
			msg({ messageId: 2, seq: 2, authorId: null, federatedSenderAddr: 'two@example.test' }),
		];
		render(MessageList, { channelId: 1, selfUserId: null });
		expect(screen.getByText('one@example.test')).toBeTruthy();
		expect(screen.getByText('two@example.test')).toBeTruthy();
		await fireEvent.click(screen.getAllByLabelText('More actions')[1]);
		expect(screen.queryByText('Edit')).toBeNull();
		expect(screen.queryByText('Delete')).toBeNull();
	});

	it('renders top-level messages only; a reply chip opens ThreadPane via onOpenThread', async () => {
		chatStore.conversations = [conv()];
		chatStore.messagesByChannel[1] = [
			msg({ messageId: 1, seq: 1, body: 'root', replyCount: 2 }),
			msg({ messageId: 2, seq: 2, body: 'a reply', parentMessageId: 1 }),
		];
		const onOpenThread = vi.fn();
		render(MessageList, { channelId: 1, onOpenThread });

		expect(screen.getByText('root')).toBeTruthy();
		expect(screen.queryByText('a reply')).toBeNull();
		const chip = screen.getByText('2 replies');
		await fireEvent.click(chip);
		expect(onOpenThread).toHaveBeenCalledWith(1);
	});

	it('stick-to-bottom (≤80px): an append while atBottom autoscrolls to the new bottom', async () => {
		chatStore.conversations = [conv()];
		chatStore.messagesByChannel[1] = [msg({ messageId: 1, seq: 1 })];
		chatStore.atBottom = true;
		const { container } = render(MessageList, { channelId: 1 });
		const scroller = container.querySelector('[data-testid="message-list-scroll"]') as HTMLElement;
		stubScrollMetrics(scroller, { clientHeight: 300, scrollTop: 100 });

		chatStore.messagesByChannel[1] = [...chatStore.messagesByChannel[1], msg({ messageId: 2, seq: 2 })];
		await tick();
		await tick();

		expect(scroller.scrollTop).toBe(scroller.scrollHeight); // 2 rows * 100
	});

	it('an append while scrolled away from bottom pins the scroll position (no autoscroll) — jump pill reads store.unseenBelow', async () => {
		chatStore.conversations = [conv()];
		chatStore.messagesByChannel[1] = [msg({ messageId: 1, seq: 1 })];
		chatStore.activeChannelId = 1;
		chatStore.setAtBottom(false);
		const { container } = render(MessageList, { channelId: 1 });
		const scroller = container.querySelector('[data-testid="message-list-scroll"]') as HTMLElement;
		stubScrollMetrics(scroller, { clientHeight: 300, scrollTop: 10 });

		chatStore.applyIncrementalReplay(1, {
			messages: [2, 3, 4].map((seq) => msg({ messageId: seq, seq })),
			cursor: 4,
		});
		await tick();
		await tick();

		expect(scroller.scrollTop).toBe(10); // pinned, not moved
		expect(screen.getByText('New messages ↓ (3)')).toBeTruthy();
	});

	it('marks the jump to latest even when the resized viewport no longer scrolls', async () => {
		chatStore.activeChannelId = 1;
		chatStore.conversations = [conv({ changeSeq: 2 })];
		chatStore.messagesByChannel[1] = [msg()];
		chatStore.setAtBottom(false);
		render(MessageList, { channelId: 1 });
		await tick();
		chatStore.applyIncrementalReplay(1, { messages: [msg({ messageId: 2, seq: 2 })], cursor: 2 });
		await tick();
		const log = screen.getByTestId('message-list-scroll');
		stubScrollMetrics(log, { clientHeight: 300, scrollTop: 0 });
		const mark = vi.spyOn(chatStore, 'markReadDebounced');
		try {
			await fireEvent.click(screen.getByTestId('jump-pill'));
			await tick();
			expect(chatStore.atBottom).toBe(true);
			expect(screen.queryByTestId('jump-pill')).toBeNull();
			expect(mark).toHaveBeenCalledWith(1, 2);
		} finally {
			mark.mockRestore();
		}
	});

	it('skips edited replies and removes both new-message cues when the last live arrival disappears', async () => {
		chatStore.activeChannelId = 1;
		chatStore.conversations = [conv({ lastReadSeq: 2 })];
		chatStore.messagesByChannel[1] = [msg({ replyCount: 1 })];
		chatStore.setAtBottom(false);
		render(MessageList, { channelId: 1 });
		await tick();

		const reply = msg({ messageId: 2, parentMessageId: 1, seq: 3, editedAt: '2026-07-11T00:01:00Z' });
		const root = msg({ messageId: 3, seq: 4, body: 'new root' });
		chatStore.applyIncrementalReplay(1, { messages: [reply, root], cursor: 4 });
		await tick();
		expect(screen.getByTestId('jump-pill').textContent).toContain('(1)');
		expect(screen.getByTestId('new-divider').nextElementSibling?.textContent).toContain('new root');

		const removed = { ...root, seq: 5, deletedAt: '2026-07-11T00:02:00Z', body: '' };
		chatStore.applyIncrementalReplay(1, { messages: [removed], cursor: 5 });
		await tick();
		expect(screen.getByTestId('msg-3')).toBeTruthy();
		expect(screen.queryByTestId('jump-pill')).toBeNull();
		expect(screen.queryByTestId('new-divider')).toBeNull();
	});

	it('blocks retry while the channel is read-only and keeps the failed send available to discard', async () => {
		const retry = vi.spyOn(chatStore, 'retry');
		try {
			chatStore.conversations = [conv()];
			chatStore.messagesByChannel[1] = [{ ...msg({ messageId: -1 }), status: 'failed', clientId: 'c1' }];
			const view = render(MessageList, { channelId: 1 });
			const button = screen.getByLabelText('Retry');
			expect(button).toBeEnabled();
			chatStore.conversations = [conv({ postPermission: 'admins' })];
			await tick();
			expect(button).toBeDisabled();
			await view.rerender({ canModerate: true });
			expect(button).toBeEnabled();
			chatStore.conversations = [conv({ federatedRoomId: 'room@hub.test', federatedRoomRemoved: true })];
			await tick();
			expect(button).toBeDisabled();
			await fireEvent.click(button);
			expect(retry).not.toHaveBeenCalled();
			expect(screen.getByLabelText('Discard')).toBeEnabled();
		} finally {
			retry.mockRestore();
		}
	});

	it('never uses a failed send or its retry as a read divider or history cursor', async () => {
		chatStore.conversations = [conv({ lastReadSeq: 5 })];
		chatStore.messagesByChannel[1] = [
			{ ...msg({ messageId: -1, seq: 6 }), status: 'failed', clientId: 'c1' },
		];
		render(MessageList, { channelId: 1 });
		const log = screen.getByTestId('message-list-scroll');
		await fireEvent.scroll(log);
		expect(screen.queryByTestId('new-divider')).toBeNull();
		expect(listMessages).not.toHaveBeenCalled();
		chatStore.messagesByChannel[1][0].status = 'sending';
		await fireEvent.scroll(log);
		expect(screen.queryByTestId('new-divider')).toBeNull();
		expect(listMessages).not.toHaveBeenCalled();
		chatStore.messagesByChannel[1] = [msg({ messageId: 10, seq: 7 })];
		await tick();
		await fireEvent.scroll(log);
		expect(screen.getByTestId('new-divider')).toBeTruthy();
		expect(listMessages).toHaveBeenCalledWith(1, { beforeSeq: 7, limit: 50 });
	});

	it('renders a sticky "New" divider at the first message past lastReadSeq, frozen for the session', async () => {
		chatStore.conversations = [conv({ lastReadSeq: 2 })];
		chatStore.messagesByChannel[1] = [
			msg({ messageId: 1, seq: 1 }),
			msg({ messageId: 2, seq: 2 }),
			msg({ messageId: 3, seq: 3 }),
			msg({ messageId: 4, seq: 4 }),
		];
		const { container } = render(MessageList, { channelId: 1 });
		await tick();

		const divider = container.querySelector('[data-testid="new-divider"]');
		expect(divider).toBeTruthy();
		// divider sits immediately before message 3 (first seq > 2)
		expect(divider?.nextElementSibling?.querySelector('[data-testid="msg-3"]')).toBeTruthy();

		// A mark-read bump to lastReadSeq=4 must NOT move the frozen divider.
		chatStore.conversations[0].lastReadSeq = 4;
		await tick();
		const dividerAfter = container.querySelector('[data-testid="new-divider"]');
		expect(dividerAfter).toBeTruthy();
		expect(dividerAfter?.nextElementSibling?.querySelector('[data-testid="msg-3"]')).toBeTruthy();
	});

	it('history prepend (beforeSeq) anchors the pre-load top element — no viewport jump', async () => {
		chatStore.conversations = [conv()];
		chatStore.messagesByChannel[1] = [msg({ messageId: 5, seq: 5, body: 'oldest-loaded' })];
		listMessages.mockResolvedValue([msg({ messageId: 4, seq: 4, body: 'older-1' }), msg({ messageId: 3, seq: 3, body: 'older-2' })]);
		const { container } = render(MessageList, { channelId: 1 });
		const scroller = container.querySelector('[data-testid="message-list-scroll"]') as HTMLElement;
		stubScrollMetrics(scroller, { clientHeight: 300, scrollTop: 0 });
		const preLoadScrollHeight = scroller.scrollHeight; // 1 row * 100

		await fireEvent.scroll(scroller);
		await waitFor(() => expect(listMessages).toHaveBeenCalledWith(1, { beforeSeq: 5, limit: 50 }));
		await waitFor(() => expect(screen.getByText('older-2')).toBeTruthy());

		// The anchor keeps its visual position: newScrollTop = newScrollHeight
		// (now 3 rows) - preLoadScrollHeight + preLoadScrollTop(0).
		expect(scroller.scrollTop).toBe(scroller.scrollHeight - preLoadScrollHeight);
	});

	it('anchors a delayed prepend to the latest scroll position after a live append', async () => {
		const page = Promise.withResolvers<StoreMessage[]>();
		listMessages.mockReturnValueOnce(page.promise);
		chatStore.messagesByChannel[1] = [5, 6, 7, 8, 9].map((seq) => msg({ messageId: seq, seq }));
		render(MessageList, { channelId: 1 });
		const log = screen.getByTestId('message-list-scroll');
		stubScrollMetrics(log, { clientHeight: 200, scrollTop: 10 });
		await fireEvent.scroll(log);
		await tick();
		expect(log.scrollTop).toBe(10);
		expect(listMessages).toHaveBeenCalledWith(1, { beforeSeq: 5, limit: 50 });
		chatStore.messagesByChannel[1].push(msg({ messageId: 10, seq: 10 }));
		await tick();
		log.scrollTop = 160;
		await fireEvent.scroll(log);
		page.resolve([msg({ messageId: 4, seq: 4 })]);
		await screen.findByTestId('msg-4');
		await waitFor(() => expect(log.scrollTop).toBe(260));
		expect(chatStore.atBottom).toBe(false);
	});

	it('mark-read fires on bottom-scroll and on window focus (delegates to store.markReadDebounced, gated there)', async () => {
		chatStore.conversations = [conv({ changeSeq: 9 })];
		chatStore.messagesByChannel[1] = [msg({ messageId: 1, seq: 1 })];
		const spy = vi.spyOn(chatStore, 'markReadDebounced');
		const { container } = render(MessageList, { channelId: 1 });
		const scroller = container.querySelector('[data-testid="message-list-scroll"]') as HTMLElement;
		stubScrollMetrics(scroller, { clientHeight: 300, scrollTop: 0 });

		await fireEvent.scroll(scroller);
		expect(spy).toHaveBeenCalledWith(1, 9);

		spy.mockClear();
		await fireEvent(window, new Event('focus'));
		expect(spy).toHaveBeenCalledWith(1, 9);
	});

	it('typing row collapses: none, 1, 2, then >2 as "several people"', async () => {
		chatStore.conversations = [conv()];
		chatStore.messagesByChannel[1] = [msg()];
		const { rerender } = render(MessageList, { channelId: 1 });
		expect(screen.queryByTestId('typing-row')).toBeNull();

		chatStore.typingUsers = [{ channelId: 1, userId: 7, expiresAt: Date.now() + 4000 }];
		await rerender({ channelId: 1 });
		expect(screen.getByText('1 person is typing…')).toBeTruthy();

		chatStore.typingUsers = [
			{ channelId: 1, userId: 7, expiresAt: Date.now() + 4000 },
			{ channelId: 1, userId: 8, expiresAt: Date.now() + 4000 },
		];
		await rerender({ channelId: 1 });
		expect(screen.getByText('2 people are typing…')).toBeTruthy();

		chatStore.typingUsers = [
			{ channelId: 1, userId: 7, expiresAt: Date.now() + 4000 },
			{ channelId: 1, userId: 8, expiresAt: Date.now() + 4000 },
			{ channelId: 1, userId: 9, expiresAt: Date.now() + 4000 },
			// a typer from a DIFFERENT channel must never count toward THIS channel's row
			{ channelId: 2, userId: 42, expiresAt: Date.now() + 4000 },
		];
		await rerender({ channelId: 1 });
		expect(screen.getByText('Several people are typing…')).toBeTruthy();
	});

	it('keeps keyboard focus on the same message when older history is prepended', async () => {
		chatStore.messagesByChannel[1] = [msg({ messageId: 5, seq: 5 })];
		listMessages.mockResolvedValueOnce([msg({ messageId: 4, seq: 4 })]);
		render(MessageList, { channelId: 1 });
		const log = screen.getByTestId('message-list-scroll');
		await fireEvent.keyDown(log, { key: 'ArrowDown' });
		await fireEvent.scroll(log);
		await screen.findByTestId('msg-4');
		expect(screen.getByTestId('msg-5')).toHaveClass('ml__row--focused');
		await fireEvent.keyDown(log, { key: 'ArrowUp' });
		expect(screen.getByTestId('msg-4')).toHaveClass('ml__row--focused');
	});

	it('arrow-key navigation moves the focused row without stealing DOM focus', async () => {
		chatStore.conversations = [conv()];
		chatStore.messagesByChannel[1] = [msg({ messageId: 1, seq: 1 }), msg({ messageId: 2, seq: 2 })];
		const outside = document.createElement('input');
		document.body.appendChild(outside);
		outside.focus();

		const { container } = render(MessageList, { channelId: 1 });
		const scroller = container.querySelector('[data-testid="message-list-scroll"]') as HTMLElement;

		await fireEvent.keyDown(scroller, { key: 'ArrowDown' });
		expect(container.querySelector('[data-testid="msg-1"]')?.classList.contains('ml__row--focused')).toBe(true);

		await fireEvent.keyDown(scroller, { key: 'ArrowDown' });
		expect(container.querySelector('[data-testid="msg-2"]')?.classList.contains('ml__row--focused')).toBe(true);

		// Never steals focus, including from incoming messages / nav itself.
		expect(document.activeElement).toBe(outside);
		outside.remove();
	});

	it('aria-live=polite announces a genuinely new message, but not the initial page load', async () => {
		chatStore.conversations = [conv()];
		chatStore.messagesByChannel[1] = [msg({ messageId: 1, seq: 1 })];
		const { container } = render(MessageList, { channelId: 1 });
		await tick();
		const region = container.querySelector('[data-testid="chat-live-region"]');
		expect(region?.getAttribute('aria-live')).toBe('polite');
		expect(region?.textContent).toBe('');

		chatStore.messagesByChannel[1] = [...chatStore.messagesByChannel[1], msg({ messageId: 2, seq: 2 })];
		await tick();
		await tick();
		expect(container.querySelector('[data-testid="chat-live-region"]')?.textContent).toBe('New message');
	});

	it('shows an empty state when the channel has no messages', () => {
		chatStore.conversations = [conv()];
		chatStore.messagesByChannel[1] = [];
		render(MessageList, { channelId: 1 });
		expect(screen.getByText('No messages yet — say hello.')).toBeTruthy();
	});

	describe('Task 16: date dividers', () => {
		it('inserts one date divider per calendar-day boundary, not between same-day messages', () => {
			// lastReadSeq set past every seq so the unread "New" divider (a
			// separate feature, seq-driven) never interposes and confuses the
			// date-divider sibling assertions below.
			chatStore.conversations = [conv({ lastReadSeq: 999 })];
			chatStore.messagesByChannel[1] = [
				msg({ messageId: 1, seq: 1, createdAt: '2026-07-09T10:00:00Z' }),
				msg({ messageId: 2, seq: 2, createdAt: '2026-07-09T11:00:00Z' }), // same day as #1
				msg({ messageId: 3, seq: 3, createdAt: '2026-07-10T09:00:00Z' }), // new day
			];
			const { container } = render(MessageList, { channelId: 1 });
			const dividers = container.querySelectorAll('[data-testid="date-divider"]');
			expect(dividers.length).toBe(2); // one before msg-1, one before msg-3
			expect(dividers[0].nextElementSibling?.querySelector('[data-testid="msg-1"]')).toBeTruthy();
			expect(dividers[1].nextElementSibling?.querySelector('[data-testid="msg-3"]')).toBeTruthy();
		});

		it('labels today/yesterday specially and falls back to a formatted date otherwise', () => {
			vi.useFakeTimers();
			vi.setSystemTime(new Date('2026-07-11T12:00:00Z'));
			chatStore.conversations = [conv()];
			chatStore.messagesByChannel[1] = [
				msg({ messageId: 1, seq: 1, createdAt: '2026-07-01T10:00:00Z' }),
				msg({ messageId: 2, seq: 2, createdAt: '2026-07-10T10:00:00Z' }), // yesterday
				msg({ messageId: 3, seq: 3, createdAt: '2026-07-11T10:00:00Z' }), // today
			];
			const { container } = render(MessageList, { channelId: 1 });
			const labels = Array.from(container.querySelectorAll('[data-testid="date-divider"]')).map((d) => d.textContent);
			expect(labels).toContain('Today');
			expect(labels).toContain('Yesterday');
			expect(labels.some((l) => l && !['Today', 'Yesterday'].includes(l))).toBe(true);
			vi.useRealTimers();
		});
	});
});
