// MessageBodyCall.test.ts — the `call` msg_type genre (Meet B1 Task 16),
// split out of MessageRow.test.ts (whole-pipeline review arch #9).
// MessageRow.test.ts keeps a couple of thin smoke tests (dispatch-chain
// mount + the deleted-message blanking, which is dispatch-chain behavior,
// not this genre's own) — every other call-card behavior lives here.
import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { clearToasts, toasts } from '$lib/components/ui';
import MessageBodyCall from './MessageBodyCall.svelte';
import { jmapSession } from '$lib/stores/session';
import { goto } from '$app/navigation';
import type { StoreMessage } from '$lib/chat/store.svelte';
import type { ChatMessage } from '$lib/chat/api';

const resolveSlug = vi.fn();
vi.mock('$lib/meet/api', async () => {
	const actual = await vi.importActual<typeof import('$lib/meet/api')>('$lib/meet/api');
	return { ...actual, resolveSlug: (...a: unknown[]) => resolveSlug(...a) };
});

function msg(over: Partial<StoreMessage> = {}): StoreMessage {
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
	} as StoreMessage;
}

function callMsg(over: Partial<ChatMessage> = {}): StoreMessage {
	return msg({
		messageId: 40,
		msgType: 'call',
		body: 'Standup',
		payload: { meetingId: 9, slug: 'abc123', title: 'Standup' },
		...over,
	}) as StoreMessage;
}

afterEach(() => {
	vi.clearAllMocks();
	clearToasts();
	jmapSession.set(null);
});

describe('MessageBodyCall', () => {
	it.each(['unmount', 'revocation'])('ignores a pending join after %s and prevents duplicate resolution', async (reason) => {
		jmapSession.set({ effectiveCapabilities: { apps: { meet: true }, features: {} } } as never);
		const pending = Promise.withResolvers<void>();
		resolveSlug.mockReturnValueOnce(pending.promise);
		const { unmount, rerender } = render(MessageBodyCall, { message: callMsg() });
		await fireEvent.click(screen.getByText('Join'));
		await rerender({ message: callMsg({ body: 'Updated title' }) });
		expect(screen.getByRole('button', { name: 'Join' })).toBeDisabled();
		await fireEvent.click(screen.getByText('Join'));
		expect(resolveSlug).toHaveBeenCalledTimes(1);
		if (reason === 'unmount') unmount();
		else jmapSession.set({ effectiveCapabilities: { apps: { meet: false }, features: {} } } as never);
		await tick();
		pending.resolve();
		await tick();
		expect(goto).not.toHaveBeenCalled();
	});

	it('reports a navigation failure once without retrying the navigation', async () => {
		jmapSession.set({ effectiveCapabilities: { apps: { meet: true }, features: {} } } as never);
		resolveSlug.mockResolvedValueOnce({ meetingId: 9, state: 'live' });
		vi.mocked(goto).mockRejectedValueOnce(new Error('navigation failed'));
		render(MessageBodyCall, { message: callMsg() });
		await fireEvent.click(screen.getByText('Join'));
		await waitFor(() => expect(toasts.at(-1)?.variant).toBe('danger'));
		expect(goto).toHaveBeenCalledTimes(1);
		expect(screen.getByText('Join')).toBeEnabled();
	});

	it('renders the meeting title and a Join button for a live meeting, which deep-links via /meet?slug=…', async () => {
		jmapSession.set({ effectiveCapabilities: { apps: { meet: true }, features: {} } } as never);
		resolveSlug.mockResolvedValue({ meetingId: 9, state: 'live' });
		render(MessageBodyCall, { message: callMsg() });
		expect(screen.getByText('Standup')).toBeTruthy();
		await fireEvent.click(screen.getByText('Join'));
		expect(resolveSlug).toHaveBeenCalledWith('abc123');
		await waitFor(() => expect(goto).toHaveBeenCalledWith('/meet?slug=abc123'));
	});

	it('swaps the card to "Meeting ended" on a BZ190 resolve result instead of navigating into a dead join', async () => {
		jmapSession.set({ effectiveCapabilities: { apps: { meet: true }, features: {} } } as never);
		const { MeetError } = await vi.importActual<typeof import('$lib/meet/api')>('$lib/meet/api');
		resolveSlug.mockRejectedValue(new MeetError({ status: 409, code: 'BZ190', detail: 'ended' }));
		render(MessageBodyCall, { message: callMsg() });
		await fireEvent.click(screen.getByText('Join'));
		await waitFor(() => expect(screen.getByText('The meeting has ended.')).toBeTruthy());
		expect(screen.queryByText('Join')).toBeNull();
		expect(goto).not.toHaveBeenCalled();
	});

	// [UX #4, pipeline review] with feature.meet OFF, Join used to dead-end
	// into the Mail app (a code-less 404 on /api/meet/*, then the layout
	// guard silently bouncing to $firstEnabledApp) — no explanation offered.
	// Fixed by hiding Join (and never resolving/navigating) whenever 'meet'
	// is absent from $effectiveCaps.enabledApps, the same signal MeetApp
	// itself gates on.
	it('hides the Join button and shows "Meeting unavailable" when feature.meet is OFF (meet absent from enabledApps)', async () => {
		jmapSession.set({ effectiveCapabilities: { apps: { meet: false }, features: { assist: false, bundles: false } } } as never);
		render(MessageBodyCall, { message: callMsg() });
		expect(screen.getByText('Standup')).toBeTruthy();
		expect(screen.queryByText('Join')).toBeNull();
		expect(screen.getByText('Meeting unavailable')).toBeTruthy();
		expect(resolveSlug).not.toHaveBeenCalled();
	});
});
