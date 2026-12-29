import { describe, it, expect, vi, afterEach, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import SavedView from './SavedView.svelte';
import { clearToasts, toasts } from '$lib/components/ui';
import { chatStore } from '$lib/chat/store.svelte';
import { reset as endLogin } from '$lib/stores/auth';
import type { ChatMessage, Conversation } from '$lib/chat/api';

const listSaves = vi.fn();
const toggleSave = vi.fn();

vi.mock('$lib/chat/api', async () => {
	const actual = await vi.importActual<typeof import('$lib/chat/api')>('$lib/chat/api');
	return {
		...actual,
		listSaves: (...a: unknown[]) => listSaves(...a),
		toggleSave: (...a: unknown[]) => toggleSave(...a),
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
		body: 'remember this',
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
	clearToasts();
	vi.clearAllMocks();
	chatStore.conversations = [];
});

beforeEach(() => {
	toggleSave.mockResolvedValue({ saved: false });
});

describe('SavedView', () => {
	it('withholds quarantined and deleted message bodies from previews', async () => {
		listSaves.mockResolvedValueOnce([
			msg({ authorId: null, federatedSenderAddr: 'pat@bravo.test', spamQuarantined: true, body: 'hidden spam' }),
			msg({ messageId: 2, deletedAt: '2026-07-13T00:00:00Z', body: 'hidden text' }),
		]);
		render(SavedView, { onJump: noop });
		expect(await screen.findByText('Possible spam — from bravo.test')).toBeTruthy();
		expect(screen.getByText('Message deleted')).toBeTruthy();
		expect(screen.queryByText(/hidden spam|hidden text/)).toBeNull();
	});

	it('rejects a saved page with an invalid jump target and allows a clean retry', async () => {
		listSaves.mockResolvedValueOnce([msg(), msg({ messageId: 2, seq: 0 })]).mockResolvedValueOnce([msg()]);
		render(SavedView, { onJump: noop });
		expect(await screen.findByText("Couldn't load saved messages")).toBeTruthy();
		expect(screen.queryByLabelText('Remove from saved')).toBeNull();
		await fireEvent.click(screen.getByText('Retry'));
		expect(await screen.findByText('remember this')).toBeTruthy();
	});

	it('keeps a confirmed removal when an earlier removal fails', async () => {
		const first = Promise.withResolvers<{ saved: boolean }>();
		listSaves.mockResolvedValueOnce([msg({ body: 'keep' }), msg({ messageId: 2, body: 'remove' })]);
		toggleSave.mockReturnValueOnce(first.promise).mockResolvedValueOnce({ saved: false });
		render(SavedView, { onJump: noop });
		const [one, two] = await screen.findAllByLabelText('Remove from saved');
		await fireEvent.click(one);
		expect(one).toBeDisabled();
		await fireEvent.click(one);
		await fireEvent.click(two);
		await waitFor(() => expect(screen.queryByText('remove')).toBeNull());
		first.reject(new Error('network'));
		await waitFor(() => expect(toasts.at(-1)?.variant).toBe('danger'));
		expect(toggleSave.mock.calls).toEqual([[1], [2]]);
		expect(screen.getByText('keep')).toBeTruthy();
		expect(screen.getByLabelText('Remove from saved')).toBeEnabled();
		expect(screen.queryByText('remove')).toBeNull();
	});

	it('does not toast a late removal failure after logout', async () => {
		const request = Promise.withResolvers<{ saved: boolean }>();
		listSaves.mockResolvedValueOnce([msg()]);
		toggleSave.mockReturnValueOnce(request.promise);
		const view = render(SavedView, { onJump: noop });
		await fireEvent.click(await screen.findByLabelText('Remove from saved'));
		expect(toggleSave).toHaveBeenCalledExactlyOnceWith(1);
		await view.unmount();
		endLogin();
		request.reject(new Error('network'));
		await tick();
		expect(toasts).toHaveLength(0);
	});

	it('loads and renders saved messages with their channel name', async () => {
		chatStore.conversations = [conv()];
		listSaves.mockResolvedValue([msg({ channelId: 5, body: 'remember this' })]);
		render(SavedView, { onJump: noop });
		await waitFor(() => expect(screen.getByText('remember this')).toBeTruthy());
		expect(screen.getByText('eng')).toBeTruthy();
	});

	it('shows an empty state when nothing is saved', async () => {
		listSaves.mockResolvedValue([]);
		render(SavedView, { onJump: noop });
		await waitFor(() => expect(screen.getByText('No saved messages yet')).toBeTruthy());
	});

	// [UX #7/#14, whole-pipeline review] a fetch failure used to render
	// identically to "nothing saved" — distinguish the two, with a retry.
	it('shows a distinct error state (not the empty state) when the fetch fails, and Retry re-fetches', async () => {
		listSaves.mockRejectedValueOnce(new Error('network'));
		render(SavedView, { onJump: noop });
		await waitFor(() => expect(screen.getByText("Couldn't load saved messages")).toBeTruthy());
		expect(screen.queryByText('No saved messages yet')).toBeNull();

		listSaves.mockResolvedValueOnce([msg({ body: 'remember this' })]);
		await fireEvent.click(screen.getByText('Retry'));
		await waitFor(() => expect(screen.getByText('remember this')).toBeTruthy());
	});

	it('clicking a row jumps to its channel + seq', async () => {
		chatStore.conversations = [conv()];
		listSaves.mockResolvedValue([msg({ channelId: 5, seq: 77, body: 'remember this' })]);
		const onJump = vi.fn();
		render(SavedView, { onJump });
		await waitFor(() => expect(screen.getByText('remember this')).toBeTruthy());
		await fireEvent.click(screen.getByText('remember this'));
		expect(onJump).toHaveBeenCalledWith(5, 77);
	});

	it('unsaves a row via the row action', async () => {
		listSaves.mockResolvedValue([msg({ messageId: 9, body: 'remember this' })]);
		toggleSave.mockResolvedValue({ saved: false });
		render(SavedView, { onJump: noop });
		await waitFor(() => expect(screen.getByText('remember this')).toBeTruthy());
		await fireEvent.click(screen.getByLabelText('Remove from saved'));
		await waitFor(() => expect(toggleSave).toHaveBeenCalledWith(9));
		await waitFor(() => expect(screen.queryByText('remember this')).toBeNull());
	});
});
