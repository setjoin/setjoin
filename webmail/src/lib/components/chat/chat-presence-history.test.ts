import { afterEach, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import type { ChatMessage } from '$lib/chat/api';
import { ChatStore } from '$lib/chat/store.svelte';
import ChannelHistoryWindowBanner from './ChannelHistoryWindowBanner.svelte';
import ChatSearchBookmarkDrawer from './ChatSearchBookmarkDrawer.svelte';
import PresenceStatusPicker from './PresenceStatusPicker.svelte';

const message: ChatMessage = {
	messageId: 91, channelId: 7, seq: 23, authorId: 4,
	authorExternal: false, authorRemoved: false, parentMessageId: null,
	msgType: 'text', broadcast: null, body: 'Review A & B',
	editedAt: null, deletedAt: null, createdAt: '2026-08-12T09:30:00Z',
	reactions: [], mentionsMe: false, replyCount: 0, lastReplyAt: null,
};

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
});

it('keeps committed DND on cancel and removes the urgent exception when busy is saved', async () => {
	const onSave = vi.fn();
	const value = { status: 'dnd', message: 'Focus', clearAfter: '1h', calendarSync: true } as const;
	render(PresenceStatusPicker, { value, onSave });
	const trigger = screen.getByRole('button', { name: /Set status/ });
	const busy = () => screen.getByRole('radio', { name: 'Busy' });
	await fireEvent.click(trigger);
	await fireEvent.click(busy());
	await fireEvent.keyDown(busy(), { key: 'Escape' });
	expect(onSave).not.toHaveBeenCalled();
	expect(trigger).toHaveAccessibleName(/Do not disturb/);

	await fireEvent.click(trigger);
	const dnd = screen.getByRole('radio', { name: 'Do not disturb' });
	expect(dnd).toBeChecked();
	expect(dnd).toHaveAccessibleDescription(/Urgent messages/);
	await fireEvent.click(busy());
	expect(dnd).not.toHaveAccessibleDescription();
	await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
	expect(onSave).toHaveBeenCalledExactlyOnceWith({ ...value, status: 'busy' });
	expect(trigger).toHaveAccessibleName(/Busy/);
});

it('replaces the old history disclosure on rejoin, including the new visibility cutoff', async () => {
	const { rerender } = render(ChannelHistoryWindowBanner, {
		joinedAt: message.createdAt, visibleFrom: message.createdAt, hiddenPriorCount: 0,
		ownerCount: 1, memberCount: 3, guestCount: 1, canManageMembers: true, onManageMembers: vi.fn(),
	});
	expect(screen.getByRole('button', { name: 'Manage members' })).toBeVisible();
	await rerender({ revoked: true });
	expect(screen.queryByRole('region', { hidden: true })).toBeNull();

	const joinedAt = '2026-08-14T10:00:00Z';
	const visibleFrom = '2026-08-14T10:05:00Z';
	await rerender({ revoked: false, canManageMembers: false, joinedAt, visibleFrom, hiddenPriorCount: 22 });
	const banner = within(screen.getByRole('region', { name: 'Private channel history' }));
	expect(banner.getByText('You joined').nextElementSibling?.querySelector('time'))
		.toHaveAttribute('datetime', joinedAt);
	expect(banner.getByText('History visible from').nextElementSibling?.querySelector('time'))
		.toHaveAttribute('datetime', visibleFrom);
	expect(banner.getByText('Earlier messages hidden').nextElementSibling).toHaveTextContent(/^22$/);
	expect(banner.queryByRole('button')).toBeNull();
});

it('drops cached pre-join rows on snapshot replacement and scopes hidden replay gaps to one channel', () => {
	const store = new ChatStore();
	const earlier = { ...message, messageId: 90, seq: 22, createdAt: '2026-08-12T09:29:59Z' };
	const other = { ...message, channelId: 8, messageId: 92, seq: 5 };
	store.replaceChannelSnapshot(7, [earlier, message]);
	store.replaceChannelSnapshot(8, [other]);
	expect(store.messagesByChannel[7]).toHaveLength(2);

	// The server supplies the join-scoped snapshot and can advance past hidden edits.
	store.replaceChannelSnapshot(7, [message]);
	store.applyIncrementalReplay(7, { messages: [], cursor: 28 });
	expect(store.messagesByChannel[7]).toEqual([{ ...message, status: 'sent' }]);
	expect(store.getReplayCursor(7)).toBe(28);
	store.revokeChannelScope(7);
	expect(store.messagesByChannel[7]).toBeUndefined();
	expect(store.getReplayCursor(7)).toBe(0);
	expect(store.messagesByChannel[8]).toEqual([{ ...other, status: 'sent' }]);
	expect(store.getReplayCursor(8)).toBe(5);
});

it('invalidates follow-up actions when filters change and excludes deleted results', async () => {
	const deleted = { ...message, messageId: 93, seq: 24, deletedAt: '2026-08-12T10:00:00Z' };
	const request = vi.fn<typeof fetch>()
		.mockResolvedValueOnce(Response.json([]))
		.mockResolvedValueOnce(Response.json([message, deleted]))
		.mockResolvedValueOnce(Response.json([]));
	vi.stubGlobal('fetch', request);
	const onCreateFollowUpTask = vi.fn();
	render(ChatSearchBookmarkDrawer, {
		channels: [{ channelId: 7, name: 'Planning' }],
		senders: [{ userId: 4, displayName: 'Ada' }],
		onClose: vi.fn(), onJump: vi.fn(), onCreateFollowUpTask,
	});
	await fireEvent.input(screen.getByRole('searchbox'), { target: { value: '  A & B  ' } });
	await fireEvent.change(screen.getByRole('combobox', { name: 'Channel' }), { target: { value: '7' } });
	await fireEvent.change(screen.getByRole('combobox', { name: 'Sender' }), { target: { value: '4' } });
	await fireEvent.click(screen.getByRole('checkbox', { name: 'Has attachments' }));
	await fireEvent.submit(screen.getByRole('search'));
	const [live, removed] = await screen.findAllByRole('listitem');
	const task = { name: /Create follow-up task/ };
	expect(within(removed).queryByRole('button', task)).toBeNull();
	await fireEvent.click(within(live).getByRole('button', task));
	expect(onCreateFollowUpTask).toHaveBeenCalledExactlyOnceWith(message);

	await fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
	expect(screen.queryByRole('button', task)).toBeNull();
	await fireEvent.submit(screen.getByRole('search'));
	expect(await screen.findByText('No results')).toBeVisible();
	expect(request.mock.calls.map(([url]) => url)).toEqual([
		'/api/chat/saves',
		'/api/chat/search?q=A+%26+B&in=7&from=4&has=attachment',
		'/api/chat/search?q=A+%26+B',
	]);
});
