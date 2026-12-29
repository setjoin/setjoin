import { afterEach, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import * as api from '$lib/chat/api';
import { chatStore } from '$lib/chat/store.svelte';
import { clearToasts, toasts } from '$lib/components/ui';
import { setLocale } from '$lib/i18n';
import Composer from './Composer.svelte';
import MessageList from './MessageList.svelte';

const unconfirmed = {
	en: 'Couldn’t confirm your reaction. Refresh the conversation and check the message before trying again.',
	zh: '无法确认表情反应是否已更新。请先刷新对话并查看该消息，再决定是否重试。',
	de: 'Ihre Reaktion konnte nicht bestätigt werden. Aktualisieren Sie die Unterhaltung und prüfen Sie die Nachricht, bevor Sie es erneut versuchen.',
};

function message(reactions: api.ChatReaction[] = []): api.ChatMessage {
	return {
		messageId: 71, channelId: 7, seq: 2, authorId: 42,
		authorExternal: false, authorRemoved: false, parentMessageId: null,
		msgType: 'text', broadcast: null, body: 'Review complete',
		editedAt: null, deletedAt: null, createdAt: '2026-07-20T00:00:00Z',
		reactions, mentionsMe: false, replyCount: 0, lastReplyAt: null,
	};
}

// Render the list so the row receives both the store's optimistic update and its rollback.
function timeline(reactions: api.ChatReaction[] = []) {
	chatStore.messagesByChannel[7] = [{ ...message(reactions), status: 'sent' }];
	return render(MessageList, { channelId: 7 });
}

afterEach(() => {
	setLocale('en');
	clearToasts();
	chatStore.reset();
	vi.restoreAllMocks();
});

it('explains a failed picker reaction and lets the user check before trying again', async () => {
	const first = Promise.withResolvers<{ present: boolean }>();
	const toggle = vi.spyOn(api, 'toggleReaction').mockReturnValueOnce(first.promise).mockResolvedValue({ present: true });
	const reload = vi.spyOn(api, 'listMessages').mockResolvedValue([message()]);
	timeline();

	await fireEvent.click(screen.getByRole('button', { name: 'Add a reaction' }));
	await fireEvent.click(screen.getByRole('menuitem', { name: '❤️' }));
	expect(screen.queryByRole('menu')).toBeNull();
	expect(screen.getByRole('button', { name: '❤️ 1', pressed: true })).toBeDisabled();
	first.reject(new Error('Connection lost'));

	await waitFor(() => expect(toasts).toHaveLength(1));
	expect(toasts[0]).toMatchObject({ variant: 'danger', message: unconfirmed.en });
	expect(screen.queryByRole('button', { name: /❤️/ })).toBeNull();
	expect(toggle.mock.calls).toEqual([[71, '❤️']]);

	await chatStore.openChannel(7);
	expect(reload).toHaveBeenCalledWith(7);
	expect(toggle).toHaveBeenCalledOnce();
	await fireEvent.click(screen.getByRole('button', { name: 'Add a reaction' }));
	await fireEvent.click(screen.getByRole('menuitem', { name: '❤️' }));
	expect(toggle.mock.calls).toEqual([[71, '❤️'], [71, '❤️']]);
	await waitFor(() => expect(screen.getByRole('button', { name: '❤️ 1', pressed: true })).toBeEnabled());
	expect(toasts).toHaveLength(1);
});

it.each(['en', 'zh', 'de'] as const)('restores the selected pill and explains a failed removal in %s', async (language) => {
	setLocale(language);
	const toggle = vi.spyOn(api, 'toggleReaction').mockRejectedValue(
		new api.ChatError({ status: 409, code: 'conflict', detail: 'Reaction could not be updated' }),
	);
	timeline([{ emoji: '👍', count: 3, mine: false }, { emoji: '👍🏽', count: 1, mine: true }]);

	await fireEvent.click(screen.getByRole('button', { name: '👍🏽 1' }));
	await waitFor(() => expect(toasts).toHaveLength(1));
	expect(toasts[0]).toMatchObject({ variant: 'danger', message: unconfirmed[language] });
	expect(toggle.mock.calls).toEqual([[71, '👍🏽']]);
	expect(screen.getByRole('button', { name: '👍🏽 1', pressed: true })).toBeEnabled();
	expect(screen.getByRole('button', { name: '👍 3', pressed: false })).toBeEnabled();
});

it('keeps a known localized reason alongside the recovery instructions', async () => {
	setLocale('zh');
	vi.spyOn(api, 'toggleReaction').mockRejectedValue(
		new api.ChatError({ status: 429, code: 'BZ196', detail: 'overQuota' }),
	);
	timeline([{ emoji: '🎉', count: 1, mine: false }]);
	await fireEvent.click(screen.getByRole('button', { name: '🎉 1' }));
	await waitFor(() => expect(toasts).toHaveLength(1));
	expect(toasts[0].message).toBe(unconfirmed.zh + ' 发送过于频繁，请稍后再试');
});

it('blocks a second reaction on the pending row and releases it after rollback and retry', async () => {
	const pending = Promise.withResolvers<{ present: boolean }>();
	const toggle = vi.spyOn(api, 'toggleReaction').mockReturnValueOnce(pending.promise).mockResolvedValue({ present: true });
	timeline([{ emoji: '👍', count: 2, mine: false }, { emoji: '🎉', count: 1, mine: true }]);
	const row = within(screen.getByTestId('msg-71'));
	const picker = row.getByRole('button', { name: 'Add a reaction' });
	const other = row.getByRole('button', { name: '🎉 1' });

	await fireEvent.click(row.getByRole('button', { name: '👍 2', pressed: false }));
	const pendingPill = row.getByRole('button', { name: '👍 3', pressed: true });
	expect(pendingPill).toBeDisabled();
	expect(other).toBeDisabled();
	expect(picker).toBeDisabled();
	expect(picker).toHaveAttribute('aria-busy', 'true');
	const duplicate = render(MessageList, { channelId: 7 });
	const copy = within(duplicate.container);
	expect(copy.getByRole('button', { name: '🎉 1' })).toBeDisabled();
	expect(copy.getByRole('button', { name: 'Add a reaction' })).toBeDisabled();
	await duplicate.unmount();
	await fireEvent.click(pendingPill);
	expect(toggle.mock.calls).toEqual([[71, '👍']]);

	chatStore.messagesByChannel[7].push({
		...message([{ emoji: '✅', count: 1, mine: false }]), messageId: 72, seq: 3, status: 'sent',
	});
	await fireEvent.click(await screen.findByRole('button', { name: '✅ 1' }));
	await waitFor(() => expect(screen.getByRole('button', { name: '✅ 2', pressed: true })).toBeEnabled());
	expect(picker).toBeDisabled();

	pending.reject(new Error('Connection lost'));
	await waitFor(() => expect(toasts).toHaveLength(1));
	expect(toasts[0]).toMatchObject({ variant: 'danger', message: unconfirmed.en });
	const reverted = row.getByRole('button', { name: '👍 2', pressed: false });
	expect(reverted).toBeEnabled();
	expect(other).toBeEnabled();
	expect(picker).toBeEnabled();
	expect(toggle.mock.calls).toEqual([[71, '👍'], [72, '✅']]);

	await fireEvent.click(reverted);
	await waitFor(() => expect(row.getByRole('button', { name: '👍 3', pressed: true })).toBeEnabled());
	expect(picker).toBeEnabled();
	expect(other).toBeEnabled();
	expect(toggle.mock.calls).toEqual([[71, '👍'], [72, '✅'], [71, '👍']]);
	expect(toasts).toHaveLength(1);
});

it('does not report the old reaction after the timeline has closed', async () => {
	const pending = Promise.withResolvers<{ present: boolean }>();
	vi.spyOn(api, 'toggleReaction').mockReturnValueOnce(pending.promise);
	const action = vi.spyOn(chatStore, 'toggleReaction');
	const { unmount } = timeline([{ emoji: '🎉', count: 1, mine: false }]);
	await fireEvent.click(screen.getByRole('button', { name: '🎉 1' }));
	await unmount();
	pending.reject(new Error('Connection lost'));
	await expect(action.mock.results[0].value).rejects.toThrow('Connection lost');
	expect(toasts).toHaveLength(0);
});

it('keeps a Unicode mention and link intact through send, reaction and reopen at 64 KiB', async () => {
	vi.spyOn(api, 'listScheduled').mockResolvedValue([]);
	vi.spyOn(api, 'sendTyping').mockResolvedValue(undefined);
	const search = vi.spyOn(api, 'searchMembers').mockResolvedValue([{
		userId: 42, displayName: '王 👩‍💻', avatarSha256: null, role: 'member', external: false, removed: false,
	}]);
	const send = vi.spyOn(api, 'sendMessage').mockResolvedValue({ messageId: 81, seq: 3 });
	const toggle = vi.spyOn(api, 'toggleReaction').mockResolvedValue({ present: true });
	chatStore.activeChannelId = 7;
	const composer = render(Composer, { channelId: 7 });
	const input = screen.getByTestId('composer-input') as HTMLTextAreaElement;
	const prefix = '🎉 @王 👩‍💻 ';
	const link = '[计划](https://example.test/plan)\n';
	// BZ168 in docs/reducer-error-codes.md sets the cap in bytes. DOM offsets use UTF-16.
	const encoder = new TextEncoder();
	const remaining = 64 * 1024 - encoder.encode(prefix + link).length;
	const suffix = link + '例'.repeat(Math.floor(remaining / 3)) + 'x'.repeat(remaining % 3);
	input.value = '🎉 @王' + suffix;
	input.setSelectionRange(5, 5);
	await fireEvent.input(input);
	await screen.findByRole('option', { name: '@王 👩‍💻' });
	expect(search.mock.calls).toEqual([[7, '王']]);
	await fireEvent.keyDown(input, { key: 'Enter' });
	expect(input.value).toBe(prefix + suffix);
	expect([input.selectionStart, input.selectionEnd]).toEqual([prefix.length, prefix.length]);

	await fireEvent.keyDown(input, { key: 'Enter' });
	await waitFor(() => expect(send).toHaveBeenCalledOnce());
	expect(send.mock.calls[0].slice(0, 5)).toEqual([7, prefix + suffix, null, [42], null]);
	expect(encoder.encode(send.mock.calls[0][1])).toHaveLength(65_536);
	const list = render(MessageList, { channelId: 7 });
	await fireEvent.click(await screen.findByRole('button', { name: 'Add a reaction' }));
	await fireEvent.click(screen.getByRole('menuitem', { name: '🎉' }));
	expect(toggle.mock.calls).toEqual([[81, '🎉']]);
	await waitFor(() => expect(screen.getByRole('button', { name: '🎉 1', pressed: true })).toBeEnabled());
	expect(screen.getByRole('link', { name: '计划' })).toHaveAttribute('href', 'https://example.test/plan');

	await list.unmount();
	await composer.unmount();
	chatStore.reset();
	vi.spyOn(api, 'listMessages').mockResolvedValue([{
		...message([{ emoji: '🎉', count: 1, mine: true }]), messageId: 81, seq: 3, body: prefix + suffix,
	}]);
	await chatStore.openChannel(7);
	render(MessageList, { channelId: 7 });
	expect(screen.getByRole('button', { name: '🎉 1', pressed: true })).toBeEnabled();
	expect(screen.getByRole('link', { name: '计划' })).toHaveAttribute('href', 'https://example.test/plan');
	expect(chatStore.messagesByChannel[7][0].body).toBe(prefix + suffix);
	expect(toggle).toHaveBeenCalledOnce();
	expect(toasts).toHaveLength(0);
});
