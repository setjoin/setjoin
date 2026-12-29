import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { reset as endLogin } from '$lib/stores/auth';
import { listSaves, searchMessages, toggleSave, type ChatMessage } from '$lib/chat/api';
import ChatSearchBookmarkDrawer from './ChatSearchBookmarkDrawer.svelte';

vi.mock('$lib/chat/api', () => ({
	listSaves: vi.fn(),
	searchMessages: vi.fn(),
	toggleSave: vi.fn(),
}));

const message: ChatMessage = {
	messageId: 91,
	channelId: 7,
	seq: 23,
	authorId: 4,
	authorExternal: false,
	authorRemoved: false,
	parentMessageId: null,
	msgType: 'text',
	broadcast: null,
	body: 'Review the milestones',
	editedAt: null,
	deletedAt: null,
	createdAt: '2026-08-12T09:30:00Z',
	reactions: [],
	mentionsMe: false,
	replyCount: 0,
	lastReplyAt: null,
};

function mount(open = true) {
	const onClose = vi.fn();
	const onJump = vi.fn();
	const onCreateFollowUpTask = vi.fn();
	const view = render(ChatSearchBookmarkDrawer, {
		open,
		channels: [{ channelId: 7, name: 'Planning' }],
		senders: [{ userId: 4, displayName: 'Ada' }],
		onClose, onJump, onCreateFollowUpTask,
	});
	return { ...view, onClose, onJump, onCreateFollowUpTask };
}

function deferred<T>() {
	let resolve!: (value: T) => void;
	const promise = new Promise<T>((done) => { resolve = done; });
	return { promise, resolve };
}

const queryField = () => screen.getByRole('searchbox', { name: 'Search messages' });
const savedTab = () => screen.getByRole('tab', { name: 'Saved bookmarks' });
const searchTab = () => screen.getByRole('tab', { name: 'Search results' });

async function searchFor(value: string) {
	await fireEvent.input(queryField(), { target: { value } });
	await fireEvent.submit(screen.getByRole('search'));
}

beforeEach(() => {
	vi.mocked(listSaves).mockResolvedValue([]);
	vi.mocked(searchMessages).mockResolvedValue([message]);
});

afterEach(() => {
	cleanup();
	vi.resetAllMocks();
});

describe('ChatSearchBookmarkDrawer', () => {
	it('keeps quarantined content out of excerpts and follow-up tasks while allowing a jump', async () => {
		const hidden = { ...message, authorId: null, federatedSenderAddr: 'pat@bravo.test', spamQuarantined: true };
		vi.mocked(searchMessages).mockResolvedValue([hidden]);
		vi.mocked(listSaves).mockResolvedValue([hidden]);
		const { onJump } = mount();
		await searchFor('Review');
		for (const tab of [searchTab, savedTab]) {
			await fireEvent.click(tab());
			const row = await screen.findByRole('listitem');
			expect(row).toHaveTextContent('Possible spam — from bravo.test');
			expect(row).not.toHaveTextContent(message.body);
			expect(screen.queryByRole('button', { name: /Create follow-up task/ })).toBeNull();
		}
		await fireEvent.click(screen.getByRole('button', { name: /Jump to message/ }));
		expect(onJump).toHaveBeenCalledExactlyOnceWith(7, 23);
	});

	it('opens on the query, traps focus, closes on Escape and restores the opener', async () => {
		const opener = document.createElement('button');
		document.body.append(opener);
		try {
			opener.focus();
			const { rerender, onClose } = mount(false);
			expect(screen.queryByRole('dialog')).toBeNull();
			expect(listSaves).not.toHaveBeenCalled();
			await rerender({ open: true });
			await waitFor(() => expect(queryField()).toHaveFocus());
			expect(screen.getByRole('dialog')).toHaveAttribute('aria-modal', 'true');
			const close = screen.getByRole('button', { name: 'Close' });
			close.focus();
			await fireEvent.keyDown(close, { key: 'Tab', shiftKey: true });
			expect(screen.getByRole('checkbox')).toHaveFocus();
			await fireEvent.keyDown(document, { key: 'Escape' });
			expect(onClose).toHaveBeenCalledTimes(1);
			await rerender({ open: false });
			expect(opener).toHaveFocus();
		} finally {
			opener.remove();
		}
	});

	it('links tabs to panels and moves selection and focus with arrows, Home and End', async () => {
		mount();
		await searchFor('Review');
		expect(screen.getByRole('tablist')).toHaveAccessibleName('Chat');
		searchTab().focus();
		await fireEvent.keyDown(searchTab(), { key: 'ArrowLeft' });
		expect(savedTab()).toHaveFocus();
		expect(savedTab()).toHaveAttribute('aria-selected', 'true');
		expect(searchTab()).toHaveAttribute('tabindex', '-1');
		const panel = screen.getByRole('tabpanel', { name: 'Saved bookmarks' });
		expect(savedTab()).toHaveAttribute('aria-controls', panel.id);
		expect(panel).toHaveTextContent('No saved messages yet');
		await fireEvent.keyDown(savedTab(), { key: 'ArrowRight' });
		expect(searchTab()).toHaveFocus();
		await fireEvent.keyDown(searchTab(), { key: 'End' });
		expect(savedTab()).toHaveFocus();
		await fireEvent.keyDown(savedTab(), { key: 'Home' });
		expect(queryField()).toHaveValue('Review');
		expect(screen.getByRole('listitem')).toHaveTextContent(message.body);
		expect(searchMessages).toHaveBeenCalledTimes(1);
	});

	it('submits trimmed text and typed filters, then clears only the filters', async () => {
		vi.mocked(searchMessages).mockResolvedValue([]);
		mount();
		expect(screen.getByRole('status')).toHaveTextContent('Search across your channels and direct messages');
		await searchFor('   ');
		expect(searchMessages).not.toHaveBeenCalled();
		await fireEvent.change(screen.getByRole('combobox', { name: 'Channel' }), { target: { value: '7' } });
		await fireEvent.change(screen.getByRole('combobox', { name: 'Sender' }), { target: { value: '4' } });
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Has attachments' }));
		await searchFor('  Review  ');
		expect(searchMessages).toHaveBeenCalledWith('Review', { in: 7, from: 4, has: 'attachment' });
		expect(await screen.findByText('No results')).toHaveAttribute('aria-live', 'polite');
		await fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		expect(searchMessages).toHaveBeenLastCalledWith('Review', {});
	});

	it.each([{ channelId: 8 }, { authorId: 5 }])('withholds actions on hits outside the submitted filters %o', async (mismatch) => {
		vi.mocked(searchMessages).mockResolvedValueOnce([{ ...message, ...mismatch }]);
		mount();
		await fireEvent.change(screen.getByRole('combobox', { name: 'Channel' }), { target: { value: '7' } });
		await fireEvent.change(screen.getByRole('combobox', { name: 'Sender' }), { target: { value: '4' } });
		await searchFor('Review');
		expect(await screen.findByRole('alert')).toHaveTextContent('Search failed');
		expect(screen.queryByRole('listitem')).toBeNull();
		expect(screen.queryByRole('button', { name: /Create follow-up task/ })).toBeNull();
	});

	it('highlights repeated literal matches deep in plain text without parsing tags', async () => {
		const tail = '<img src=x> [a+b] and [A+B] <script>note</script>';
		vi.mocked(searchMessages).mockResolvedValue([{ ...message, body: 'prefix '.repeat(60) + tail }]);
		mount();
		await searchFor('[a+b]');
		const row = await screen.findByRole('listitem');
		expect(row.querySelector('img,script')).toBeNull();
		expect(row.textContent).toContain(tail);
		expect(Array.from(row.querySelectorAll('mark'), (mark) => mark.textContent)).toEqual(['[a+b]', '[A+B]']);
	});

	it('ignores a late search response and blocks duplicate submissions while loading', async () => {
		const first = deferred<ChatMessage[]>();
		vi.mocked(searchMessages).mockReturnValueOnce(first.promise);
		mount();
		await searchFor('old');
		expect(screen.getByRole('status')).toHaveAttribute('aria-busy', 'true');
		await fireEvent.submit(screen.getByRole('search'));
		expect(searchMessages).toHaveBeenCalledTimes(1);
		await searchFor('Review');
		await screen.findByRole('listitem');
		first.resolve([]);
		await tick();
		expect(screen.getByRole('listitem')).toHaveTextContent(message.body);
	});

	it('distinguishes a failed search from zero matches and lets the user retry', async () => {
		vi.mocked(searchMessages).mockRejectedValueOnce(new Error('private detail'));
		mount();
		await searchFor('Review');
		expect(await screen.findByRole('alert')).toHaveTextContent('Search failed');
		expect(screen.queryByText('No results')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: /Retry.*Search results/ }));
		expect(queryField()).toHaveFocus();
		expect(await screen.findByRole('listitem')).toHaveTextContent(message.body);
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('waits for each bookmark receipt, updates both tabs and retains focus after removal', async () => {
		const receipt = deferred<{ saved: boolean }>();
		vi.mocked(toggleSave).mockReturnValueOnce(receipt.promise).mockResolvedValueOnce({ saved: false });
		mount();
		await searchFor('Review');
		const save = await screen.findByRole('button', { name: /Save message.*Ada/ });
		await fireEvent.click(save);
		await fireEvent.click(save);
		expect(toggleSave).toHaveBeenCalledExactlyOnceWith(91);
		expect(save).toHaveAttribute('aria-busy', 'true');
		expect(save).toHaveAttribute('aria-pressed', 'false');
		receipt.resolve({ saved: true });
		await waitFor(() => expect(save).toHaveAttribute('aria-pressed', 'true'));
		await fireEvent.click(savedTab());
		expect(screen.getByRole('listitem')).toHaveTextContent(message.body);
		const remove = screen.getByRole('button', { name: /Remove from saved/ });
		remove.focus();
		await fireEvent.click(remove);
		expect(await screen.findByText('No saved messages yet')).toBeVisible();
		expect(savedTab()).toHaveFocus();
		await fireEvent.click(searchTab());
		expect(screen.getByRole('button', { name: /Save message/ })).toHaveAttribute('aria-pressed', 'false');
	});

	it('keeps a pending removal locked across reopen and reads bookmarks after settlement', async () => {
		const receipt = deferred<{ saved: boolean }>();
		vi.mocked(listSaves).mockResolvedValueOnce([message]).mockResolvedValueOnce([]);
		vi.mocked(toggleSave).mockReturnValueOnce(receipt.promise);
		const { rerender } = mount();
		await fireEvent.click(savedTab());
		await fireEvent.click(await screen.findByRole('button', { name: /Remove from saved/ }));
		await rerender({ open: false });
		await rerender({ open: true });
		await searchFor('Review');
		const button = await screen.findByRole('button', { name: /Save message.*Ada/ });
		expect(button).toHaveAttribute('aria-disabled', 'true');
		await fireEvent.click(button);
		expect(toggleSave).toHaveBeenCalledExactlyOnceWith(91);
		expect(listSaves).toHaveBeenCalledTimes(1);
		receipt.resolve({ saved: false });
		await waitFor(() => expect(button).toHaveAttribute('aria-disabled', 'false'));
		await fireEvent.click(savedTab());
		expect(await screen.findByText('No saved messages yet')).toBeVisible();
		expect(listSaves).toHaveBeenCalledTimes(2);
	});

	it('isolates a new login’s pending bookmark from a late receipt for the same ID', async () => {
		const old = deferred<{ saved: boolean }>();
		const current = deferred<{ saved: boolean }>();
		vi.mocked(toggleSave).mockReturnValueOnce(old.promise).mockReturnValueOnce(current.promise);
		mount();
		await searchFor('Review');
		await fireEvent.click(await screen.findByRole('button', { name: /Save message.*Ada/ }));
		endLogin();
		await tick();
		await searchFor('Review');
		const button = await screen.findByRole('button', { name: /Save message.*Ada/ });
		await fireEvent.click(button);
		expect(toggleSave).toHaveBeenCalledTimes(2);
		old.resolve({ saved: true });
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-pressed', 'false');
		current.resolve({ saved: true });
		await waitFor(() => expect(button).toHaveAttribute('aria-pressed', 'true'));
	});

	it('keeps an active search when the jump callback changes', async () => {
		const { rerender } = mount();
		await searchFor('Review');
		await screen.findByRole('listitem');
		const onJump = vi.fn();
		await rerender({ onJump });
		expect(queryField()).toHaveValue('Review');
		await fireEvent.click(screen.getByRole('button', { name: /Jump to message/ }));
		expect(onJump).toHaveBeenCalledExactlyOnceWith(7, 23);
		expect(listSaves).toHaveBeenCalledTimes(1);
	});

	it('withholds bookmark actions for a saved list with ambiguous message IDs', async () => {
		vi.mocked(listSaves).mockResolvedValueOnce([message, { ...message, channelId: 8 }]);
		mount();
		await fireEvent.click(savedTab());
		expect(await screen.findByRole('alert')).toHaveTextContent("Couldn't load saved messages");
		expect(screen.queryByRole('listitem')).toBeNull();
		expect(toggleSave).not.toHaveBeenCalled();
	});

	it('reloads after an uncertain toggle instead of submitting a second toggle', async () => {
		vi.mocked(listSaves).mockResolvedValueOnce([message]).mockResolvedValueOnce([]);
		vi.mocked(toggleSave).mockRejectedValueOnce(new Error('uncertain'));
		mount();
		await fireEvent.click(savedTab());
		const remove = await screen.findByRole('button', { name: /Remove from saved/ });
		remove.focus();
		await fireEvent.click(remove);
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not confirm the bookmark change.');
		expect(savedTab()).toHaveFocus();
		expect(await screen.findByText('No saved messages yet')).toBeVisible();
		expect(listSaves).toHaveBeenCalledTimes(2);
		expect(toggleSave).toHaveBeenCalledTimes(1);
	});

	it('retries loading bookmarks and hands the correct message to each action', async () => {
		vi.mocked(listSaves).mockRejectedValueOnce(new Error('unavailable')).mockResolvedValueOnce([message]);
		const { onJump, onCreateFollowUpTask } = mount();
		await fireEvent.click(savedTab());
		expect(await screen.findByRole('alert')).toHaveTextContent("Couldn't load saved messages");
		await fireEvent.click(screen.getByRole('button', { name: /Retry.*Saved bookmarks/ }));
		expect(savedTab()).toHaveFocus();
		await fireEvent.click(await screen.findByRole('button', { name: /Jump to message.*Planning/ }));
		expect(onJump).toHaveBeenCalledExactlyOnceWith(7, 23);
		expect(onCreateFollowUpTask).not.toHaveBeenCalled();
		await fireEvent.click(screen.getByRole('button', { name: /Create follow-up task.*Ada/ }));
		expect(onCreateFollowUpTask).toHaveBeenCalledExactlyOnceWith(message);
		expect(toggleSave).not.toHaveBeenCalled();
	});

	it('keeps lifecycle labels and omits the task action without an editor callback', async () => {
		vi.mocked(listSaves).mockResolvedValue([{ ...message, authorExternal: true, authorRemoved: true }]);
		render(ChatSearchBookmarkDrawer, {
			channels: [], senders: [], onClose: vi.fn(), onJump: vi.fn(),
		});
		await fireEvent.click(savedTab());
		const row = await screen.findByRole('listitem');
		expect(row).toHaveTextContent('External');
		expect(row).toHaveTextContent('Removed');
		expect(screen.queryByRole('button', { name: /Create follow-up task/ })).toBeNull();
	});

	it('discards saved messages from an earlier opening of the drawer', async () => {
		const first = deferred<ChatMessage[]>();
		vi.mocked(listSaves).mockReturnValueOnce(first.promise);
		const { rerender } = mount();
		await fireEvent.click(savedTab());
		expect(screen.getByRole('status')).toHaveAttribute('aria-busy', 'true');
		await rerender({ open: false });
		await rerender({ open: true });
		await fireEvent.click(savedTab());
		await screen.findByText('No saved messages yet');
		first.resolve([message]);
		await tick();
		expect(screen.queryByRole('listitem')).toBeNull();
	});
});
