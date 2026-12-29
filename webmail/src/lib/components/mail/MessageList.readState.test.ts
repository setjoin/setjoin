import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import { endMailLogin } from '$lib/offline/personalSession';
import { EmailActionStore } from '$lib/stores/emailActionStore.svelte';
import { InboxStore } from '$lib/stores/inboxStore.svelte';
import type { Email } from '$lib/types/jmap';
import MessageList from './MessageList.svelte';

const { emailSet, emailGet, mailboxGet } = vi.hoisted(() => ({
	emailSet: vi.fn(), emailGet: vi.fn(), mailboxGet: vi.fn(),
}));
vi.mock('$lib/jmap/client', async (original) => ({
	...await original<typeof import('$lib/jmap/client')>(),
	loadSession: vi.fn(), emailGet, mailboxGet,
}));
vi.mock('$lib/jmap/offline-client', () => ({ emailSet }));

function message(id: string, day: string, keywords?: Email['keywords']): Email {
	return {
		id, threadId: 'review', subject: 'Review', mailboxIds: { inbox: true },
		receivedAt: '2026-06-' + day + 'T12:00:00Z', keywords,
	};
}

const list = {
	viewMode: 'threaded' as const, selectedId: null, tags: [],
	loading: false, loadingMore: false, hasMore: false, remaining: 0, overscan: 0,
};

describe('Read state in the threaded message list', () => {
	let inbox: InboxStore;
	let actions: EmailActionStore;

	beforeEach(() => {
		inbox = new InboxStore();
		inbox.emails = [message('new', '02', { $seen: true }), message('old', '01')];
		inbox.buildThreads();
		// Full detail, conversation cards and list rows come from independent reads.
		inbox.selectedEmail = message('old', '01', { $seen: false, $flagged: true });
		inbox.threadEmails = [message('old', '01', { $answered: true }), message('new', '02', { $seen: true })];
		actions = new EmailActionStore(inbox);
		emailGet.mockReset();
		emailSet.mockReset().mockResolvedValue({ kind: 'online', response: { updated: { old: null } } });
		mailboxGet.mockReset().mockResolvedValue([]);
	});

	afterEach(() => {
		cleanup();
		inbox.teardown();
		vi.restoreAllMocks();
		setLocale('en');
	});

	it('updates the header and child when a card is read and the same row is marked unread', async () => {
		const threads = inbox.threadList;
		const { container, getByRole, rerender } = render(MessageList, { ...list, threads });
		const header = getByRole('button', { name: 'Unread Review 2' });
		expect(header).toHaveAttribute('data-unread', 'true');
		expect(header).toHaveAttribute('aria-expanded', 'false');
		expect(getByRole('grid')).toHaveAttribute('aria-rowcount', '1');

		await rerender({ ...list, threads: [{ ...threads[0], expanded: true }] });
		expect(header).toHaveAttribute('aria-expanded', 'true');
		header.focus();
		const subject = container.querySelector('[data-vkey="child:review:old"] .sj-mailrow__subject');
		expect(subject).toHaveAttribute('data-unread', 'true');
		await actions.dispatch({ type: 'setRead', email: inbox.threadEmails[0], read: true });
		await tick();
		expect(header).toHaveAccessibleName('Review 2');
		expect(header).toHaveFocus();
		expect(header).toHaveAttribute('data-unread', 'false');
		expect(subject).toHaveAttribute('data-unread', 'false');
		expect(inbox.selectedEmail?.keywords).toEqual({ $seen: true, $flagged: true });
		expect(inbox.emails[1].keywords).toEqual({ $seen: true });

		await actions.dispatch({ type: 'setRead', email: inbox.emails[1], read: false });
		await tick();
		expect(header).toHaveAccessibleName('Unread Review 2');
		expect(subject).toHaveAttribute('data-unread', 'true');
		expect(header).toHaveFocus();
		expect(inbox.emails[0].keywords).toEqual({ $seen: true });
		expect(inbox.threadEmails[0].keywords).toEqual({ $answered: true, $seen: false });
		expect(inbox.threadEmails[1].keywords).toEqual({ $seen: true });
		expect(inbox.selectedEmail?.keywords).toEqual({ $seen: false, $flagged: true });
		expect(mailboxGet).toHaveBeenCalledTimes(2);
	});

	it('reads live member flags when remounted and when a refreshed thread reuses the key', async () => {
		const tail = Array.from({ length: 32 }, (_, index) => ({
			id: 'other-' + index, emails: [{ id: 'single-' + index, mailboxIds: {} }],
			expanded: false, muted: false,
		}));
		const { container, getByRole, rerender } = render(MessageList, {
			...list, threads: [...inbox.threadList, ...tail],
		});
		const grid = getByRole('grid');
		grid.scrollTop = 1200;
		await fireEvent.scroll(grid);
		expect(container.querySelector('[data-vkey="thread:review"]')).toBeNull();
		inbox.emails[1].keywords = { $seen: true };
		grid.scrollTop = 0;
		await fireEvent.scroll(grid);
		const header = getByRole('button', { name: 'Review 2' });
		header.focus();
		const replacement = [message('new', '02', { $seen: true }), message('old', '01', { $seen: false })];
		await rerender({ ...list, threads: [{ ...inbox.threadList[0], emails: replacement }, ...tail] });
		expect(header).toHaveAccessibleName('Unread Review 2');
		setLocale('de');
		await tick();
		expect(header).toHaveAccessibleName('Ungelesen Review 2');
		expect(header).toHaveFocus();
	});

	it('restores each previous flag on failure and keeps a queued retry local', async () => {
		inbox.emails[1].keywords = { $seen: true };
		emailSet.mockRejectedValueOnce(new Error('edit failed'));
		const mark = () => actions.dispatch({ type: 'setRead', email: inbox.threadEmails[0], read: true });
		const record = vi.spyOn(inbox, 'recordFlagChange');
		const write = mark();
		const selected = inbox.selectedEmail!;
		expect(selected.keywords?.$seen).toBe(true);
		// A separate star edit must survive rollback of just the read flag.
		selected.keywords = { ...selected.keywords, $flagged: false };
		await Promise.all([
			expect(mark()).rejects.toMatchObject({ reason: 'busy' }),
			expect(write).rejects.toThrow('edit failed'),
		]);
		expect(inbox.emails[1].keywords?.$seen).toBe(true);
		expect(selected.keywords).toEqual({ $seen: false, $flagged: false });
		expect(inbox.threadEmails[0].keywords).toEqual({ $answered: true });
		emailSet.mockResolvedValueOnce({ kind: 'queued', operation: 'edit', offline: true });
		await expect(mark()).resolves.toEqual({ pending: true });
		expect(inbox.selectedEmail?.keywords?.$seen).toBe(true);
		expect(record).not.toHaveBeenCalled();
		expect(mailboxGet).not.toHaveBeenCalled();
	});

	it.each(['login', 'workspace'])('ignores the edit response after a change of %s', async change => {
		const record = vi.spyOn(inbox, 'recordFlagChange');
		emailSet.mockImplementationOnce(async () => {
			if (change === 'login') endMailLogin();
			else {
				inbox.accountOverride = 'other';
				inbox.emails = [message('old', '01', { $seen: false })];
			}
			return { kind: 'online', response: { updated: { old: null } } };
		});
		await expect(actions.dispatch({ type: 'setRead', email: inbox.emails[1], read: true }))
			.rejects.toMatchObject({ reason: 'stale' });
		expect(record).not.toHaveBeenCalled();
		expect(mailboxGet).not.toHaveBeenCalled();
		if (change === 'login') expect(inbox.emails).toHaveLength(0);
		else expect(inbox.emails[0].keywords?.$seen).toBe(false);
	});

	it.each([true, false])('keeps a confirmed read despite a count error when detail arrives before confirmation: %s', async detailFirst => {
		let finish!: (rows: Email[]) => void;
		emailGet.mockReturnValueOnce(new Promise<Email[]>((resolve) => { finish = resolve; }));
		const row = inbox.emails[1];
		const detail = inbox.loadSelectedEmail(row, () => true);
		const stale = message('old', '01', { $seen: false, $answered: true });
		if (detailFirst) {
			emailSet.mockImplementationOnce(async () => {
				finish([stale]);
				await detail;
				return { kind: 'online', response: { updated: { old: null } } };
			});
		}
		mailboxGet.mockRejectedValueOnce(new Error('counts unavailable'));
		await expect(actions.dispatch({ type: 'setRead', email: row, read: true })).rejects.toThrow('counts unavailable');
		expect(row.keywords?.$seen).toBe(true);
		if (!detailFirst) finish([stale]);
		await detail;
		expect(inbox.selectedEmail?.keywords).toEqual({ $seen: true, $answered: true });
		emailGet.mockResolvedValueOnce([message('old', '01', { $seen: false })]);
		await inbox.loadSelectedEmail(row, () => true);
		expect(inbox.selectedEmail?.keywords?.$seen).toBe(false);
	});
});
