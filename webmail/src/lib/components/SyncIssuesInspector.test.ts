// #756, ARCH-003/016/032. Verify public issue projections and scoped atomic
// commands. Legacy payload and storage behavior is tested at the queue seam.
import { describe, it, expect, vi } from 'vitest';
import { render, fireEvent } from '@testing-library/svelte';
import { readFileSync } from 'node:fs';
import { tick } from 'svelte';
import { getStore } from '$lib/offline/store';
import { offline } from '$lib/offline/state.svelte';
import { endMailLogin } from '$lib/offline/personalSession';
import { issue, openMailbox } from './SyncIssuesInspector.test-utils';
import Inspector from './SyncIssuesInspector.svelte';

vi.mock('$lib/offline/store', () => ({
	isOfflineAvailable: vi.fn().mockReturnValue(true),
	getStore: vi.fn().mockReturnValue(null),
	MAIL_APP_KEY: 'mail'
}));

describe('SyncIssuesInspector', () => {
	it('renders a verified empty state and explains auto-merge', async () => {
		await openMailbox();
		const { findByText } = render(Inspector, { open: true });
		expect(await findByText(/in sync|synced/i)).toBeTruthy();
		expect(await findByText(/merge automatically|automatically/i)).toBeTruthy();
	});

	it('shows only projected stale and rejected issues with their distinct labels', async () => {
		const { store } = await openMailbox([issue(1, 'Budget'), issue(2, 'Reply', 'rejected')]);
		const { findByText } = render(Inspector, { open: true });
		expect(await findByText(/out of date/i)).toBeTruthy();
		expect(await findByText(/rejected by server/i)).toBeTruthy();
		expect(store.listSyncIssues).not.toHaveBeenCalled();
	});

	it('dismisses only the top dialog on Escape and restores focus without writing', async () => {
		const { retry, discard, store } = await openMailbox([issue(7, 'Draft')]);
		const opener = document.body.appendChild(document.createElement('button'));
		try {
			opener.focus();
			const view = render(Inspector, { open: true });
			const inspector = await view.findByRole('dialog');
			await fireEvent.click(await view.findByTestId('issue-discard-7'));
			const confirm = await view.findByTestId('issue-discard-confirm');
			confirm.focus();
			expect(view.getAllByRole('dialog')).toHaveLength(2);

			await fireEvent.keyDown(document, { key: 'Escape' });
			expect(view.queryByTestId('issue-discard-confirm')).toBeNull();
			expect(view.getByRole('dialog')).toBe(inspector);
			expect(inspector.contains(document.activeElement)).toBe(true);
			expect(view.getByText('Draft')).toBeTruthy();

			await fireEvent.keyDown(document, { key: 'Escape' });
			expect(view.queryByRole('dialog')).toBeNull();
			expect(document.activeElement).toBe(opener);
			expect(retry).not.toHaveBeenCalled();
			expect(discard).not.toHaveBeenCalled();
			expect(store.clearSyncIssue).not.toHaveBeenCalled();
		} finally {
			opener.remove();
		}
	});

	it('ignores a late scan from a closed dialog after reopening with the same issue ID', async () => {
		const latest = issue(12, 'Reopened draft');
		const { list, discard, retry } = await openMailbox([latest]);
		const first = Promise.withResolvers<Awaited<ReturnType<typeof list>>>();
		list.mockReturnValueOnce(first.promise);
		const view = render(Inspector, { open: true });
		await vi.waitFor(() => expect(list).toHaveBeenCalledOnce());
		await fireEvent.click(view.getByRole('button', { name: /^close$/i }));
		expect(view.queryByRole('dialog')).toBeNull();

		await view.rerender({ open: false });
		await view.rerender({ open: true });
		await view.findByText('Reopened draft');
		expect(list).toHaveBeenCalledTimes(2);
		first.resolve({ rows: [issue(12, 'Earlier draft')], incomplete: true });
		await first.promise;
		await tick();
		expect(view.queryByText('Earlier draft')).toBeNull();
		expect(view.queryByRole('alert')).toBeNull();
		expect(view.getByTestId('issue-subject-12').textContent).toBe('Reopened draft');
		list.mockResolvedValueOnce({ rows: [], incomplete: false });
		await fireEvent.click(view.getByTestId('issue-discard-12'));
		await fireEvent.click(await view.findByTestId('issue-discard-confirm'));
		await view.findByText(/in sync/i);
		expect(discard).toHaveBeenCalledOnce();
		expect(discard.mock.calls[0][1]).toBe(latest);
		expect(retry).not.toHaveBeenCalled();
	});

	it('shows a busy Retry and keeps the queued notice when the last issue clears', async () => {
		const { list, retry, discard, store } = await openMailbox([issue(8, 'Last change')]);
		const pending = Promise.withResolvers<'committed'>();
		retry.mockReturnValueOnce(pending.promise);
		const view = render(Inspector, { open: true });
		const button = await view.findByRole('button', { name: /^retry$/i });
		list.mockResolvedValue({ rows: [], incomplete: false });
		await fireEvent.click(button);
		await vi.waitFor(() => expect(retry).toHaveBeenCalledOnce());
		expect(view.getByRole('status', { name: /^retry$/i })).toBeTruthy();
		expect(view.queryByTestId('issue-discard-8')).toBeNull();
		expect(offline.liveMessage).not.toBe('offline.live.issue_queued');

		pending.resolve('committed');
		await view.findByText(/queued for the next sync/i);
		expect(list).toHaveBeenCalledTimes(2);
		expect(view.queryByRole('listitem')).toBeNull();
		expect(view.queryByRole('status')).toBeNull();
		expect(view.queryByText(/in sync|synced|delivered/i)).toBeNull();
		expect(offline.liveMessage).toBe('offline.live.issue_queued');
		expect(retry).toHaveBeenCalledOnce();
		expect(discard).not.toHaveBeenCalled();
		expect(store.enqueueOptimisticEdit).not.toHaveBeenCalled();
		view.unmount();
		endMailLogin();
		expect(offline.liveMessage).toBe('');
		expect(offline.issueOwner).toBeNull();
	});

	it.each(['retry', 'discard'] as const)(
		'does not repeat a pending %s after close and reopen, then accepts the current row',
		async action => {
			const original = issue(11, 'Original change');
			const { list, retry, discard } = await openMailbox([original]);
			const attempt = action === 'retry' ? retry : discard;
			const pending = Promise.withResolvers<'committed'>();
			attempt.mockReturnValueOnce(pending.promise);
			const view = render(Inspector, { open: true });
			await view.findByText('Original change');
			if (action === 'retry') {
				await fireEvent.click(view.getByRole('button', { name: /^retry$/i }));
			} else {
				await fireEvent.click(view.getByTestId('issue-discard-11'));
				await fireEvent.click(await view.findByTestId('issue-discard-confirm'));
			}
			await vi.waitFor(() => expect(attempt).toHaveBeenCalledOnce());
			expect(attempt.mock.calls[0][1]).toBe(original);
			await fireEvent.click(view.getByRole('button', { name: /^close$/i }));
			expect(view.queryByRole('dialog')).toBeNull();

			// The same row can have a new projection while the original write
			// is still pending. Neither action may launch a competing write.
			list.mockResolvedValue({ rows: [issue(11, 'Reopened change')], incomplete: false });
			await view.rerender({ open: false });
			await view.rerender({ open: true });
			await view.findByText('Reopened change');
			const again = view.getByRole('button', { name: /^retry$/i });
			const remove = view.getByTestId('issue-discard-11');
			expect(again).toBeDisabled();
			expect(remove).toBeDisabled();
			again.click();
			remove.click();
			await tick();
			expect(view.queryByTestId('issue-discard-confirm')).toBeNull();
			expect(retry.mock.calls.length + discard.mock.calls.length).toBe(1);

			const current = issue(12, 'Current change');
			list.mockResolvedValue({ rows: [current], incomplete: false });
			pending.resolve('committed');
			await view.findByText('Current change');
			expect(view.queryByText(/Original change|Reopened change|queued for the next sync/i)).toBeNull();
			expect(offline.liveMessage).not.toBe('offline.live.issue_queued');
			expect(view.queryByRole('alert')).toBeNull();
			expect(retry.mock.calls.length + discard.mock.calls.length).toBe(1);

			list.mockResolvedValue({ rows: [], incomplete: false });
			await fireEvent.click(view.getByTestId('issue-discard-12'));
			await fireEvent.click(await view.findByTestId('issue-discard-confirm'));
			await view.findByText(/everything.*in sync/i);
			expect(discard.mock.calls.at(-1)?.[1]).toBe(current);
			expect(retry.mock.calls.length + discard.mock.calls.length).toBe(2);
		}
	);

	it('cancels without writing, then discards the original handle once on confirmation', async () => {
		const row = issue(7, 'Old', 'rejected');
		const { lease, list, discard, retry, store } = await openMailbox([row]);
		const { findByTestId, findByRole } = render(Inspector, { open: true });
		await fireEvent.click(await findByTestId('issue-discard-7'));
		await fireEvent.click(await findByRole('button', { name: /^cancel$/i }));
		expect(discard).not.toHaveBeenCalled();
		await fireEvent.click(await findByTestId('issue-discard-7'));
		list.mockResolvedValue({ rows: [], incomplete: false });
		const confirm = await findByTestId('issue-discard-confirm');
		confirm.click();
		confirm.click();
		await vi.waitFor(() => expect(discard).toHaveBeenCalledOnce());
		expect(discard.mock.calls[0][0]).toBe(lease);
		expect(discard.mock.calls[0][1]).toBe(row);
		expect(retry).not.toHaveBeenCalled();
		expect(store.clearSyncIssue).not.toHaveBeenCalled();
	});

	it('uses a single scoped retry, blocks concurrent discard and announces queued rather than delivery', async () => {
		const row = issue(9, 'Budget');
		const { lease, list, retry, discard, store } = await openMailbox([row]);
		const pending = Promise.withResolvers<'committed'>();
		retry.mockReturnValueOnce(pending.promise);
		const { findByRole, findByTestId, queryByTestId } = render(Inspector, { open: true });
		const button = await findByRole('button', { name: /retry/i });
		const remove = await findByTestId('issue-discard-9');
		button.click();
		button.click();
		remove.click();
		await vi.waitFor(() => expect(retry).toHaveBeenCalledOnce());
		expect(retry.mock.calls[0][0]).toBe(lease);
		expect(retry.mock.calls[0][1]).toBe(row);
		expect(queryByTestId('issue-discard-confirm')).toBeNull();
		expect(discard).not.toHaveBeenCalled();
		list.mockRejectedValueOnce(new Error('read unavailable'));
		pending.resolve('committed');
		await findByRole('alert');
		expect(offline.liveMessage).toBe('offline.live.issue_queued');
		expect(store.enqueueOptimisticEdit).not.toHaveBeenCalled();
		expect(store.clearSyncIssue).not.toHaveBeenCalled();
		expect(retry).toHaveBeenCalledOnce();
	});

	it('does not clear or report success when the admitted store disappears', async () => {
		const { retry, store } = await openMailbox([issue(9, 'Budget')]);
		const { findByRole } = render(Inspector, { open: true });
		const button = await findByRole('button', { name: /retry/i });
		vi.mocked(getStore).mockReturnValue(null);
		await fireEvent.click(button);
		expect(retry).not.toHaveBeenCalled();
		expect(store.clearSyncIssue).not.toHaveBeenCalled();
		expect(offline.liveMessage).not.toBe('offline.live.issue_queued');
	});

	it.each(['retry', 'discard'] as const)('keeps a refused %s recoverable', async kind => {
		const fixture = await openMailbox([issue(3, 'Budget')]);
		fixture[kind].mockRejectedValueOnce(new Error('private detail'));
		const { findByRole, findByText, findByTestId } = render(Inspector, { open: true });
		if (kind === 'retry') {
			await fireEvent.click(await findByRole('button', { name: /retry/i }));
		} else {
			await fireEvent.click(await findByTestId('issue-discard-3'));
			await fireEvent.click(await findByTestId('issue-discard-confirm'));
		}
		expect((await findByRole('alert')).textContent).not.toContain('private detail');
		expect(await findByText('Budget')).toBeTruthy();
		expect((await findByRole('button', { name: /retry/i }) as HTMLButtonElement).disabled).toBe(false);
		expect(fixture.store.clearSyncIssue).not.toHaveBeenCalled();
		expect(offline.liveMessage).not.toBe('offline.live.issue_queued');
	});

	it.each(['unknown', 'stale'] as const)('reconciles a %s outcome without resubmitting', async result => {
		const { retry, list } = await openMailbox([issue(4, 'Old')]);
		retry.mockResolvedValue(result);
		const { findByRole, findByText, queryByText } = render(Inspector, { open: true });
		await findByText('Old');
		list.mockResolvedValue({ rows: [issue(5, 'Current')], incomplete: false });
		await fireEvent.click(await findByRole('button', { name: /retry/i }));
		await findByText('Current');
		expect(queryByText('Old')).toBeNull();
		expect(retry).toHaveBeenCalledOnce();
		expect(offline.liveMessage).not.toBe('offline.live.issue_queued');
	});

	it('shows an error and safe read retry on failure', async () => {
		const { list } = await openMailbox([issue(1, 'Recovered')]);
		list.mockRejectedValueOnce(new Error('private detail'));
		const { findByRole, findByText } = render(Inspector, { open: true });
		expect((await findByRole('alert')).textContent).not.toContain('private detail');
		await fireEvent.click(await findByRole('button', { name: /retry/i }));
		await findByText('Recovered');
	});

	it('keeps a bounded subject in the title and supplies the absent-subject label', async () => {
		const long = 'X'.repeat(120);
		await openMailbox([issue(3, long), issue(4)]);
		const { findByTestId, findByText } = render(Inspector, { open: true });
		expect((await findByTestId('issue-subject-3')).getAttribute('title')).toBe(long);
		expect(await findByText(/no subject/i)).toBeTruthy();
	});

	it('caps a large verified list at 50 visible items', async () => {
		await openMailbox(Array.from({ length: 200 }, (_, i) => issue(i + 1)));
		const { findByText, getAllByRole } = render(Inspector, { open: true });
		await findByText(/showing 50 of 200/i);
		expect(getAllByRole('listitem')).toHaveLength(50);
	});

	it('does not invent an empty state or display unverified actions on incomplete scans', async () => {
		const { list } = await openMailbox();
		list.mockResolvedValue({ rows: [], incomplete: true });
		const { findByRole, queryByText } = render(Inspector, { open: true });
		await findByRole('alert');
		expect(queryByText(/futureAction|in sync|synced/i)).toBeNull();
	});

	it('invalidates an open confirmation and its click target on logout', async () => {
		const { discard } = await openMailbox([issue(2, 'Private')]);
		const { findByTestId, queryByRole } = render(Inspector, { open: true });
		await fireEvent.click(await findByTestId('issue-discard-2'));
		const confirm = await findByTestId('issue-discard-confirm');
		endMailLogin();
		confirm.click();
		await tick();
		expect(discard).not.toHaveBeenCalled();
		expect(queryByRole('dialog')).toBeNull();
	});
});

const src = readFileSync('src/lib/components/SyncIssuesInspector.svelte', 'utf8');
describe('SyncIssuesInspector style invariants', () => {
	it('uses border-inline-start (RTL-safe) for the kind accent bar, not border-left', () => {
		const style = src.slice(src.indexOf('<style>'));
		expect(style).toMatch(/border-inline-start/);
		expect(style).not.toMatch(/border-left\s*:/);
	});
	it('declares a reduced-motion fallback and is token-only (no raw hex)', () => {
		const style = src.slice(src.indexOf('<style>'));
		expect(src).toMatch(/@media\s*\(prefers-reduced-motion:\s*reduce\)/);
		expect(style).not.toMatch(/#[0-9a-fA-F]{3,6}\b/);
	});
});
