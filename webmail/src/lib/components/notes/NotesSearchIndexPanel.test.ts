import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import NotesSearchIndexPanel, { type NotesSearchIndexStatus } from './NotesSearchIndexPanel.svelte';

const status = {
	indexedPages: 1234,
	skippedLockedSections: 5,
	redactedEmailSnippets: 27
} satisfies NotesSearchIndexStatus;

function setup() {
	const onRefresh = vi.fn<() => Promise<void>>().mockResolvedValue(undefined);
	const view = render(NotesSearchIndexPanel, { status, onRefresh });
	return { ...view, onRefresh };
}

afterEach(() => {
	setLocale('en');
});

describe('Notes search index aggregates', () => {
	it('reads only counts and keeps locked sections and EmailReference data out of the DOM', () => {
		const snapshot = {
			...status,
			get sections(): never { throw new Error('Locked sections read'); },
			get emailReferences(): never { throw new Error('EmailReference snippets read'); },
			title: '\u202eprivate-title\u2069', snippet: '\u0000private-snippet', id: 'private-id'
		};
		const { container } = render(NotesSearchIndexPanel, { status: snapshot });
		const panel = within(screen.getByRole('region', { name: 'Notes search index' }));
		expect(panel.queryByRole('button')).toBeNull();
		const rows = panel.getByRole('status').querySelectorAll('dl > div');
		expect(rows).toHaveLength(3);
		expect(Array.from(rows, row => [
			row.querySelector('dt')?.textContent, row.querySelector('dd bdi[dir="auto"]')?.textContent
		])).toEqual([
			['Indexed pages', '1,234'],
			['Locked sections skipped', '5'],
			['Email snippets redacted', '27']
		]);
		expect(container.innerHTML).not.toMatch(/private-|\p{Bidi_Control}/u);
		expect(container.innerHTML).not.toContain('\u0000');
	});

	it('distinguishes an unavailable snapshot from three verified zero counts', async () => {
		const { rerender } = render(NotesSearchIndexPanel, { status: null, onRefresh: vi.fn() });
		expect(screen.getByRole('status')).toHaveTextContent('Search index status is unavailable.');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ status: { indexedPages: 0, skippedLockedSections: 0, redactedEmailSnippets: 0 } });
		expect(screen.getAllByText('0')).toHaveLength(3);
		expect(screen.getByRole('button')).toBeEnabled();
	});

	it.each([
		{}, [], Object.create(status) as unknown, { ...status, indexedPages: -1 }, { ...status, indexedPages: 0.1 },
		{ ...status, skippedLockedSections: null }, { ...status, skippedLockedSections: NaN },
		{ ...status, redactedEmailSnippets: Infinity }, { ...status, redactedEmailSnippets: undefined },
		{ ...status, indexedPages: Number.MAX_SAFE_INTEGER + 1 },
		{ ...status, redactedEmailSnippets: '\u202eprivate-snippet\u0000' }
	].map(value => ({ value })))('withholds all counts and actions for invalid data %#', ({ value }) => {
		const { container } = render(NotesSearchIndexPanel, {
			status: value as unknown as NotesSearchIndexStatus, onRefresh: vi.fn()
		});
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(container.querySelector('dl')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-');
	});

	it('updates number formatting and labels without remounting the focused action', async () => {
		setup();
		const button = screen.getByRole('button', { name: 'Refresh status' });
		button.focus();
		setLocale('de');
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('1.234');
		expect(screen.getByText('Geschwärzte E-Mail-Auszüge')).toBeInTheDocument();
		expect(button).toHaveAccessibleName('Status aktualisieren');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('1,234');
		expect(screen.getByText('已跳过的锁定分区')).toBeInTheDocument();
		expect(button).toHaveAccessibleName('刷新状态');
		expect(button).toHaveFocus();
	});
});

describe('Notes search index refresh', () => {
	it('returns focus before losing the action and leaves other panels alone', async () => {
		const { rerender } = setup();
		const heading = screen.getByRole('heading', { level: 2 });
		screen.getByRole('button').focus();
		await rerender({ onRefresh: undefined });
		expect(heading).toHaveFocus();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ onRefresh: vi.fn() });
		screen.getByRole('button').focus();
		await rerender({ status: null });
		expect(heading).toHaveFocus();
		expect(screen.queryByText('1,234')).toBeNull();
		const other = setup();
		const button = screen.getByRole('button');
		button.focus();
		await rerender({ status });
		await rerender({ status: null });
		expect(button).toHaveFocus();
		expect(other.onRefresh).not.toHaveBeenCalled();
	});

	it('guards duplicate clicks across updates and only takes new counts from the parent', async () => {
		const { onRefresh, rerender } = setup();
		const pending = Promise.withResolvers<void>();
		onRefresh.mockReturnValueOnce(pending.promise);
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expect(screen.getByRole('heading')).toHaveFocus();
		expect(button).toBeDisabled();
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing status');
		await rerender({ status: { ...status, indexedPages: 42 } });
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		pending.resolve();
		await pending.promise;
		await tick();
		expect(button).toBeEnabled();
		expect(screen.getByRole('status')).toHaveTextContent('42');
		expect(screen.getByRole('status')).not.toHaveTextContent('Refreshing status');
	});

	it('ignores stale failures after revocation while a new request is pending', async () => {
		const { onRefresh, rerender } = setup();
		const first = Promise.withResolvers<void>();
		const second = Promise.withResolvers<void>();
		onRefresh.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
		await fireEvent.click(screen.getByRole('button'));
		await rerender({ status: null });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		await rerender({ status });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		first.reject(new Error('private-detail'));
		await expect(first.promise).rejects.toThrow('private-detail');
		await tick();
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('alert')).toBeNull();
		expect(button).toBeDisabled();
		second.resolve();
		await second.promise;
		await tick();
		expect(button).toBeEnabled();
	});

	it('keeps callback errors private, localizes recovery and allows retry', async () => {
		const { onRefresh, container } = setup();
		onRefresh.mockRejectedValueOnce(new Error('private-detail'));
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expect(screen.getByRole('alert')).toHaveTextContent('Please try again.');
		expect(container.innerHTML).not.toContain('private-detail');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent('请您重试');
		setLocale('de');
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent('Versuchen Sie es erneut');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('alert')).toBeNull();
	});
});
