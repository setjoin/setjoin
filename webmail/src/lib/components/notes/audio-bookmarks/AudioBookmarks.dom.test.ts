import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import AudioBookmarks from './AudioBookmarks.svelte';
import type { AudioBookmarkSnapshot, BookmarkRequest } from './audioBookmarks';

const start = Date.UTC(2026, 0, 1);
const locked = { sectionId: 'section-a', access: 'locked' } satisfies AudioBookmarkSnapshot;
const page = {
	sectionId: locked.sectionId, access: 'unlocked', relockAtMs: start + 60_000,
	pageId: 'page-a', recordingId: 'clip-a', durationMs: 75_000,
	playback: 'playable', canRecover: true,
	bookmarks: [
		{ blockId: 'block-b', label: 'Decision', offsetMs: 75_000 },
		{ blockId: 'block-a', label: 'Agenda', offsetMs: 1_025 }
	]
} satisfies AudioBookmarkSnapshot;

const network = vi.fn<typeof fetch>();

beforeEach(() => {
	vi.useFakeTimers({ now: start });
	network.mockClear();
	vi.stubGlobal('fetch', network);
});

afterEach(() => {
	vi.useRealTimers();
	vi.unstubAllGlobals();
	setLocale('en');
	expect(network).not.toHaveBeenCalled();
});

function setup(snapshot: AudioBookmarkSnapshot | null) {
	const onRequest = vi.fn<(request: BookmarkRequest) => Promise<void>>().mockResolvedValue(undefined);
	const view = render(AudioBookmarks, { snapshot, onRequest });
	const status = screen.getByRole('status');
	expect(status).toHaveAttribute('aria-live', 'polite');
	return { ...view, onRequest, status };
}

describe('Recording bookmarks', () => {
	it('opens the selected block and seeks to the original millisecond in chronological order', async () => {
		const { status, onRequest, container } = setup(page);
		const [first, last] = screen.getAllByRole('listitem');
		expect(first).toHaveTextContent('00:00:01.025');
		expect(last).toHaveTextContent('00:01:15.000');
		expect(container.innerHTML).not.toMatch(/section-a|page-a|clip-a|block-a/);
		await fireEvent.click(within(first).getByRole('button', { name: /Open note.*Agenda/ }));
		expect(status).toHaveTextContent('Note requested at 00:00:01.025');
		await fireEvent.click(within(last).getByRole('button', { name: /Go to time.*Decision/ }));
		expect(status).toHaveTextContent('Playback requested at 00:01:15.000');
		const ids = { sectionId: 'section-a', pageId: 'page-a', recordingId: 'clip-a' };
		expect(onRequest.mock.calls).toEqual([
			[{ ...ids, action: 'openNote', blockId: 'block-a', offsetMs: 1025 }],
			[{ ...ids, action: 'seek', blockId: 'block-b', offsetMs: 75_000 }]
		]);
	});

	it('isolates note text and clears it on invalid, unavailable and empty snapshots', async () => {
		const mark = { ...page.bookmarks[0], label: '\u202e<img>\u2069', body: 'hidden-body' };
		const { status, container, rerender } = setup({ ...page, bookmarks: [mark] });
		expect(screen.getByText('<img>')).toHaveAttribute('dir', 'auto');
		expect(container.querySelector('img')).toBeNull();
		expect(container.innerHTML).not.toMatch(/\p{Bidi_Control}|hidden-body/u);
		await rerender({ snapshot: { ...page, bookmarks: [mark, mark] } });
		expect(status).toHaveTextContent('unavailable');
		expect(container.innerHTML).not.toContain('&lt;img&gt;');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ snapshot: null });
		expect(status).toHaveTextContent('unavailable');
		await rerender({ snapshot: { ...page, bookmarks: [] } });
		expect(status).toHaveTextContent('no bookmarks');
		expect(screen.queryByRole('list')).toBeNull();
	});

	it.each(['missing', 'revoked'] as const)('keeps notes usable when media is %s', async playback => {
		const { onRequest, status } = setup({ ...page, playback, canRecover: false });
		expect(status).toHaveTextContent(playback);
		const seek = screen.getByRole('button', { name: /Go to time.*Agenda/ });
		expect(seek).toBeDisabled();
		await fireEvent.click(seek);
		expect(onRequest).not.toHaveBeenCalled();
		expect(screen.queryByRole('button', { name: /recovery/ })).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: /Open note.*Agenda/ }));
		expect(onRequest).toHaveBeenCalledOnce();
		expect(status).toHaveTextContent(playback);
	});

	it('translates the bookmark and recovery actions without replacing the focused row', async () => {
		const { status } = setup(page);
		const open = screen.getByRole('button', { name: /Open note.*Agenda/ });
		open.focus();
		setLocale('zh');
		await tick();
		expect(open).toHaveAccessibleName(/打开笔记.*Agenda/);
		expect(status).toHaveTextContent('请您选择书签');
		expect(screen.getByRole('button', { name: '查看恢复选项' })).toBeEnabled();
		setLocale('de');
		await tick();
		expect(open).toHaveAccessibleName(/Notiz öffnen.*Agenda/);
		expect(status).toHaveTextContent('Wählen Sie');
		expect(screen.getByRole('button', { name: 'Wiederherstellungsoptionen prüfen' })).toBeEnabled();
		expect(open).toHaveFocus();
	});
});

describe('Protected section and page recovery', () => {
	it('does not expose a private index or open recovery on a successful unlock request alone', async () => {
		const stale = { ...page, ...locked, relockAtMs: undefined };
		const { container, status, rerender, onRequest } = setup(stale);
		expect(status).toHaveTextContent('Please unlock');
		expect(container.innerHTML).not.toMatch(/Agenda|Decision|00:01:15|page-a|section-a/);
		expect(container.querySelector('input')).toBeNull();
		const unlock = screen.getByRole('button', { name: 'Unlock section' });
		unlock.focus();
		await fireEvent.click(unlock);
		expect(onRequest.mock.calls).toEqual([[{ action: 'unlock', sectionId: 'section-a' }]]);
		expect(status).toHaveTextContent('still locked');
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button', { name: /recovery/ })).toBeNull();

		await rerender({ snapshot: page });
		expect(screen.getByRole('heading')).toHaveFocus();
		expect(status).toHaveTextContent('Section unlocked');
		await fireEvent.click(screen.getByRole('button', { name: 'Review recovery options' }));
		expect(onRequest).toHaveBeenLastCalledWith({
			action: 'reviewRecovery', sectionId: 'section-a', pageId: 'page-a'
		});
		expect(status).toHaveTextContent('Page recovery options requested');
		await rerender({ snapshot: locked });
		expect(status).toHaveTextContent('Please unlock');
		expect(container.innerHTML).not.toMatch(/Agenda|Decision|00:01:15/);
	});

	it('blocks retries during backoff and retires a pending action exactly at expiry', async () => {
		const { status, onRequest, rerender, container } = setup({ ...locked, retryAtMs: start + 500 });
		const unlock = screen.getByRole('button');
		expect(unlock).toBeDisabled();
		await fireEvent.click(unlock);
		expect(onRequest).not.toHaveBeenCalled();
		await vi.advanceTimersByTimeAsync(500);
		expect(unlock).toBeEnabled();
		await rerender({ snapshot: { ...page, relockAtMs: start + 1000 } });
		const old = Promise.withResolvers<void>();
		onRequest.mockReturnValueOnce(old.promise);
		await fireEvent.click(screen.getByRole('button', { name: /Review recovery/ }));
		expect(status).toHaveTextContent('in progress');
		await vi.advanceTimersByTimeAsync(499);
		expect(screen.getByText('Agenda')).toBeVisible();
		await vi.advanceTimersByTimeAsync(1);
		expect(status).toHaveTextContent('Please unlock');
		old.reject(new Error('hidden-detail'));
		await old.promise.catch(() => {});
		await tick();
		expect(status).toHaveTextContent('Please unlock');
		expect(container.innerHTML).not.toMatch(/Agenda|Decision|hidden-detail/);
		expect(vi.getTimerCount()).toBe(0);
	});

	it('rechecks the deadline on click if the timer was delayed and never revives expired data', async () => {
		const { status, onRequest } = setup(page);
		vi.setSystemTime(page.relockAtMs);
		await fireEvent.click(screen.getByRole('button', { name: /Open note.*Agenda/ }));
		expect(onRequest).not.toHaveBeenCalled();
		expect(status).toHaveTextContent('Please unlock');
		vi.setSystemTime(start);
		await fireEvent(window, new Event('pageshow'));
		expect(screen.queryByRole('list')).toBeNull();
	});

	it('redacts bookmarks on schedule when the clock rolls back before expiry', async () => {
		const { status, container } = setup(page);
		vi.setSystemTime(page.relockAtMs - 500);
		await fireEvent(window, new Event('pageshow'));
		expect(screen.getByText('Agenda')).toBeVisible();
		vi.setSystemTime(start);
		await vi.advanceTimersByTimeAsync(500);
		expect(status).toHaveTextContent('Please unlock');
		expect(container.innerHTML).not.toMatch(/Agenda|Decision|00:01:15/);
	});

	it.each(['refresh', 'click'])('reschedules expiry when a %s observes a clock advance', async action => {
		const { status, rerender, container } = setup(page);
		vi.setSystemTime(page.relockAtMs - 500);
		if (action === 'refresh') await rerender({ snapshot: { ...page } });
		else await fireEvent.click(screen.getByRole('button', { name: /Open note.*Agenda/ }));
		vi.setSystemTime(start);
		await vi.advanceTimersByTimeAsync(499);
		expect(screen.getByText('Agenda')).toBeVisible();
		await vi.advanceTimersByTimeAsync(1);
		expect(status).toHaveTextContent('Please unlock');
		expect(container.innerHTML).not.toMatch(/Agenda|Decision|00:01:15/);
		expect(vi.getTimerCount()).toBe(0);
	});

	it('keeps bookmarks redacted after a refresh observes expiry before the timer fires', async () => {
		const { status, rerender, container } = setup(page);
		vi.setSystemTime(page.relockAtMs);
		await rerender({ snapshot: { ...page } });
		expect(status).toHaveTextContent('Please unlock');
		vi.setSystemTime(start + 1000);
		await fireEvent(window, new Event('pageshow'));
		await rerender({ snapshot: { ...page } });
		expect(status).toHaveTextContent('Please unlock');
		expect(container.innerHTML).not.toMatch(/Agenda|Decision|00:01:15/);
		expect(screen.queryByRole('list')).toBeNull();
	});

	it('prevents duplicate requests and translates the same live status and focused control', async () => {
		const { onRequest, status, rerender, container } = setup(locked);
		const attempt = Promise.withResolvers<void>();
		onRequest.mockReturnValueOnce(attempt.promise);
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		await rerender({ snapshot: { ...locked } });
		expect(button).toHaveAttribute('aria-disabled', 'true');
		await fireEvent.click(button);
		expect(onRequest).toHaveBeenCalledOnce();
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'zh');
		expect(button).toHaveAccessibleName('解锁分区');
		expect(status).toHaveTextContent('正在处理请求');
		attempt.reject(new Error('hidden-detail'));
		await attempt.promise.catch(() => {});
		await tick();
		expect(status).toHaveTextContent('请您检查访问权限');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'de');
		expect(button).toHaveAccessibleName('Abschnitt entsperren');
		expect(status).toHaveTextContent('Prüfen Sie');
		expect(container.innerHTML).not.toContain('hidden-detail');
		expect(button).toHaveFocus();
		setLocale('en');
		await tick();
		await fireEvent.click(button);
		expect(status).toHaveTextContent('still locked');
		expect(onRequest).toHaveBeenCalledTimes(2);
	});
});
