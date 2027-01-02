import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, fireEvent } from '@testing-library/svelte/svelte5';
import { flushSync, tick } from 'svelte';
import axe from 'axe-core';
import { setLocale, t } from '$lib/i18n';
import MessageList from './MessageList.svelte';
import * as virtualList from './virtualList';
import { getOpenSwipeRowId, setOpenSwipeRowId } from './mailRowSwipe.svelte';
import type { Email, Mailbox } from '$lib/types/jmap';

function makeEmail(overrides: Partial<Email> = {}): Email {
	return {
		id: 'e1',
		threadId: 't1',
		mailboxIds: { mb1: true },
		from: [{ name: 'Alice', email: 'alice@example.com' }],
		subject: 'Hello',
		preview: 'Preview text...',
		receivedAt: '2026-06-14T10:00:00Z',
		hasAttachment: false,
		keywords: { $seen: true },
		...overrides,
	};
}

function makeTag(id: string, name: string): Mailbox {
	return { id, name };
}

function makeThread(overrides: Partial<{ id: string; emails: Email[]; expanded: boolean; muted: boolean }> = {}) {
	return {
		id: overrides.id ?? 't1',
		emails: overrides.emails ?? [makeEmail({ id: 'e1', threadId: overrides.id ?? 't1' })],
		expanded: overrides.expanded ?? false,
		muted: overrides.muted ?? false,
	};
}

describe('MessageList', () => {
	const baseProps = {
		threads: [] as ReturnType<typeof makeThread>[],
		viewMode: 'flat' as const,
		selectedId: null as string | null,
		tags: [] as Mailbox[],
		loading: false,
		loadingMore: false,
		hasMore: false,
		remaining: 0,
		onOpen: vi.fn(),
		onArchive: vi.fn(),
		onStar: vi.fn(),
		onTrash: vi.fn(),
		onToggleThread: vi.fn(),
		onMuteThread: vi.fn(),
		onArchiveThread: vi.fn(),
		onLoadMore: vi.fn(),
	};

	it('renders ListSkeleton when loading', () => {
		const { container, getByRole } = render(MessageList, { ...baseProps, loading: true });
		expect(container.querySelector('.sj-skeleton')).not.toBeNull();
		expect(container.querySelector('.sj-spinner')).toBeNull();
		const status = getByRole('status', { name: 'Loading messages…' });
		expect(status.getAttribute('aria-busy')).toBe('true');
	});

	it('shows EmptyState when list is empty and not loading', () => {
		const { container } = render(MessageList, baseProps);
		expect(container.querySelector('.sj-empty')).not.toBeNull();
		expect(container.textContent).toContain('Nothing here');
	});

	it('in flat mode, renders one MailRow per thread first email', () => {
		const threads = [
			makeThread({ id: 't1', emails: [makeEmail({ id: 'e1', threadId: 't1' })] }),
			makeThread({ id: 't2', emails: [makeEmail({ id: 'e2', threadId: 't2', from: [{ name: 'Bob', email: 'bob@test.com' }] })] }),
		];
		const { container } = render(MessageList, { ...baseProps, threads, viewMode: 'flat' });
		const rows = container.querySelectorAll('.sj-mailrow');
		expect(rows.length).toBe(2);
	});

	it('in threaded mode, single-email threads render as MailRow (no thread header)', () => {
		const threads = [makeThread({ id: 't1', emails: [makeEmail({ id: 'e1', threadId: 't1' })] })];
		const { container } = render(MessageList, { ...baseProps, threads, viewMode: 'threaded' });
		expect(container.querySelector('.sj-mailrow')).not.toBeNull();
		// No thread header for single-email thread
		expect(container.querySelector('.sj-msglist__thread-header')).toBeNull();
	});

	it('in threaded mode, multi-email threads render a thread header', () => {
		const threads = [
			makeThread({
				id: 't1',
				emails: [
					makeEmail({ id: 'e1', threadId: 't1' }),
					makeEmail({ id: 'e2', threadId: 't1', from: [{ name: 'Bob', email: 'bob@test.com' }] }),
				],
				expanded: false,
			}),
		];
		const { container } = render(MessageList, { ...baseProps, threads, viewMode: 'threaded' });
		expect(container.querySelector('.sj-msglist__thread-header')).not.toBeNull();
	});

	it('thread header shows email count', () => {
		const threads = [
			makeThread({
				id: 't1',
				emails: [makeEmail({ id: 'e1' }), makeEmail({ id: 'e2' }), makeEmail({ id: 'e3' })],
			}),
		];
		const { container } = render(MessageList, { ...baseProps, threads, viewMode: 'threaded' });
		const count = container.querySelector('.sj-msglist__thread-count');
		expect(count?.textContent?.trim()).toBe('3');
	});

	it('thread header shows subject of first email', () => {
		const threads = [
			makeThread({
				id: 't1',
				emails: [makeEmail({ id: 'e1', subject: 'Team sync' }), makeEmail({ id: 'e2', subject: 'Re: Team sync' })],
			}),
		];
		const { container } = render(MessageList, { ...baseProps, threads, viewMode: 'threaded' });
		const subject = container.querySelector('.sj-msglist__thread-subject');
		expect(subject?.textContent?.trim()).toBe('Team sync');
	});

	it.each(['smime-encrypted', 'pgp-encrypted'] as const)('withholds the %s subject in both thread states', async cryptoType => {
		const emails = [makeEmail({ cryptoType, subject: 'Protected subject' }), makeEmail({ id: 'e2' })];
		const view = render(MessageList, { ...baseProps, viewMode: 'threaded', threads: [makeThread({ emails })] });
		for (const expanded of [false, true]) {
			if (expanded) await view.rerender({ threads: [makeThread({ emails, expanded })] });
			const header = view.container.querySelector('.sj-msglist__thread-header');
			expect(header).toHaveAttribute('aria-expanded', String(expanded));
			expect(header).toHaveTextContent(t('inbox.encrypted_placeholder'));
			expect(view.container.innerHTML).not.toContain('Protected subject');
		}
	});

	it('ignores consumed and composing keys for grid navigation, thread toggles and row activation', async () => {
		const onOpen = vi.fn();
		const onToggleThread = vi.fn();
		const threads = [makeThread({ expanded: true, emails: [makeEmail(), makeEmail({ id: 'e2' })] })];
		const { container } = render(MessageList, { ...baseProps, threads, viewMode: 'threaded', onOpen, onToggleThread });
		const header = container.querySelector('.sj-msglist__thread-header')!;
		const subject = container.querySelector('.sj-mailrow__subject')!;
		for (const [target, key] of [[header, 'j'], [header, 'Enter'], [subject, ' ']] as const) {
			await fireEvent.keyDown(target, { key, isComposing: true });
			await fireEvent.keyDown(target, { key, keyCode: 229 });
			const consumed = new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true });
			consumed.preventDefault();
			target.dispatchEvent(consumed);
		}
		expect(onOpen).not.toHaveBeenCalled();
		expect(onToggleThread).not.toHaveBeenCalled();
		await fireEvent.keyDown(header, { key: 'j' });
		expect(onOpen).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ id: 'e1' }));
	});

	it('clicking thread header calls onToggleThread', async () => {
		const onToggleThread = vi.fn();
		const threads = [
			makeThread({ id: 't1', emails: [makeEmail({ id: 'e1' }), makeEmail({ id: 'e2' })] }),
		];
		const { container } = render(MessageList, {
			...baseProps,
			threads,
			viewMode: 'threaded',
			onToggleThread,
		});
		const header = container.querySelector('.sj-msglist__thread-header') as HTMLElement;
		await fireEvent.click(header);
		expect(onToggleThread).toHaveBeenCalledWith('t1');
	});

	it('mute button in thread header calls onMuteThread', async () => {
		const onMuteThread = vi.fn();
		const threads = [
			makeThread({ id: 't1', emails: [makeEmail({ id: 'e1' }), makeEmail({ id: 'e2' })], muted: false }),
		];
		const { container } = render(MessageList, {
			...baseProps,
			threads,
			viewMode: 'threaded',
			onMuteThread,
		});
		const muteBtn = container.querySelector('[aria-label="Mute thread"]') as HTMLButtonElement;
		expect(muteBtn).not.toBeNull();
		await fireEvent.click(muteBtn);
		expect(onMuteThread).toHaveBeenCalledWith('t1');
	});

	it('expanded thread renders child emails', () => {
		const threads = [
			makeThread({
				id: 't1',
				emails: [makeEmail({ id: 'e1' }), makeEmail({ id: 'e2' })],
				expanded: true,
			}),
		];
		const { container } = render(MessageList, { ...baseProps, threads, viewMode: 'threaded' });
		const childRows = container.querySelectorAll('.sj-msglist__child .sj-mailrow');
		expect(childRows.length).toBe(2);
	});

	it('hasMore shows load-more button calling onLoadMore', async () => {
		const onLoadMore = vi.fn();
		const threads = [makeThread()];
		const { container } = render(MessageList, {
			...baseProps,
			threads,
			hasMore: true,
			remaining: 50,
			onLoadMore,
		});
		const btn = container.querySelector('.sj-msglist__load-more') as HTMLButtonElement;
		expect(btn).not.toBeNull();
		await fireEvent.click(btn);
		expect(onLoadMore).toHaveBeenCalled();
	});

	it('load-more button shows "Loading..." when loadingMore', () => {
		const threads = [makeThread()];
		const { container } = render(MessageList, {
			...baseProps,
			threads,
			hasMore: true,
			loadingMore: true,
			remaining: 50,
		});
		const btn = container.querySelector('.sj-msglist__load-more') as HTMLButtonElement;
		expect(btn?.textContent).toContain('Loading');
		expect(btn?.hasAttribute('disabled')).toBe(true);
	});

	it('separates pinned from unpinned threads with a divider', () => {
		const threads = [
			makeThread({ id: 'tp', emails: [makeEmail({ id: 'ep', pinnedAt: '2026-01-01T00:00:00Z' })] }),
			makeThread({ id: 'tu', emails: [makeEmail({ id: 'eu' })] }),
		];
		const { container } = render(MessageList, { ...baseProps, threads, viewMode: 'flat' });
		expect(container.querySelector('.sj-msglist__divider')).not.toBeNull();
	});

	it('no divider when only one group has threads', () => {
		const threads = [makeThread({ id: 't1', emails: [makeEmail({ id: 'e1' })] })];
		const { container } = render(MessageList, { ...baseProps, threads, viewMode: 'flat' });
		expect(container.querySelector('.sj-msglist__divider')).toBeNull();
	});

	it('maps shared-mail work state to both flat rows and collapsed thread headers', () => {
		const flat = render(MessageList, {
			...baseProps,
			threads: [makeThread({ id: 't1' })],
			workByThread: { t1: { id: 't1', threadId: 't1', status: 'owned', assigneeUserId: '7', dueAt: null, generation: '1' } },
		});
		expect(flat.container.querySelector('.sj-mailrow__work')?.textContent).toContain('Owned');
		flat.unmount();

		const threaded = render(MessageList, {
			...baseProps,
			viewMode: 'threaded',
			threads: [makeThread({ id: 't1', emails: [makeEmail({ id: 'e1' }), makeEmail({ id: 'e2' })] })],
			workByThread: { t1: { id: 't1', threadId: 't1', status: 'done', assigneeUserId: '7', dueAt: null, generation: '2' } },
		});
		expect(threaded.container.querySelector('.sj-msglist__work')?.textContent).toContain('Done');
	});
});

describe('MessageList tour anchor', () => {
	it('tags exactly one row with data-tour="organize" and it is the first .sj-mailrow', () => {
		const threads = [
			makeThread({ id: 't1', emails: [makeEmail({ id: 'e1', threadId: 't1' })] }),
			makeThread({ id: 't2', emails: [makeEmail({ id: 'e2', threadId: 't2', from: [{ name: 'Bob', email: 'bob@test.com' }] })] }),
		];
		const basePropsLocal = {
			threads,
			viewMode: 'flat' as const,
			selectedId: null as string | null,
			tags: [] as Mailbox[],
			loading: false,
			loadingMore: false,
			hasMore: false,
			remaining: 0,
			onOpen: vi.fn(),
			onArchive: vi.fn(),
			onStar: vi.fn(),
			onTrash: vi.fn(),
			onToggleThread: vi.fn(),
			onMuteThread: vi.fn(),
			onArchiveThread: vi.fn(),
			onLoadMore: vi.fn(),
		};
		const { container } = render(MessageList, basePropsLocal);
		const tagged = container.querySelectorAll('[data-tour="organize"]');
		expect(tagged.length).toBe(1);
		expect(container.querySelector('.sj-mailrow')).toBe(tagged[0]);
	});
});

describe('MessageList virtualization, keyboard nav & accessibility (#625)', () => {
	afterEach(() => {
		delete document.documentElement.dataset.density;
		setOpenSwipeRowId(null);
		setLocale('en');
		vi.restoreAllMocks();
		vi.unstubAllGlobals();
	});

	function makeLargeList(count: number) {
		return Array.from({ length: count }, (_, i) =>
			makeThread({
				id: `t-${i}`,
				emails: [
					makeEmail({
						id: `e-${i}`,
						threadId: `t-${i}`,
						subject: `Message ${i}`,
						from: [{ name: `Sender ${i}`, email: `sender${i}@example.com` }],
					}),
				],
			}),
		);
	}

	const baseProps = {
		threads: [] as ReturnType<typeof makeThread>[],
		viewMode: 'flat' as const,
		selectedId: null as string | null,
		tags: [] as Mailbox[],
		loading: false,
		loadingMore: false,
		hasMore: false,
		remaining: 0,
		onOpen: vi.fn(),
		onArchive: vi.fn(),
		onStar: vi.fn(),
		onTrash: vi.fn(),
		onToggleThread: vi.fn(),
		onMuteThread: vi.fn(),
		onArchiveThread: vi.fn(),
		onLoadMore: vi.fn(),
	};

	it('windows a 10,000-row mailbox to a bounded DOM slice and updates on scroll', async () => {
		const threads = makeLargeList(10_000);
		const { container } = render(MessageList, {
			...baseProps,
			threads,
			overscan: 4,
		});

		const grid = container.querySelector('.sj-msglist__scroll') as HTMLDivElement;
		expect(grid.getAttribute('role')).toBe('grid');
		expect(grid.getAttribute('aria-rowcount')).toBe('10000');

		// Only visible + overscan rows are mounted — never all 10,000.
		const initialRows = container.querySelectorAll('.sj-mailrow');
		expect(initialRows.length).toBeGreaterThan(0);
		expect(initialRows.length).toBeLessThan(30);
		expect(container.querySelector('[role="row"]')?.getAttribute('aria-rowindex')).toBe('1');

		// Scroll halfway down (row 5000 * 84px = 420,000px).
		setOpenSwipeRowId('e-0');
		grid.scrollTop = 5_000 * 84;
		await fireEvent.scroll(grid);
		await tick();

		expect(getOpenSwipeRowId()).toBeNull();
		const midRows = container.querySelectorAll('.sj-mailrow');
		expect(midRows.length).toBeGreaterThan(0);
		expect(midRows.length).toBeLessThan(30);
		const mountedIndices = Array.from(container.querySelectorAll('[role="row"]')).map((el) =>
			Number(el.getAttribute('aria-rowindex')),
		);
		expect(mountedIndices).toContain(5001);
		// Top and bottom spacers keep total scrollable geometry intact.
		const spacers = container.querySelectorAll('.sj-msglist__spacer');
		expect(spacers.length).toBe(2);
	});

	it('supports compact and comfortable densities including live data-density mutations without scroll jump', async () => {
		const threads = makeLargeList(500);
		const { container } = render(MessageList, {
			...baseProps,
			threads,
		});

		const grid = container.querySelector('.sj-msglist__scroll') as HTMLDivElement;
		// Scroll to row 200 in comfortable density (200 * 84 = 16,800px).
		grid.scrollTop = 200 * 84;
		await fireEvent.scroll(grid);
		await tick();
		expect(container.querySelector('[data-vindex="200"]')).not.toBeNull();

		// Toggle <html data-density="compact"> -> MutationObserver updates density and re-anchors row 200.
		document.documentElement.dataset.density = 'compact';
		await new Promise((r) => setTimeout(r, 0));
		await tick();

		// Row 200 remains mounted and scrollTop re-anchored from 16,800 to 200 * 64 = 12,800.
		expect(grid.scrollTop).toBe(200 * 64);
		expect(container.querySelector('[data-vindex="200"]')).not.toBeNull();
	});

	it('adjusts scrollTop without jump when a measured row above viewport changes height via ResizeObserver', async () => {
		const observed = installResizeObserverStub();

		const threads = makeLargeList(200);
		const { container } = render(MessageList, {
			...baseProps,
			threads,
			overscan: 6,
		});
		const grid = container.querySelector('.sj-msglist__scroll') as HTMLDivElement;
		Object.defineProperty(grid, 'clientHeight', { value: 500, configurable: true });
		// Trigger container ResizeObserver callback
		const gridCb = observed.get(grid);
		gridCb?.([], {} as ResizeObserver);

		// Scroll down so overscan row 96 is mounted above scrollTop (100 * 84 = 8400).
		grid.scrollTop = 100 * 84;
		await fireEvent.scroll(grid);
		await tick();

		const aboveRow = container.querySelector('[data-vindex="96"]') as HTMLElement;
		expect(aboveRow).not.toBeNull();
		const rowCb = observed.get(aboveRow);
		expect(rowCb).toBeDefined();

		// Report row 96 as 104px tall (+20px over 84px estimate).
		reportHeights(rowCb!, [aboveRow, 104, 104]);
		await tick();

		// Scroll offset compensated by +20px so visible row 100 stays locked in place.
		expect(grid.scrollTop).toBe(100 * 84 + 20);
	});

	it('renders date/group headers and expanded threads without scroll jump', async () => {
		const now = new Date();
		const yesterday = new Date(now.getTime() - 86_400_000);
		const threads = [
			makeThread({
				id: 'tp',
				emails: [makeEmail({ id: 'ep', threadId: 'tp', pinnedAt: now.toISOString(), receivedAt: now.toISOString() })],
			}),
			makeThread({
				id: 't-multi',
				emails: [
					makeEmail({ id: 'em1', threadId: 't-multi', subject: 'Multi thread', receivedAt: now.toISOString() }),
					makeEmail({ id: 'em2', threadId: 't-multi', subject: 'Re: Multi thread', receivedAt: now.toISOString() }),
				],
				expanded: false,
			}),
			...Array.from({ length: 40 }, (_, i) =>
				makeThread({
					id: `tu-${i}`,
					emails: [makeEmail({ id: `eu-${i}`, threadId: `tu-${i}`, receivedAt: yesterday.toISOString() })],
				}),
			),
		];

		const { container, rerender } = render(MessageList, {
			...baseProps,
			threads,
			viewMode: 'threaded',
			groupByDate: true,
		});

		const headers = Array.from(container.querySelectorAll('.sj-msglist__group-label')).map((el) =>
			el.textContent?.trim(),
		);
		expect(headers).toContain('Pinned');
		expect(headers).toContain('Today');
		expect(headers).toContain('Yesterday');

		// Scroll down to row 20, then expand the thread above the viewport -> anchor preserves scroll.
		const grid = container.querySelector('.sj-msglist__scroll') as HTMLDivElement;
		grid.scrollTop = 1600;
		await fireEvent.scroll(grid);
		await tick();
		const beforeScroll = grid.scrollTop;

		const expandedThreads = threads.map((t) => (t.id === 't-multi' ? { ...t, expanded: true } : t));
		await rerender({
			...baseProps,
			threads: expandedThreads,
			viewMode: 'threaded',
			groupByDate: true,
		});
		await tick();

		// Expanding 2 child rows above viewport shifted scrollTop by +168px (2 * 84px) so visible row didn't jump.
		expect(grid.scrollTop).toBe(beforeScroll + 2 * 84);
	});

	it('keyboard navigation (Arrow/j/k/Home/End/PageUp/PageDown) keeps focus and selection synced via scrollToIndex', async () => {
		const onOpen = vi.fn();
		const threads = makeLargeList(500);
		const { container, component } = render(MessageList, {
			...baseProps,
			threads,
			onOpen,
		});

		const grid = container.querySelector('.sj-msglist__scroll') as HTMLDivElement;

		// ArrowDown moves from index 0 -> 1
		await fireEvent.keyDown(grid, { key: 'ArrowDown' });
		await tick();
		expect(onOpen).toHaveBeenLastCalledWith(expect.objectContaining({ id: 'e-1' }));
		expect(document.activeElement?.getAttribute('aria-label')).toContain('Message 1');

		// 'j' moves 1 -> 2
		await fireEvent.keyDown(grid, { key: 'j' });
		await tick();
		expect(onOpen).toHaveBeenLastCalledWith(expect.objectContaining({ id: 'e-2' }));

		// 'k' moves 2 -> 1
		await fireEvent.keyDown(grid, { key: 'k' });
		await tick();
		expect(onOpen).toHaveBeenLastCalledWith(expect.objectContaining({ id: 'e-1' }));

		// ArrowUp moves 1 -> 0
		await fireEvent.keyDown(grid, { key: 'ArrowUp' });
		await tick();
		expect(onOpen).toHaveBeenLastCalledWith(expect.objectContaining({ id: 'e-0' }));

		// PageDown jumps roughly one viewport
		await fireEvent.keyDown(grid, { key: 'PageDown' });
		await tick();
		const afterPageDownId = onOpen.mock.calls.at(-1)?.[0]?.id as string;
		expect(Number(afterPageDownId.replace('e-', ''))).toBeGreaterThanOrEqual(5);

		// PageUp jumps back toward top
		await fireEvent.keyDown(grid, { key: 'PageUp' });
		await tick();
		expect(onOpen).toHaveBeenLastCalledWith(expect.objectContaining({ id: 'e-0' }));

		// End jumps all the way to off-screen row 499, scrolls it into view, selects & focuses it
		await fireEvent.keyDown(grid, { key: 'End' });
		await tick();
		expect(onOpen).toHaveBeenLastCalledWith(expect.objectContaining({ id: 'e-499' }));
		expect(grid.scrollTop).toBeGreaterThan(30_000);
		expect(container.querySelector('[data-vindex="499"]')).not.toBeNull();
		expect(document.activeElement?.getAttribute('aria-label')).toContain('Message 499');

		// Home jumps back to row 0
		await fireEvent.keyDown(grid, { key: 'Home' });
		await tick();
		expect(onOpen).toHaveBeenLastCalledWith(expect.objectContaining({ id: 'e-0' }));
		expect(grid.scrollTop).toBe(0);
		expect(document.activeElement?.getAttribute('aria-label')).toContain('Message 0');

		// Modifier keys and unrelated keys (e.g. '/' for in-app full-list search) are not intercepted
		const callCountBefore = onOpen.mock.calls.length;
		await fireEvent.keyDown(grid, { key: 'j', ctrlKey: true });
		await fireEvent.keyDown(grid, { key: '/' });
		expect(onOpen.mock.calls.length).toBe(callCountBefore);

		// Exported scrollToIndex method works imperatively
		component.scrollToIndex(300, 'start');
		await tick();
		expect(grid.scrollTop).toBe(300 * 84);
		expect(container.querySelector('[data-vindex="300"]')).not.toBeNull();
	});

	it('keeps the tab stop and keyboard origin on the same message after reordering', async () => {
		const threads = makeLargeList(3);
		const props = { ...baseProps, threads, selectedId: 'e-1', onOpen: vi.fn() };
		const { container, rerender } = render(MessageList, props);
		const grid = container.querySelector<HTMLElement>('[role="grid"]')!;
		await rerender({ ...props, threads: [threads[1], threads[0], threads[2]] });
		expect(rowAt(grid, 0).querySelector('.sj-mailrow__subject')).toHaveAttribute('tabindex', '0');
		grid.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true }));
		expect(props.onOpen).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ id: 'e-0' }));
		await rerender({ ...props, selectedId: 'e-0' });
		await tick();
		expect(rowAt(grid, 0).querySelector('.sj-mailrow__subject')).toHaveFocus();
	});

	it.each(['loading', 'empty'])('drops the active row when the grid is retired for %s', async phase => {
		const props = { ...baseProps, threads: makeLargeList(3), onOpen: vi.fn() };
		const { container, rerender } = render(MessageList, props);
		const tabStop = () => container.querySelector('.sj-mailrow__subject[tabindex="0"]');
		await fireEvent.keyDown(container.querySelector<HTMLElement>('[role="grid"]')!, { key: 'ArrowDown' });
		expect(tabStop()).toHaveAccessibleName(/Message 1/);
		await rerender(phase === 'loading' ? { ...props, loading: true } : baseProps);
		await rerender(props);
		expect(tabStop()).toHaveAccessibleName(/Message 0/);
	});

	it('syncs scroll position when selectedId changes externally to an off-screen row', async () => {
		const threads = makeLargeList(500);
		const { container, rerender } = render(MessageList, {
			...baseProps,
			threads,
			selectedId: 'e-0',
		});

		const grid = container.querySelector('.sj-msglist__scroll') as HTMLDivElement;
		expect(grid.scrollTop).toBe(0);

		await rerender({
			...baseProps,
			threads,
			selectedId: 'e-400',
		});
		await tick();

		expect(grid.scrollTop).toBeGreaterThan(30_000);
		const selectedRow = container.querySelector('[data-vindex="400"]');
		expect(selectedRow).not.toBeNull();
		expect(selectedRow?.getAttribute('aria-selected')).toBe('true');
		expect(selectedRow?.getAttribute('aria-rowindex')).toBe('401');
	});

	it('preserves thread header keyboard toggle, archive button, focus tabs, and action facade', async () => {
		const actions = {
			onOpen: vi.fn(),
			onArchive: vi.fn(),
			onStar: vi.fn(),
			onTrash: vi.fn(),
			onToggleRead: vi.fn(),
			onToggleThread: vi.fn(),
			onMuteThread: vi.fn(),
			onArchiveThread: vi.fn(),
			onLoadMore: vi.fn(),
			onCancelScheduled: vi.fn(),
			onMoveFocus: vi.fn(),
			onSnooze: vi.fn(),
		};
		const onFocusTab = vi.fn();
		const threads = [
			makeThread({
				id: 'tm',
				emails: [
					makeEmail({ id: 'em1', threadId: 'tm', mailboxIds: { other: true } }),
					makeEmail({ id: 'em2', threadId: 'tm' }),
				],
				expanded: false,
			}),
			makeThread({
				id: 'ts',
				emails: [makeEmail({ id: 'es1', threadId: 'ts', mailboxIds: { tag1: true, other: true } })],
			}),
		];

		const { container } = render(MessageList, {
			threads,
			viewMode: 'threaded',
			selectedId: 'es1',
			tags: [makeTag('tag1', 'Finance')],
			loading: false,
			loadingMore: false,
			hasMore: false,
			remaining: 0,
			actions,
			scheduledTimes: { es1: '2026-06-15T09:00:00Z' },
			otherTagId: 'other',
			focusTab: 'focused',
			otherUnread: 3,
			onFocusTab,
		});

		// Focus tabs wire onFocusTab
		const otherTab = container.querySelectorAll('[role="tab"]')[1] as HTMLButtonElement;
		await fireEvent.click(otherTab);
		expect(onFocusTab).toHaveBeenCalledWith('other');

		// Thread header Enter/Space toggles thread and Archive thread button calls onArchiveThread
		const threadHeader = container.querySelector('.sj-msglist__thread-header') as HTMLElement;
		expect(threadHeader.getAttribute('aria-expanded')).toBe('false');
		await fireEvent.keyDown(threadHeader, { key: 'Enter' });
		expect(actions.onToggleThread).toHaveBeenCalledWith('tm');

		const archiveThreadBtn = container.querySelector('[aria-label="Archive thread"]') as HTMLButtonElement;
		await fireEvent.click(archiveThreadBtn);
		expect(actions.onArchiveThread).toHaveBeenCalledWith('tm');

		// Row actions propagate through facade
		const row = container.querySelector('.sj-mailrow') as HTMLElement;
		await fireEvent.click(row.querySelector('.sj-mailrow__subject')!);
		expect(actions.onOpen).toHaveBeenCalledWith(expect.objectContaining({ id: 'es1' }));
		await fireEvent.click(row.querySelector('[aria-label="Archive"]') as HTMLButtonElement);
		expect(actions.onArchive).toHaveBeenCalled();
		await fireEvent.click(row.querySelector('[aria-label="Star"]') as HTMLButtonElement);
		expect(actions.onStar).toHaveBeenCalled();
		await fireEvent.click(row.querySelector('[aria-label="Trash"]') as HTMLButtonElement);
		expect(actions.onTrash).toHaveBeenCalled();
		await fireEvent.click(row.querySelector('[aria-label="Move to Focused"]') as HTMLButtonElement);
		expect(actions.onMoveFocus).toHaveBeenCalledWith(expect.objectContaining({ id: 'es1' }), true);
		await fireEvent.click(row.querySelector('[aria-label="Cancel send"]') as HTMLButtonElement);
		expect(actions.onCancelScheduled).toHaveBeenCalledWith('es1');
	});

	it('produces zero ARIA grid/row/attribute violations in axe-core', async () => {
		const threads = makeLargeList(50);
		const { container } = render(MessageList, {
			...baseProps,
			threads,
			selectedId: 'e-1',
			groupByDate: true,
		});

		const results = await axe.run(container, {
			runOnly: {
				type: 'rule',
				values: [
					'aria-allowed-attr',
					'aria-conditional-attr',
					'aria-required-attr',
					'aria-required-children',
					'aria-required-parent',
					'aria-roles',
					'aria-valid-attr',
					'aria-valid-attr-value',
					'nested-interactive',
				],
			},
		});
		expect(results.violations).toEqual([]);
	});

	it('lets keyboard users mute a thread without toggling it or nesting controls', async () => {
		const onToggleThread = vi.fn();
		const onMuteThread = vi.fn();
		const { container, getByRole } = render(MessageList, {
			...baseProps,
			threads: [makeThread({
				id: 't1', emails: [makeEmail({ id: 'e1' }), makeEmail({ id: 'e2' })],
			})],
			viewMode: 'threaded',
			onToggleThread, onMuteThread,
		});
		const mute = getByRole('button', { name: 'Mute thread' });
		await fireEvent.keyDown(mute, { key: 'Enter' });
		await fireEvent.click(mute);
		expect(onMuteThread).toHaveBeenCalledWith('t1');
		expect(onToggleThread).not.toHaveBeenCalled();
		const results = await axe.run(container, { runOnly: ['nested-interactive'] });
		expect(results.violations).toEqual([]);
	});

	it('resets scrollTop cleanly on loading remount and disjoint folder/filter transitions', async () => {
		const inboxThreads = makeLargeList(300);
		const { container, rerender } = render(MessageList, {
			...baseProps,
			threads: inboxThreads,
		});

		const grid1 = container.querySelector('.sj-msglist__scroll') as HTMLDivElement;
		grid1.scrollTop = 200 * 84;
		await fireEvent.scroll(grid1);
		await tick();
		expect(container.querySelector('[data-vindex="200"]')).not.toBeNull();

		// Transition through loading=true -> loading=false (unmounts and remounts scrollEl)
		await rerender({ ...baseProps, threads: inboxThreads, loading: true });
		await tick();
		expect(container.querySelector('.sj-msglist__scroll')).toBeNull();

		const sentThreads = Array.from({ length: 200 }, (_, i) =>
			makeThread({
				id: `sent-${i}`,
				emails: [makeEmail({ id: `se-${i}`, threadId: `sent-${i}`, subject: `Sent ${i}` })],
			}),
		);
		await rerender({ ...baseProps, threads: sentThreads, loading: false });
		await tick();

		const grid2 = container.querySelector('.sj-msglist__scroll') as HTMLDivElement;
		expect(grid2.scrollTop).toBe(0);
		expect(container.querySelector('[data-vindex="0"]')).not.toBeNull();

		// Direct disjoint filter switch (without loading phase) resets scroll to 0
		grid2.scrollTop = 100 * 84;
		await fireEvent.scroll(grid2);
		await tick();
		expect(container.querySelector('[data-vindex="100"]')).not.toBeNull();

		const filteredThreads = Array.from({ length: 50 }, (_, i) =>
			makeThread({
				id: `flt-${i}`,
				emails: [makeEmail({ id: `fe-${i}`, threadId: `flt-${i}`, subject: `Filtered ${i}` })],
			}),
		);
		await rerender({ ...baseProps, threads: filteredThreads, loading: false });
		await tick();

		expect(grid2.scrollTop).toBe(0);
		expect(container.querySelector('[data-vindex="0"]')).not.toBeNull();
	});

	it('renders interleaved non-chronological groupByDate headers without duplicate keys and respects i18n locale', async () => {
		setLocale('zh');
		const now = new Date();
		const old = new Date(now.getTime() - 20 * 86_400_000);
		const threads = [
			makeThread({ id: 'tp', emails: [makeEmail({ id: 'ep', pinnedAt: now.toISOString(), receivedAt: now.toISOString() })] }),
			makeThread({ id: 't1', emails: [makeEmail({ id: 'e1', subject: 'A', receivedAt: now.toISOString() })] }),
			makeThread({ id: 't2', emails: [makeEmail({ id: 'e2', subject: 'B', receivedAt: old.toISOString() })] }),
			makeThread({ id: 't3', emails: [makeEmail({ id: 'e3', subject: 'C', receivedAt: now.toISOString() })] }),
			makeThread({ id: 't4', emails: [makeEmail({ id: 'e4', subject: 'D', receivedAt: old.toISOString() })] }),
		];

		const { container } = render(MessageList, {
			...baseProps,
			threads,
			groupByDate: true,
		});

		const labels = Array.from(container.querySelectorAll('.sj-msglist__group-label')).map((el) =>
			el.textContent?.trim(),
		);
		expect(labels).toEqual(['置顶', '今天', '更早', '今天', '更早']);
	});

	it('keeps a tabbable tabindex="0" row mounted when effectiveActiveIndex scrolls off-screen', async () => {
		const threads = makeLargeList(500);
		const { container } = render(MessageList, {
			...baseProps,
			threads,
			selectedId: 'e-0',
		});

		const grid = container.querySelector('.sj-msglist__scroll') as HTMLDivElement;
		expect(container.querySelectorAll('.sj-mailrow__subject[tabindex="0"]').length).toBe(1);

		// Scroll far past index 0 so active row 0 unmounts
		grid.scrollTop = 250 * 84;
		await fireEvent.scroll(grid);
		await tick();

		expect(container.querySelector('[data-vindex="0"]')).toBeNull();
		const tabbableRows = container.querySelectorAll('.sj-mailrow__subject[tabindex="0"]');
		expect(tabbableRows.length).toBe(1);
	});

	function installResizeObserverStub() {
		const observed = new Map<Element, ResizeObserverCallback>();
		class MockResizeObserver {
			cb: ResizeObserverCallback;
			constructor(cb: ResizeObserverCallback) {
				this.cb = cb;
			}
			observe(el: Element) {
				observed.set(el, this.cb);
			}
			unobserve(el: Element) {
				if (observed.get(el) === this.cb) observed.delete(el);
			}
			disconnect() {
				for (const el of observed.keys()) this.unobserve(el);
			}
		}
		vi.stubGlobal('ResizeObserver', MockResizeObserver);
		return observed;
	}

	function reportHeights(callback: ResizeObserverCallback, ...rows: [Element, number, number?][]) {
		const entries = rows.map(([target, height, borderHeight]) => ({
			target,
			contentRect: new DOMRect(0, 0, 320, height),
			borderBoxSize: borderHeight === undefined ? [] : [{ blockSize: borderHeight, inlineSize: 320 }],
		} as unknown as ResizeObserverEntry));
		callback(entries, {} as ResizeObserver);
	}

	function rowAt(container: HTMLElement, index: number) {
		const row = container.querySelector<HTMLElement>(`[data-vindex="${index}"]`);
		if (!row) throw new Error(`Expected mounted row ${index}`);
		return row;
	}

	async function setListViewport(
		container: HTMLElement,
		observed: Map<Element, ResizeObserverCallback>,
		height: number,
		scrollTop: number,
	) {
		const grid = container.querySelector('.sj-msglist__scroll') as HTMLDivElement;
		Object.defineProperty(grid, 'clientHeight', { value: height, configurable: true });
		observed.get(grid)?.([], {} as ResizeObserver);
		grid.scrollTop = scrollTop;
		await fireEvent.scroll(grid);
		await tick();
	}

	async function resizeListViewport(
		grid: HTMLElement,
		observed: Map<Element, ResizeObserverCallback>,
		height: number,
	) {
		Object.defineProperty(grid, 'clientHeight', { value: height, configurable: true });
		observed.get(grid)!([], {} as ResizeObserver);
		await tick();
	}

	it('keeps the End selection focused when the viewport shrinks and uses the new page size', async () => {
		const observed = installResizeObserverStub();
		const props = { ...baseProps, threads: makeLargeList(100), overscan: 0, onOpen: vi.fn() };
		const { container, rerender } = render(MessageList, props);
		const grid = container.querySelector<HTMLElement>('[role="grid"]')!;
		await setListViewport(container, observed, 8 * 84, 0);
		await fireEvent.keyDown(grid, { key: 'End' });
		await rerender({ ...props, selectedId: 'e-99' });
		const subject = rowAt(grid, 99).querySelector<HTMLButtonElement>('.sj-mailrow__subject')!;
		expect(document.activeElement).toBe(subject);
		expect(grid.scrollTop).toBe(92 * 84);

		await resizeListViewport(grid, observed, 2 * 84);
		expect(grid.scrollTop).toBe(98 * 84);
		expect(document.activeElement).toBe(subject);
		expect(subject.tabIndex).toBe(0);
		expect(rowAt(grid, 99).getAttribute('aria-selected')).toBe('true');
		expect(props.onOpen).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ id: 'e-99' }));

		await fireEvent.keyDown(subject, { key: 'PageUp' });
		await tick();
		expect(props.onOpen).toHaveBeenLastCalledWith(expect.objectContaining({ id: 'e-97' }));
		expect(document.activeElement).toBe(rowAt(grid, 97).querySelector('.sj-mailrow__subject'));
	});

	it('replaces the End jump on a click-only selection without a preceding focus event', async () => {
		const observed = installResizeObserverStub();
		const props = { ...baseProps, threads: makeLargeList(100), overscan: 0, onOpen: vi.fn() };
		const { container, rerender } = render(MessageList, props);
		const grid = container.querySelector<HTMLElement>('[role="grid"]')!;
		await resizeListViewport(grid, observed, 8 * 84);
		await fireEvent.keyDown(grid, { key: 'End' });
		await rerender({ ...props, selectedId: 'e-99' });
		const previous = rowAt(grid, 99).querySelector('.sj-mailrow__subject');
		const clicked = rowAt(grid, 92).querySelector<HTMLButtonElement>('.sj-mailrow__subject')!;
		await fireEvent.click(clicked);
		expect(document.activeElement).toBe(previous);
		expect(props.onOpen).toHaveBeenLastCalledWith(expect.objectContaining({ id: 'e-92' }));
		await rerender({ ...props, selectedId: 'e-92' });

		await resizeListViewport(grid, observed, 2 * 84);
		expect(grid.scrollTop).toBe(92 * 84);
		expect(rowAt(grid, 92).getAttribute('aria-selected')).toBe('true');
		expect(clicked.tabIndex).toBe(0);
		expect(props.onOpen).toHaveBeenCalledTimes(2);
	});

	it('reveals the focused subject inside a row taller than the resized grid', async () => {
		const observed = installResizeObserverStub();
		const props = { ...baseProps, threads: makeLargeList(2), onOpen: vi.fn() };
		const { container, rerender } = render(MessageList, props);
		const grid = container.querySelector<HTMLElement>('[role="grid"]')!;
		await resizeListViewport(grid, observed, 2 * 84);
		const subject = rowAt(grid, 1).querySelector<HTMLButtonElement>('.sj-mailrow__subject')!;
		vi.spyOn(grid, 'getBoundingClientRect').mockImplementation(() => new DOMRect(0, 10, 320, grid.clientHeight));
		vi.spyOn(subject, 'getBoundingClientRect').mockImplementation(
			() => new DOMRect(0, 10 + 84 + 55 - grid.scrollTop, 320, 24),
		);

		await fireEvent.keyDown(grid, { key: 'ArrowDown' });
		await rerender({ ...props, selectedId: 'e-1' });
		expect(document.activeElement).toBe(subject);
		await resizeListViewport(grid, observed, 40);
		expect(subject.getBoundingClientRect().top).toBeGreaterThanOrEqual(10);
		expect(subject.getBoundingClientRect().bottom).toBeLessThanOrEqual(50);
		const offset = grid.scrollTop;
		await fireEvent.keyDown(subject, { key: 'End' });
		await tick();
		expect(grid.scrollTop).toBe(offset);
		expect(document.activeElement).toBe(subject);
		expect(props.onOpen).toHaveBeenCalledTimes(1);
	});

	it('realigns a restored selection when a new grid reports its first viewport', async () => {
		const observed = installResizeObserverStub();
		const props = { ...baseProps, threads: makeLargeList(100), overscan: 0, selectedId: 'e-80' };
		const { container, rerender } = render(MessageList, props);
		await rerender({ ...props, loading: true });
		await rerender(props);
		const grid = container.querySelector<HTMLElement>('[role="grid"]')!;
		await resizeListViewport(grid, observed, 2 * 84);
		expect(grid.scrollTop).toBe(79 * 84);
		expect(rowAt(grid, 80).getAttribute('aria-selected')).toBe('true');
		expect(rowAt(grid, 80).querySelector('.sj-mailrow__subject')?.getAttribute('tabindex')).toBe('0');
	});

	it('adjusts a centered jump for measured heights until the user scrolls away', async () => {
		const observed = installResizeObserverStub();
		const onOpen = vi.fn();
		const { container, component } = render(MessageList, {
			...baseProps, threads: makeLargeList(100), overscan: 0, onOpen,
		});
		const grid = container.querySelector<HTMLElement>('[role="grid"]')!;
		await setListViewport(container, observed, 3 * 84, 0);
		component.scrollToIndex(40, 'center');
		await tick();
		expect(grid.scrollTop).toBe(39 * 84);
		const above = rowAt(grid, 39);
		reportHeights(observed.get(above)!, [above, 168]);
		await tick();
		expect(grid.scrollTop).toBe(40 * 84);
		expect(rowAt(grid, 40).getAttribute('aria-selected')).toBe('false');

		grid.scrollTop = 10 * 84;
		await fireEvent.scroll(grid);
		await resizeListViewport(grid, observed, 2 * 84);
		expect(grid.scrollTop).toBe(10 * 84);
		expect(grid.querySelector('[data-vindex="40"]')).toBeNull();
		expect(onOpen).not.toHaveBeenCalled();
	});

	it('releases a previous jump when a different visible row takes focus', async () => {
		const observed = installResizeObserverStub();
		const { container, component } = render(MessageList, {
			...baseProps, threads: makeLargeList(100), overscan: 0,
		});
		const grid = container.querySelector<HTMLElement>('[role="grid"]')!;
		await resizeListViewport(grid, observed, 3 * 84);
		component.scrollToIndex(40, 'center');
		await tick();
		const sender = rowAt(grid, 39).querySelector<HTMLButtonElement>('.sj-person-card__trigger')!;
		sender.focus();
		await resizeListViewport(grid, observed, 84);
		expect(grid.scrollTop).toBe(39 * 84);
		expect(document.activeElement).toBe(sender);
	});

	it('builds one layout for newly mounted rows on a large jump without a ResizeObserver', async () => {
		vi.stubGlobal('ResizeObserver', undefined);
		vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockImplementation(function (this: HTMLElement) {
			return new DOMRect(0, 0, 320, this.dataset.vkey ? 92 : 0);
		});
		const layouts = vi.spyOn(virtualList, 'buildVirtualLayout');
		const { component, container } = render(MessageList, {
			...baseProps, threads: makeLargeList(10_000), overscan: 0,
		});
		await tick();
		const grid = container.querySelector<HTMLElement>('[role="grid"]')!;
		layouts.mockClear();
		component.scrollToIndex(500, 'start');
		flushSync();
		expect(layouts).not.toHaveBeenCalled();
		await tick();
		// The 600px fallback mounts eight 84px estimates, then seven measured rows.
		expect(layouts).toHaveBeenCalledTimes(1);
		expect(grid.scrollTop).toBe(500 * 84 + 8 * (92 - 84));
		expect(grid.querySelectorAll('[role="row"]')).toHaveLength(7);
		expect(rowAt(grid, 500).getAttribute('aria-rowindex')).toBe('501');
		component.scrollToIndex(507, 'start');
		expect(grid.scrollTop).toBe(500 * 84 + 8 * (92 - 84) + 7 * 92);
	});

	it('coalesces mixed heights, preserves the intra-row anchor and keeps keyboard focus on the selection', async () => {
		const observed = installResizeObserverStub();
		const layouts = vi.spyOn(virtualList, 'buildVirtualLayout');
		const props = { ...baseProps, threads: makeLargeList(100), onOpen: vi.fn() };
		const { container, component, rerender } = render(MessageList, props);
		const grid = container.querySelector<HTMLElement>('[role="grid"]')!;
		const top = 10 * 84 + 5;
		await setListViewport(container, observed, 252, top);
		const [a, b, c, d] = [8, 9, 10, 11].map((i) => rowAt(grid, i));
		const callback = observed.get(a)!;
		layouts.mockClear();
		reportHeights(callback, [a, 170], [b, 66], [c, 112], [d, 52]);
		reportHeights(callback, [a, 109, 111.6], [b, NaN], [c, 0], [d, Infinity]);
		flushSync();
		expect(grid.scrollTop).toBe(top);
		expect(layouts).not.toHaveBeenCalled();
		await tick();
		expect(layouts).toHaveBeenCalledTimes(1);
		expect(grid.scrollTop).toBe(top + 28 - 18);

		// Repeated sizes and a change undone before the flush need no rebuild.
		reportHeights(callback, [a, 111.9], [b, -1], [c, 90], [d, 0.1]);
		reportHeights(callback, [c, 112]);
		await tick();
		expect(layouts).toHaveBeenCalledTimes(1);
		const subject = d.querySelector<HTMLButtonElement>('.sj-mailrow__subject')!;
		expect(subject.tabIndex).toBe(0);
		subject.focus();
		await fireEvent.keyDown(subject, { key: 'ArrowDown' });
		expect(props.onOpen).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ id: 'e-12' }));
		await rerender({ ...props, selectedId: 'e-12' });
		const selected = rowAt(grid, 12);
		expect(selected.getAttribute('aria-selected')).toBe('true');
		expect(document.activeElement).toBe(selected.querySelector('.sj-mailrow__subject[tabindex="0"]'));
		expect(grid.scrollTop).toBe(top + 10);
		component.scrollToIndex(13, 'start');
		expect(grid.scrollTop).toBe(8 * 84 + 112 + 66 + 112 + 52 + 84);
	});

	it('remeasures after width and density changes and ignores callbacks from the previous geometry', async () => {
		const observed = installResizeObserverStub();
		const props = { ...baseProps, threads: makeLargeList(80) };
		const { container, rerender } = render(MessageList, props);
		const grid = container.querySelector<HTMLElement>('[role="grid"]')!;
		await setListViewport(container, observed, 420, 0);
		const first = rowAt(grid, 0);
		reportHeights(observed.get(first)!, [first, 120]);
		await tick();
		await setListViewport(container, observed, 420, 15 * 84 + 36);
		expect(first.isConnected).toBe(false);
		const above = rowAt(grid, 14);
		const stale = observed.get(above)!;
		const rect = vi.spyOn(above, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 0, 280, 105));
		reportHeights(stale, [above, 200]);
		Object.defineProperty(grid, 'clientWidth', { value: 280, configurable: true });
		observed.get(grid)!([], {} as ResizeObserver);
		await tick();
		await tick();
		// Width invalidates the offscreen first row and re-reads the mounted row.
		expect(grid.scrollTop).toBe(15 * 84 + 21);
		reportHeights(stale, [above, 260]);
		await setListViewport(container, observed, 210, grid.scrollTop);
		expect(grid.scrollTop).toBe(15 * 84 + 21);
		expect(rowAt(grid, 17).querySelector('.sj-person-card__trigger')?.getAttribute('tabindex')).toBe('-1');

		const wide = observed.get(above)!;
		rect.mockReturnValue(new DOMRect(0, 0, 280, 72));
		await rerender({ ...props, density: 'compact' });
		reportHeights(wide, [above, 170]);
		await tick();
		expect(grid.scrollTop).toBe(15 * 64 + 8);
		expect(rowAt(grid, 15).querySelector('.sj-mailrow__subject')?.getAttribute('tabindex')).toBe('0');
	});

	it('preserves measurements through pagination and sorting but drops them for replacements with reused IDs', async () => {
		const observed = installResizeObserverStub();
		const all = makeLargeList(60);
		const props = { ...baseProps, threads: all.slice(0, 40), hasMore: true };
		const { container, rerender } = render(MessageList, props);
		const grid = container.querySelector<HTMLElement>('[role="grid"]')!;
		await setListViewport(container, observed, 252, 5 * 84);
		const above = rowAt(grid, 1);
		const initial = observed.get(above)!;
		reportHeights(initial, [above, 120]);
		await tick();
		await rerender({ ...props, loadingMore: true });
		expect(grid.scrollTop).toBe(5 * 84 + 36);

		const sorted = [all[0], all[2], all[1], ...all.slice(3)];
		await rerender({ ...baseProps, threads: sorted });
		expect(rowAt(grid, 2)).toBe(above);
		reportHeights(initial, [above, 250]);
		await tick();
		expect(grid.scrollTop).toBe(5 * 84 + 36);

		const beforeFilter = observed.get(above)!;
		const replacement = makeLargeList(40).slice(1);
		replacement[0].emails[0].subject = 'Replacement';
		await rerender({ ...baseProps, threads: replacement });
		expect(rowAt(grid, 0)).toBe(above);
		expect(above.textContent).toContain('Replacement');
		reportHeights(beforeFilter, [above, 260]);
		await tick();
		expect(grid.scrollTop).toBe(4 * 84);
		reportHeights(observed.get(above)!, [above, 102]);
		await tick();
		expect(grid.scrollTop).toBe(4 * 84 + 18);
	});

	it.each([false, true])('keeps an offscreen header across rebuilt thread wrappers (expanded=%s)', async (expanded) => {
		const observed = installResizeObserverStub();
		const all = makeLargeList(60);
		const thread = all[0];
		thread.expanded = expanded;
		thread.emails.push(makeEmail({ id: 'older', threadId: thread.id }));
		const props = { ...baseProps, threads: all.slice(0, 40), viewMode: 'threaded' as const, overscan: 2 };
		const { component, container, rerender } = render(MessageList, props);
		const grid = container.querySelector<HTMLElement>('[role="grid"]')!;
		await setListViewport(container, observed, 252, 0);
		const header = rowAt(grid, 0);
		const callback = observed.get(header)!;
		reportHeights(callback, [header, 71]);
		if (expanded) reportHeights(callback, [rowAt(grid, 1), 107]);
		await tick();

		const childDelta = expanded ? 107 - 84 : 0;
		component.scrollToIndex(15, 'start');
		await tick();
		expect(header.isConnected).toBe(false);
		expect(grid.scrollTop).toBe(71 + 14 * 84 + childDelta);

		// Pagination recreates both the wrapper and its emails array.
		const appended = all.map((t) => ({ ...t, emails: [...t.emails] }));
		await rerender({ ...props, threads: appended });
		reportHeights(callback, [header, 190]);
		await tick();
		expect(grid.scrollTop).toBe(71 + 14 * 84 + childDelta);
		component.scrollToIndex(20, 'start');
		await tick();
		expect(grid.scrollTop).toBe(71 + 19 * 84 + childDelta);

		// The same thread key now represents the other message. The measured
		// child, if present, moves with its own email independently of the header.
		const changed = { ...thread, emails: [...thread.emails].reverse() };
		await rerender({ ...props, threads: [changed, ...appended.slice(1)] });
		expect(grid.scrollTop).toBe(42 + 19 * 84 + childDelta);

		await rerender({ ...props, loading: true });
		await rerender(props);
		component.scrollToIndex(15, 'start');
		expect(container.querySelector<HTMLElement>('[role="grid"]')!.scrollTop).toBe(42 + 14 * 84);
	});

	it.each(['loading', 'empty'])('retires rows and the viewport across a %s account transition', async (phase) => {
		const observed = installResizeObserverStub();
		const props = { ...baseProps, threads: makeLargeList(80) };
		const { component, container, rerender, unmount } = render(MessageList, props);
		const oldGrid = container.querySelector<HTMLElement>('[role="grid"]')!;
		await setListViewport(container, observed, 252, 5 * 84);
		const oldGridCallback = observed.get(oldGrid)!;
		const oldRow = rowAt(oldGrid, 2);
		const oldRowCallback = observed.get(oldRow)!;
		reportHeights(oldRowCallback, [oldRow, 120]);
		await tick();
		expect(oldGrid.scrollTop).toBe(5 * 84 + 36);
		await rerender(phase === 'loading' ? { ...props, loading: true } : baseProps);
		expect(container.querySelector('[role="grid"]')).toBeNull();
		expect(observed.has(oldRow)).toBe(false);
		expect(observed.has(oldGrid)).toBe(false);

		// Even the very same mail objects must not carry heights to a new grid.
		await rerender(props);
		const grid = container.querySelector<HTMLElement>('[role="grid"]')!;
		expect(grid.scrollTop).toBe(0);
		await setListViewport(container, observed, 252, 0);
		component.scrollToIndex(5, 'start');
		await tick();
		expect(grid.scrollTop).toBe(5 * 84);
		const count = grid.querySelectorAll('[role="row"]').length;
		Object.defineProperty(oldGrid, 'clientHeight', { value: 900 });
		oldGridCallback([], {} as ResizeObserver);
		reportHeights(oldRowCallback, [oldRow, 230]);
		await tick();
		expect(grid.querySelectorAll('[role="row"]')).toHaveLength(count);
		expect(grid.scrollTop).toBe(5 * 84);
		const live = rowAt(grid, 2);
		const callback = observed.get(live)!;
		reportHeights(callback, [live, 102]);
		unmount();
		reportHeights(callback, [live, 106]);
		await tick();
		expect(observed.size).toBe(0);
		expect(grid.scrollTop).toBe(5 * 84);
	});

	it('keeps the only tab stop in the viewport instead of an overscan row after scrolling to the final rows', async () => {
		const observed = installResizeObserverStub();
		const rowHeight = 84;
		const viewportHeight = 500;
		const overscan = 4;
		const totalRows = 52;
		const scrollTop = totalRows * rowHeight - viewportHeight;
		const firstVisibleIndex = Math.floor(scrollTop / rowHeight);
		const selectedIndex = firstVisibleIndex - 1;
		const threads = makeLargeList(totalRows);
		const { container } = render(MessageList, {
			...baseProps,
			threads,
			selectedId: `e-${selectedIndex}`,
			overscan, density: 'comfortable',
		});
		await setListViewport(container, observed, viewportHeight, scrollTop);

		// The selected row is fully above the viewport but mounted by overscan; the next row is partially visible at the top.
		const selectedRow = container.querySelector(`[data-vindex="${selectedIndex}"]`);
		const partialTopRow = container.querySelector(`[data-vindex="${firstVisibleIndex}"]`);
		expect(selectedRow).not.toBeNull();
		expect(partialTopRow).not.toBeNull();
		expect(firstVisibleIndex * rowHeight).toBeLessThan(scrollTop);
		expect((firstVisibleIndex + 1) * rowHeight).toBeGreaterThan(scrollTop);
		expect((selectedIndex + 1) * rowHeight).toBeLessThanOrEqual(scrollTop);

		const tabbables = container.querySelectorAll('.sj-mailrow__subject[tabindex="0"]');
		expect(tabbables.length).toBe(1);
		const tabbableRow = tabbables[0].closest('[role="row"]') as HTMLElement;
		const tabbableIndex = Number(tabbableRow.getAttribute('data-vindex'));
		const tabbableTop = tabbableIndex * rowHeight;
		const tabbableBottom = tabbableTop + rowHeight;
		expect(tabbableIndex).toBe(firstVisibleIndex + 1);
		expect(tabbableTop).toBeLessThan(scrollTop + viewportHeight);
		expect(tabbableBottom).toBeGreaterThan(scrollTop);
		expect(
			container.querySelector(`[data-vindex="${selectedIndex}"] .sj-mailrow__subject`)?.getAttribute('tabindex'),
		).toBe('-1');
	});

	it('preserves a scroll made during resize even before the scroll event arrives', async () => {
		const observed = installResizeObserverStub();
		const { container, component } = render(MessageList, {
			...baseProps, threads: makeLargeList(30), overscan: 2,
		});
		const grid = container.querySelector<HTMLElement>('[role="grid"]')!;
		await resizeListViewport(grid, observed, 5 * 84);
		component.scrollToIndex(20, 'center');
		await tick();
		expect(grid.scrollTop).toBe(18 * 84);

		// The browser has moved to a partial row, but has not dispatched scroll.
		Object.defineProperty(grid, 'clientHeight', { value: 3 * 84, configurable: true });
		observed.get(grid)!([], {} as ResizeObserver);
		grid.scrollTop = 9 * 84 + 8;
		flushSync();
		expect(grid.scrollTop).toBe(9 * 84 + 8);
		expect(rowAt(grid, 10).querySelector('.sj-mailrow__subject')?.getAttribute('tabindex')).toBe('0');

		await fireEvent.scroll(grid);
		await resizeListViewport(grid, observed, 2 * 84);
		expect(grid.scrollTop).toBe(9 * 84 + 8);
		expect(grid.querySelector('[data-vindex="20"]')).toBeNull();
	});

	it('keeps the centered destination when a taller viewport clamps the previous offset', async () => {
		const observed = installResizeObserverStub();
		const { container, component } = render(MessageList, {
			...baseProps, threads: makeLargeList(30),
		});
		const grid = container.querySelector<HTMLElement>('[role="grid"]')!;
		await resizeListViewport(grid, observed, 3 * 84);
		component.scrollToIndex(24, 'center');
		await tick();
		expect(grid.scrollTop).toBe(23 * 84);

		Object.defineProperty(grid, 'clientHeight', { value: 9 * 84, configurable: true });
		observed.get(grid)!([], {} as ResizeObserver);
		grid.scrollTop = (30 - 9) * 84;
		flushSync();
		expect(grid.scrollTop).toBe(20 * 84);
	});

	it('keeps overscan PersonCard triggers and hover actions out of the Tab order while exposing fully visible mail controls', async () => {
		const observed = installResizeObserverStub();
		const threads = makeLargeList(20);
		const { container, getByRole } = render(MessageList, {
			...baseProps,
			threads,
			overscan: 2, density: 'comfortable',
		});
		await setListViewport(container, observed, 420, 5 * 84);

		const topOverscan = container.querySelector('[data-vindex="3"]');
		expect(topOverscan).not.toBeNull();

		const mountedRows = Array.from(container.querySelectorAll<HTMLElement>('[role="row"][data-vindex]'));
		const overscanRows = mountedRows.filter((row) => {
			const index = Number(row.getAttribute('data-vindex'));
			return index < 5 || index > 9;
		});
		expect(overscanRows.length).toBeGreaterThan(0);
		for (const row of overscanRows) {
			const trigger = row.querySelector('.sj-person-card__trigger');
			expect(trigger).not.toBeNull();
			expect(trigger?.getAttribute('tabindex')).toBe('-1');
			const actions = row.querySelectorAll('.sj-mailrow__cluster button');
			expect(actions.length).toBeGreaterThan(0);
			actions.forEach((action) => {
				expect(action.getAttribute('tabindex')).toBe('-1');
			});
		}

		const visibleRows = mountedRows.filter((row) => {
			const index = Number(row.getAttribute('data-vindex'));
			return index >= 5 && index <= 9;
		});
		expect(visibleRows.length).toBe(5);
		for (const row of visibleRows) {
			const index = Number(row.getAttribute('data-vindex'));
			const trigger = row.querySelector('.sj-person-card__trigger');
			expect(trigger).not.toBeNull();
			expect(trigger?.tagName).toBe('BUTTON');
			expect(trigger?.getAttribute('aria-haspopup')).toBe('dialog');
			expect(trigger?.getAttribute('tabindex')).toBe('0');
			expect(getByRole('button', { name: `Sender ${index}` })).toBe(trigger);

			const actions = Array.from(row.querySelectorAll<HTMLButtonElement>('.sj-mailrow__cluster button'));
			expect(actions.length).toBeGreaterThan(0);
			actions.forEach((action) => {
				expect(action.getAttribute('tabindex')).toBe('0');
			});
		}
	});

	it('scopes both thread controls to the visible headers', async () => {
		const observed = installResizeObserverStub();
		const threads = Array.from({ length: 16 }, (_, i) => makeThread({
			id: 'conversation-' + i, expanded: false,
			emails: [0, 1].map((n) => makeEmail({
				id: i + '-' + n, threadId: 'conversation-' + i, subject: 'Thread ' + i
			})),
		}));
		const { container } = render(MessageList, {
			...baseProps, threads, viewMode: 'threaded', density: 'comfortable', overscan: 2
		});
		// A collapsed comfortable thread header is 42px. Rows 5 through 9 fit.
		await setListViewport(container, observed, 5 * 42, 5 * 42);
		for (const [index, tab] of [[4, -1], [5, 0], [9, 0], [10, -1]]) {
			const cell = container.querySelector('[data-vindex="' + index + '"] .sj-msglist__thread-bar');
			if (!cell) throw new Error('Expected mounted header ' + index);
			const buttons = Array.from(cell.querySelectorAll('button'));
			expect(buttons).toHaveLength(3);
			expect(buttons[1].tabIndex).toBe(tab);
			expect(buttons[2].tabIndex).toBe(tab);
		}
	});

	it('does not re-fire onOpen on boundary keypresses when the target email is already selected', async () => {
		const onOpen = vi.fn();
		const threads = makeLargeList(5);
		const { container } = render(MessageList, {
			...baseProps,
			threads,
			selectedId: 'e-0',
			onOpen,
		});

		const grid = container.querySelector('.sj-msglist__scroll') as HTMLDivElement;
		await fireEvent.keyDown(grid, { key: 'ArrowUp' });
		await fireEvent.keyDown(grid, { key: 'Home' });
		expect(onOpen).not.toHaveBeenCalled();

		// Move to last row -> calls onOpen once, then boundary ArrowDown/End when selectedId matches does not re-fire
		const { container: c2 } = render(MessageList, {
			...baseProps,
			threads,
			selectedId: 'e-4',
			onOpen,
		});
		const grid2 = c2.querySelector('.sj-msglist__scroll') as HTMLDivElement;
		await fireEvent.keyDown(grid2, { key: 'ArrowDown' });
		await fireEvent.keyDown(grid2, { key: 'End' });
		expect(onOpen).not.toHaveBeenCalled();
	});

	it('applies data-density on explicit density prop and renders EmptyState for degenerate empty-email threads', async () => {
		const { container } = render(MessageList, {
			...baseProps,
			threads: [makeThread({ id: 'empty', emails: [] })],
			density: 'compact',
		});

		expect(container.querySelector('.sj-msglist')?.getAttribute('data-density')).toBe('compact');
		expect(container.querySelector('.sj-empty')).not.toBeNull();
		expect(container.querySelector('[role="grid"]')).toBeNull();
	});

	it('prunes stale measured heights after large disjoint list transitions', async () => {
		const observed = installResizeObserverStub();
		const layouts = vi.spyOn(virtualList, 'buildVirtualLayout');
		vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 0, 300, 92));
		const { container, rerender } = render(MessageList, {
			...baseProps, threads: makeLargeList(200), overscan: 150,
		});
		await tick();
		const oldRow = rowAt(container, 0);
		const callback = observed.get(oldRow);
		expect(callback).toBeDefined();
		expect(layouts.mock.calls.at(-1)?.[2].size).toBeGreaterThan(150);

		const batchB = [
			makeThread({ id: 'b-0', emails: [makeEmail({ id: 'be-0', threadId: 'b-0' })] }),
			makeThread({ id: 'b-1', emails: [makeEmail({ id: 'be-1', threadId: 'b-1' })] }),
		];
		await rerender({ ...baseProps, threads: batchB, overscan: 6 });
		reportHeights(callback!, [oldRow, 130]);
		await tick();
		expect(container.querySelectorAll('.sj-mailrow')).toHaveLength(2);
		expect(layouts.mock.calls.at(-1)?.[2]).toEqual(new Map([
			['row:b-0:be-0', 92], ['row:b-1:be-1', 92],
		]));
	});
});
