<svelte:options runes={true} />

<script lang="ts">
	import { onMount, tick, untrack } from 'svelte';
	import { ListSkeleton, EmptyState, Button, IconButton, Tabs } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import MailRow from './MailRow.svelte';
	import { setOpenSwipeRowId } from './mailRowSwipe.svelte';
	import {
		DEFAULT_OVERSCAN,
		buildVirtualLayout,
		computeScrollTopForIndex,
		computeVirtualRange,
		findBoundaryNavigableIndex,
		findIndexAtOffset,
		findItemIndexByEmailId,
		findNextNavigableIndex,
		findPageNavigableIndex,
		flattenThreadsToVirtualItems,
		isNavigableItem,
		itemHeight,
		resolveAnchorScrollTop,
		type ScrollAlign,
		type ThreadData,
		type VirtualDensity,
		type VirtualItem,
	} from './virtualList';
	import type { Email, Mailbox } from '$lib/types/jmap';
	import type { MailWorkItem } from '$lib/mail/mailWork';
	import { isCiphertext } from '$lib/mail/protectedMail';
	import { formatNumber, t } from '$lib/i18n';

	/**
	 * The message-list action facade (candidate 7 — EmailActionStore seam). The
	 * coordinator passes ONE `actions` object instead of the individual per-row /
	 * per-thread callbacks; the individual props remain the fallback (and win when
	 * `actions` is absent) so existing render-with-callbacks tests stay green.
	 */
	export interface MessageListActions {
		onOpen: (email: Email) => void;
		onArchive: (email: Email) => void;
		onStar: (email: Email) => void;
		onTrash: (email: Email) => void;
		onToggleRead?: (email: Email, read: boolean) => void;
		onToggleThread: (threadId: string) => void;
		onMuteThread: (threadId: string) => void;
		onArchiveThread: (threadId: string) => void;
		onLoadMore: () => void;
		onCancelScheduled?: (emailId: string) => void;
		/** Move a row to Focused/Other (V078). When set, MailRow shows a move button. */
		onMoveFocus?: (email: Email, focused: boolean) => void;
		/** Swipe/long-press tray "Snooze" (QoL #2). When set, MailRow's tray shows a
		 *  Snooze button that opens the SnoozePicker inline. */
		onSnooze?: (email: Email, date: Date) => void;
	}

	interface Props {
		threads: ThreadData[];
		viewMode: 'flat' | 'threaded';
		selectedId: string | null;
		/** Resolved tag mailboxes for chip rendering (passed through to MailRow). */
		tags: Mailbox[];
		loading: boolean;
		loadingMore: boolean;
		hasMore: boolean;
		remaining: number;
		/**
		 * The action facade (candidate 7). When provided, its members supply the
		 * row/thread callbacks; the individual props below are the fallback.
		 */
		actions?: MessageListActions;
		onOpen?: (email: Email) => void;
		onArchive?: (email: Email) => void;
		onStar?: (email: Email) => void;
		onTrash?: (email: Email) => void;
		/** Mark read/unread toggle per row (email, desired read state). Optional. */
		onToggleRead?: (email: Email, read: boolean) => void;
		onToggleThread?: (threadId: string) => void;
		onMuteThread?: (threadId: string) => void;
		onArchiveThread?: (threadId: string) => void;
		onLoadMore?: () => void;
		/** Scheduled sendAt timestamps keyed by emailId. When set, MailRow shows sendAt instead of receivedAt. */
		scheduledTimes?: Record<string, string>;
		/** Cancel-scheduled callback (emailId). When set, MailRow shows a Cancel button. */
		onCancelScheduled?: (emailId: string) => void;
		/** The `Other` pile tag id (Focused/Other split, V078). A row whose mailboxIds
		 *  include it is "Other" — flips the move button's label. */
		otherTagId?: string | null;
		/** Active Focused/Other tab (V078). Only meaningful when {@link onFocusTab} is set. */
		focusTab?: 'focused' | 'other';
		/** Unread count for the Other tab badge (V078). */
		otherUnread?: number;
		/** Switch the Focused/Other tab (V078). When set, the two-tab header renders atop
		 *  the list — the page wires this ONLY for the plain Inbox view. */
		onFocusTab?: (tab: 'focused' | 'other') => void;
		/** Reducer projections keyed by thread id; present only in shared-mail workspaces. */
		workByThread?: Record<string, MailWorkItem>;
		/** Optional explicit density override; defaults to observing `<html data-density>`. */
		density?: VirtualDensity;
		/** When true, inserts virtualized date/group headers (Pinned, Today, Yesterday, This week, Older). */
		groupByDate?: boolean;
		/** Extra items mounted above and below the visible viewport. */
		overscan?: number;
		/** Optional localized title for the empty state. */
		emptyTitle?: string;
		/** Optional clear-filter action shown in the empty state. */
		clearFilter?: { label: string; run: () => void };
	}

	let {
		threads = [],
		viewMode = 'flat',
		selectedId = null,
		tags = [],
		loading = false,
		loadingMore = false,
		hasMore = false,
		remaining = 0,
		actions,
		onOpen: propOnOpen,
		onArchive: propOnArchive,
		onStar: propOnStar,
		onTrash: propOnTrash,
		onToggleRead: propOnToggleRead,
		onToggleThread: propOnToggleThread,
		onMuteThread: propOnMuteThread,
		onArchiveThread: propOnArchiveThread,
		onLoadMore: propOnLoadMore,
		scheduledTimes,
		onCancelScheduled: propOnCancelScheduled,
		otherTagId = null,
		focusTab = 'focused',
		otherUnread = 0,
		onFocusTab,
		workByThread = {},
		density: densityProp,
		groupByDate = false,
		overscan = DEFAULT_OVERSCAN,
		emptyTitle,
		clearFilter,
	}: Props = $props();

	// ── Action resolution ──
	// The `actions` facade (candidate 7) wins when provided; the individual props
	// are the fallback. A no-op default for the always-wired callbacks so a missing
	// callback never throws.
	const noop = () => {};
	const onOpen = $derived(actions?.onOpen ?? propOnOpen ?? noop);
	const onArchive = $derived(actions?.onArchive ?? propOnArchive ?? noop);
	const onStar = $derived(actions?.onStar ?? propOnStar ?? noop);
	const onTrash = $derived(actions?.onTrash ?? propOnTrash ?? noop);
	const onToggleRead = $derived(actions?.onToggleRead ?? propOnToggleRead);
	const onToggleThread = $derived(actions?.onToggleThread ?? propOnToggleThread ?? noop);
	const onMuteThread = $derived(actions?.onMuteThread ?? propOnMuteThread ?? noop);
	const onArchiveThread = $derived(actions?.onArchiveThread ?? propOnArchiveThread ?? noop);
	const onLoadMore = $derived(actions?.onLoadMore ?? propOnLoadMore ?? noop);
	const onCancelScheduled = $derived(actions?.onCancelScheduled ?? propOnCancelScheduled);
	const onMoveFocus = $derived(actions?.onMoveFocus);
	const onSnooze = $derived(actions?.onSnooze);

	// ── Density detection ──
	function readDocumentDensity(): VirtualDensity {
		return typeof document !== 'undefined' && document.documentElement?.dataset?.density === 'compact'
			? 'compact'
			: 'comfortable';
	}

	let docDensity = $state<VirtualDensity>(readDocumentDensity());
	const activeDensity = $derived<VirtualDensity>(densityProp ?? docDensity);

	// ── Virtualization state (#625) ──
	let scrollEl = $state<HTMLDivElement | null>(null);
	let scrollTop = $state(0);
	let viewportHeight = $state(0);
	let viewportWidth = $state(0);
	let activeRow = $state.raw<{ index: number; key: string } | null>(null);
	let measureVersion = $state(0);

	let jumpTarget = $state.raw<{ index: number; key: string; align: ScrollAlign } | null>(null);
	let anchorKey: string | null = null;
	let anchorDelta = 0;
	let lastSyncedSelectedId: string | null = null;
	let syncedScrollEl: HTMLDivElement | null = null;
	let focusSeq = 0;

	const flattened = $derived(
		flattenThreadsToVirtualItems(threads, viewMode, { groupByDate }),
	);
	const virtualItems = $derived(flattened.items);
	const totalRowCount = $derived(flattened.totalRowCount);

	const gridVisible = $derived(!loading && virtualItems.length > 0);

	// InboxStore rebuilds every thread wrapper on append. The first email
	// supplies the header's subject and survives equivalent rebuilds.
	function measurementOwner(item: VirtualItem) {
		if ('email' in item) return item.email;
		return item.kind === 'thread-header' ? item.thread.emails[0] : item;
	}

	type CachedHeight = { key: string; height: number };
	const heightCache = $derived.by(() => {
		void gridVisible;
		void activeDensity;
		void viewportWidth;
		// A header and its first expanded child share one email. Keep at most
		// one measurement per role per owner, each checked against its virtual key.
		const headers = new WeakMap<object, CachedHeight>();
		const rows = new WeakMap<object, CachedHeight>();
		return (item: VirtualItem) => item.kind === 'thread-header' ? headers : rows;
	});

	const measurements = $derived(createMeasurements(virtualItems, heightCache, activeDensity));

	const layout = $derived.by(() => {
		// Subscribe to measured height updates via version counter.
		void measureVersion;
		return buildVirtualLayout(virtualItems, activeDensity, measurements.heights);
	});

	// Resolve the jump before windowing. A shorter viewport or taller measured
	// rows can otherwise unmount the focused button before scrollTop catches up.
	const resolvedScrollTop = $derived.by(() => {
		const anchored = resolveAnchorScrollTop(
			virtualItems,
			layout,
			anchorKey,
			anchorDelta,
			scrollTop,
			viewportHeight,
		);
		if (!jumpTarget || virtualItems[jumpTarget.index]?.key !== jumpTarget.key) return anchored;
		return computeScrollTopForIndex(layout, jumpTarget.index, anchored, viewportHeight, jumpTarget.align);
	});

	const range = $derived(computeVirtualRange(layout, resolvedScrollTop, viewportHeight, overscan));
	const startIndex = $derived(range.start);
	const endIndex = $derived(range.end);
	const paddingTop = $derived(range.paddingTop);
	const paddingBottom = $derived(range.paddingBottom);
	const visibleItems = $derived(virtualItems.slice(startIndex, endIndex));

	const effectiveActiveIndex = $derived.by(() => {
		if (activeRow) {
			const { index, key } = activeRow;
			if (virtualItems[index]?.key === key) return index;
			const moved = virtualItems.findIndex(item => item.key === key);
			if (moved >= 0) return moved;
		}
		if (selectedId) {
			const sel = findItemIndexByEmailId(virtualItems, selectedId);
			if (sel >= 0) return sel;
		}
		return findBoundaryNavigableIndex(virtualItems, 'start');
	});

	// Sending Tab into the overscan would scroll earlier rows into the DOM
	// and change the target of Shift+Tab. The measured layout already owns
	// row positions, so no synchronous per-row DOM reads are needed.
	const tabWindow = $derived.by(() => {
		const rows = visibleItems.filter(isNavigableItem);
		const top = resolvedScrollTop;
		const bottom = top + viewportHeight;
		let eligible = rows;
		if (viewportHeight > 0) {
			const full = rows.filter(({ index }) =>
				layout.offsets[index] >= top && layout.offsets[index + 1] <= bottom
			);
			const candidates = full.length ? full : rows.filter(({ index }) =>
				layout.offsets[index] < bottom && layout.offsets[index + 1] > top
			);
			// A very short viewport might show only a non-interactive section label.
			if (candidates.length) eligible = candidates;
		}
		return {
			first: eligible[0]?.index ?? -1,
			last: eligible.at(-1)?.index ?? -1,
		};
	});

	function auxiliaryTabIndexFor(index: number): 0 | -1 {
		return index >= tabWindow.first && index <= tabWindow.last ? 0 : -1;
	}

	const tabbableIndex = $derived(
		effectiveActiveIndex >= 0 && auxiliaryTabIndexFor(effectiveActiveIndex) === 0
			? effectiveActiveIndex
			: tabWindow.first
	);

	function captureAnchor(nextScrollTop: number) {
		if (virtualItems.length === 0 || nextScrollTop <= 0) {
			anchorKey = null;
			anchorDelta = 0;
			return;
		}
		const firstIdx = findIndexAtOffset(layout.offsets, nextScrollTop);
		anchorKey = virtualItems[firstIdx]?.key ?? null;
		anchorDelta = nextScrollTop - layout.offsets[firstIdx];
	}

	function createMeasurements(items: VirtualItem[], cache: typeof heightCache, density: VirtualDensity) {
		const heights = new Map<string, number>();
		for (const item of items) {
			const cached = cache(item).get(measurementOwner(item));
			if (cached?.key === item.key) heights.set(item.key, cached.height);
		}

		const pending = new Map<string, number>();
		let queued = false;
		let retired = false;
		let observer: ResizeObserver | undefined;

		// Publish a complete batch before paint. A changed window can mount
		// additional rows, which get their own batch in the same frame.
		function flush() {
			queued = false;
			if (retired || !pending.size || items !== virtualItems || cache !== heightCache) return;
			let changed = false;
			for (const item of visibleItems) {
				const height = pending.get(item.key);
				if (height === undefined) continue;
				heights.set(item.key, height);
				cache(item).set(measurementOwner(item), { key: item.key, height });
				changed = true;
			}
			pending.clear();
			if (changed) measureVersion += 1;
		}

		function record(node: HTMLElement, rawHeight: number) {
			const height = Math.round(rawHeight);
			if (retired || !Number.isFinite(height) || height <= 0 || node.parentElement !== scrollEl) return;
			const item = items[Number(node.dataset.vindex)];
			if (!item || item.key !== node.dataset.vkey) return;
			if (height === itemHeight(item, density, heights)) {
				pending.delete(item.key);
				return;
			}
			pending.set(item.key, height);
			if (!queued) {
				queued = true;
				queueMicrotask(flush);
			}
		}

		function observe(node: HTMLElement, key: string) {
			if (!observer && typeof ResizeObserver !== 'undefined') {
				observer = new ResizeObserver((entries) => {
					for (const entry of entries) {
						record(entry.target as HTMLElement, entry.borderBoxSize?.[0]?.blockSize ?? entry.contentRect.height);
					}
				});
			}
			record(node, node.getBoundingClientRect().height);
			observer?.observe(node);
			return () => {
				observer?.unobserve(node);
				pending.delete(key);
			};
		}

		function disconnect() {
			retired = true;
			observer?.disconnect();
			pending.clear();
		}

		return { heights, observe, disconnect };
	}

	function measureRow(node: HTMLElement, key: string) {
		// Keyed nodes survive sorting, density changes and same-ID replacements.
		$effect(() => measurements.observe(node, key));
	}

	$effect(() => measurements.disconnect);

	function applyScrollTop(next: number) {
		scrollTop = next;
		if (scrollEl) scrollEl.scrollTop = next;
		captureAnchor(next);
	}

	/** Scroll a virtual item index into view and synchronize window state immediately. */
	export function scrollToIndex(index: number, align: ScrollAlign = 'nearest'): void {
		const item = virtualItems[Math.max(0, Math.min(index, virtualItems.length - 1))];
		jumpTarget = item ? { index: item.index, key: item.key, align } : null;
		applyScrollTop(computeScrollTopForIndex(layout, index, scrollTop, viewportHeight, align));
	}

	// An oversized row can fill the viewport with its sender alone. Only in
	// that case measure the focused control and keep scrolling local to the grid.
	function revealFocusedControl() {
		const grid = scrollEl;
		if (!grid || jumpTarget?.align !== 'nearest' || viewportHeight <= 0) return;
		const { index } = jumpTarget;
		if (layout.offsets[index + 1] - layout.offsets[index] <= viewportHeight) return;
		const focused = grid.ownerDocument.activeElement;
		if (!(focused instanceof HTMLElement) || !grid.contains(focused) || focusedNavigableRowIndex(focused) !== index) return;

		const control = focused.getBoundingClientRect();
		const top = grid.getBoundingClientRect().top + grid.clientTop;
		if (!control.height || (control.top >= top && control.bottom <= top + viewportHeight)) return;
		const centered = grid.scrollTop + control.top - top + (control.height - viewportHeight) / 2;
		const next = computeScrollTopForIndex(layout, index, centered, viewportHeight);
		if (Math.abs(next - scrollTop) >= 1) applyScrollTop(next);
	}

	onMount(() => {
		let densityObserver: MutationObserver | null = null;
		if (typeof MutationObserver !== 'undefined' && typeof document !== 'undefined') {
			densityObserver = new MutationObserver(() => {
				docDensity = readDocumentDensity();
			});
			densityObserver.observe(document.documentElement, {
				attributes: true,
				attributeFilter: ['data-density'],
			});
		}

		return () => densityObserver?.disconnect();
	});

	// Both initial loads and empty results retire the grid. Pagination keeps it mounted.
	let previousGridVisible: boolean | undefined;
	$effect(() => {
		if (previousGridVisible === gridVisible) return;
		previousGridVisible = gridVisible;
		if (!gridVisible) {
			activeRow = null;
			jumpTarget = null;
			scrollTop = 0;
			viewportHeight = 0;
			viewportWidth = 0;
			anchorKey = null;
			anchorDelta = 0;
		}
	});

	// Observe scroll container viewport size changes and reconcile DOM scrollTop on mount.
	$effect(() => {
		const el = scrollEl;
		if (!el || !gridVisible) return;
		const expectedScroll = untrack(() => scrollTop);
		if (Math.abs(el.scrollTop - expectedScroll) >= 1) el.scrollTop = expectedScroll;
		let active = true;
		function resize() {
			if (!active || !el || el !== scrollEl) return;
			if (el.clientHeight > 0) viewportHeight = el.clientHeight;
			if (el.clientWidth > 0) viewportWidth = el.clientWidth;
		}
		resize();
		if (typeof ResizeObserver === 'undefined') return;
		const ro = new ResizeObserver(resize);
		ro.observe(el);
		return () => {
			active = false;
			ro.disconnect();
		};
	});

	// Preserve scroll anchor across thread expand/collapse, height measurements, density changes, or filter switches.
	$effect(() => {
		const el = scrollEl;
		const elChanged = el !== syncedScrollEl;
		syncedScrollEl = el;
		if (jumpTarget && virtualItems[jumpTarget.index]?.key !== jumpTarget.key) jumpTarget = null;
		const resolved = resolvedScrollTop;
		const stateChanged = Math.abs(resolved - scrollTop) >= 1;
		if (el && !elChanged && jumpTarget && stateChanged) {
			// A scroll can move the grid before its event runs. Preserve that
			// move unless the browser just clamped the old offset on resize.
			const actual = el.scrollTop;
			const clamped = Math.min(scrollTop, Math.max(0, layout.totalHeight - viewportHeight));
			if (Math.abs(actual - scrollTop) >= 1 && Math.abs(actual - clamped) >= 1 && Math.abs(actual - resolved) >= 1) {
				handleScroll();
				return;
			}
		}
		if (stateChanged) {
			scrollTop = resolved;
		}
		if (el && (stateChanged || elChanged) && Math.abs(el.scrollTop - resolved) >= 1) {
			el.scrollTop = resolved;
		}
		captureAnchor(resolved);
		revealFocusedControl();
	});

	// Keep off-screen selection synchronized when selectedId changes externally (e.g. global j/k or deep link).
	$effect(() => {
		if (!gridVisible || !selectedId) {
			lastSyncedSelectedId = null;
			return;
		}
		if (selectedId === lastSyncedSelectedId) return;
		const idx = findItemIndexByEmailId(virtualItems, selectedId);
		if (idx < 0) return;
		lastSyncedSelectedId = selectedId;
		activeRow = { index: idx, key: virtualItems[idx].key };
		scrollToIndex(idx, 'nearest');
	});

	function handleScroll() {
		setOpenSwipeRowId(null);
		if (!scrollEl) return;
		const next = scrollEl.scrollTop;
		if (next !== scrollTop) {
			// A centered jump can round to the nearest device pixel.
			if (Math.abs(next - resolvedScrollTop) >= 1) jumpTarget = null;
			scrollTop = next;
		}
		captureAnchor(next);
	}

	function focusRow(key: string) {
		const seq = ++focusSeq;
		void tick().then(() => {
			if (seq !== focusSeq || !scrollEl) return;
			const targetIdx = effectiveActiveIndex;
			if (virtualItems[targetIdx]?.key !== key) return;
			const target = scrollEl.querySelector<HTMLElement>(
				`[data-vindex="${targetIdx}"] .sj-mailrow__subject, [data-vindex="${targetIdx}"] .sj-msglist__thread-header`,
			);
			target?.focus({ preventScroll: true });
			revealFocusedControl();
		});
	}

	function focusedNavigableRowIndex(target: HTMLElement | null): number {
		const rowEl = target?.closest<HTMLElement>('[data-vindex]');
		if (!rowEl) return -1;
		const idx = Number(rowEl.dataset.vindex);
		if (!Number.isInteger(idx) || idx < 0 || idx >= virtualItems.length) return -1;
		return isNavigableItem(virtualItems[idx]) ? idx : -1;
	}

	function handleListFocus(e: FocusEvent) {
		if (!jumpTarget || !(e.target instanceof HTMLElement)) return;
		if (focusedNavigableRowIndex(e.target) !== jumpTarget.index) jumpTarget = null;
	}

	function handleListKeydown(e: KeyboardEvent) {
		if (e.defaultPrevented || e.isComposing || e.keyCode === 229) return;
		if (e.ctrlKey || e.metaKey || e.altKey) return;
		const target = e.target as HTMLElement | null;
		const tag = target?.tagName;
		if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || target?.isContentEditable) {
			return;
		}

		const focusedOrigin = focusedNavigableRowIndex(target);
		const navigationOrigin = focusedOrigin >= 0 ? focusedOrigin : effectiveActiveIndex;
		let nextIdx = -1;
		switch (e.key) {
			case 'ArrowDown':
			case 'j':
				nextIdx = findNextNavigableIndex(virtualItems, navigationOrigin, 1);
				break;
			case 'ArrowUp':
			case 'k':
				nextIdx = findNextNavigableIndex(virtualItems, navigationOrigin, -1);
				break;
			case 'Home':
				nextIdx = findBoundaryNavigableIndex(virtualItems, 'start');
				break;
			case 'End':
				nextIdx = findBoundaryNavigableIndex(virtualItems, 'end');
				break;
			case 'PageDown':
				nextIdx = findPageNavigableIndex(virtualItems, layout, navigationOrigin, 1, viewportHeight);
				break;
			case 'PageUp':
				nextIdx = findPageNavigableIndex(virtualItems, layout, navigationOrigin, -1, viewportHeight);
				break;
			default:
				return;
		}

		if (nextIdx < 0) return;
		e.preventDefault();
		if (e.key === 'j' || e.key === 'k') {
			// Prevent document-level j/k shortcut in inbox/+page.svelte from double-stepping.
			e.stopPropagation();
		}

		activeRow = { index: nextIdx, key: virtualItems[nextIdx].key };
		scrollToIndex(nextIdx, 'nearest');

		const item = virtualItems[nextIdx];
		if ((item.kind === 'row' || item.kind === 'thread-child') && item.email.id !== selectedId) {
			lastSyncedSelectedId = item.email.id;
			onOpen(item.email);
		}
		focusRow(item.key);
	}

	/** A row is "Other" (Focused/Other split) when its mailboxIds carry the Other tag. */
	function isOther(email: Email): boolean {
		return otherTagId ? !!email.mailboxIds?.[otherTagId] : false;
	}

	/** Resolve tag mailboxes for a specific email (up to 2 chips for MailRow). */
	function tagsForEmail(email: Email): Mailbox[] {
		const ids = Object.keys(email.mailboxIds ?? {});
		return ids
			.map((id) => tags.find((t) => t.id === id))
			.filter((t): t is Mailbox => !!t)
			.slice(0, 2);
	}

	function isSelected(email: Email): boolean {
		return selectedId === email.id;
	}

	function workFor(threadId: string): MailWorkItem | undefined {
		return workByThread[threadId];
	}

	function handleThreadKeydown(e: KeyboardEvent, threadId: string) {
		if (e.defaultPrevented || e.isComposing || e.keyCode === 229) return;
		if (e.key === 'Enter' || e.key === ' ') {
			e.preventDefault();
			onToggleThread(threadId);
		}
	}

	function handleMuteClick(e: MouseEvent, threadId: string) {
		e.stopPropagation();
		onMuteThread(threadId);
	}

	function handleArchiveClick(e: MouseEvent, threadId: string) {
		e.stopPropagation();
		onArchiveThread(threadId);
	}
</script>

{#snippet clearFilterAction()}
	{#if clearFilter}
		<Button variant="secondary" onclick={clearFilter.run}>{clearFilter.label}</Button>
	{/if}
{/snippet}

<div class="sj-msglist" data-density={densityProp}>
	{#if onFocusTab}
		<div class="sj-msglist__tabs">
			<Tabs
				items={[
					{ id: 'focused', label: t('inbox.list.focused') },
					{ id: 'other', label: t('inbox.list.other'), count: otherUnread || null },
				]}
				active={focusTab}
				onChange={(id) => onFocusTab(id as 'focused' | 'other')}
			/>
		</div>
	{/if}
	{#if loading}
		<div class="sj-msglist__loading">
			<ListSkeleton rows={6} variant="list" label={t('loading.messages')} />
		</div>
	{:else if virtualItems.length === 0}
		<div class="sj-msglist__empty">
			<EmptyState
				title={emptyTitle ?? t('inbox.list.empty')}
				watermark={false}
				action={clearFilter ? clearFilterAction : undefined}
			/>
		</div>
	{:else}
		<!-- WAI-ARIA 1.2 composite list: role="grid" supports aria-rowcount /
		     aria-rowindex and lets gridcells host independent message controls without
		     triggering aria-allowed-attr / aria-required-children violations on
		     the list container (verified by axe-core ARIA rules in MessageList.test.ts). -->
		<div
			class="sj-msglist__scroll"
			role="grid"
			tabindex="-1"
			aria-label={t('inbox.list.messages')}
			aria-rowcount={totalRowCount}
			bind:this={scrollEl}
			onscroll={handleScroll}
			onfocusin={handleListFocus}
			onkeydown={handleListKeydown}
		>
			{#if paddingTop > 0}
				<div
					class="sj-msglist__spacer"
					role="presentation"
					aria-hidden="true"
					style={`height: ${paddingTop}px`}
				></div>
			{/if}

			{#each visibleItems as item (item.key)}
				{#if item.kind === 'divider'}
					<div class="sj-msglist__divider" role="presentation" aria-hidden="true"></div>
				{:else if item.kind === 'header'}
					<div
						class="sj-msglist__group-header"
						role="row"
						aria-rowindex={item.rowIndex}
						data-vindex={item.index}
						data-vkey={item.key}
						use:measureRow={item.key}
					>
						<div class="sj-msglist__group-label" role="rowheader">
							{t(`inbox.group.${item.bucket}`)}
						</div>
					</div>
				{:else if item.kind === 'thread-header'}
					{@const first = item.thread.emails[0]}
					{@const unread = item.thread.emails.some((email) => !email.keywords?.['$seen'])}
					<div
						class="sj-msglist__item sj-msglist__thread"
						role="row"
						aria-rowindex={item.rowIndex}
						aria-selected={false}
						data-vindex={item.index}
						data-vkey={item.key}
						use:measureRow={item.key}
					>
						<div class="sj-msglist__cell sj-msglist__thread-bar" role="gridcell">
							<button
								type="button"
								class="sj-msglist__thread-header"
								data-unread={unread ? 'true' : 'false'}
								class:sj-msglist__thread-header--expanded={item.thread.expanded}
								tabindex={item.index === tabbableIndex ? 0 : -1}
								aria-expanded={item.thread.expanded}
								onclick={() => {
									activeRow = { index: item.index, key: item.key };
									scrollToIndex(item.index);
									onToggleThread(item.thread.id);
								}}
								onkeydown={(e) => handleThreadKeydown(e, item.thread.id)}
							>
								<span class="sj-msglist__thread-dot" aria-hidden="true"></span>
								{#if unread}
									<span class="sr-only">{t('inbox.filter_chip.unread')}</span>
								{/if}
								<span class="sj-msglist__thread-chevron" aria-hidden="true">
									<Icon name={item.thread.expanded ? 'ChevronDown' : 'ChevronRight'} size={14} strokeWidth={1.75} />
								</span>
								<span class="sj-msglist__thread-subject">
									{isCiphertext(first) ? t('inbox.encrypted_placeholder') : first.subject || '(no subject)'}
								</span>
								<span class="sj-msglist__thread-count">{item.thread.emails.length}</span>
								{#if workFor(item.thread.id)}
									<span class="sj-msglist__work" data-status={workFor(item.thread.id)?.status}>
										{t(`inbox.work.${workFor(item.thread.id)?.status}`)}
									</span>
								{/if}
								<span class="sj-msglist__thread-date">
									{item.pinned ? t('inbox.group.pinned') : ''}
								</span>
							</button>
							<IconButton
								label={item.thread.muted ? 'Unmute thread' : 'Mute thread'}
								size="sm"
								tabindex={auxiliaryTabIndexFor(item.index)}
								onclick={(e) => handleMuteClick(e, item.thread.id)}
							>
								<Icon name={item.thread.muted ? 'BellOff' : 'Bell'} size={14} strokeWidth={1.75} />
							</IconButton>
							<IconButton
								label="Archive thread"
								size="sm"
								tabindex={auxiliaryTabIndexFor(item.index)}
								onclick={(e) => handleArchiveClick(e, item.thread.id)}
							>
								<Icon name="Archive" size={14} strokeWidth={1.75} />
							</IconButton>
						</div>
					</div>
				{:else}
					<div
						class="sj-msglist__item"
						class:sj-msglist__child={item.kind === 'thread-child'}
						role="row"
						aria-rowindex={item.rowIndex}
						aria-selected={isSelected(item.email)}
						data-vindex={item.index}
						data-vkey={item.key}
						use:measureRow={item.key}
					>
						<div class="sj-msglist__cell" role="gridcell">
							<MailRow
								email={item.email}
								tags={tagsForEmail(item.email)}
								selected={isSelected(item.email)}
								rowTabIndex={item.index === tabbableIndex ? 0 : -1}
								auxiliaryTabIndex={auxiliaryTabIndexFor(item.index)}
								tour={item.kind === 'row' ? item.tour : undefined}
								onOpen={() => {
									activeRow = { index: item.index, key: item.key };
									scrollToIndex(item.index);
									lastSyncedSelectedId = item.email.id;
									onOpen(item.email);
								}}
								onArchive={() => onArchive(item.email)}
								onStar={() => onStar(item.email)}
								onTrash={() => onTrash(item.email)}
								onToggleRead={onToggleRead ? (read) => onToggleRead(item.email, read) : undefined}
								sendAt={scheduledTimes?.[item.email.id]}
								onCancel={onCancelScheduled ? () => onCancelScheduled(item.email.id) : undefined}
								isOther={isOther(item.email)}
								onMoveFocus={onMoveFocus ? (focused) => onMoveFocus(item.email, focused) : undefined}
								onSnooze={onSnooze ? (date) => onSnooze(item.email, date) : undefined}
								workStatus={workFor(item.thread.id)?.status}
							/>
						</div>
					</div>
				{/if}
			{/each}

			{#if paddingBottom > 0}
				<div
					class="sj-msglist__spacer"
					role="presentation"
					aria-hidden="true"
					style={`height: ${paddingBottom}px`}
				></div>
			{/if}
		</div>

		{#if hasMore}
			<div class="sj-msglist__load-more-wrap">
				<Button
					class="sj-msglist__load-more"
					variant="ghost"
					size="sm"
					disabled={loadingMore}
					onclick={onLoadMore}
				>
					{loadingMore ? t('inbox.list.loading_more') : t('inbox.list.more', { remaining: formatNumber(remaining) })}
				</Button>
			</div>
		{/if}
	{/if}
</div>

<style>
	.sj-msglist {
		display: flex;
		flex-direction: column;
		min-block-size: 0;
		height: 100%;
		overflow: hidden;
		background: var(--surface-card);
	}

	/* Focused/Other tab header (V078) — pinned above the scroll region. */
	.sj-msglist__tabs {
		flex: none;
		padding: 0 12px;
		background: var(--surface-card);
		border-bottom: 1px solid var(--border-subtle);
	}

	.sj-msglist__loading {
		display: flex;
		align-items: center;
		justify-content: center;
		height: 100%;
	}

	.sj-msglist__empty {
		display: flex;
		justify-content: safe center;
		align-items: safe center;
		flex: 1;
		min-height: 0;
		overflow-y: auto;
		padding: var(--space-4);
	}

	.sj-msglist__scroll {
		flex: 1;
		overflow-y: auto;
	}

	.sj-msglist__spacer {
		flex: none;
		pointer-events: none;
	}

	.sj-msglist__item,
	.sj-msglist__cell {
		display: block;
	}

	.sj-msglist__group-header {
		display: flex;
		align-items: center;
		padding: var(--space-1) var(--space-3);
		background: var(--surface-sunken);
		border-bottom: 1px solid var(--border-subtle);
	}

	.sj-msglist__group-label {
		font-size: var(--text-2xs);
		font-weight: 600;
		color: var(--text-caption);
		letter-spacing: 0.02em;
	}

	/* Thread header */
	.sj-msglist__thread-bar {
		display: flex;
		align-items: center;
		gap: 6px;
		padding: 8px 12px;
		border-bottom: 1px solid var(--border-subtle);
		background: var(--surface-sunken);
		user-select: none;
	}

	:global([data-density="compact"]) .sj-msglist__thread-bar {
		padding: var(--space-1) var(--space-3);
	}

	.sj-msglist__thread-bar:hover {
		background: var(--surface-hover);
	}

	.sj-msglist__thread-header {
		display: flex;
		flex: 1;
		align-items: center;
		min-width: 0;
		min-height: var(--control-height-sm);
		gap: calc(var(--space-1) + var(--space-0-5));
		padding: 0;
		border: none;
		background: transparent;
		font: inherit;
		text-align: left;
		cursor: pointer;
	}

	@media (max-width: 767px), (pointer: coarse) {
		.sj-msglist__thread-header {
			min-height: var(--touch-target-min);
		}

		.sj-msglist__load-more-wrap :global(.sj-msglist__load-more) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
			height: auto;
			white-space: normal;
		}
	}

	.sj-msglist__thread-header:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	.sj-msglist__thread-dot {
		flex: none;
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
	}

	.sj-msglist__thread-header[data-unread='true'] .sj-msglist__thread-dot {
		background: var(--accent);
	}

	.sj-msglist__thread-header[data-unread='true'] .sj-msglist__thread-subject {
		font-weight: var(--weight-semibold);
	}

	.sj-msglist__thread-chevron {
		color: var(--text-tertiary);
		display: inline-flex;
		align-items: center;
		flex: none;
		width: 16px;
	}

	.sj-msglist__thread-subject {
		flex: 1;
		font-size: var(--text-sm);
		font-weight: 500;
		color: var(--text-primary);
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}

	.sj-msglist__thread-count {
		font-size: var(--text-xs);
		font-family: var(--font-mono);
		font-weight: 600;
		color: var(--text-secondary);
		background: var(--surface-hover);
		padding: 1px 6px;
		border-radius: var(--radius-sm);
		flex: none;
	}

	.sj-msglist__work {
		flex: none;
		padding: 1px 6px;
		border-radius: var(--radius-sm);
		background: var(--surface-selected);
		font-size: var(--text-2xs);
		color: var(--text-caption);
	}

	.sj-msglist__thread-date {
		font-size: var(--text-2xs);
		color: var(--text-secondary);
		flex: none;
		width: 60px;
		text-align: right;
	}

	/* Child emails in thread */
	.sj-msglist__child {
		border-left: 2px solid var(--accent);
		margin-left: 8px;
	}

	/* Divider between pinned / unpinned */
	.sj-msglist__divider {
		border-bottom: 1px solid var(--border-default);
		margin: 0;
	}

	/* Load more */
	.sj-msglist__load-more-wrap {
		padding: 8px;
		display: flex;
		justify-content: center;
		border-top: 1px solid var(--border-subtle);
	}

	@media (forced-colors: active) {
		.sj-msglist__thread-header[data-unread='true'] .sj-msglist__thread-dot {
			forced-color-adjust: none;
			background: Highlight;
		}

		.sj-msglist__thread-header:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: -2px;
		}
	}
</style>
