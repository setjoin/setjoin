<svelte:options runes={true} />

<script lang="ts" generics="T extends Record<string, unknown>">
	import { untrack, type Snippet } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { t, formatNumber } from '$lib/i18n';
	import Button from './Button.svelte';
	import Checkbox from './Checkbox.svelte';
	import {
		nextSort,
		ariaSort,
		computeSelectAllState,
		toggleRowSelection,
		togglePageSelection,
		type TableColumn,
		type SortDir,
		type SelectionScope,
	} from './table';

	let {
		columns,
		rows,
		sortKey,
		sortDir = 'asc',
		onSort,
		cell,
		footer,
		rowClass,
		selectable = false,
		rowKey,
		rowLabel,
		selectedKeys,
		onSelectionChange,
		totalCount,
		allMatchingSelected: allMatchingOptIn = false,
		onSelectAllMatching,
		toolbar,
		batchActions,
		scrollLabel,
	}: {
		columns: TableColumn[];
		rows: T[];
		sortKey?: string;
		sortDir?: SortDir;
		onSort?: (key: string, dir: SortDir) => void;
		/** Optional custom cell renderer; default renders String(row[col.key]). */
		cell?: Snippet<[T, TableColumn]>;
		/** Footer slot — typically hosts <Pagination />. */
		footer?: Snippet;
		/** Optional per-row CSS class callback. Return a class string or '' for no class. */
		rowClass?: (row: T) => string;
		/** Enable multi-row checkbox selection with page-scoped select-all. */
		selectable?: boolean;
		/** Stable unique string key per row (defaults to row.id or index). */
		rowKey?: (row: T) => string;
		/** Accessible label text for row selection checkboxes. */
		rowLabel?: (row: T) => string;
		/** Controlled selection key set. */
		selectedKeys?: ReadonlySet<string>;
		/** Emitted when selection changes; scope resets to 'page' on checkbox/clear edits. */
		onSelectionChange?: (keys: Set<string>, scope: SelectionScope) => void;
		/** Total matching rows across all pages (enables explicit cross-page opt-in banner). */
		totalCount?: number;
		/** Whether the caller has opted into selecting all matching rows across pages. */
		allMatchingSelected?: boolean;
		/** Callback invoked when the user clicks the explicit cross-page opt-in banner action. */
		onSelectAllMatching?: () => void;
		/** Utility toolbar slot displayed at identical height when 0 rows are selected. */
		toolbar?: Snippet;
		/** Contextual batch actions rendered in the --accent-subtle bar when >=1 row is selected. */
		batchActions?: Snippet<[{ count: number; scope: SelectionScope; clear: () => void }]>;
		/** Accessible label for the keyboard-scrollable .sj-table-scroll region. */
		scrollLabel?: string;
	} = $props();

	const allMatchingSelected = $derived(allMatchingOptIn === true);
	let internalSelected = $state.raw<Set<string>>(new SvelteSet<string>());
	let scrollRegion = $state<HTMLDivElement>();
	let headerSelectWrap = $state<HTMLElement | undefined>(undefined);
	let lastSelectionTrigger: HTMLInputElement | null = null;

	let prevKey: (T | undefined)[] = [];
	$effect.pre(() => {
		const key = selectable && !rowKey && selectedKeys === undefined
			? rows.map((row) => row['id'] == null ? row : undefined)
			: [];
		untrack(() => {
			let next: SvelteSet<string> | undefined;
			for (let i = 0; i < Math.max(prevKey.length, key.length); i++) {
				if (prevKey[i] === key[i] || !internalSelected.has(String(i))) continue;
				next ??= new SvelteSet(internalSelected);
				next.delete(String(i));
			}
			prevKey = key;
			if (!next) return;
			internalSelected = next;
			if (selectedKeys === undefined && !allMatchingSelected) onSelectionChange?.(next, 'page');
		});
	});

	function getRowKey(row: T, index: number): string {
		if (rowKey) return rowKey(row);
		if (row['id'] !== undefined && row['id'] !== null) return String(row['id']);
		return String(index);
	}

	function getRowLabel(row: T, index: number): string {
		if (rowLabel) return rowLabel(row);
		const candidate = row['email'] ?? row['name'] ?? row['title'] ?? row['id'];
		if (candidate !== undefined && candidate !== null && String(candidate).length > 0) {
			return String(candidate);
		}
		return getRowKey(row, index);
	}

	const activeSelectedKeys = $derived(selectedKeys ?? internalSelected);
	const pageKeys = $derived(rows.map((row, idx) => getRowKey(row, idx)));
	const ambiguousKeys = $derived(selectable && new SvelteSet(pageKeys).size !== pageKeys.length);
	const selectAllState = $derived(
		selectable && !ambiguousKeys && pageKeys.length > 0
			? allMatchingSelected
				? 'all'
				: computeSelectAllState(pageKeys, activeSelectedKeys)
			: 'none'
	);
	const selectionScope = $derived<SelectionScope>(allMatchingSelected ? 'all' : 'page');
	const matchingCount = $derived(
		totalCount != null && Number.isSafeInteger(totalCount) && totalCount > 0 && totalCount >= rows.length
			? totalCount
			: undefined
	);
	const displaySelectedCount = $derived(
		ambiguousKeys ? undefined : allMatchingSelected ? matchingCount : activeSelectedKeys.size
	);
	const hasSelection = $derived(selectable && (allMatchingSelected || activeSelectedKeys.size > 0));
	const selectionLabel = $derived(
		hasSelection && displaySelectedCount != null
			? t('table.batch.selectedCount', { count: formatNumber(displaySelectedCount) })
			: ''
	);
	const showToolbarSlot = $derived(Boolean(toolbar) || selectable);
	const showCrossPageBanner = $derived(
		selectAllState === 'all' &&
			matchingCount != null &&
			matchingCount > rows.length &&
			Boolean(onSelectAllMatching)
	);

	function updateSelection(next: Set<string>, scope: SelectionScope) {
		if (selectedKeys === undefined) {
			internalSelected = next;
		}
		onSelectionChange?.(next, scope);
	}

	// Only selection updates commit a toggle. Restore the native check while the caller decides.
	function handleToggleAllPage(e: Event & { currentTarget: HTMLInputElement }) {
		lastSelectionTrigger = e.currentTarget;
		e.currentTarget.checked = selectAllState === 'all';
		if (allMatchingSelected) {
			updateSelection(new SvelteSet<string>(), 'page');
			return;
		}
		const next = togglePageSelection(pageKeys, activeSelectedKeys);
		updateSelection(next, 'page');
	}

	function handleToggleRow(key: string, e: Event & { currentTarget: HTMLInputElement }) {
		lastSelectionTrigger = e.currentTarget;
		const base = allMatchingSelected ? new SvelteSet(pageKeys) : activeSelectedKeys;
		e.currentTarget.checked = base.has(key);
		const next = toggleRowSelection(base, key);
		updateSelection(next, 'page');
	}

	function restoreSelectionFocus() {
		const headerInput = headerSelectWrap?.querySelector<HTMLInputElement>('input[type="checkbox"]');
		const target =
			lastSelectionTrigger?.isConnected && !lastSelectionTrigger.disabled ? lastSelectionTrigger : headerInput;
		if (target?.disabled) {
			scrollRegion?.focus();
			return;
		}
		target?.focus();
	}

	function clearSelection(options?: { restoreFocus?: boolean }) {
		updateSelection(new SvelteSet<string>(), 'page');
		if (options?.restoreFocus) {
			restoreSelectionFocus();
		}
	}

	function handleBatchKeydown(e: KeyboardEvent) {
		if (e.key !== 'Escape' || e.defaultPrevented || e.isComposing || e.keyCode === 229) return;
		// Nested popups handle Escape on the shared document stack.
		if (!(e.target instanceof Element)) return;
		const owner = e.target.closest('[role="menu"], [role="dialog"], [data-batch-toolbar]');
		if (owner !== e.currentTarget) return;
		e.preventDefault();
		e.stopPropagation();
		clearSelection({ restoreFocus: true });
	}

	function handleSort(col: TableColumn) {
		if (!col.sortable) return;
		const next = nextSort(sortKey, sortDir, col.key);
		onSort?.(next.key, next.dir);
	}
</script>

{#if showToolbarSlot}
	{#if selectable}
		<span class="sr-only" role="status" aria-live="polite" data-selection-live="true">
			{selectionLabel}
		</span>
	{/if}
	<div class="sj-table__toolbar-slot">
		{#if hasSelection}
			<!-- Escape inside the batch toolbar clears selection and restores focus (DESIGN_PATTERNS.md §2.1). -->
			<!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
			<div
				class="sj-table__batch-bar"
				role="region"
				aria-label={t('table.batch.toolbar')}
				data-batch-toolbar="true"
				onkeydown={handleBatchKeydown}
			>
				<span class="sj-table__batch-count">
					{selectionLabel}
				</span>
				<div class="sj-table__batch-actions">
					{#if batchActions && displaySelectedCount != null}
						{@render batchActions({
							count: displaySelectedCount,
							scope: selectionScope,
							clear: () => clearSelection({ restoreFocus: true }),
						})}
					{/if}
					<Button
						variant="ghost"
						size="sm"
						data-batch-cancel="true"
						onclick={() => clearSelection({ restoreFocus: true })}
					>
						{t('table.batch.cancel')}
					</Button>
				</div>
			</div>
		{:else}
			<div class="sj-table__utility-bar" data-utility-toolbar="true">
				{#if toolbar}
					{@render toolbar()}
				{/if}
			</div>
		{/if}
	</div>
{/if}

{#if showCrossPageBanner}
	<div class="sj-table__cross-page" data-cross-page-banner="true" role="status">
		{#if allMatchingSelected && totalCount != null}
			<span>{t('table.crossPageSelected', { totalCount: formatNumber(totalCount) })}</span>
		{:else if totalCount != null}
			<span>{t('table.crossPagePrompt', { pageCount: formatNumber(rows.length) })}</span>
			<button
				type="button"
				class="sj-table__cross-page-btn"
				onclick={() => onSelectAllMatching?.()}
			>
				{t('table.crossPageAction', { totalCount: formatNumber(totalCount) })}
			</button>
		{/if}
	</div>
{/if}

<!-- Horizontally scrollable table wrapper requires keyboard focusability (DESIGN_PATTERNS.md §2.4). -->
<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
<div
	class="sj-table-scroll"
	bind:this={scrollRegion}
	role="region"
	tabindex="0"
	aria-label={scrollLabel?.trim() || t('table.scrollRegion')}
>
	<table class="sj-table">
		<thead>
			<tr>
				{#if selectable}
					<th class="sj-table__select-col" aria-label={t('table.selectAllPage')}>
						<div class="sj-table__select-wrap" bind:this={headerSelectWrap}>
							<Checkbox
								disabled={ambiguousKeys || pageKeys.length === 0}
								bind:checked={() => selectAllState === 'all', () => undefined}
								indeterminate={selectAllState === 'some'}
								ariaLabel={t('table.selectAllPage')}
								onchange={handleToggleAllPage}
							/>
						</div>
					</th>
				{/if}
				{#each columns as col (col.key)}
					<th
						style:width={col.width}
						aria-sort={ariaSort(col, sortKey, sortDir)}
						aria-label={(col.key === 'actions' || col.key === 'manage') && !col.label ? t('admin.common.actions') : undefined}
					>
						{#if col.sortable}
							<button type="button" class="sj-table__sort" onclick={() => handleSort(col)}>
								{col.label}
								<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
									<path d="m21 16-4 4-4-4" />
									<path d="M17 20V4" />
									<path d="m3 8 4-4 4 4" />
									<path d="M7 4v16" />
								</svg>
							</button>
						{:else}
							{col.label}
						{/if}
					</th>
				{/each}
			</tr>
		</thead>
		<tbody>
			{#each rows as row, i ((rowKey || selectable) && !ambiguousKeys ? pageKeys[i] : i)}
				{@const key = pageKeys[i]}
				{@const selected = selectable && !ambiguousKeys && (allMatchingSelected || activeSelectedKeys.has(key))}
				{@const extraClass = rowClass?.(row) || ''}
				<tr
					class={extraClass || undefined}
					class:sj-table__row--selected={selected}
					aria-selected={selectable ? (selected ? 'true' : 'false') : undefined}
				>
					{#if selectable}
						<td class="sj-table__select-col">
							<Checkbox
								disabled={ambiguousKeys}
								bind:checked={() => selected, () => undefined}
								ariaLabel={t('table.selectRow', { label: getRowLabel(row, i) })}
								onchange={(e) => handleToggleRow(key, e)}
							/>
						</td>
					{/if}
					{#each columns as col (col.key)}
						<td class:sj-table__td--mono={col.mono}>
							{#if cell}
								{@render cell(row, col)}
							{:else}
								{String(row[col.key] ?? '')}
							{/if}
						</td>
					{/each}
				</tr>
			{/each}
		</tbody>
	</table>
</div>
{#if footer}
	<div class="sj-table__footer">{@render footer()}</div>
{/if}

<style>
	.sj-table__toolbar-slot {
		height: var(--table-toolbar-height);
		display: flex;
		align-items: center;
		margin-bottom: var(--space-2);
	}
	.sj-table__utility-bar,
	.sj-table__batch-bar {
		width: 100%;
		height: 100%;
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
		padding: 0 var(--space-3);
		border-radius: var(--radius-md);
		border: 1px solid transparent;
	}
	.sj-table__utility-bar {
		padding: 0;
	}
	.sj-table__batch-bar {
		background: var(--accent-subtle);
		color: var(--accent-fg-on-subtle);
		border-color: var(--border-accent);
	}
	.sj-table__batch-count {
		font-size: var(--text-sm);
		font-weight: var(--weight-semibold);
		white-space: nowrap;
	}
	.sj-table__batch-actions {
		display: inline-flex;
		align-items: center;
		gap: var(--space-2);
	}
	.sj-table__cross-page {
		display: flex;
		align-items: center;
		justify-content: center;
		flex-wrap: wrap;
		gap: var(--space-2);
		padding: var(--space-2) var(--space-3);
		margin-bottom: var(--space-2);
		background: var(--surface-sunken);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-md);
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}
	.sj-table__cross-page-btn {
		border: none;
		background: transparent;
		padding: 0;
		cursor: pointer;
		font: inherit;
		font-weight: var(--weight-semibold);
		color: var(--text-accent);
		text-decoration: underline;
		border-radius: var(--radius-xs);
	}
	.sj-table__cross-page-btn:hover {
		color: var(--accent-hover);
	}
	.sj-table__cross-page-btn:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.sj-table-scroll {
		overflow-x: auto;
	}
	.sj-table-scroll:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
		border-radius: var(--radius-sm);
	}
	.sj-table {
		width: 100%;
		border-collapse: collapse;
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-primary);
	}
	.sj-table th {
		height: var(--row-height);
		padding: var(--table-cell-py) var(--space-3);
		text-align: left;
		font-size: var(--text-xs);
		font-weight: var(--weight-semibold);
		letter-spacing: var(--tracking-caps);
		text-transform: uppercase;
		color: var(--text-caption);
		border-bottom: 1px solid var(--border-subtle);
		white-space: nowrap;
	}
	.sj-table td {
		height: var(--row-height);
		padding: var(--table-cell-py) var(--space-3);
		border-bottom: 1px solid var(--border-subtle);
		white-space: nowrap;
	}
	.sj-table th.sj-table__select-col,
	.sj-table td.sj-table__select-col {
		width: var(--space-10);
		text-align: center;
	}
	.sj-table__select-wrap {
		display: inline-flex;
		align-items: center;
		justify-content: center;
	}
	.sj-table tbody tr {
		transition: background var(--duration-fast) var(--ease-out);
	}
	.sj-table tbody tr:hover {
		background: var(--surface-hover);
	}
	.sj-table tbody tr.sj-table__row--selected {
		background: var(--surface-selected);
	}
	.sj-table tbody tr.sj-table__row--selected:hover {
		background: var(--surface-selected-hover);
	}
	.sj-table__td--mono {
		font-family: var(--font-mono);
		font-size: var(--text-xs);
	}
	.sj-table__sort {
		display: inline-flex;
		align-items: center;
		gap: var(--space-1);
		border: none;
		background: transparent;
		padding: 0;
		cursor: pointer;
		font: inherit;
		color: inherit;
		letter-spacing: inherit;
		text-transform: inherit;
		border-radius: var(--radius-sm);
	}
	.sj-table__sort:hover {
		color: var(--text-primary);
	}
	.sj-table__sort:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.sj-table__sort svg {
		flex: none;
	}
	.sj-table__footer {
		border-top: 1px solid var(--border-subtle);
	}

	@media (forced-colors: active) {
		.sj-table {
			border: 1px solid ButtonBorder;
			color: CanvasText;
		}
		.sj-table th,
		.sj-table td {
			border-bottom-color: ButtonBorder;
			color: CanvasText;
		}
		.sj-table__footer {
			border-top-color: ButtonBorder;
		}
		.sj-table__batch-bar {
			background: Canvas;
			color: CanvasText;
			border-color: Highlight;
		}
		.sj-table__cross-page {
			background: Canvas;
			color: CanvasText;
			border-color: ButtonBorder;
		}
		.sj-table tbody tr.sj-table__row--selected {
			outline: 2px solid Highlight;
			outline-offset: -2px;
		}
		.sj-table__sort:focus-visible,
		.sj-table-scroll:focus-visible,
		.sj-table__cross-page-btn:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
