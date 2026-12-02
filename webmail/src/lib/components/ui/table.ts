// Table sorting contract — caller-side sorting. The Table component never
// reorders rows; it emits onSort(key, dir) and the caller re-queries/re-sorts.

export type SortDir = 'asc' | 'desc';

export interface TableColumn {
	key: string;
	label: string;
	sortable?: boolean;
	/** Render this column's cells in --font-mono (ids, sizes, hashes). */
	mono?: boolean;
	/** Optional CSS width (e.g. "120px", "20%"). */
	width?: string;
}

/** Next sort state after clicking `clickedKey`: new column → asc; active column → flip. */
export function nextSort(
	currentKey: string | undefined,
	currentDir: SortDir,
	clickedKey: string
): { key: string; dir: SortDir } {
	if (currentKey === clickedKey) {
		return { key: clickedKey, dir: currentDir === 'asc' ? 'desc' : 'asc' };
	}
	return { key: clickedKey, dir: 'asc' };
}

/** aria-sort value for a header cell; undefined means "omit the attribute". */
export function ariaSort(
	column: TableColumn,
	sortKey: string | undefined,
	sortDir: SortDir
): 'ascending' | 'descending' | 'none' | undefined {
	if (!column.sortable) return undefined;
	if (column.key !== sortKey) return 'none';
	return sortDir === 'asc' ? 'ascending' : 'descending';
}

export type SelectionScope = 'page' | 'all';
export type SelectAllState = 'none' | 'some' | 'all';

/** Compute header select-all checkbox state for the currently rendered page keys. */
export function computeSelectAllState(
	pageKeys: readonly string[],
	selectedKeys: ReadonlySet<string>
): SelectAllState {
	if (pageKeys.length === 0) return 'none';
	let matched = 0;
	for (const key of pageKeys) {
		if (selectedKeys.has(key)) matched += 1;
	}
	if (matched === 0) return 'none';
	if (matched === pageKeys.length) return 'all';
	return 'some';
}

/** Immutably toggle a single row key in the selection set. */
export function toggleRowSelection(selectedKeys: ReadonlySet<string>, key: string): Set<string> {
	const next = new Set(selectedKeys);
	if (next.has(key)) {
		next.delete(key);
	} else {
		next.add(key);
	}
	return next;
}

/**
 * Page-scoped select-all toggle:
 * - Selects ONLY current rendered page keys when none/some are selected.
 * - Clears ONLY current rendered page keys when all page keys are selected.
 */
export function togglePageSelection(
	pageKeys: readonly string[],
	selectedKeys: ReadonlySet<string>
): Set<string> {
	const next = new Set(selectedKeys);
	if (pageKeys.length === 0) return next;
	const state = computeSelectAllState(pageKeys, selectedKeys);
	if (state === 'all') {
		for (const key of pageKeys) next.delete(key);
	} else {
		for (const key of pageKeys) next.add(key);
	}
	return next;
}
