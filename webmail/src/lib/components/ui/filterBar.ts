import type { TagColor } from './tag';

export interface FilterChip {
	id: string;
	key: string;
	label: string;
	value: string;
	color?: TagColor;
}

export type FilterFocusTarget =
	| { kind: 'chip'; index: number }
	| { kind: 'clear-all' }
	| { kind: 'fallback' };

/**
 * Compute deterministic keyboard focus recovery after removing a filter chip.
 * Never drops focus to document.body:
 * - If chips remain and `removedIndex < remainingCount`, focuses the next chip.
 * - If the trailing chip was removed and chips remain, focuses `Clear all`
 *   when `hasClearAll` is true, or the previous chip otherwise.
 * - If zero chips remain, returns `{ kind: 'fallback' }` so the caller moves
 *   focus to `focusFallbackEl` or the filter drawer trigger button.
 */
export function nextFocusAfterChipRemoval(
	removedIndex: number,
	remainingCount: number,
	options: { hasClearAll?: boolean } = {},
): FilterFocusTarget {
	if (remainingCount <= 0) {
		return { kind: 'fallback' };
	}
	if (removedIndex < 0) {
		return { kind: 'chip', index: 0 };
	}
	if (removedIndex < remainingCount) {
		return { kind: 'chip', index: removedIndex };
	}
	if (options.hasClearAll) {
		return { kind: 'clear-all' };
	}
	return { kind: 'chip', index: remainingCount - 1 };
}

/**
 * Return the number of active filters represented by the chip list.
 */
export function countActiveFilters(chips: readonly FilterChip[]): number {
	return chips.length;
}
