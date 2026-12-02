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
 * - If chips remain, focuses the next chip at `removedIndex`, or the previous
 *   chip (`remainingCount - 1`) when the last chip was removed.
 * - If zero chips remain, returns `{ kind: 'fallback' }` so the caller moves
 *   focus to `focusFallbackEl` or the filter drawer trigger button.
 */
export function nextFocusAfterChipRemoval(
	removedIndex: number,
	remainingCount: number,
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
	return { kind: 'chip', index: remainingCount - 1 };
}

/**
 * Return the number of active filters represented by the chip list.
 */
export function countActiveFilters(chips: readonly FilterChip[]): number {
	return chips.length;
}
