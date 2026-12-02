import { describe, it, expect } from 'vitest';
import {
	nextFocusAfterChipRemoval,
	countActiveFilters,
	type FilterChip,
} from './filterBar';

describe('nextFocusAfterChipRemoval', () => {
	it('focuses the next remaining chip at the same index when removing a leading or middle chip', () => {
		expect(nextFocusAfterChipRemoval(0, 2)).toEqual({ kind: 'chip', index: 0 });
		expect(nextFocusAfterChipRemoval(1, 2)).toEqual({ kind: 'chip', index: 1 });
	});

	it('focuses Clear all when removing the trailing chip if hasClearAll is true, or previous chip otherwise', () => {
		expect(nextFocusAfterChipRemoval(2, 2, { hasClearAll: true })).toEqual({ kind: 'clear-all' });
		expect(nextFocusAfterChipRemoval(1, 1, { hasClearAll: true })).toEqual({ kind: 'clear-all' });
		expect(nextFocusAfterChipRemoval(2, 2)).toEqual({ kind: 'chip', index: 1 });
		expect(nextFocusAfterChipRemoval(1, 1)).toEqual({ kind: 'chip', index: 0 });
	});

	it('clamps negative removedIndex to 0 when chips remain', () => {
		expect(nextFocusAfterChipRemoval(-1, 2)).toEqual({ kind: 'chip', index: 0 });
	});

	it('returns fallback when zero chips remain (never drops to document.body)', () => {
		expect(nextFocusAfterChipRemoval(0, 0)).toEqual({ kind: 'fallback' });
		expect(nextFocusAfterChipRemoval(0, -1)).toEqual({ kind: 'fallback' });
	});
});

describe('countActiveFilters', () => {
	it('returns 0 for an empty chip list', () => {
		expect(countActiveFilters([])).toBe(0);
	});

	it('returns the exact number of active chips', () => {
		const chips: FilterChip[] = [
			{ id: 'risk', key: 'risk', label: 'Risk', value: 'High', color: 'rose' },
			{ id: 'q', key: 'q', label: 'Search', value: '198.51.100.7', color: 'blue' },
		];
		expect(countActiveFilters(chips)).toBe(2);
	});
});
