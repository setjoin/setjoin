import { describe, it, expect } from 'vitest';
import {
	nextSort,
	ariaSort,
	computeSelectAllState,
	toggleRowSelection,
	togglePageSelection,
	type TableColumn,
	type SelectionScope,
	type SelectAllState,
} from './table';

describe('nextSort', () => {
	it('starts ascending on a new column', () => {
		expect(nextSort('name', 'asc', 'size')).toEqual({ key: 'size', dir: 'asc' });
		expect(nextSort(undefined, 'asc', 'size')).toEqual({ key: 'size', dir: 'asc' });
	});

	it('flips direction on the active column', () => {
		expect(nextSort('name', 'asc', 'name')).toEqual({ key: 'name', dir: 'desc' });
		expect(nextSort('name', 'desc', 'name')).toEqual({ key: 'name', dir: 'asc' });
	});
});

describe('ariaSort', () => {
	const sortable: TableColumn = { key: 'name', label: 'Name', sortable: true };
	const plain: TableColumn = { key: 'id', label: 'ID' };

	it('reports the active sort direction', () => {
		expect(ariaSort(sortable, 'name', 'asc')).toBe('ascending');
		expect(ariaSort(sortable, 'name', 'desc')).toBe('descending');
	});

	it('reports none for sortable inactive columns', () => {
		expect(ariaSort(sortable, 'size', 'asc')).toBe('none');
	});

	it('omits aria-sort for non-sortable columns', () => {
		expect(ariaSort(plain, 'id', 'asc')).toBeUndefined();
	});
});

describe('computeSelectAllState', () => {
	it('returns none when pageKeys is empty or nothing is selected', () => {
		const empty: SelectAllState = computeSelectAllState([], new Set(['a']));
		expect(empty).toBe('none');
		expect(computeSelectAllState(['a', 'b'], new Set())).toBe('none');
		expect(computeSelectAllState(['a', 'b'], new Set(['z']))).toBe('none');
	});

	it('returns some when a strict subset of pageKeys is selected', () => {
		expect(computeSelectAllState(['a', 'b', 'c'], new Set(['b']))).toBe('some');
		expect(computeSelectAllState(['a', 'b', 'c'], new Set(['a', 'z']))).toBe('some');
	});

	it('returns all when every key on the page is selected', () => {
		expect(computeSelectAllState(['a', 'b'], new Set(['a', 'b']))).toBe('all');
		expect(computeSelectAllState(['a', 'b'], new Set(['a', 'b', 'other']))).toBe('all');
	});
});

describe('toggleRowSelection', () => {
	it('adds an unselected key and removes a selected key without mutating the input set', () => {
		const initial = new Set(['a']);
		const added = toggleRowSelection(initial, 'b');
		expect([...added].sort()).toEqual(['a', 'b']);
		expect([...initial]).toEqual(['a']);

		const removed = toggleRowSelection(added, 'a');
		expect([...removed]).toEqual(['b']);
		expect([...added].sort()).toEqual(['a', 'b']);
	});
});

describe('togglePageSelection', () => {
	it('selects only current page keys when none or some are selected', () => {
		const scopeCheck: SelectionScope = 'page';
		expect(scopeCheck).toBe('page');

		const fromNone = togglePageSelection(['p1', 'p2'], new Set());
		expect([...fromNone].sort()).toEqual(['p1', 'p2']);

		const fromSome = togglePageSelection(['p1', 'p2', 'p3'], new Set(['p2', 'other']));
		expect([...fromSome].sort()).toEqual(['other', 'p1', 'p2', 'p3']);
	});

	it('clears only current page keys when all page keys are selected', () => {
		const initial = new Set(['p1', 'p2', 'other']);
		const next = togglePageSelection(['p1', 'p2'], initial);
		expect([...next]).toEqual(['other']);
		expect([...initial].sort()).toEqual(['other', 'p1', 'p2']);
	});

	it('returns a copy without changing selection when pageKeys is empty', () => {
		const initial = new Set(['other']);
		const next = togglePageSelection([], initial);
		expect([...next]).toEqual(['other']);
		expect(next).not.toBe(initial);
	});
});
