import { describe, it, expect } from 'vitest';
import { enabledMenuIndices, nextEnabledMenuIndex } from './menuNav';

describe('menuNav helpers', () => {
	const items = [
		{ id: 'a', disabled: false },
		{ id: 'b', disabled: true },
		{ id: 'c', disabled: false },
		{ id: 'd', disabled: true }
	];

	it('collects enabled indices', () => {
		expect(enabledMenuIndices(items)).toEqual([0, 2]);
		expect(enabledMenuIndices([{ disabled: true }])).toEqual([]);
	});

	it('navigates ArrowDown/ArrowUp/Home/End while skipping disabled items', () => {
		expect(nextEnabledMenuIndex(items, 0, 'ArrowDown')).toBe(2);
		expect(nextEnabledMenuIndex(items, 2, 'ArrowDown')).toBe(0);
		expect(nextEnabledMenuIndex(items, 0, 'ArrowUp')).toBe(2);
		expect(nextEnabledMenuIndex(items, -1, 'ArrowDown')).toBe(0);
		expect(nextEnabledMenuIndex(items, -1, 'ArrowUp')).toBe(2);
		expect(nextEnabledMenuIndex(items, 2, 'Home')).toBe(0);
		expect(nextEnabledMenuIndex(items, 0, 'End')).toBe(2);
		expect(nextEnabledMenuIndex([{ disabled: true }], 0, 'ArrowDown')).toBe(-1);
	});
});
