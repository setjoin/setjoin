import { describe, it, expect } from 'vitest';
import {
	partitionCommandItems,
	nextToolbarIndex,
	type CommandBarItemBase
} from './commandBar';

function item(
	id: string,
	overrides: Partial<CommandBarItemBase> = {}
): CommandBarItemBase {
	return {
		id,
		label: id,
		kind: 'button',
		width: 80,
		priority: 0,
		...overrides
	};
}

describe('partitionCommandItems', () => {
	it('keeps all items visible with empty overflow when everything fits', () => {
		const items = [item('a'), item('b'), item('c')];
		// 3 * 80 + 2 * 4 = 248
		const res = partitionCommandItems(items, 260);
		expect(res.visible.map((i) => i.id)).toEqual(['a', 'b', 'c']);
		expect(res.overflow).toEqual([]);
	});

	it('collapses lower-priority items first while preserving visible and overflow order', () => {
		const items = [
			item('archive', { priority: 10, width: 70 }),
			item('mute', { priority: 1, width: 70 }),
			item('trash', { priority: 8, width: 70 }),
			item('rule', { priority: 2, width: 70 })
		];
		// Available width 200: with overflow button (32 + 4 = 36), budget for visible = 164 -> fits 2 items (70 + 4 + 70 = 144)
		// Lowest priorities are 'mute' (1) then 'rule' (2) -> those collapse into overflow in original order.
		const res = partitionCommandItems(items, 200);
		expect(res.visible.map((i) => i.id)).toEqual(['archive', 'trash']);
		expect(res.overflow.map((i) => i.id)).toEqual(['mute', 'rule']);
	});

	it('breaks equal-priority ties deterministically from right to left', () => {
		const items = [
			item('first', { priority: 5, width: 60 }),
			item('second', { priority: 5, width: 60 }),
			item('third', { priority: 5, width: 60 })
		];
		// Budget 170 -> with overflow trigger (32 + 4 = 36) leaves 134 -> fits 2 items (60 + 4 + 60 = 124)
		const res = partitionCommandItems(items, 170);
		expect(res.visible.map((i) => i.id)).toEqual(['first', 'second']);
		expect(res.overflow.map((i) => i.id)).toEqual(['third']);
	});

	it('keeps pinned items visible ahead of higher-priority non-pinned items', () => {
		const items = [
			item('back', { pinned: true, priority: 0, width: 40 }),
			item('a', { priority: 5, width: 60 }),
			item('b', { priority: 10, width: 60 })
		];
		// Budget 150 -> with overflow (36) leaves 114 -> 'back'(40) + gap(4) + 'b'(60) = 104
		const res = partitionCommandItems(items, 150);
		expect(res.visible.map((i) => i.id)).toEqual(['back', 'b']);
		expect(res.overflow.map((i) => i.id)).toEqual(['a']);
	});

	it('strips dangling or consecutive separators and never moves separators to overflow', () => {
		const items = [
			item('a', { priority: 10, width: 50 }),
			item('sep1', { kind: 'separator', width: 9 }),
			item('b', { priority: 1, width: 50 }),
			item('sep2', { kind: 'separator', width: 9 }),
			item('c', { priority: 10, width: 50 })
		];
		// Narrow enough that 'b' collapses -> sep1 and sep2 become adjacent, so one is stripped
		const res = partitionCommandItems(items, 160);
		expect(res.visible.map((i) => i.id)).toEqual(['a', 'sep1', 'c']);
		expect(res.overflow.map((i) => i.id)).toEqual(['b']);
	});

	it('enforces at most one variant="primary" on the visible bar without mutating inputs', () => {
		const p1 = item('p1', { variant: 'primary', priority: 10, width: 70 });
		const p2 = item('p2', { variant: 'primary', priority: 10, width: 70 });
		const p3 = item('p3', { variant: 'primary', priority: 1, width: 70 });

		const res = partitionCommandItems([p1, p2, p3], 500);
		expect(res.visible.map((i) => i.variant)).toEqual(['primary', 'secondary', 'secondary']);
		expect(p2.variant).toBe('primary');
		expect(p3.variant).toBe('primary');
	});

	it('promotes remaining visible primary only after earlier primary collapses', () => {
		const items = [
			item('p1', { variant: 'primary', priority: 1, width: 80 }),
			item('p2', { variant: 'primary', priority: 10, width: 80 }),
			item('p3', { variant: 'primary', priority: 10, width: 80 })
		];
		// p1 collapses -> p2 is first visible primary, p3 demoted to secondary
		const res = partitionCommandItems(items, 220);
		expect(res.visible.map((i) => ({ id: i.id, variant: i.variant }))).toEqual([
			{ id: 'p2', variant: 'primary' },
			{ id: 'p3', variant: 'secondary' }
		]);
		expect(res.overflow.map((i) => i.id)).toEqual(['p1']);
	});

	it('uses measuredWidths override when supplied', () => {
		const items = [
			item('a', { priority: 10, width: 30 }),
			item('b', { priority: 1, width: 30 })
		];
		const res = partitionCommandItems(items, 140, {
			measuredWidths: { a: 100, b: 100 }
		});
		expect(res.visible.map((i) => i.id)).toEqual(['a']);
		expect(res.overflow.map((i) => i.id)).toEqual(['b']);
	});

	it('reserves overflowButtonWidth when hasStaticOverflow is true', () => {
		const items = [
			item('a', { priority: 10, width: 80 }),
			item('b', { priority: 1, width: 80 })
		];
		// Two items = 80 + 4 + 80 = 164px. Without static overflow they fit in 170px,
		// but reserving overflowButtonWidth (32) + gap (4) requires collapsing b.
		const withoutStatic = partitionCommandItems(items, 170);
		expect(withoutStatic.visible.map((i) => i.id)).toEqual(['a', 'b']);

		const withStatic = partitionCommandItems(items, 170, { hasStaticOverflow: true });
		expect(withStatic.visible.map((i) => i.id)).toEqual(['a']);
		expect(withStatic.overflow.map((i) => i.id)).toEqual(['b']);
	});
});

describe('nextToolbarIndex', () => {
	const items: CommandBarItemBase[] = [
		item('a', { kind: 'icon' }),
		item('sep', { kind: 'separator' }),
		item('b', { kind: 'button', disabled: true }),
		item('c', { kind: 'split' }),
		item('d', { kind: 'menu' })
	];

	it('moves forward with ArrowRight, skipping separators and disabled items, wrapping at end', () => {
		expect(nextToolbarIndex(0, 'ArrowRight', items)).toBe(3);
		expect(nextToolbarIndex(3, 'ArrowRight', items)).toBe(4);
		expect(nextToolbarIndex(4, 'ArrowRight', items)).toBe(0);
	});

	it('moves backward with ArrowLeft, skipping separators and disabled items, wrapping at start', () => {
		expect(nextToolbarIndex(4, 'ArrowLeft', items)).toBe(3);
		expect(nextToolbarIndex(3, 'ArrowLeft', items)).toBe(0);
		expect(nextToolbarIndex(0, 'ArrowLeft', items)).toBe(4);
	});

	it('jumps to first and last enabled focusable items with Home and End', () => {
		expect(nextToolbarIndex(3, 'Home', items)).toBe(0);
		expect(nextToolbarIndex(0, 'End', items)).toBe(4);
	});

	it('returns -1 when no focusable items exist', () => {
		expect(
			nextToolbarIndex(0, 'ArrowRight', [
				item('sep', { kind: 'separator' }),
				item('dis', { disabled: true })
			])
		).toBe(-1);
	});

	it('returns current index unchanged for unrelated keys', () => {
		expect(nextToolbarIndex(3, 'Enter', items)).toBe(3);
	});
});
