import { describe, expect, it } from 'vitest';
import {
	createMyDayPlanner,
	myDayKey,
	updateMyDayPlanner,
	type MyDayPlanner,
	type MyDaySource,
} from './myDayPlanner';

const zone = 'Asia/Shanghai';
const before = { accountId: 'a', atMs: Date.parse('2024-06-15T15:59:59.999Z') };
const midnight = { accountId: 'a', atMs: Date.parse('2024-06-15T16:00:00Z') };
const sources: readonly MyDaySource[] = [
	{ accountId: 'a', id: 'one', status: 'needs-action' },
	{ accountId: 'a', id: 'two', status: 'in-progress' },
	{ accountId: 'a', id: 'three', status: 'needs-action' },
	{ accountId: 'a', id: 'done', status: 'completed' },
	{ accountId: 'a', id: 'cancelled', status: 'cancelled' },
	{ accountId: 'b', id: 'one', status: 'in-progress' },
	{ accountId: 'b', id: 'other', status: 'needs-action' },
];

function plan(...ids: string[]): MyDayPlanner {
	let state = createMyDayPlanner('a', zone, before.atMs, sources);
	for (const taskId of ids) {
		state = updateMyDayPlanner(state, { ...before, type: 'add', taskId });
	}
	return state;
}

describe('My Day calendar scope', () => {
	it('uses the supplied zone for the same instant on opposite sides of midnight', () => {
		expect(myDayKey(before.atMs, zone)).toBe('2024-06-15');
		expect(myDayKey(midnight.atMs, zone)).toBe('2024-06-16');
		expect(myDayKey(midnight.atMs, 'America/Los_Angeles')).toBe('2024-06-15');
	});

	it('advances at local midnight after a 23-hour day and ignores the repeated autumn hour', () => {
		const eastern = 'America/New_York';
		const start = Date.parse('2024-03-10T05:00:00Z');
		const end = Date.parse('2024-03-11T04:00:00Z');
		const state = createMyDayPlanner('a', eastern, start, sources);
		const tick = { type: 'carry-over', accountId: 'a' } as const;
		expect(updateMyDayPlanner(state, { ...tick, atMs: end - 1 })).toBe(state);
		expect(updateMyDayPlanner(state, { ...tick, atMs: end }).day).toBe('2024-03-11');
		expect(myDayKey(Date.parse('2024-11-03T05:30:00Z'), eastern)).toBe('2024-11-03');
		expect(myDayKey(Date.parse('2024-11-03T06:30:00Z'), eastern)).toBe('2024-11-03');
	});

	it('rejects invalid scope or ambiguous sources without falling back to device defaults', () => {
		expect(() => myDayKey(before.atMs, 'Invalid/Zone')).toThrow(RangeError);
		expect(() => myDayKey(before.atMs, '')).toThrow(RangeError);
		expect(() => myDayKey(NaN, zone)).toThrow(RangeError);
		expect(() => createMyDayPlanner(' ', zone, before.atMs, sources)).toThrow(RangeError);
		const task = { accountId: 'a', id: 'one', status: 'completed' } as const;
		expect(() => createMyDayPlanner('a', zone, before.atMs, [...sources, task])).toThrow(RangeError);
		expect(() => createMyDayPlanner('a', zone, before.atMs, [{ ...task, id: '' }])).toThrow(RangeError);
	});
});

describe('My Day task references', () => {
	it('adds only existing open tasks once and moves by final zero-based position', () => {
		const state = plan('one', 'two', 'three');
		for (const taskId of ['two', 'done', 'cancelled', 'missing', 'other']) {
			expect(updateMyDayPlanner(state, { ...before, type: 'add', taskId })).toBe(state);
		}
		const move = { ...before, type: 'move', taskId: 'one', index: 2 } as const;
		const moved = updateMyDayPlanner(state, move);
		expect(moved.taskIds).toEqual(['two', 'three', 'one']);
		expect(moved.sourceTasks).toBe(state.sourceTasks);
		expect(updateMyDayPlanner(moved, move)).toBe(moved);
		expect(updateMyDayPlanner(moved, { ...move, index: 0 }).taskIds).toEqual(state.taskIds);
		for (const index of [-1, 0.5, 3, NaN]) {
			expect(updateMyDayPlanner(state, { ...move, index })).toBe(state);
		}
	});

	it('removes membership alone and never completes a removed task', () => {
		const state = plan('one', 'two');
		const remove = { ...before, type: 'remove', taskId: 'one' } as const;
		const removed = updateMyDayPlanner(state, remove);
		expect(removed.taskIds).toEqual(['two']);
		expect(removed.sourceTasks).toBe(state.sourceTasks);
		expect(updateMyDayPlanner(removed, remove)).toBe(removed);
		expect(updateMyDayPlanner(removed, { ...remove, type: 'complete' })).toBe(removed);
		expect(updateMyDayPlanner(removed, { ...remove, type: 'add' }).taskIds).toEqual(['two', 'one']);
	});

	it('completes the original ID once and carries only open members in their chosen order', () => {
		const state = plan('three', 'one', 'two');
		const complete = { ...before, type: 'complete', taskId: 'one' } as const;
		const finished = updateMyDayPlanner(state, complete);
		expect(finished.taskIds).toEqual(['three', 'one', 'two']);
		expect(finished.sourceTasks[0]).toEqual({ id: 'one', status: 'completed' });
		expect(state.sourceTasks[0]).toEqual({ id: 'one', status: 'needs-action' });
		expect(finished.sourceTasks[1]).toBe(state.sourceTasks[1]);
		expect(updateMyDayPlanner(finished, complete)).toBe(finished);

		const tick = { ...midnight, type: 'carry-over' } as const;
		const tomorrow = updateMyDayPlanner(finished, tick);
		expect(tomorrow.day).toBe('2024-06-16');
		expect(tomorrow.taskIds).toEqual(['three', 'two']);
		expect(tomorrow.sourceTasks).toBe(finished.sourceTasks);
		expect(updateMyDayPlanner(tomorrow, tick)).toBe(tomorrow);
		expect(updateMyDayPlanner(tomorrow, { ...midnight, type: 'add', taskId: 'one' })).toBe(tomorrow);
		expect(updateMyDayPlanner(tomorrow, { ...before, type: 'remove', taskId: 'two' })).toBe(tomorrow);
	});

	it('rolls forward before the first edit after several offline days', () => {
		const state = plan('one', 'two');
		const finished = updateMyDayPlanner(state, { ...before, type: 'complete', taskId: 'two' });
		const resumed = updateMyDayPlanner(finished, {
			...before, atMs: Date.parse('2024-06-20T01:00:00Z'), type: 'add', taskId: 'three',
		});
		expect(resumed.day).toBe('2024-06-20');
		expect(resumed.taskIds).toEqual(['one', 'three']);
	});

	it('isolates overlapping IDs and rejects foreign actions before advancing the day', () => {
		const state = plan('one');
		const other = createMyDayPlanner('b', zone, before.atMs, sources);
		expect(other.sourceTasks).toEqual([
			{ id: 'one', status: 'in-progress' }, { id: 'other', status: 'needs-action' },
		]);
		expect(state.sourceTasks.map((task) => task.id)).toEqual(['one', 'two', 'three', 'done', 'cancelled']);
		const foreign = { ...midnight, accountId: 'b' };
		expect(updateMyDayPlanner(state, { ...foreign, type: 'carry-over' })).toBe(state);
		for (const type of ['add', 'remove', 'complete'] as const) {
			expect(updateMyDayPlanner(state, { ...foreign, type, taskId: 'one' })).toBe(state);
		}
	});

	it('detaches input data and freezes every level across updates', () => {
		const task = { accountId: 'a', id: 'one', status: 'needs-action', title: 'Synthetic' } as const;
		const input = { ...task };
		const state = createMyDayPlanner('a', zone, before.atMs, [input]);
		expect(state.sourceTasks).toEqual([{ id: 'one', status: 'needs-action' }]);
		expect(state.sourceTasks[0]).not.toBe(input);
		expect(Object.isFrozen(input)).toBe(false);
		const added = updateMyDayPlanner(state, { ...before, type: 'add', taskId: 'one' });
		const done = updateMyDayPlanner(added, { ...before, type: 'complete', taskId: 'one' });
		const next = updateMyDayPlanner(done, { ...midnight, type: 'carry-over' });
		for (const snapshot of [state, added, done, next]) {
			expect(Object.isFrozen(snapshot)).toBe(true);
			expect(Object.isFrozen(snapshot.taskIds)).toBe(true);
			expect(Object.isFrozen(snapshot.sourceTasks)).toBe(true);
			expect(snapshot.sourceTasks.every(Object.isFrozen)).toBe(true);
		}
		expect(state.taskIds).toEqual([]);
		expect(added.taskIds).toEqual(['one']);
		expect(next.taskIds).toEqual([]);
	});
});
