import { describe, expect, it } from 'vitest';
import { createMyDayPlanner, type MyDaySource } from '$lib/tasks/myDayPlanner';
import { planFocus, safeTaskLink, type FocusTask } from './planner';

const accountId = 'personal';
const midnight = Date.parse('2028-02-29T00:00:00Z');
function task(id: string, dueAt?: string, status: MyDaySource['status'] = 'needs-action'): FocusTask & MyDaySource {
	return { id, accountId, status, title: id, priority: 5, dueAt };
}

const tasks = [
	task('z', undefined, 'in-progress'),
	task('b', '2028-02-29'),
	task('a', '2028-03-01T00:15:00+01:00'),
	task('old', '2028-02-26'),
	task('later', '2028-02-28T23:30:00-02:00'),
	task('future', '2028-02-29T23:30:00-02:00'),
	task('invalid', '2028-02-30'),
	task('done', '2028-02-27', 'completed'),
	task('cancelled', '2028-02-27', 'cancelled'),
];
const planner = Object.freeze({
	...createMyDayPlanner(accountId, 'UTC', midnight - 1, tasks),
	taskIds: Object.freeze(['z', 'done', 'b']),
});

describe('UTC focus plan', () => {
	it('carries only unfinished members in plan order and adds due tasks once at midnight', () => {
		const before = planFocus(planner, tasks, midnight - 1);
		expect(before?.day).toBe('2028-02-28');
		expect(before?.rows.map(row => row.id)).toEqual(['z', 'done', 'b', 'old']);
		expect(before?.rows[1]).toMatchObject({ done: true, carried: false });

		const after = planFocus(planner, tasks, midnight);
		expect(after?.day).toBe('2028-02-29');
		expect(after?.rows.map(row => row.id)).toEqual(['z', 'b', 'old', 'a', 'later']);
		expect(after?.rows.filter(row => row.carried).map(row => row.id)).toEqual(['z', 'b']);
		expect(planFocus(planner, [...tasks].reverse(), midnight)).toEqual(after);
		expect(planner.taskIds).toEqual(['z', 'done', 'b']);
		expect(planner.day).toBe('2028-02-28');
	});

	it('skips missed days, excludes invalid dates and sorts ties independently of input order', () => {
		const atMs = Date.parse('2029-01-01T00:00:00Z');
		const view = planFocus({ ...planner, taskIds: [] }, tasks, atMs);
		expect(view?.day).toBe('2029-01-01');
		expect(view?.rows.map(row => row.id)).toEqual(['old', 'a', 'b', 'later', 'future']);
	});

	it('rejects rollback, invalid dates, non-UTC plans and ambiguous or incomplete snapshots', () => {
		for (const atMs of [NaN, Infinity, midnight - 86_400_001]) {
			expect(planFocus(planner, tasks, atMs)).toBeNull();
		}
		for (const patch of [
			{ day: '2028-02-30' }, { timeZone: 'Asia/Shanghai' }, { accountId: '' },
			{ taskIds: ['z', 'z'] }, { taskIds: ['missing'] },
		]) {
			expect(planFocus({ ...planner, ...patch }, tasks, midnight)).toBeNull();
		}
		expect(planFocus(planner, tasks.slice(1), midnight)).toBeNull();
		expect(planFocus(planner, [...tasks, task('a')], midnight)).toBeNull();
	});

	it.each([midnight - 1, midnight])('rejects missing plan fields and string membership at %i', atMs => {
		const splitIds = { ...planner };
		Reflect.set(splitIds, 'taskIds', 'zb');
		expect(planFocus(splitIds, tasks, atMs)).toBeNull();
		for (const field of ['accountId', 'timeZone', 'day', 'sourceTasks', 'taskIds']) {
			const partial = { ...planner };
			Reflect.deleteProperty(partial, field);
			expect(planFocus(partial, tasks, atMs)).toBeNull();
		}
	});

	it('rejects incomplete rows and sparse membership before and after rollover', () => {
		const details = tasks.slice();
		const sourceTasks = planner.sourceTasks.slice();
		const taskIds = planner.taskIds.slice();
		details.length += 1;
		sourceTasks.length += 1;
		taskIds.length += 1;
		for (const atMs of [midnight - 1, midnight]) {
			expect(planFocus(planner, details, atMs)).toBeNull();
			expect(planFocus({ ...planner, sourceTasks }, tasks, atMs)).toBeNull();
			expect(planFocus({ ...planner, taskIds }, tasks, atMs)).toBeNull();
			for (const field of ['id', 'title']) {
				const partial = { ...tasks[0] };
				Reflect.deleteProperty(partial, field);
				expect(planFocus(planner, [partial, ...tasks.slice(1)], atMs)).toBeNull();
			}
		}
	});

	it('distinguishes unowned details from a verified empty account', () => {
		const empty = createMyDayPlanner(accountId, 'UTC', midnight, []);
		const unowned = task('a');
		Reflect.deleteProperty(unowned, 'accountId');
		expect(planFocus(empty, [unowned], midnight)).toBeNull();
		expect(planFocus(empty, [{ ...unowned, accountId: ' ' }], midnight)).toBeNull();
		expect(planFocus(empty, [{ ...unowned, accountId: 'other' }], midnight)?.rows).toEqual([]);
	});

	it.each([midnight - 1, midnight])('rejects a foreign status for a matching unplanned deadline at %i', atMs => {
		const sourceTasks = planner.sourceTasks.map(source => source.id === 'old'
			? { ...source, accountId: 'other', status: 'completed' as const } : source);
		expect(planFocus({ ...planner, sourceTasks }, tasks, atMs)).toBeNull();
		const local = planner.sourceTasks.map(source => ({ ...source, accountId }));
		expect(planFocus({ ...planner, sourceTasks: local }, tasks, atMs)).toEqual(planFocus(planner, tasks, atMs));
	});

	it('ignores other accounts even if an ID matches and projects no unrelated fields', () => {
		const foreign = { ...task('z'), accountId: 'other', title: 'Foreign' };
		const details = tasks.map(row => ({ ...row, description: 'Unrelated', href: '/tasks' }));
		const view = planFocus(planner, [foreign, ...details], midnight);
		expect(view?.rows[0]).toEqual({
			id: 'z', title: 'z', href: '/tasks', done: false, carried: true, due: null,
		});
	});
});

describe('safeTaskLink', () => {
	it('allows only exact Tasks routes', () => {
		expect(safeTaskLink('/tasks')).toBe('/tasks');
		expect(safeTaskLink('/tasks/my-day-planner')).toBe('/tasks/my-day-planner');
	});

	it.each([
		'https://example.invalid/tasks', '//example.invalid/tasks', 'javascript:void(0)', 'data:text/plain,task',
		'/tasks?next=/inbox', '/tasks#fragment', '/tasks/../inbox', '/tasks/%2e%2e', '/tasks%2f',
		'/tasks\\other', '/tasks\n', ' /tasks', '/tasks\u200b', '/tasksmith', '/inbox', '', null, undefined,
	])('drops disallowed destinations %j', value => {
		expect(safeTaskLink(value)).toBeNull();
	});
});
