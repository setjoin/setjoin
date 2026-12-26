import type { Task } from '$lib/types/jmap';

type TaskStatus = Readonly<Pick<Task, 'id' | 'status'>>;
export type MyDaySource = TaskStatus & { readonly accountId: string };

export interface MyDayPlanner {
	readonly accountId: string;
	readonly timeZone: string;
	readonly day: string;
	/** Synthetic stand-in for the account's original tasks. */
	readonly sourceTasks: readonly TaskStatus[];
	/** Membership and display order only, independent of mailbox sortOrder. */
	readonly taskIds: readonly string[];
}

export type MyDayAction = {
	readonly accountId: string;
	readonly atMs: number;
} & (
	| { readonly type: 'carry-over' }
	| { readonly type: 'add' | 'remove' | 'complete'; readonly taskId: string }
	| { readonly type: 'move'; readonly taskId: string; readonly index: number }
);

/** Gregorian YYYY-MM-DD in the account zone. Never infer a clock or device zone. */
export function myDayKey(atMs: number, timeZone: string): string {
	if (!Number.isFinite(atMs) || !timeZone.trim()) throw new RangeError('Invalid My Day clock or zone');
	const parts = new Intl.DateTimeFormat('en-US', {
		timeZone, calendar: 'gregory', numberingSystem: 'latn',
		era: 'short', year: 'numeric', month: '2-digit', day: '2-digit',
	}).formatToParts(atMs);
	const part = (type: string) => parts.find((item) => item.type === type)?.value;
	const year = part('year');
	const month = part('month');
	const day = part('day');
	if (part('era') !== 'AD' || !year || year.length > 4 || !month || !day) {
		throw new RangeError('Invalid My Day date');
	}
	return `${year.padStart(4, '0')}-${month}-${day}`;
}

export function createMyDayPlanner(
	accountId: string,
	timeZone: string,
	atMs: number,
	tasks: readonly MyDaySource[],
): MyDayPlanner {
	if (!accountId.trim()) throw new RangeError('Missing My Day account');
	const day = myDayKey(atMs, timeZone);
	const seen = new Set<string>();
	const sourceTasks: TaskStatus[] = [];
	for (const task of tasks) {
		if (task.accountId !== accountId) continue;
		const { id, status } = task;
		if (!id.trim() || seen.has(id)) throw new RangeError('Missing or ambiguous My Day task ID');
		seen.add(id);
		sourceTasks.push(Object.freeze({ id, status }));
	}
	return Object.freeze({
		accountId, timeZone, day,
		sourceTasks: Object.freeze(sourceTasks),
		taskIds: Object.freeze([]),
	});
}

function isOpen(task: TaskStatus): boolean {
	return task.status === 'needs-action' || task.status === 'in-progress';
}

function carryOver(state: MyDayPlanner, day: string): MyDayPlanner {
	if (day === state.day) return state;
	const open = new Set(state.sourceTasks.filter(isOpen).map((task) => task.id));
	const taskIds = state.taskIds.filter((id) => open.has(id));
	return Object.freeze({ ...state, day, taskIds: Object.freeze(taskIds) });
}

/** Advance on the first action after midnight, even if the device missed several days. */
export function updateMyDayPlanner(state: MyDayPlanner, action: MyDayAction): MyDayPlanner {
	if (action.accountId !== state.accountId) return state;
	const day = myDayKey(action.atMs, state.timeZone);
	if (day < state.day) return state;
	const today = carryOver(state, day);
	if (action.type === 'carry-over') return today;

	const { taskId } = action;
	const task = today.sourceTasks.find((item) => item.id === taskId);
	if (!task) return today;
	const from = today.taskIds.indexOf(taskId);
	if (action.type === 'add') {
		if (from !== -1 || !isOpen(task)) return today;
		return Object.freeze({ ...today, taskIds: Object.freeze([...today.taskIds, taskId]) });
	}
	if (from === -1) return today;
	if (action.type === 'complete') {
		if (!isOpen(task)) return today;
		const completed: TaskStatus = Object.freeze({ id: taskId, status: 'completed' });
		const sourceTasks = today.sourceTasks.map((item) => item === task ? completed : item);
		return Object.freeze({ ...today, sourceTasks: Object.freeze(sourceTasks) });
	}

	if (action.type === 'remove') {
		const taskIds = today.taskIds.filter((id) => id !== taskId);
		return Object.freeze({ ...today, taskIds: Object.freeze(taskIds) });
	}
	if (action.type !== 'move') return today;
	const { index } = action;
	if (!Number.isInteger(index) || index < 0 || index >= today.taskIds.length || index === from) return today;
	const taskIds = [...today.taskIds];
	taskIds.splice(from, 1);
	taskIds.splice(index, 0, taskId);
	return Object.freeze({ ...today, taskIds: Object.freeze(taskIds) });
}
