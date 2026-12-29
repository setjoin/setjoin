import { SvelteMap, SvelteSet } from 'svelte/reactivity';
import { myDayKey, updateMyDayPlanner, type MyDayPlanner, type MyDaySource } from '$lib/tasks/myDayPlanner';
import { myDayDue, type MyDayDetails } from '$lib/tasks/myDayPreview';

export type FocusTask = MyDayDetails & { readonly href?: string | null };

/** A completion sets a status. The caller confirms the same account, task and status. */
export interface Completion {
	readonly accountId: string;
	readonly taskId: string;
	readonly status: 'completed';
}

// These are the two Tasks routes. Neither accepts a task selector or a redirect.
export function safeTaskLink(value: unknown) {
	return value === '/tasks' || value === '/tasks/my-day-planner' ? value : null;
}

function focusRow(task: FocusTask, done: boolean, carried: boolean) {
	return {
		id: task.id,
		title: task.title.trim(),
		due: myDayDue(task.dueAt, 'UTC')?.day ?? null,
		href: safeTaskLink(task.href),
		done,
		carried,
	};
}

/** Preserve explicit plan order, then surface other deadlines by UTC day and ID. */
export function planFocus(planner: MyDayPlanner, tasks: readonly FocusTask[], atMs: number) {
	if (!planner || !Array.isArray(tasks)) return null;
	const { accountId, day, timeZone, sourceTasks, taskIds } = planner;
	if (timeZone !== 'UTC' || typeof accountId !== 'string' || !accountId.trim()
		|| typeof day !== 'string' || myDayDue(day, 'UTC')?.day !== day) return null;
	if (!Array.isArray(sourceTasks) || !Array.isArray(taskIds)) return null;

	const details = new SvelteMap<string, FocusTask>();
	for (const task of tasks) {
		if (!task || typeof task.accountId !== 'string' || !task.accountId.trim()) return null;
		if (task.accountId !== accountId) continue;
		if (typeof task.id !== 'string' || !task.id.trim() || details.has(task.id)
			|| typeof task.title !== 'string') return null;
		details.set(task.id, task);
	}
	const statuses = new SvelteMap<string, MyDaySource['status']>();
	for (const source of sourceTasks) {
		if (!source || typeof source !== 'object'
			|| ('accountId' in source && source.accountId !== accountId)) return null;
		const { id, status } = source;
		if (!details.has(id) || statuses.has(id)) return null;
		if (!['needs-action', 'in-progress', 'completed', 'cancelled'].includes(status)) return null;
		statuses.set(id, status);
	}
	if (statuses.size !== details.size || new SvelteSet(taskIds).size !== taskIds.length) return null;
	for (const id of taskIds) {
		if (!statuses.has(id)) return null;
	}

	let today: MyDayPlanner;
	try {
		const current = myDayKey(atMs, 'UTC');
		if (current < day) return null;
		today = current === day ? planner : updateMyDayPlanner(planner, { accountId, atMs, type: 'carry-over' });
	} catch {
		return null;
	}

	const rows: ReturnType<typeof focusRow>[] = [];
	for (const id of today.taskIds) {
		const task = details.get(id);
		if (!task) return null;
		const status = statuses.get(id);
		if (status !== 'cancelled') rows.push(focusRow(task, status === 'completed', day !== today.day));
		details.delete(id);
	}
	const deadlines: ReturnType<typeof focusRow>[] = [];
	for (const [id, task] of details) {
		const status = statuses.get(id);
		if (status === 'needs-action' || status === 'in-progress') {
			const row = focusRow(task, false, false);
			if (row.due && row.due <= today.day) deadlines.push(row);
		}
	}
	deadlines.sort((a, b) => {
		const left = a.due ?? '';
		const right = b.due ?? '';
		if (left !== right) return left < right ? -1 : 1;
		return a.id < b.id ? -1 : a.id === b.id ? 0 : 1;
	});
	return { day: today.day, rows: rows.concat(deadlines) };
}
