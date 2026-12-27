import { writable } from 'svelte/store';
import { localeCode, t } from '$lib/i18n';
import { taskGet, taskQuery, taskSet, loadSession } from '$lib/jmap/client';
import type { Task, JmapSession } from '$lib/types/jmap';

export const tasks = writable<Task[]>([]);
export const viewMode = writable<'kanban' | 'list'>('kanban');
export const searchText = writable<string>('');
export const statusFilter = writable<string | null>(null);

export function isTaskAccessLoss(error: unknown): boolean {
	if (!error || typeof error !== 'object') return false;
	return ('status' in error && (error.status === 401 || error.status === 403)) ||
		('jmapType' in error && (error.jmapType === 'forbidden' || error.jmapType === 'accountNotFound'));
}

let resetRevision = 0;

export function reset() {
	resetRevision++;
	tasksLoadSeq += 1;
	tasks.set([]);
	viewMode.set('kanban');
	searchText.set('');
	statusFilter.set(null);
}

// Monotonic load token — see CalendarEventsStore.load (stores/calendarEvents.svelte.ts): only the newest
// of concurrently racing loads may write the store, else a pre-commit query
// resolving last overwrites fresh results with stale ones.
let tasksLoadSeq = 0;

/**
 * Fetch tasks for an arbitrary filter (e.g. Calendar due-date range) without
 * writing the Tasks view's shared `tasks` store. When `isCurrent` is supplied
 * and returns false after any await, the fetch aborts before issuing `Task/get`
 * or returning stale results.
 */
export interface LoadTasksOptions {
	isCurrent?: () => boolean;
	signal?: AbortSignal;
	acceptSession?: (session: JmapSession) => boolean;
}

export async function fetchTasks(
	filter?: Record<string, unknown>,
	isCurrent?: () => boolean,
	acceptSession?: LoadTasksOptions['acceptSession']
): Promise<Task[]> {
	if (isCurrent && !isCurrent()) return [];
	const session = await loadSession();
	if (isCurrent && !isCurrent()) return [];
	if (acceptSession && !acceptSession(session)) throw new DOMException('Access changed', 'AbortError');
	const f = filter || {};
	const ids = await taskQuery(f, 500, { verify: true });
	if (isCurrent && !isCurrent()) return [];
	const list = ids.length > 0 ? await taskGet(ids, { verify: true }) : [];
	if (isCurrent && !isCurrent()) return [];
	return list;
}

export async function loadTasks(
	filter?: Record<string, unknown>,
	opts?: LoadTasksOptions
): Promise<boolean> {
	const seq = ++tasksLoadSeq;
	const revision = resetRevision;
	const stillCurrent = () =>
		seq === tasksLoadSeq &&
		!opts?.signal?.aborted &&
		(opts?.isCurrent ? opts.isCurrent() : true);
	if (!stillCurrent()) return false;
	try {
		const list = await fetchTasks(filter, stillCurrent, opts?.acceptSession);
		if (!stillCurrent()) return false;
		tasks.set(list);
		return true;
	} catch (error) {
		const current = stillCurrent();
		// A superseded read can still revoke access within this session.
		if (revision === resetRevision && isTaskAccessLoss(error)) {
			tasksLoadSeq++;
			tasks.set([]);
		}
		if (!current) return false;
		throw error;
	}
}

// A privacy or session reset can happen while discovery is in flight.
async function writeTask(create: Record<string, Partial<Task>> | null, update: Record<string, Partial<Task>> | null, destroy: string[] | null) {
	const revision = resetRevision;
	await loadSession();
	if (revision !== resetRevision) throw new DOMException('Task view retired', 'AbortError');
	return taskSet(create, update, destroy, { verify: true });
}

export async function createTask(taskData: Partial<Task>): Promise<string | undefined> {
	const result = await writeTask({ k1: taskData }, null, null);
	return result.created?.k1?.id;
}

export async function updateTask(id: string, patch: Partial<Task>): Promise<void> {
	await writeTask(null, { [id]: patch }, null);
}

export async function deleteTask(id: string): Promise<void> {
	await writeTask(null, null, [id]);
}

/**
 * The fractional sort key for a task dropped BETWEEN two visible neighbours
 * (QoL #20). Pure so the reorder math is unit-testable without DragEvents:
 *   - both neighbours → midpoint
 *   - only a `next` (dropped at the top) → next - 1
 *   - only a `prev` (dropped at the bottom) → prev + 1
 *   - neither (empty list) → 0
 */
export function computeReorderSortOrder(prev?: number, next?: number): number {
	if (prev !== undefined && next !== undefined) return (prev + next) / 2;
	if (next !== undefined) return next - 1;
	if (prev !== undefined) return prev + 1;
	return 0;
}

export function groupByStatus(taskList: Task[]): Record<string, Task[]> {
	const groups: Record<string, Task[]> = {
		'needs-action': [],
		'in-progress': [],
		'completed': [],
		'cancelled': []
	};
	for (const t of taskList) {
		const s = t.status || 'needs-action';
		if (!groups[s]) groups[s] = [];
		groups[s].push(t);
	}
	return groups;
}

export function priorityLabel(p: number): string {
	switch (p) {
		case 9: return t('tasks.board.priorityHigh');
		case 5: return t('tasks.board.priorityMedium');
		case 1: return t('tasks.board.priorityLow');
		default: return t('tasks.board.priorityNone');
	}
}

export function priorityColor(p: number): string {
	switch (p) {
		case 9: return 'var(--danger-fg)';
		case 5: return 'var(--warning-fg)';
		case 1: return 'var(--success-fg)';
		default: return 'var(--text-secondary)';
	}
}

export function statusLabel(s: string): string {
	switch (s) {
		case 'needs-action': return t('tasks.board.needsAction');
		case 'in-progress': return t('tasks.board.inProgress');
		case 'completed': return t('tasks.board.completed');
		case 'cancelled': return t('tasks.board.cancelled');
		default: return s;
	}
}

export function formatDateShort(d?: string): string {
	if (!d) return '';
	const date = new Date(d);
	if (isNaN(date.getTime())) return '';
	return date.toLocaleDateString(localeCode(), { month: 'short', day: 'numeric' });
}

export function isOverdue(d?: string): boolean {
	if (!d) return false;
	const date = new Date(d);
	if (isNaN(date.getTime())) return false;
	return date < new Date();
}
