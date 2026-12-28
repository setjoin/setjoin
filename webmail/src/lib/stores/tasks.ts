import { derived, get, writable } from 'svelte/store';
import { localeCode, t } from '$lib/i18n';
import { taskGet, taskQuery, taskSet, loadSession } from '$lib/jmap/client';
import { mailLoginSignal } from '$lib/offline/mailLogin';
import { personalPrimary } from '$lib/offline/personalSession';
import { myDayPreview, myDayScope } from '$lib/tasks/myDayPreview';
import type { Task, JmapSession } from '$lib/types/jmap';
import { authenticated, authGeneration, authInitializing, impersonating, user } from './auth';
import { jmapSession, sessionResolved } from './session';

export const tasks = writable<Task[]>([]);
export const viewMode = writable<'kanban' | 'list'>('kanban');
export const searchText = writable<string>('');
export const statusFilter = writable<string | null>(null);

// Each publication replaces the owner, even if two logins reuse the same IDs.
const owner = derived(
	[authenticated, authInitializing, user, impersonating, authGeneration, sessionResolved, jmapSession],
	([signedIn, checking, actor, acting, generation, resolved, session]) => {
		if (!signedIn || checking || acting || !resolved || actor?.accountType !== 'member'
			|| !Number.isSafeInteger(actor.userId) || !actor.userId || actor.userId < 1
			|| !session || session.username !== actor.email) return null;
		const scope = myDayScope(session, personalPrimary(session));
		return scope && { scope, userId: actor.userId, generation, login: mailLoginSignal() };
	}
);
type Preview = ReturnType<typeof myDayPreview>;
const preview = writable<Preview>(null);
owner.subscribe(() => preview.set(null));
tasks.subscribe(() => preview.set(null));

// Expire "Due today" at UTC midnight and recheck on every remount.
export const myDaySnapshot = derived<typeof preview, Preview>(preview, (value, set) => {
	const login = get(owner)?.login;
	const now = Date.now();
	const expires = value && Date.parse(value.planner.day + 'T00:00:00Z') + 86_400_000;
	if (!login || login.aborted || !value || !expires || now < value.atMs || now >= expires) {
		set(null);
		return;
	}
	set(value);
	const retire = () => preview.set(null);
	const timer = setTimeout(retire, expires - now);
	login.addEventListener('abort', retire, { once: true });
	return () => {
		clearTimeout(timer);
		login.removeEventListener('abort', retire);
	};
}, null);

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
	const batch = await readTaskBatch(filter, isCurrent, acceptSession);
	return !batch || (isCurrent && !isCurrent()) ? [] : batch.list;
}

async function readTaskBatch(
	filter?: Record<string, unknown>,
	isCurrent?: () => boolean,
	acceptSession?: LoadTasksOptions['acceptSession']
) {
	if (isCurrent && !isCurrent()) return null;
	const session = await loadSession();
	if (isCurrent && !isCurrent()) return null;
	if (acceptSession && !acceptSession(session)) throw new DOMException('Access changed', 'AbortError');
	const f = filter || {};
	const ids = await taskQuery(f, 500, { verify: true });
	if (isCurrent && !isCurrent()) return null;
	const list = ids.length > 0 ? await taskGet(ids, { verify: true }) : [];
	return { session, ids, list };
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
	preview.set(null);
	const reader = Object.keys(filter ?? {}).length === 0 ? get(owner) : null;
	try {
		const batch = await readTaskBatch(filter, stillCurrent, opts?.acceptSession);
		if (!batch || !stillCurrent()) return false;
		const { list, ids, session } = batch;
		const snapshot = reader && !reader.login.aborted && reader === get(owner)
			? myDayPreview(reader.scope, myDayScope(session, personalPrimary(session)), Date.now(), ids, list)
			: null;
		tasks.set(list);
		// Board subscribers may synchronously reset or replace the read.
		if (snapshot && reader === get(owner) && seq === tasksLoadSeq && get(tasks) === list) {
			preview.set(snapshot);
		}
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
	preview.set(null);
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
