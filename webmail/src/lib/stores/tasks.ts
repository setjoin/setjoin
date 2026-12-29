import { derived, get, writable } from 'svelte/store';
import { localeCode, t } from '$lib/i18n';
import { jmapCall, JmapMethodError, taskGet, taskQuery, taskSet, loadSession } from '$lib/jmap/client';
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
	const batch = await readTaskBatch('standalone', filter, isCurrent, acceptSession);
	return !batch || (isCurrent && !isCurrent()) ? [] : batch.list;
}

// Task/query resets larger limits to 50. Task/get accepts at most 256 IDs.
const TASK_PAGE_SIZE = 256;

// taskQuery returns only IDs and has no position argument. Keep the same
// account, login and verified response checks when continuing a full page.
async function nextTaskPage(
	accountId: string, filter: Record<string, unknown>, position: number, login: AbortSignal
) {
	const args = { accountId, filter, position, limit: TASK_PAGE_SIZE };
	const { methodResponses } = await jmapCall([['Task/query', args, '0']], undefined, login, () => !login.aborted);
	if (methodResponses.length !== 1 || methodResponses[0][2] !== '0') throw new Error('Unexpected task reply');
	const [name, page] = methodResponses[0];
	if (typeof page.type === 'string') throw new JmapMethodError(page.type, page.description);
	const { ids, total } = page;
	if (name !== 'Task/query' || page.accountId !== accountId || page.position !== position ||
		typeof total !== 'number' || !Number.isSafeInteger(total) || total < position ||
		!Array.isArray(ids) || ids.length !== Math.min(TASK_PAGE_SIZE, total - position)) {
		throw new Error('Invalid task page');
	}
	return { ids, total, state: page.state };
}

async function readTaskBatch(
	source: 'board' | 'standalone' | 'order',
	filter?: Record<string, unknown>,
	isCurrent?: () => boolean,
	acceptSession?: LoadTasksOptions['acceptSession']
) {
	const login = mailLoginSignal();
	const current = () => !login.aborted && (!isCurrent || isCurrent());
	if (!current()) return null;
	const session = await loadSession();
	if (!current()) return null;
	if (acceptSession && !acceptSession(session)) throw new DOMException('Access changed', 'AbortError');
	const f = { ...filter };
	// The order lookup needs the total and state from page zero as well.
	// Keep ordinary board and standalone Calendar requests unchanged.
	const ids: string[] = [];
	if (source !== 'order') {
		const first = await taskQuery(f, source === 'board' ? TASK_PAGE_SIZE : 500, { verify: true });
		if (!current()) return null;
		ids.push(...first);
	}
	if (source === 'order' || (source === 'board' && ids.length === TASK_PAGE_SIZE)) {
		const accountId = personalPrimary(session);
		if (!accountId) throw new Error('Missing personal task account');
		let previous: { total: number; state?: string } | undefined;
		do {
			const page = await nextTaskPage(accountId, f, ids.length, login);
			if (!current()) return null;
			if (source === 'order' && (typeof page.state !== 'string' || !page.state)) throw new Error('Missing task state');
			if (previous && (page.total !== previous.total || page.state !== previous.state)) {
				throw new Error('Task query changed');
			}
			ids.push(...page.ids);
			previous = page;
		} while (ids.length < previous.total);
	}
	if (ids.some(id => typeof id !== 'string' || !id) || new Set(ids).size !== ids.length) {
		throw new Error('Invalid task IDs');
	}
	const list: Task[] = [];
	for (let i = 0; i < ids.length; i += TASK_PAGE_SIZE) {
		const batch = ids.slice(i, i + TASK_PAGE_SIZE);
		const rows = await taskGet(batch, { verify: true });
		if (!current()) return null;
		const requested = new Set(batch);
		if (rows.some(row => !requested.delete(row.id))) throw new Error('Unexpected task result');
		list.push(...rows);
	}
	return { session, ids, list };
}

/** Read all manual sort keys without replacing filtered rows or the My Day snapshot. */
export async function fetchTaskOrder(isCurrent: () => boolean): Promise<Task[]> {
	const revision = resetRevision;
	const login = mailLoginSignal();
	const current = () => !login.aborted && revision === resetRevision && isCurrent();
	try {
		const batch = await readTaskBatch('order', undefined, current);
		if (!batch || !current()) throw new DOMException('Task view retired', 'AbortError');
		if (batch.list.length !== batch.ids.length || batch.list.some(row => !Number.isFinite(row.sortOrder))) {
			throw new Error(t('tasks.read.failed'));
		}
		return batch.list;
	} catch (error) {
		if (!current()) throw new DOMException('Task view retired', 'AbortError');
		if (isTaskAccessLoss(error)) {
			tasksLoadSeq++;
			tasks.set([]);
		}
		throw error;
	}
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
		const batch = await readTaskBatch('board', filter, stillCurrent, opts?.acceptSession);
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
