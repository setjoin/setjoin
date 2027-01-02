import { writable, get } from 'svelte/store';
import { mailLoginGeneration } from '$lib/offline/mailLogin';
import {
	taskListGet,
	taskListSet,
	taskListMemberSet,
	taskListTasks,
	taskListTaskSet,
	taskAssignedGet,
	taskAssignedSetStatus
} from '$lib/jmap/client';
import type { Task, TaskList, AssignedTask } from '$lib/types/jmap';

// stores/taskLists.ts — shared/team task lists (Phase 1). Runes-adjacent
// writable-store idiom matching stores/tasks.ts (this app's other Svelte 4
// (non-.svelte.ts) stores); monotonic load token guards against an
// out-of-order response overwriting a newer one (the tasks.ts pin).

export type TasksView = { kind: 'personal' } | { kind: 'assigned' } | { kind: 'list'; listId: string };

export const taskLists = writable<TaskList[]>([]);
export const activeView = writable<TasksView>({ kind: 'personal' });
export const assignedTasks = writable<AssignedTask[]>([]);
export const listTasks = writable<Task[]>([]);
export const listState = writable<string>('0');
export const listViewLoading = writable(false);
export const listLoadError = writable<{ listId: string | null; cause: unknown } | null>(null);

const withdrawnListIds = new Set<string>();
const deniedListRevisions = new Map<string, number>();
let accessRevision = 0;
let resetRevision = 0;

function isConfirmedListAccessLoss(err: unknown): boolean {
	if (typeof err !== 'object' || err === null) return false;
	const { status, jmapType } = err as { status?: unknown; jmapType?: unknown };
	return status === 401 || status === 403 || jmapType === 'forbidden' || jmapType === 'notFound' ||
		jmapType === 'accountNotFound';
}

export function reset(): void {
	withdrawnListIds.clear();
	deniedListRevisions.clear();
	resetRevision++;
	accessRevision++;
	listsLoadSeq += 1;
	viewLoadSeq += 1;
	for (const [listId, seq] of listLoadSeq) {
		listLoadSeq.set(listId, seq + 1);
	}
	taskLists.set([]);
	activeView.set({ kind: 'personal' });
	assignedTasks.set([]);
	listTasks.set([]);
	listState.set('0');
	listViewLoading.set(false);
	listLoadError.set(null);
}

let listsLoadSeq = 0;
export async function loadLists(): Promise<boolean> {
	const seq = ++listsLoadSeq;
	const revision = accessRevision;
	let lists: TaskList[];
	try {
		lists = await taskListGet({ verify: true });
	} catch (error) {
		if (seq !== listsLoadSeq) return false;
		if (isConfirmedListAccessLoss(error)) reset();
		throw error;
	}
	if (seq !== listsLoadSeq) return false;
	const nextIds = new Set(lists.map((list) => list.id));
	// Restore members from this response before withdrawing lists it omits:
	// a fresh summary can re-add B while removing A, and removing A must not
	// invalidate B's restoration. An overlapping denial of that same list
	// records a newer per-list denial revision, so it stays withdrawn.
	for (const id of nextIds) {
		if ((deniedListRevisions.get(id) ?? 0) <= revision) withdrawnListIds.delete(id);
	}
	for (const list of get(taskLists)) {
		if (!nextIds.has(list.id)) withdrawTaskList(list.id);
	}
	taskLists.set(lists.filter((list) => !withdrawnListIds.has(list.id)));
	return true;
}

const listLoadSeq = new Map<string, number>();

function nextListLoadSeq(listId: string): number {
	const seq = (listLoadSeq.get(listId) ?? 0) + 1;
	listLoadSeq.set(listId, seq);
	return seq;
}

function isListAccessCurrent(listId: string, revision: number): boolean {
	return !withdrawnListIds.has(listId) && (deniedListRevisions.get(listId) ?? 0) <= revision;
}

function withdrawTaskList(listId: string, recordDenial = true): void {
	withdrawnListIds.add(listId);
	if (recordDenial) deniedListRevisions.set(listId, ++accessRevision);
	nextListLoadSeq(listId);
	taskLists.update((lists) => lists.filter((list) => list.id !== listId));
	assignedTasks.update((rows) => rows.filter((row) => row.listId !== listId));
	const view = get(activeView);
	if (view.kind === 'list' && view.listId === listId) {
		viewLoadSeq += 1;
		activeView.set({ kind: 'personal' });
		listTasks.set([]);
		listState.set('0');
		listViewLoading.set(false);
	}
	if (get(listLoadError)?.listId === listId) listLoadError.set(null);
}

async function fetchAndPublishListTasks(listId: string, isViewCurrent: () => boolean): Promise<boolean> {
	if (withdrawnListIds.has(listId)) {
		withdrawTaskList(listId, false);
		return false;
	}
	const listSeq = nextListLoadSeq(listId);
	try {
		const result = await taskListTasks(listId, { verify: true });
		const view = get(activeView);
		if (
			withdrawnListIds.has(listId) ||
			!isViewCurrent() ||
			listLoadSeq.get(listId) !== listSeq ||
			view.kind !== 'list' ||
			view.listId !== listId
		) {
			return false;
		}
		listTasks.set(result.list);
		listState.set(result.state);
		if (get(listLoadError)?.listId === listId) listLoadError.set(null);
		return true;
	} catch (err) {
		if (isConfirmedListAccessLoss(err) && listLoadSeq.get(listId) === listSeq) {
			withdrawTaskList(listId);
			return false;
		}
		if (isViewCurrent() && listLoadSeq.get(listId) === listSeq) throw err;
		return false;
	}
}

let viewLoadSeq = 0;
mailLoginGeneration.subscribe(reset);

/** Retire both active-view reads and independent per-list refreshes. */
export function revokeTaskMailLinks(): void {
	viewLoadSeq++;
	listsLoadSeq++;
	for (const id of listLoadSeq.keys()) nextListLoadSeq(id);
	listViewLoading.set(false);
	listTasks.update(rows => rows.map(task => ({
		...task, linkedMessageId: undefined, linkedMessageReceivedAt: undefined,
	})));
}
export async function loadActiveView(): Promise<void> {
	const seq = ++viewLoadSeq;
	const view = get(activeView);
	const current = () => seq === viewLoadSeq && get(activeView) === view;
	listViewLoading.set(view.kind !== 'personal');
	try {
		if (view.kind === 'assigned') {
			const revision = accessRevision;
			const rows = await taskAssignedGet({ verify: true });
			if (!current()) return;
			assignedTasks.set(rows.filter((row) => !row.listId || isListAccessCurrent(row.listId, revision)));
			listLoadError.set(null);
		} else if (view.kind === 'list') {
			await fetchAndPublishListTasks(view.listId, current);
		}
	} catch (error) {
		if (!current()) return;
		if (view.kind === 'assigned' && isConfirmedListAccessLoss(error)) assignedTasks.set([]);
		listLoadError.set({ listId: view.kind === 'list' ? view.listId : null, cause: error });
		throw error;
	} finally {
		if (current()) listViewLoading.set(false);
	}
}

function runBackgroundActiveViewLoad(): void {
	// The owning read publishes a scoped failure above before rethrowing.
	void loadActiveView().catch(() => {});
}

export function setActiveView(v: TasksView): void {
	const previous = get(activeView);
	const sameList = previous.kind === 'list' && v.kind === 'list' && previous.listId === v.listId;
	if (previous.kind === 'list' && !sameList) nextListLoadSeq(previous.listId);
	if (!sameList && (previous.kind === 'list' || v.kind === 'list')) {
		listTasks.set([]);
		listState.set('0');
	}
	listLoadError.set(null);
	activeView.set(v);
	runBackgroundActiveViewLoad();
}

export async function createTaskList(name: string, color?: string | null): Promise<string | undefined> {
	const owner = resetRevision;
	const result = await taskListSet({ k1: { name, color } }, null, null, { verify: true });
	if (owner !== resetRevision) return undefined;
	await loadLists();
	if (owner !== resetRevision) return undefined;
	return (result.created as Record<string, { id: string }> | undefined)?.k1?.id;
}

export async function renameTaskList(listId: string, name: string): Promise<void> {
	const owner = resetRevision;
	const revision = accessRevision;
	await taskListSet(null, { [listId]: { name } }, null, { verify: true });
	if (owner === resetRevision && isListAccessCurrent(listId, revision)) await loadLists();
}

export async function deleteTaskList(listId: string): Promise<void> {
	const owner = resetRevision;
	const revision = accessRevision;
	await taskListSet(null, null, [listId], { verify: true });
	if (owner !== resetRevision || !isListAccessCurrent(listId, revision)) return;
	withdrawTaskList(listId);
	await loadLists();
}

export async function addTaskListMember(listId: string, email: string): Promise<void> {
	const owner = resetRevision;
	const revision = accessRevision;
	await taskListMemberSet(listId, [email], []);
	if (owner === resetRevision && isListAccessCurrent(listId, revision)) await loadLists();
}

export async function removeTaskListMember(listId: string, userId: string): Promise<void> {
	const owner = resetRevision;
	const revision = accessRevision;
	await taskListMemberSet(listId, [], [userId]);
	if (owner === resetRevision && isListAccessCurrent(listId, revision)) await loadLists();
}

export async function createListTask(listId: string, taskData: Partial<Task>, refresh = true): Promise<string | undefined> {
	const view = get(activeView);
	const owner = resetRevision;
	const revision = accessRevision;
	const result = await taskListTaskSet(listId, { k1: taskData }, null, null, { verify: true });
	if (refresh && owner === resetRevision && get(activeView) === view && isListAccessCurrent(listId, revision)) await loadActiveView();
	return (result.created as Record<string, { id: string }> | undefined)?.k1?.id;
}

export async function updateListTask(listId: string, id: string, patch: Partial<Task>, refresh = true): Promise<void> {
	const view = get(activeView);
	const owner = resetRevision;
	const revision = accessRevision;
	await taskListTaskSet(listId, null, { [id]: patch }, null, { verify: true });
	if (refresh && owner === resetRevision && get(activeView) === view && isListAccessCurrent(listId, revision)) await loadActiveView();
}

export async function deleteListTask(listId: string, id: string, refresh = true): Promise<void> {
	const view = get(activeView);
	const owner = resetRevision;
	const revision = accessRevision;
	await taskListTaskSet(listId, null, null, [id], { verify: true });
	if (refresh && owner === resetRevision && get(activeView) === view && isListAccessCurrent(listId, revision)) await loadActiveView();
}

/** Refresh one captured list target without retargeting to the currently active view. */
export async function refreshListTaskTarget(listId: string, isCurrent: () => boolean = () => true): Promise<boolean> {
	return fetchAndPublishListTasks(listId, isCurrent);
}

// A later edit can still hold a rejected optimistic row as its rollback target.
const rejectedEdits = new WeakMap<AssignedTask, AssignedTask>();

/** Optimistic status update with rollback on failure — the assigned-to-me
 *  view's only legal mutation. */
export async function setAssignedStatus(taskId: string, status: string): Promise<void> {
	const prev = get(assignedTasks).find((row) => row.id === taskId);
	if (!prev) return;
	const pending = { ...prev, status: status as AssignedTask['status'] };
	assignedTasks.update((rows) => rows.map((row) => row === prev ? pending : row));
	try {
		await taskAssignedSetStatus(taskId, status);
	} catch (err) {
		let rollback = prev;
		for (let prior = rejectedEdits.get(prev); prior; prior = rejectedEdits.get(prior)) {
			rollback = prior;
		}
		rejectedEdits.set(pending, rollback);
		// A refresh, later edit or lost membership retires the optimistic row.
		assignedTasks.update((rows) => rows.map((row) => row === pending ? rollback : row));
		throw err;
	}
}

/** Push handler: TasksApp forwards a push here on any Task-channel event.
 *  listId is the changed list when known; the webmail's push framework today
 *  abstracts the real signal down to "the Task datatype changed" with no
 *  per-list id, so callers pass null and this refetches whatever view is on
 *  screen (assigned or list) rather than risk missing an update. A non-null
 *  listId only refetches when it matches the on-screen list (kept for a
 *  future more-granular push). Counts (openCount/memberCount) always refresh. */
export function onTaskListPush(listId: string | null): void {
	const v = get(activeView);
	if (v.kind === 'assigned' || (v.kind === 'list' && (listId === null || v.listId === listId))) {
		runBackgroundActiveViewLoad();
	}
	void loadLists().catch(() => {});
}
