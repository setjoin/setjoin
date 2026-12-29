import { SvelteMap, SvelteSet } from 'svelte/reactivity';
import type { Task } from '$lib/types/jmap';
import type { TasksView } from '$lib/stores/taskLists';

export type ActionTarget = { kind: 'personal' } | { kind: 'list'; listId: string };
export type TaskAction = 'create' | 'update' | 'delete' | 'move' | 'reorder' | 'restore-copy';

export interface TasksActionAdapter {
	create(target: ActionTarget, data: Partial<Task>): Promise<string | undefined>;
	update(target: ActionTarget, taskId: string, patch: Partial<Task>): Promise<void>;
	remove(target: ActionTarget, taskId: string): Promise<void>;
	refresh(target: ActionTarget, isCurrent?: () => boolean): Promise<void>;
}

export interface RestoreCopyRecipe {
	target: ActionTarget;
	originalTaskId: string;
	fields: Partial<Task>;
}

export interface ActionCompletion<T> {
	target: ActionTarget;
	value: T;
	refreshError?: unknown;
}

export interface ConfirmedCreation {
	target: ActionTarget;
	value: string;
	/** Resolves to the board error, if any, independently of the confirmed write. */
	refresh: Promise<unknown>;
}

export class TasksActionConflictError extends Error {
	constructor() {
		super('A conflicting task action is already in progress');
		this.name = 'TasksActionConflictError';
	}
}

export class TasksActionNotConfirmedError extends Error {
	constructor(action: 'create' | 'restore-copy') {
		super(action === 'create' ? 'Task creation was not confirmed' : 'Task copy restoration was not confirmed');
		this.name = 'TasksActionNotConfirmedError';
	}
}

export function captureActionTarget(view: TasksView): ActionTarget | null {
	if (view.kind === 'personal') return { kind: 'personal' };
	if (view.kind === 'list') return { kind: 'list', listId: view.listId };
	return null;
}

export function actionTargetEquals(left: ActionTarget | null, right: ActionTarget | null): boolean {
	if (!left || !right || left.kind !== right.kind) return false;
	return left.kind === 'personal' || left.listId === (right as { kind: 'list'; listId: string }).listId;
}

function targetKey(target: ActionTarget): string {
	return target.kind === 'personal' ? 'personal' : `list:${target.listId}`;
}

function cloneTarget(target: ActionTarget): ActionTarget {
	return target.kind === 'personal' ? { kind: 'personal' } : { kind: 'list', listId: target.listId };
}

function copyRestorableFields(task: Task): Partial<Task> {
	return {
		title: task.title,
		description: task.description,
		status: task.status,
		priority: task.priority,
		dueAt: task.dueAt,
		reminderAt: task.reminderAt,
		categories: task.categories ? [...task.categories] : undefined,
	};
}

type ActionInput = string | (() => Promise<Partial<Task>>) | RestoreCopyRecipe | undefined;

export class TasksActionCoordinator {
	#busyKeys = new SvelteSet<string>();
	// A restore recipe authorizes one attempt, including an attempt whose
	// response is lost. In-flight callers still share the same promise.
	#attemptedCopies = new WeakSet<RestoreCopyRecipe>();
	#inFlight = new SvelteMap<string, {
		promise: Promise<unknown>;
		isCurrent: (() => boolean) | undefined;
		input: ActionInput;
	}>();

	constructor(private readonly adapter: TasksActionAdapter) {}

	isTaskBusy(target: ActionTarget, taskId: string): boolean {
		return this.#busyKeys.has(this.#resourceKey(target, taskId));
	}

	isActionBusy(target: ActionTarget, taskId: string, action: TaskAction): boolean {
		return this.#inFlight.has(this.#actionKey(target, taskId, action));
	}

	create(target: ActionTarget, data: Partial<Task>, isCurrent?: () => boolean): Promise<ConfirmedCreation> {
		return this.#run(target, 'new', 'create', isCurrent, JSON.stringify(data), async (origin) => {
			const id = await this.adapter.create(origin, data);
			const refresh = this.#refreshError(origin, isCurrent);
			if (!id) {
				// Keep ambiguous creates locked through the one reconciliation attempt.
				await refresh;
				throw new TasksActionNotConfirmedError('create');
			}
			return { target: origin, value: id, refresh };
		});
	}

	update(
		target: ActionTarget,
		taskId: string,
		patch: Partial<Task> | (() => Promise<Partial<Task>>),
		action: Extract<TaskAction, 'update' | 'move' | 'reorder'> = 'update',
		isCurrent?: () => boolean,
	): Promise<ActionCompletion<void>> {
		const input = typeof patch === 'function' ? patch : JSON.stringify(patch);
		return this.#run(target, taskId, action, isCurrent, input, async (origin) => {
			// A filtered drop needs the full manual order. Hold the same task
			// through that read and recheck its lifetime before starting the write.
			let resolved = patch;
			if (typeof resolved === 'function') {
				resolved = await resolved();
				if (isCurrent && !isCurrent()) throw new DOMException('Task view retired', 'AbortError');
			}
			await this.adapter.update(origin, taskId, resolved);
			const refreshError = await this.#refreshError(origin, isCurrent);
			return { target: origin, value: undefined, refreshError };
		});
	}

	remove(target: ActionTarget, task: Task, isCurrent?: () => boolean): Promise<ActionCompletion<RestoreCopyRecipe>> {
		const recipe = this.restoreRecipe(target, task);
		return this.#run(target, task.id, 'delete', isCurrent, undefined, async (origin) => {
			await this.adapter.remove(origin, task.id);
			const refreshError = await this.#refreshError(origin, isCurrent);
			return { target: origin, value: recipe, refreshError };
		});
	}

	restoreRecipe(target: ActionTarget, task: Task): RestoreCopyRecipe {
		return {
			target: cloneTarget(target),
			originalTaskId: task.id,
			fields: copyRestorableFields(task),
		};
	}

	restoreCopy(recipe: RestoreCopyRecipe, isCurrent?: () => boolean): Promise<ActionCompletion<string>> {
		const { originalTaskId } = recipe;
		return this.#run(recipe.target, originalTaskId, 'restore-copy', isCurrent, recipe, async (origin) => {
			if (this.#attemptedCopies.has(recipe)) throw new TasksActionConflictError();
			this.#attemptedCopies.add(recipe);
			const id = await this.adapter.create(origin, {
				...recipe.fields,
				categories: recipe.fields.categories ? [...recipe.fields.categories] : undefined,
			});
			const refreshError = await this.#refreshError(origin, isCurrent);
			if (!id || id === originalTaskId) throw new TasksActionNotConfirmedError('restore-copy');
			return { target: origin, value: id, refreshError };
		});
	}

	async #refreshError(target: ActionTarget, isCurrent?: () => boolean): Promise<unknown | undefined> {
		try {
			if (!isCurrent) await this.adapter.refresh(target);
			else if (isCurrent()) await this.adapter.refresh(target, isCurrent);
			return undefined;
		} catch (error) {
			return error;
		}
	}

	#run<T>(
		target: ActionTarget,
		taskId: string,
		action: TaskAction,
		isCurrent: (() => boolean) | undefined,
		input: ActionInput,
		operation: (origin: ActionTarget) => Promise<T>,
	): Promise<T> {
		if (isCurrent && !isCurrent()) return Promise.reject(new DOMException('Task view retired', 'AbortError'));
		const actionKey = this.#actionKey(target, taskId, action);
		const existing = this.#inFlight.get(actionKey);
		// Only a duplicate of the same live request can inherit its receipt.
		if (existing && existing.input === input && (!existing.isCurrent || existing.isCurrent())) {
			return existing.promise as Promise<T>;
		}

		const resourceKey = this.#resourceKey(target, taskId);
		if (this.#busyKeys.has(resourceKey)) {
			return Promise.reject(new TasksActionConflictError());
		}

		this.#busyKeys.add(resourceKey);
		const promise = operation(cloneTarget(target)).finally(() => {
			this.#inFlight.delete(actionKey);
			this.#busyKeys.delete(resourceKey);
		});
		this.#inFlight.set(actionKey, { promise, isCurrent, input });
		return promise;
	}

	#actionKey(target: ActionTarget, taskId: string, action: TaskAction): string {
		return `${this.#resourceKey(target, taskId)}:${action}`;
	}

	#resourceKey(target: ActionTarget, taskId: string): string {
		return `${targetKey(target)}:${taskId}`;
	}
}
