// Toast service — module-level reactive store ($state) plus timer bookkeeping.
// Consumers call showToast(); <Toast /> (Toast.svelte) renders the `toasts` array.
// Do not mutate `toasts` from outside this module — use the exported functions.
import { SvelteMap, SvelteSet } from 'svelte/reactivity';

export const TOAST_HOST_CONTEXT = Symbol('toast-host');

export interface ToastOptions {
	actionLabel?: string;
	onAction?: () => void | Promise<void>;
	/** Zero disables automatic dismissal; the action and dismiss button remain available. */
	durationMs?: number;
	variant?: 'default' | 'success' | 'danger';
}

export interface ToastItem {
	id: number;
	message: string;
	actionLabel?: string;
	onAction?: () => void | Promise<void>;
	durationMs: number;
	variant: 'default' | 'success' | 'danger';
}

export interface ToastHandle {
	id: number;
	dismiss: () => void;
}

export const toasts: ToastItem[] = $state([]);
export const pendingActions = new SvelteSet<number>();

type PauseReason = 'manual' | 'hover' | 'focus' | 'action';

interface TimerState {
	pausedBy: SvelteSet<PauseReason>;
	timer: ReturnType<typeof setTimeout> | undefined;
	remaining: number;
	startedAt: number;
}

let nextId = 1;
const timers = new SvelteMap<number, TimerState>();

export function showToast(message: string, options: ToastOptions = {}): ToastHandle {
	const { actionLabel, onAction, durationMs = 6000, variant = 'default' } = options;
	if (onAction) {
		// Single action slot: a new actionable toast replaces the previous action.
		for (const t of [...toasts]) {
			if (t.onAction) dismissToast(t.id);
		}
	}
	const id = nextId++;
	toasts.push({ id, message, actionLabel, onAction, durationMs, variant });
	if (durationMs !== 0) {
		const state: TimerState = {
			pausedBy: new SvelteSet<PauseReason>(),
			timer: setTimeout(() => dismissToast(id), durationMs),
			remaining: durationMs,
			startedAt: Date.now()
		};
		timers.set(id, state);
	}
	return { id, dismiss: () => dismissToast(id) };
}

export function dismissToast(id: number): void {
	const state = timers.get(id);
	if (state?.timer !== undefined) clearTimeout(state.timer);
	timers.delete(id);
	const idx = toasts.findIndex((t) => t.id === id);
	if (idx !== -1) toasts.splice(idx, 1);
}

/** Only the first pause stops the clock. Repeated pauses for one reason are idempotent. */
export function pauseToast(id: number, reason: PauseReason = 'manual'): void {
	const state = timers.get(id);
	if (!state) return;
	state.pausedBy.add(reason);
	if (state.timer === undefined) return;
	clearTimeout(state.timer);
	state.timer = undefined;
	state.remaining = Math.max(0, state.remaining - (Date.now() - state.startedAt));
}

/** Resume with the remaining time once every pause has ended. */
export function resumeToast(id: number, reason: PauseReason = 'manual'): void {
	const state = timers.get(id);
	if (!state || !state.pausedBy.delete(reason) || state.pausedBy.size > 0) return;
	state.startedAt = Date.now();
	state.timer = setTimeout(() => dismissToast(id), state.remaining);
}

export function clearToasts(): void {
	pendingActions.clear();
	for (const t of [...toasts]) dismissToast(t.id);
}
