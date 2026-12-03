import { countPendingApprovals } from '$lib/stores/approvals.svelte';
import type { ApprovalsResponse } from '$lib/types/approvals';

export { countPendingApprovals };

const DEFAULT_IDLE_TIMEOUT_MS = 2000;
const DEFAULT_FALLBACK_DELAY_MS = 150;

/**
 * Schedule work once the main thread is idle, falling back to a short timer
 * when `requestIdleCallback` is unavailable. Returns a cancellation function.
 */
export function scheduleIdle(fn: () => void, fallbackDelayMs = DEFAULT_FALLBACK_DELAY_MS): () => void {
	const g = globalThis as typeof globalThis & {
		requestIdleCallback?: (cb: () => void, options?: { timeout?: number }) => number;
		cancelIdleCallback?: (id: number) => void;
	};
	if (typeof g.requestIdleCallback === 'function') {
		const id = g.requestIdleCallback(() => fn(), { timeout: DEFAULT_IDLE_TIMEOUT_MS });
		return () => {
			if (typeof g.cancelIdleCallback === 'function') {
				g.cancelIdleCallback(id);
			}
		};
	}
	const timer = setTimeout(fn, fallbackDelayMs);
	return () => clearTimeout(timer);
}

export interface RailBadgeHydrationParams {
	approvalsEnabled: boolean;
	chatEnabled: boolean;
	guestSession: boolean;
	userEmail: string;
	fetchApprovals?: (signal: AbortSignal) => Promise<ApprovalsResponse>;
	fetchChat?: (signal: AbortSignal) => Promise<void>;
	onApprovalsStarted?: () => void;
	onChatStarted?: () => void;
	onApprovalsCount?: (count: number) => void;
}

/**
 * Lazily hydrate Approvals and Chat unread rail badges after idle.
 * Strictly gated on session capabilities and guest rules; swallows probe errors.
 */
export function scheduleRailBadgeHydration(params: RailBadgeHydrationParams): () => void {
	const shouldProbeApprovals = !params.guestSession && params.approvalsEnabled && Boolean(params.fetchApprovals);
	const shouldProbeChat = params.chatEnabled && Boolean(params.fetchChat);
	if (!shouldProbeApprovals && !shouldProbeChat) {
		return () => {};
	}

	const controller = new AbortController();
	let cancelled = false;

	const cancelIdle = scheduleIdle(() => {
		if (cancelled || controller.signal.aborted) return;

		if (shouldProbeApprovals && params.fetchApprovals) {
			params.onApprovalsStarted?.();
			void params
				.fetchApprovals(controller.signal)
				.then((data) => {
					if (cancelled || controller.signal.aborted) return;
					const count = countPendingApprovals(data?.pendingForMe ?? [], params.userEmail);
					params.onApprovalsCount?.(count);
				})
				.catch(() => {
					// Background rail badge probes never surface user-facing errors.
				});
		}

		if (shouldProbeChat && params.fetchChat) {
			params.onChatStarted?.();
			void params.fetchChat(controller.signal).catch(() => {
				// Background rail badge probes never surface user-facing errors.
			});
		}
	});

	return () => {
		cancelled = true;
		cancelIdle();
		controller.abort();
	};
}
