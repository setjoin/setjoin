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
		let cancelled = false;
		const id = g.requestIdleCallback(() => {
			if (!cancelled) fn();
		}, { timeout: DEFAULT_IDLE_TIMEOUT_MS });
		return () => {
			if (cancelled) return;
			cancelled = true;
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
	agentPendingEnabled?: boolean;
	guestSession: boolean;
	userEmail: string;
	userId?: number;
	fetchApprovals?: (signal: AbortSignal) => Promise<ApprovalsResponse>;
	fetchChat?: (signal: AbortSignal) => Promise<void>;
	fetchAgentPending?: (signal: AbortSignal) => Promise<void>;
	onApprovalsStarted?: () => void;
	onChatStarted?: () => void;
	onAgentPendingStarted?: () => void;
	onApprovalsCount?: (count: number) => void;
}

/**
 * Lazily hydrate Approvals, Chat, and Agent pending-action rail badges after idle.
 * Strictly gated on session capabilities and guest rules; swallows probe errors.
 */
export function scheduleRailBadgeHydration(params: RailBadgeHydrationParams): () => void {
	const shouldProbeApprovals = !params.guestSession && params.approvalsEnabled && Boolean(params.fetchApprovals);
	const shouldProbeChat = params.chatEnabled && Boolean(params.fetchChat);
	const shouldProbeAgentPending =
		!params.guestSession && Boolean(params.agentPendingEnabled) && Boolean(params.fetchAgentPending);
	if (!shouldProbeApprovals && !shouldProbeChat && !shouldProbeAgentPending) {
		return () => {};
	}

	const controller = new AbortController();
	const { signal } = controller;

	async function probe<T>(
		fetchBadge: (signal: AbortSignal) => Promise<T>,
		started?: () => void,
		publish?: (data: T) => void,
	): Promise<void> {
		if (signal.aborted) return;
		try {
			started?.call(params);
			if (signal.aborted) return;
			const data = await fetchBadge.call(params, signal);
			if (!signal.aborted) publish?.(data);
		} catch {
			// A synchronous throw or rejected probe must not interrupt other badges.
		}
	}

	const cancelIdle = scheduleIdle(() => {
		if (shouldProbeApprovals && params.fetchApprovals) {
			void probe(params.fetchApprovals, params.onApprovalsStarted, (data) => {
				const count = countPendingApprovals(data?.pendingForMe ?? [], params.userEmail, params.userId);
				params.onApprovalsCount?.(count);
			});
		}

		if (shouldProbeChat && params.fetchChat) {
			void probe(params.fetchChat, params.onChatStarted);
		}

		if (shouldProbeAgentPending && params.fetchAgentPending) {
			void probe(params.fetchAgentPending, params.onAgentPendingStarted);
		}
	});

	return () => {
		controller.abort();
		cancelIdle();
	};
}
