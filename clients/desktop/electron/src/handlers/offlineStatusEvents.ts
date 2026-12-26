/** Main-to-renderer only. The renderer owns localized copy for each app and status. */
export const OFFLINE_STATUS_CHANNEL = "offline_status";
const APPS = ["mail", "drive", "notes"] as const;
const TOASTS = {
	offline: "default",
	syncing: null,
	queued: "default",
	sent: "success",
	retrying: "default",
	conflict: "danger",
	revoked: "danger",
} as const;

export type OfflineApp = (typeof APPS)[number];
export type OfflineStatus = keyof typeof TOASTS;
export interface OfflineTransition {
	readonly app: OfflineApp;
	readonly status: OfflineStatus;
}

export interface OfflineStatusEvent extends OfflineTransition {
	/** Null updates status without raising a toast. */
	readonly toast: (typeof TOASTS)[OfflineStatus];
}

export type OfflineStatusSender = (
	channel: typeof OFFLINE_STATUS_CHANNEL,
	event: OfflineStatusEvent,
) => void;

const BURST_MS = 1000;
export const MAX_OFFLINE_STATUS_LISTENERS = 16;

/**
 * Create one emitter per session. Subscribe a synchronous send callback scoped
 * to an authorized renderer and unsubscribe it on teardown. No timers or replay.
 */
export function createOfflineStatusEvents(now = () => performance.now()) {
	const senders = new Map<symbol, OfflineStatusSender>();
	// At most one current status per app and one timestamp per app/status pair.
	const last = new Map<OfflineApp, { status: OfflineStatus; at: number }>();
	const lastToast = new Map<string, number>();

	function subscribe(send: OfflineStatusSender): () => void {
		if (typeof send !== "function") throw new TypeError("Invalid offline status sender");
		if (senders.size >= MAX_OFFLINE_STATUS_LISTENERS) {
			throw new RangeError("Offline status listener limit reached");
		}
		const id = Symbol();
		senders.set(id, send);
		return () => {
			if (senders.delete(id) && senders.size === 0) {
				last.clear();
				lastToast.clear();
			}
		};
	}

	function emit(transition: OfflineTransition): boolean {
		if (!transition || senders.size === 0) return false;
		// Read once and project only validated primitives. Never forward the source object.
		const { app, status } = transition;
		if (!APPS.includes(app) || typeof status !== "string" || !Object.hasOwn(TOASTS, status)) {
			return false;
		}

		const at = now();
		const previous = last.get(app);
		if (previous?.status === status && at - previous.at < BURST_MS) return false;
		last.set(app, { status, at });

		// Preserve A -> B -> A transitions while suppressing the second A toast.
		const key = `${app}:${status}`;
		const shown = lastToast.get(key);
		const toast = shown !== undefined && at - shown < BURST_MS ? null : TOASTS[status];
		if (toast !== null) lastToast.set(key, at);
		const event: OfflineStatusEvent = Object.freeze({ app, status, toast });

		// Snapshot membership so new subscriptions wait until the next event.
		for (const id of [...senders.keys()]) {
			try {
				senders.get(id)?.(OFFLINE_STATUS_CHANNEL, event);
			} catch {
				// A closing renderer must not block other windows or expose its error.
			}
		}
		return true;
	}

	return { emit, subscribe };
}
