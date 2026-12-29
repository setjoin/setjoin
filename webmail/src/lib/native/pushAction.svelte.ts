// Bridge contract (QoL #9, DX M7): native shells (mobile OS push, not this
// browser's own SW — see service-worker.ts for that path) call
// window.__setjoinPushAction(actionId, messageId) when the user taps a
// notification action button. The SPA registers the callback once at boot
// (wired from +layout.svelte); see clients/AGENTS.md for the shell-side
// contract this callback fulfills.
import { goto } from '$app/navigation';

interface PendingPushAction {
	actionId: string;
	messageId: string;
}

type PushActionHandler = (actionId: string, messageId: string) => void;
type PushActionWindow = Window & { __setjoinPushAction?: PushActionHandler };
let activeHandler: PushActionHandler | undefined;
let pending = $state.raw<PendingPushAction | null>(null);

/**
 * Consumed by the inbox page once its deep-link restore (`?t=`) has resolved
 * the message: an 'archive' action is applied via the page's own archiveEmail
 * (this module only stashes the intent — it doesn't reimplement the mutation).
 * Clears on read so a stale action can't replay on a later, unrelated load.
 */
export function consumePendingPushAction(): PendingPushAction | null {
	const p = pending;
	pending = null;
	if (!p || !activeHandler || (window as PushActionWindow).__setjoinPushAction !== activeHandler) return null;
	return p;
}

async function openMessage(actionId: string, messageId: string): Promise<void> {
	pending = null;
	if (typeof messageId !== 'string' || !messageId.trim()) return;
	const intent = actionId === 'archive' ? { actionId, messageId } : null;
	try {
		const target = `/inbox?t=${encodeURIComponent(messageId)}`;
		pending = intent;
		await goto(target);
	} catch {
		// A later tap may already own the pending action.
		if (pending === intent) pending = null;
	}
}

/** Registers the bridge callback. Returns an unsubscribe for onMount cleanup. */
export function installPushActionHandler(): () => void {
	const w = window as PushActionWindow;
	pending = null;
	const handler = (actionId: string, messageId: string) => {
		if (activeHandler === handler && w.__setjoinPushAction === handler) void openMessage(actionId, messageId);
	};
	activeHandler = handler;
	w.__setjoinPushAction = handler;
	return () => {
		if (activeHandler !== handler) return;
		activeHandler = undefined;
		pending = null;
		if (w.__setjoinPushAction === handler) delete w.__setjoinPushAction;
	};
}
