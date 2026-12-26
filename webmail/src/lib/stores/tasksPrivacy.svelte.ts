import { untrack } from 'svelte';
import { get } from 'svelte/store';
import { SvelteSet } from 'svelte/reactivity';
import { offline } from '$lib/offline/state.svelte';
import { personalPrimary } from '$lib/offline/personalSession';
import { loadSession } from '$lib/jmap/client';
import type { JmapSession } from '$lib/types/jmap';
import { showToast, toasts, dismissToast, type ToastOptions } from '$lib/components/ui';
import { jmapSession } from './session';
import { loadTasks, reset as resetTasks, viewMode } from './tasks';
import { loadLists, reset as resetLists } from './taskLists';

// The board stores and restore-copy toast outlive the route. Keep their lock
// generation for the same lifetime, including a lock while Tasks is unmounted.
let epoch = $state(0);
let verified = 0;
// Connectivity can change independently of the vault lock.
const locked = $derived(offline.lockState !== 'unlocked');
const receipts = new SvelteSet<number>();

export const taskPrivacy = {
	get epoch() { return epoch; },
	get locked() { return locked; },
	get needsCheck() { return verified !== epoch; },
};

if (typeof window !== 'undefined') {
	$effect.root(() => {
		$effect.pre(() => {
			if (!locked) return;
			untrack(() => {
				epoch++;
				const mode = get(viewMode);
				resetTasks();
				viewMode.set(mode);
				resetLists();
				for (const id of receipts) dismissToast(id);
				receipts.clear();
			});
		});
		$effect(() => {
			for (const id of receipts) {
				if (!toasts.some(item => item.id === id)) receipts.delete(id);
			}
		});
	});
}

export function showTaskReceipt(message: string, options: ToastOptions) {
	if (taskPrivacy.locked || taskPrivacy.needsCheck) return;
	const handle = showToast(message, options);
	if (handle) receipts.add(handle.id);
}

export async function verifyTaskAccess(stillCurrent: () => boolean): Promise<boolean> {
	const expected = get(jmapSession);
	const primary = expected && personalPrimary(expected);
	if (!primary || !expected?.username || expected.isGuest || expected.effectiveCapabilities?.apps?.tasks !== true) return false;
	const acceptSession = (session: JmapSession) => !session.isGuest &&
		session.effectiveCapabilities?.apps?.tasks === true && session.username === expected.username &&
		personalPrimary(session) === primary;
	const fresh = await loadSession({ fresh: true, stillCurrent });
	if (!stillCurrent() || !acceptSession(fresh)) return false;
	// Fresh discovery doesn't change the client's shared account. Check the
	// session used by the actual Task/query too, then require both publications.
	if (!await loadTasks({}, { isCurrent: stillCurrent, acceptSession }) || !stillCurrent()) return false;
	if (!await loadLists() || !stillCurrent()) return false;
	verified = epoch;
	return true;
}
