import { SvelteMap, SvelteSet } from 'svelte/reactivity';
import { derived, get, readonly, writable } from 'svelte/store';
import { authIdentity, impersonating, registerAuthSessionTeardown, user } from '$lib/stores/auth';
import { jmapSession } from '$lib/stores/session';
import { personalPrimary } from '$lib/offline/personalSession';
import { reset as resetTasks } from '$lib/stores/tasks';
import { reset as resetLists, taskLists } from '$lib/stores/taskLists';

// Copy actions live in the shell toast after TasksApp is unmounted. Keep the
// permission lifetime here with the task stores, without retaining editors.
const lifetime = writable(0);
export const taskLifetime = readonly(lifetime);
const listEpochs = new SvelteMap<string, number>();
let memberships = new SvelteSet<string>();
taskLists.subscribe((lists) => {
	const next = new SvelteSet(lists.map((list) => list.id));
	for (const id of memberships) {
		if (!next.has(id)) listEpochs.set(id, listEpoch(id) + 1);
	}
	memberships = next;
});

export function listEpoch(id: string) {
	return listEpochs.get(id) ?? 0;
}

function retire() {
	lifetime.update((value) => value + 1);
	resetTasks();
	resetLists();
	listEpochs.clear();
}

registerAuthSessionTeardown(retire);
const currentOwner = derived([user, impersonating, jmapSession], ([actor, acting, session]) => {
	if (!actor || actor.accountType === 'guest' || session?.isGuest ||
		session?.username !== actor.email || session.effectiveCapabilities?.apps?.tasks !== true) return null;
	return JSON.stringify([
		authIdentity(actor), actor.email, acting, personalPrimary(session),
		session.apiUrl, session.primaryAccounts?.['urn:ietf:params:jmap:tasks'],
	]);
});
let owner = get(currentOwner);
currentOwner.subscribe((next) => {
	if (owner && owner !== next) retire();
	owner = next;
});
