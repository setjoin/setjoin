import { writable } from 'svelte/store';
import { mailLoginGeneration } from '$lib/offline/personalSession';
import {
	contactGroupQuery,
	contactGroupGet,
	contactGroupSet,
	contactGroupExpand
} from '$lib/jmap/client';
import type { ContactGroup, ContactGroupMember, ExpandedRecipient } from '$lib/types/jmap';

// Personal contact groups (A4 — user-created distribution lists). Mirrors the
// contacts store structure; every op delegates to the ContactGroup/* JMAP helpers.
export const contactGroups = writable<ContactGroup[]>([]);
let ownerRevision = 0;

export function resetGroups(): void {
	ownerRevision++;
	groupsLoadSeq += 1;
	contactGroups.set([]);
}

let groupsLoadSeq = 0;

// Groups can be populated by Compose without ever entering /contacts.
mailLoginGeneration.subscribe(resetGroups);

export async function loadGroups(): Promise<void> {
	const seq = ++groupsLoadSeq;
	const { ids } = await contactGroupQuery();
	if (seq !== groupsLoadSeq) return;
	if (!ids.length) {
		contactGroups.set([]);
		return;
	}
	const list = await contactGroupGet(ids);
	if (seq !== groupsLoadSeq) return;
	contactGroups.set(list);
}

export async function createGroup(name: string): Promise<string | undefined> {
	const owner = ownerRevision;
	const res = await contactGroupSet({ k1: { name } }, null, null);
	if (owner !== ownerRevision) return;
	await loadGroups();
	return owner === ownerRevision ? res.created?.k1?.id : undefined;
}

export async function renameGroup(id: string, name: string): Promise<void> {
	const owner = ownerRevision;
	await contactGroupSet(null, { [id]: { name } }, null);
	if (owner === ownerRevision) await loadGroups();
}

export async function deleteGroup(id: string): Promise<void | { refreshFailed: true }> {
	const owner = ownerRevision;
	const result = await contactGroupSet(null, null, [id]);
	if (result.notDestroyed && Object.hasOwn(result.notDestroyed, id)) {
		throw new Error('Group deletion was rejected.');
	}
	if (!Array.isArray(result.destroyed) || !result.destroyed.some((value: unknown) =>
		value === id || (typeof value === 'number' && Number.isSafeInteger(value) && value > 0 && String(value) === id)
	)) throw new Error('Group deletion was not confirmed.');
	if (owner !== ownerRevision) return;
	groupsLoadSeq++;
	contactGroups.update((groups) => groups.filter((group) => group.id !== id));
	try {
		await loadGroups();
	} catch {
		return { refreshFailed: true };
	}
}

export async function setMembers(
	groupId: string,
	add: ContactGroupMember[],
	remove: ContactGroupMember[]
): Promise<void> {
	const owner = ownerRevision;
	await contactGroupSet(null, null, null, { groupId, add, remove });
	if (owner === ownerRevision) await loadGroups();
}

export async function expandGroup(id: string): Promise<ExpandedRecipient[]> {
	return contactGroupExpand(id);
}
