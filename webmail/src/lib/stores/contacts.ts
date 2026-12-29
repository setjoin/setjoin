import { get, writable } from 'svelte/store';
import { mailLoginGeneration } from '$lib/offline/personalSession';
import {
	addressBookGet,
	contactQuery,
	contactGet,
	contactSet,
	contactFindDuplicates,
	contactMerge,
	galSearch
} from '$lib/jmap/client';
import type { DuplicateCluster } from '$lib/jmap/client';
import type { AddressBook, ContactCard } from '$lib/types/jmap';
import { removeRecipient } from '$lib/utils/contactRanking';

export const addressBooks = writable<AddressBook[]>([]);
export const contacts = writable<ContactCard[]>([]);
export const selectedAddressBookId = writable<string | null>(null);
export const galResults = writable<ContactCard[]>([]);
export const viewMode = writable<'list' | 'grid'>('list');
export const searchText = writable<string>('');
export const isGAL = writable<boolean>(false);
// Find-duplicates: the clusters, plus a by-id map of the involved contacts so the
// UI can render names without another round-trip.
export const duplicates = writable<DuplicateCluster[]>([]);
export const duplicateContacts = writable<Record<string, ContactCard>>({});
let ownerRevision = 0;
let duplicateRead = 0;

function clearDuplicates() {
	duplicateRead++;
	duplicates.set([]);
	duplicateContacts.set({});
}

export function reset() {
	ownerRevision++;
	addressBooksLoadSeq += 1;
	addressBooksCommittedSeq = addressBooksLoadSeq;
	contactsLoadSeq += 1;
	contactsLoadBook = null;
	galSearchSeq += 1;
	addressBooks.set([]);
	contacts.set([]);
	selectedAddressBookId.set(null);
	galResults.set([]);
	viewMode.set('list');
	searchText.set('');
	isGAL.set(false);
	clearDuplicates();
}

let addressBooksLoadSeq = 0;
let addressBooksCommittedSeq = 0;

export async function loadAddressBooks(opts?: { isActive?: () => boolean }): Promise<void> {
	const seq = ++addressBooksLoadSeq;
	const list = await addressBookGet();
	if (opts?.isActive && !opts.isActive()) return;
	if (seq <= addressBooksCommittedSeq) return; // a newer load or reset already committed
	addressBooksCommittedSeq = seq;
	addressBooks.set(list);
	selectedAddressBookId.update((id) =>
		id && list.some((ab) => ab.id === id) ? id : (list[0]?.id ?? null)
	);
}

// Monotonic load tokens — see CalendarEventsStore.load (stores/calendarEvents.svelte.ts): only the
// newest of concurrently racing loads/searches may write the store.
let contactsLoadSeq = 0;
let contactsLoadBook: string | null = null;
let galSearchSeq = 0;

// Compose and sender cards can load the store before the contacts route.
// This subscription lives for the lifetime of the shared store. A credential
// refresh within a login does not advance mailLoginGeneration.
mailLoginGeneration.subscribe(reset);

const CONTACT_PAGE_SIZE = 100;

export async function loadContacts(abId: string | null, text = '', signal?: AbortSignal): Promise<void> {
	if (signal?.aborted) return;
	const seq = ++contactsLoadSeq;
	contactsLoadBook = abId;
	const current = () => seq === contactsLoadSeq && !signal?.aborted;
	if (!abId) {
		contacts.set([]);
		return;
	}
	const filter = text ? { inAddressBook: abId, text } : { inAddressBook: abId };
	const list: ContactCard[] = [];
	const seen = new Set<string>();
	let snapshot: { accountId: string; state: string; total: number } | undefined;
	try {
		do {
			const position = list.length;
			const page = await contactQuery(filter, null, position, CONTACT_PAGE_SIZE, signal, snapshot?.accountId);
			if (!current()) return;
			const { ids, total, accountId, state } = page;
			if (!accountId || !state || page.position !== position || typeof total !== 'number' ||
				!Number.isSafeInteger(total) || total < position || total > 2_147_483_647 ||
				!Array.isArray(ids) || ids.length !== Math.min(CONTACT_PAGE_SIZE, total - position)) {
				throw new Error('Invalid contact page');
			}
			snapshot ??= { accountId, state, total };
			if (accountId !== snapshot.accountId || state !== snapshot.state || total !== snapshot.total) {
				throw new Error('The address book changed. Please refresh.');
			}
			for (const id of ids) {
				if (typeof id !== 'string' || !id.trim() || seen.has(id)) throw new Error('Invalid contact IDs');
				seen.add(id);
			}
			if (!ids.length) break;
			const cards = await contactGet(ids, undefined, signal, snapshot);
			if (!current()) return;
			// /get may return equal-name contacts in a different order than /query.
			const byId = new Map(cards.map((card) => [card.id, card]));
			if (cards.length !== ids.length) throw new Error('Incomplete contact details');
			for (const id of ids) {
				const card = byId.get(id);
				if (!card || card.addressbookId !== abId) throw new Error('Unexpected contact details');
				list.push(card);
			}
		} while (list.length < snapshot.total);
		contacts.set(list);
	} catch (error) {
		if (current()) throw error;
	}
}

export async function searchGAL(text: string, signal?: AbortSignal): Promise<void> {
	if (signal?.aborted) return;
	const seq = ++galSearchSeq;
	if (!text.trim()) {
		galResults.set([]);
		return;
	}
	try {
		const list = await galSearch(text, 50, signal);
		if (seq === galSearchSeq && !signal?.aborted) galResults.set(list);
	} catch (error) {
		if (seq === galSearchSeq && !signal?.aborted) throw error;
	}
}

// Contact reducers return numeric ID lists for update and destroy. Also accept
// the JMAP updated map, where null means success with no extra properties.
function contactId(value: unknown): string | undefined {
	if (typeof value === 'string' && value.trim()) return value;
	if (typeof value === 'number' && Number.isSafeInteger(value) && value > 0) return String(value);
}

function includesId(values: unknown, id: string): boolean {
	return Array.isArray(values) && values.some((value) => contactId(value) === id);
}

function checkRejection(
	errors: Record<string, { type: string; description: string }> | undefined,
	key: string
): void {
	if (!errors || !Object.hasOwn(errors, key)) return;
	const failure = errors[key];
	if (failure?.description === 'avatar unavailable') {
		throw new Error('The photo is unavailable. Choose the photo again before saving.');
	}
	if (failure?.type === 'notFound') throw new Error('This contact no longer exists.');
	throw new Error('The contact change was rejected. Check the details and try again.');
}

function invalidateContactRead(...books: (string | null | undefined)[]) {
	const reading = contactsLoadBook;
	if (!reading || reading !== get(selectedAddressBookId) || books.some(book => !book || book === reading)) {
		contactsLoadSeq++;
	}
}

export async function createContact(contactData: Partial<ContactCard>): Promise<string> {
	const owner = ownerRevision;
	const book = contactData.addressbookId;
	const result = await contactSet({ k1: contactData }, null, null);
	checkRejection(result.notCreated, 'k1');
	const id = contactId(result.created?.k1?.id);
	if (!id) throw new Error('Creation was not confirmed. Check your contacts before retrying.');
	if (owner === ownerRevision) invalidateContactRead(book);
	return id;
}

function contactEmails(card: Partial<ContactCard> | undefined): string[] {
	if (!card) return [];
	const seen = new Set<string>();
	const add = (raw?: string) => {
		const norm = raw?.trim().toLowerCase();
		if (norm) seen.add(norm);
	};
	add(card.email);
	if (Array.isArray(card.emails)) {
		for (const entry of card.emails) add(entry?.address);
	}
	return [...seen];
}

function contactDisplayLabel(card: Partial<ContactCard> | undefined): string {
	if (!card) return '';
	const explicit = card.displayName?.trim();
	if (explicit) return explicit;
	return [card.firstName, card.lastName].filter(Boolean).join(' ').trim();
}

export async function updateContact(id: string, contactData: Partial<ContactCard>): Promise<void> {
	const owner = ownerRevision;
	const previous = get(contacts).find((card) => card.id === id);
	const source = previous?.addressbookId;
	const destination = contactData.addressbookId ?? source;
	const oldEmails = contactEmails(previous);
	const oldName = contactDisplayLabel(previous);
	const result = await contactSet(null, { [id]: contactData }, null);
	checkRejection(result.notUpdated, id);
	const updated = result.updated;
	const confirmed =
		includesId(updated, id) ||
		(updated && !Array.isArray(updated) && Object.hasOwn(updated, id) &&
			(updated[id] === null || (typeof updated[id] === 'object' && !Array.isArray(updated[id]))));
	if (!confirmed) {
		throw new Error('The server did not confirm the edit. Please try again.');
	}
	if (owner !== ownerRevision) return;
	invalidateContactRead(source, destination);
	clearDuplicates();
	contacts.update((list) =>
		list.map((card) => (card.id === id ? { ...card, ...contactData } : card))
	);
	if (oldEmails.length === 0) return;
	const hasEmailPatch = contactData.email !== undefined || contactData.emails !== undefined;
	const nextEmails = hasEmailPatch ? new Set(contactEmails(contactData)) : null;
	const hasNamePatch =
		contactData.displayName !== undefined ||
		contactData.firstName !== undefined ||
		contactData.lastName !== undefined;
	const nextName = hasNamePatch
		? contactDisplayLabel({
				displayName: contactData.displayName !== undefined ? contactData.displayName : previous?.displayName,
				firstName: contactData.firstName !== undefined ? contactData.firstName : previous?.firstName,
				lastName: contactData.lastName !== undefined ? contactData.lastName : previous?.lastName
			})
		: oldName;
	const renamed = hasNamePatch && nextName !== oldName;
	for (const email of oldEmails) {
		if (renamed || (nextEmails !== null && !nextEmails.has(email))) {
			removeRecipient(email);
		}
	}
}

export async function deleteContact(id: string): Promise<void> {
	const owner = ownerRevision;
	const previous = get(contacts).find((card) => card.id === id);
	const book = previous?.addressbookId;
	const deletedEmails = contactEmails(previous);
	const result = await contactSet(null, null, [id]);
	checkRejection(result.notDestroyed, id);
	if (!includesId(result.destroyed, id)) {
		throw new Error('Deletion was not confirmed. Check your contacts before retrying.');
	}
	if (owner !== ownerRevision) return;
	for (const email of deletedEmails) removeRecipient(email);
	invalidateContactRead(book);
	contacts.update((list) => list.filter((card) => card.id !== id));
	clearDuplicates();
}

// Detect duplicate clusters and fetch the involved contacts' details in one hop
// so the UI can render names for the keep/drop choice.
export async function findDuplicates(): Promise<void> {
	const read = ++duplicateRead;
	const clusters = await contactFindDuplicates();
	if (read !== duplicateRead) return;
	const ids = [...new Set(clusters.flatMap((c) => c.contactIds))];
	const list = ids.length ? await contactGet(ids) : [];
	if (read !== duplicateRead) return;
	const cards = Object.fromEntries(list.map((card) => [card.id, card]));
	if (list.length !== ids.length || ids.some((id) => !Object.hasOwn(cards, id))) {
		throw new Error('Duplicate contacts have changed. Refresh before merging.');
	}
	duplicateContacts.set(cards);
	duplicates.set(clusters);
}

// Merge dropId into keepId, then refresh the visible contact list + re-detect so
// both the list and the duplicates view reflect the merge.
export async function merge(keepId: string, dropId: string): Promise<void | { refreshFailed: true }> {
	const owner = ownerRevision;
	const book = get(selectedAddressBookId);
	const query = get(searchText);
	const pair = get(duplicateContacts);
	await contactMerge(keepId, dropId);
	if (owner !== ownerRevision) return;
	// Preserve a different book's read only when both merged cards are known to be elsewhere.
	const reading = contactsLoadBook;
	if (!reading || reading !== get(selectedAddressBookId) || reading === book ||
		![keepId, dropId].every(id => pair[id]?.addressbookId && pair[id].addressbookId !== reading)) {
		contactsLoadSeq++;
	}
	clearDuplicates();
	contacts.update((list) => list.filter((card) => card.id !== dropId));
	if (get(selectedAddressBookId) !== book || get(searchText) !== query) return;
	try {
		await loadContacts(book, query);
		if (owner !== ownerRevision || get(selectedAddressBookId) !== book || get(searchText) !== query) return;
		await findDuplicates();
	} catch {
		// The write has an exact receipt. Recovery must never repeat the merge.
		return { refreshFailed: true };
	}
}
