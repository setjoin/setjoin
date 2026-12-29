import { describe, it, expect, vi, beforeEach } from 'vitest';
import { get } from 'svelte/store';
import { endMailLogin, rotateMailCredentials } from '$lib/offline/personalSession';

vi.mock('$lib/jmap/client', async (original) => ({
	...await original<typeof import('$lib/jmap/client')>(),
	addressBookGet: vi.fn().mockResolvedValue([]),
	contactQuery: vi.fn().mockResolvedValue({ ids: [], accountId: '71', state: 'q1', position: 0, total: 0 }),
	contactGet: vi.fn().mockResolvedValue([
		{ id: '1', displayName: 'Ann A', emails: [{ type: 'work', address: 'a@x.test' }] },
		{ id: '2', displayName: 'Ann', emails: [{ type: 'home', address: 'a@x.test' }] }
	]),
	contactSet: vi.fn().mockResolvedValue({}),
	contactFindDuplicates: vi
		.fn()
		.mockResolvedValue([{ email: 'a@x.test', contactIds: ['1', '2'] }]),
	contactMerge: vi.fn().mockResolvedValue(undefined),
	galSearch: vi.fn().mockResolvedValue([])
}));

import {
	createContact,
	updateContact,
	deleteContact,
	addressBooks,
	contacts,
	galResults,
	isGAL,
	searchText,
	duplicates,
	duplicateContacts,
	selectedAddressBookId,
	loadAddressBooks,
	loadContacts,
	searchGAL,
	findDuplicates,
	merge,
	reset
} from './contacts';
import * as client from '$lib/jmap/client';
import { recordSend, suggestRecipients, purgeContactFrequencies } from '$lib/utils/contactRanking';

describe('contact changes', () => {
	const respond = (response: unknown) =>
		vi.mocked(client.contactSet).mockResolvedValueOnce(response as Awaited<ReturnType<typeof client.contactSet>>);
	const rejected = { type: 'invalidArguments', description: 'avatar unavailable' };

	it('requires a created ID for the submitted key and normalizes numeric IDs', async () => {
		for (const result of [
			{}, { created: { k2: { id: '4' } } }, { created: { k1: { id: '' } } },
			{ created: { k1: { id: '4' } }, notCreated: { k1: rejected } }
		]) {
			respond(result);
			await expect(createContact({ displayName: 'Amy' })).rejects.toThrow();
		}
		respond({ created: { k1: { id: 4 } } });
		await expect(createContact({ displayName: 'Amy' })).resolves.toBe('4');
	});

	it('keeps an edit pending without an explicit acknowledgement for that contact', async () => {
		for (const result of [{}, { updated: [5] }, { updated: { '5': null } }, { updated: { '4': false } }]) {
			respond(result);
			await expect(updateContact('4', {})).rejects.toThrow();
		}
		respond({ notUpdated: { '4': rejected }, updated: [4] });
		await expect(updateContact('4', {})).rejects.toThrow(/photo/i);
		for (const updated of [[4], ['4'], { '4': null }, { '4': { etag: 'latest' } }]) {
			respond({ updated });
			await expect(updateContact('4', {})).resolves.toBeUndefined();
		}
	});

	it('checks the destroyed list and gives a matching rejection precedence', async () => {
		for (const result of [{}, { destroyed: ['40'] }, { destroyed: [4], notDestroyed: { '4': { type: 'notFound' } } }]) {
			respond(result);
			await expect(deleteContact('4')).rejects.toThrow();
		}
		respond({ destroyed: [4] });
		await expect(deleteContact('4')).resolves.toBeUndefined();
	});

	it('purges contactRanking cache entries on confirmed delete, rename, and email change', async () => {
		purgeContactFrequencies();
		contacts.set([
			{
				id: '10',
				displayName: 'Old Name',
				emails: [
					{ type: 'work', address: 'work@personal.test' },
					{ type: 'home', address: 'home@personal.test' }
				]
			},
			{
				id: '11',
				displayName: 'Keep Me',
				emails: [{ type: 'work', address: 'keep@personal.test' }]
			}
		]);
		recordSend('work@personal.test', 'Old Name', 'local');
		recordSend('home@personal.test', 'Old Name', 'local');
		recordSend('keep@personal.test', 'Keep Me', 'local');

		// Email change purges only the removed old email.
		respond({ updated: ['10'] });
		await updateContact('10', { emails: [{ type: 'work', address: 'work@personal.test' }] });
		expect(suggestRecipients('home@personal.test')).toHaveLength(0);
		expect(suggestRecipients('work@personal.test')).toHaveLength(1);

		// Rename purges stale displayName entry for the contact's remaining email.
		respond({ updated: ['10'] });
		await updateContact('10', { displayName: 'New Name' });
		expect(suggestRecipients('work@personal.test')).toHaveLength(0);
		expect(suggestRecipients('keep@personal.test')).toHaveLength(1);

		// Failed delete does NOT purge cache.
		recordSend('keep@personal.test', 'Keep Me', 'local');
		respond({ notDestroyed: { '11': { type: 'notFound', description: 'missing' } } });
		await expect(deleteContact('11')).rejects.toThrow();
		expect(suggestRecipients('keep@personal.test')).toHaveLength(1);

		// Confirmed delete purges every email on the deleted contact.
		contacts.update((list) => [
			...list,
			{ id: '12', displayName: 'Multi', emails: [{ type: 'work', address: 'm1@p.test' }, { type: 'home', address: 'm2@p.test' }] }
		]);
		recordSend('m1@p.test', 'Multi', 'local');
		recordSend('m2@p.test', 'Multi', 'local');
		respond({ destroyed: ['12'] });
		await deleteContact('12');
		expect(suggestRecipients('m1@p.test')).toHaveLength(0);
		expect(suggestRecipients('m2@p.test')).toHaveLength(0);
		expect(suggestRecipients('keep@personal.test')).toHaveLength(1);

		// Confirmed edit A -> B updates the stored snapshot so subsequent delete before reload purges B.
		contacts.set([{ id: '13', displayName: 'Renamed', emails: [{ type: 'work', address: 'old@p.test' }] }]);
		respond({ updated: ['13'] });
		await updateContact('13', { emails: [{ type: 'work', address: 'new@p.test' }] });
		expect(get(contacts)[0].emails).toEqual([{ type: 'work', address: 'new@p.test' }]);
		recordSend('new@p.test', 'Renamed', 'local');
		respond({ destroyed: ['13'] });
		await deleteContact('13');
		expect(suggestRecipients('new@p.test')).toHaveLength(0);
	});
});

describe('personal address book paging', () => {
	const rows = Array.from({ length: 103 }, (_, i) => ({
		id: String(60001 + i), addressbookId: 'ab', displayName: 'Same name'
	}));
	const page = (position: number) => ({
		accountId: '71', state: 'q1', position, total: rows.length,
		ids: rows.slice(position, position + 100).map(row => row.id)
	});
	const previous = [{ id: 'old', addressbookId: 'ab' }];
	beforeEach(() => {
		reset();
		vi.clearAllMocks();
		contacts.set(previous);
		vi.mocked(client.contactQuery).mockResolvedValueOnce(page(0));
		vi.mocked(client.contactGet).mockResolvedValueOnce(rows.slice(0, 100).reverse());
	});

	it('uses bounded pages and publishes the complete query order only after the last get', async () => {
		const last = Promise.withResolvers<typeof rows>();
		vi.mocked(client.contactQuery).mockResolvedValueOnce(page(100));
		vi.mocked(client.contactGet).mockReturnValueOnce(last.promise);
		const controller = new AbortController();
		const loading = loadContacts('ab', 'Same', controller.signal);
		await vi.waitFor(() => expect(client.contactGet).toHaveBeenCalledTimes(2));
		expect(get(contacts)).toEqual(previous);
		const filter = { inAddressBook: 'ab', text: 'Same' };
		expect(client.contactQuery).toHaveBeenNthCalledWith(1, filter, null, 0, 100, controller.signal, undefined);
		expect(client.contactQuery).toHaveBeenNthCalledWith(2, filter, null, 100, 100, controller.signal, '71');
		expect(client.contactGet).toHaveBeenLastCalledWith(page(100).ids, undefined, controller.signal,
			expect.objectContaining({ accountId: '71', state: 'q1' }));
		last.resolve(rows.slice(100).reverse());
		await loading;
		expect(get(contacts)).toEqual(rows);
		expect(client.contactQuery).toHaveBeenCalledTimes(2);
	});

	it.each([
		{ position: 0 }, { total: 102 }, { state: 'q2' }, { accountId: '72' },
		{ ids: [] }, { ids: ['60001', '60102', '60103'] }, { ids: ['60101', '60102', '60102'] }
	])('rejects an inconsistent next page %j without publishing incomplete results', async change => {
		vi.mocked(client.contactQuery).mockResolvedValueOnce({ ...page(100), ...change });
		await expect(loadContacts('ab')).rejects.toThrow();
		expect(get(contacts)).toEqual(previous);
		expect(client.contactGet).toHaveBeenCalledTimes(1);
	});

	it('rejects a card from another book on the final page', async () => {
		vi.mocked(client.contactQuery).mockResolvedValueOnce(page(100));
		vi.mocked(client.contactGet).mockResolvedValueOnce(rows.slice(100).map(row => ({ ...row, addressbookId: 'other' })));
		await expect(loadContacts('ab')).rejects.toThrow();
		expect(get(contacts)).toEqual(previous);
	});

	it.each(['abort', 'clear', 'logout', 'supersede'])('stops after a delayed second query on %s', async reason => {
		const delayed = Promise.withResolvers<ReturnType<typeof page>>();
		vi.mocked(client.contactQuery).mockReturnValueOnce(delayed.promise);
		const controller = new AbortController();
		const loading = loadContacts('ab', '', controller.signal);
		await vi.waitFor(() => expect(client.contactQuery).toHaveBeenCalledTimes(2));
		if (reason === 'abort') controller.abort();
		if (reason === 'clear') await loadContacts(null);
		if (reason === 'logout') endMailLogin();
		if (reason === 'supersede') await loadContacts('another');
		delayed.resolve(page(100));
		await loading;
		expect(client.contactGet).toHaveBeenCalledTimes(1);
		expect(get(contacts)).toEqual(reason === 'abort' ? previous : []);
	});
});

describe('contacts store — find & merge duplicates', () => {
	beforeEach(() => {
		reset();
		vi.clearAllMocks();
	});

	it('findDuplicates surfaces the clusters and fetches involved contacts', async () => {
		await findDuplicates();
		expect(client.contactFindDuplicates).toHaveBeenCalledOnce();
		expect(get(duplicates)).toEqual([{ email: 'a@x.test', contactIds: ['1', '2'] }]);
		// The involved contacts are fetched once (deduped ids) for the keep/drop UI.
		expect(client.contactGet).toHaveBeenCalledWith(['1', '2']);
		const byId = get(duplicateContacts);
		expect(byId['1'].displayName).toBe('Ann A');
		expect(byId['2'].displayName).toBe('Ann');
	});

	it('retires duplicate choices and older searches only after a confirmed contact edit', async () => {
		await findDuplicates();
		const previous = get(duplicates);
		const change = { email: 'different@example.test' };
		vi.mocked(client.contactSet).mockRejectedValueOnce(new Error('denied'));
		await expect(updateContact('2', change)).rejects.toThrow('denied');
		expect(get(duplicates)).toEqual(previous);
		expect(get(duplicateContacts)['2'].displayName).toBe('Ann');

		const delayed = Promise.withResolvers<Awaited<ReturnType<typeof client.contactFindDuplicates>>>();
		vi.mocked(client.contactFindDuplicates).mockReturnValueOnce(delayed.promise);
		const pending = findDuplicates();
		const receipt: unknown = { updated: ['2'] };
		vi.mocked(client.contactSet).mockResolvedValueOnce(receipt as Awaited<ReturnType<typeof client.contactSet>>);
		await updateContact('2', change);
		delayed.resolve(previous);
		await pending;
		expect(client.contactGet).toHaveBeenCalledOnce();
		expect(get(duplicates)).toEqual([]);
		expect(get(duplicateContacts)).toEqual({});
	});

	it('findDuplicates with no clusters clears the map without a contactGet', async () => {
		(client.contactFindDuplicates as ReturnType<typeof vi.fn>).mockResolvedValueOnce([]);
		await findDuplicates();
		expect(get(duplicates)).toEqual([]);
		expect(get(duplicateContacts)).toEqual({});
		expect(client.contactGet).not.toHaveBeenCalled();
	});

	it('publishes neither half of a cluster when a participant is missing', async () => {
		vi.mocked(client.contactGet).mockResolvedValueOnce([{ id: '1', displayName: 'Ann A' }]);
		await expect(findDuplicates()).rejects.toThrow();
		expect(get(duplicates)).toEqual([]);
		expect(get(duplicateContacts)).toEqual({});
	});

	it('does not leak old duplicate details or follow up a retired query after reset', async () => {
		const details = Promise.withResolvers<Awaited<ReturnType<typeof client.contactGet>>>();
		vi.mocked(client.contactGet).mockReturnValueOnce(details.promise);
		const old = findDuplicates();
		await vi.waitFor(() => expect(client.contactGet).toHaveBeenCalled());
		reset();
		details.resolve([{ id: '1' }, { id: '2' }]);
		await old;
		expect(get(duplicates)).toEqual([]);
		expect(get(duplicateContacts)).toEqual({});

		const query = Promise.withResolvers<{ ids: string[] }>();
		vi.mocked(client.contactQuery).mockReturnValueOnce(query.promise);
		vi.mocked(client.contactGet).mockClear();
		const loading = loadContacts('book');
		reset();
		query.resolve({ ids: ['1'] });
		await loading;
		expect(client.contactGet).not.toHaveBeenCalled();
	});

	it('clears shared contact data on a login change without ever mounting the contacts route', async () => {
		addressBooks.set([{ id: '41', name: 'Private book' }]);
		selectedAddressBookId.set('41');
		contacts.set([{ id: '7', displayName: 'First owner' }]);
		galResults.set([{ id: '11', displayName: 'First directory' }]);
		isGAL.set(true);
		searchText.set('First');
		await findDuplicates();
		rotateMailCredentials();
		expect(get(contacts)[0].displayName).toBe('First owner');
		expect(get(duplicates)).toHaveLength(1);

		endMailLogin();
		expect(get(contacts)).toEqual([]);
		expect(get(addressBooks)).toEqual([]);
		expect(get(selectedAddressBookId)).toBeNull();
		expect(get(galResults)).toEqual([]);
		expect(get(isGAL)).toBe(false);
		expect(get(searchText)).toBe('');
		expect(get(duplicates)).toEqual([]);
		expect(get(duplicateContacts)).toEqual({});
	});

	it('does not follow up a retired contact query or republish a retired deletion for the next owner', async () => {
		const query = Promise.withResolvers<{ ids: string[] }>();
		const receipt = Promise.withResolvers<Awaited<ReturnType<typeof client.contactSet>>>();
		vi.mocked(client.contactQuery).mockReturnValueOnce(query.promise);
		vi.mocked(client.contactSet).mockReturnValueOnce(receipt.promise);
		const listing = loadContacts('41');
		const deleting = deleteContact('7');
		endMailLogin();
		contacts.set([{ id: '7', displayName: 'Second owner' }]);
		query.resolve({ ids: ['7'] });
		await listing;
		receipt.resolve({ destroyed: ['7'] });
		await deleting;
		expect(client.contactGet).not.toHaveBeenCalled();
		expect(get(contacts)).toEqual([{ id: '7', displayName: 'Second owner' }]);
	});

	it('does not let an older duplicate search replace the new selection', async () => {
		const delayed = Promise.withResolvers<Awaited<ReturnType<typeof client.contactFindDuplicates>>>();
		vi.mocked(client.contactFindDuplicates).mockReturnValueOnce(delayed.promise).mockResolvedValueOnce([]);
		const old = findDuplicates();
		await findDuplicates();
		delayed.resolve([{ email: 'a@x.test', contactIds: ['1', '2'] }]);
		await old;
		expect(get(duplicates)).toEqual([]);
		expect(get(duplicateContacts)).toEqual({});
	});

	it('never offers the committed pair again after duplicate reconciliation fails', async () => {
		selectedAddressBookId.set('book');
		await findDuplicates();
		vi.mocked(client.contactFindDuplicates).mockRejectedValueOnce(new Error('reload failed'));
		await expect(merge('1', '2')).resolves.toEqual({ refreshFailed: true });
		expect(get(duplicates)).toEqual([]);
		expect(get(duplicateContacts)).toEqual({});
		expect(client.contactMerge).toHaveBeenCalledTimes(1);
	});

	it('does not reread contacts for the next session when a merge resolves late', async () => {
		const receipt = Promise.withResolvers<void>();
		vi.mocked(client.contactMerge).mockReturnValueOnce(receipt.promise);
		const operation = merge('1', '2');
		reset();
		selectedAddressBookId.set('other');
		receipt.resolve();
		await operation;
		expect(client.contactQuery).not.toHaveBeenCalled();
		expect(client.contactFindDuplicates).not.toHaveBeenCalled();
	});

	it.each(['create', 'update', 'delete'])('keeps a new book loading when a previous book completes a %s', async operation => {
		selectedAddressBookId.set('a');
		contacts.set([{ id: '1', addressbookId: 'a' }]);
		const receipt = Promise.withResolvers<Awaited<ReturnType<typeof client.contactSet>>>();
		vi.mocked(client.contactSet).mockReturnValueOnce(receipt.promise);
		const writing = operation === 'create' ? createContact({ addressbookId: 'a' })
			: operation === 'update' ? updateContact('1', { displayName: 'Updated' }) : deleteContact('1');

		selectedAddressBookId.set('b');
		const query = Promise.withResolvers<Awaited<ReturnType<typeof client.contactQuery>>>();
		const next = { id: '3', addressbookId: 'b' };
		vi.mocked(client.contactQuery).mockReturnValueOnce(query.promise);
		vi.mocked(client.contactGet).mockResolvedValueOnce([next]);
		const loading = loadContacts('b');
		receipt.resolve(operation === 'create' ? { created: { k1: { id: '2' } } }
			: operation === 'update' ? { updated: { '1': null } } : { destroyed: ['1'] });
		await writing;
		query.resolve({ ids: ['3'], accountId: '71', state: 'q1', position: 0, total: 1 });
		await loading;
		expect(get(contacts)).toEqual([next]);
	});

	it('retires a pending read of the destination book when a move is confirmed', async () => {
		contacts.set([{ id: '1', addressbookId: 'a' }]);
		selectedAddressBookId.set('b');
		const query = Promise.withResolvers<Awaited<ReturnType<typeof client.contactQuery>>>();
		vi.mocked(client.contactQuery).mockReturnValueOnce(query.promise);
		const loading = loadContacts('b');
		vi.mocked(client.contactSet).mockResolvedValueOnce({ updated: { '1': null } });
		await updateContact('1', { addressbookId: 'b' });
		query.resolve({ ids: ['2'], accountId: '71', state: 'q1', position: 0, total: 1 });
		await loading;
		expect(client.contactGet).not.toHaveBeenCalled();
	});

	it('keeps a different address book loading when a merge in the previous book completes', async () => {
		const pair = [{ id: '1', addressbookId: 'a' }, { id: '2', addressbookId: 'a' }];
		contacts.set(pair);
		duplicateContacts.set({ '1': pair[0], '2': pair[1] });
		selectedAddressBookId.set('a');
		const receipt = Promise.withResolvers<void>();
		vi.mocked(client.contactMerge).mockReturnValueOnce(receipt.promise);
		const merging = merge('1', '2');
		selectedAddressBookId.set('b');
		const query = Promise.withResolvers<Awaited<ReturnType<typeof client.contactQuery>>>();
		const next = { id: '3', addressbookId: 'b' };
		vi.mocked(client.contactQuery).mockReturnValueOnce(query.promise);
		vi.mocked(client.contactGet).mockResolvedValueOnce([next]);
		const loading = loadContacts('b');
		receipt.resolve();
		await merging;
		query.resolve({ ids: ['3'], accountId: '71', state: 'q1', position: 0, total: 1 });
		await loading;
		expect(get(contacts)).toEqual([next]);
		expect(client.contactQuery).toHaveBeenCalledOnce();
	});

	it('merge calls the client with keep/drop ids then refreshes list + re-detects', async () => {
		selectedAddressBookId.set('ab-1');
		await merge('1', '2');
		expect(client.contactMerge).toHaveBeenCalledWith('1', '2');
		// Refresh: reload the selected address book…
		expect(client.contactQuery).toHaveBeenCalledWith(
			{ inAddressBook: 'ab-1' },
			null,
			0,
			100,
			undefined,
			undefined
		);
		// …and re-run duplicate detection.
		expect(client.contactFindDuplicates).toHaveBeenCalledOnce();
	});

	it('loadAddressBooks commits concurrent A-then-B callers, drops stale B-then-A overwrite, and respects reset/isActive/failure recovery', async () => {
		// Case 1: concurrent A & B where A completes first -> BOTH A and B commit so caller A sees populated store.
		let resolveConcA!: (list: Array<{ id: string; name: string }>) => void;
		let resolveConcB!: (list: Array<{ id: string; name: string }>) => void;
		vi.mocked(client.addressBookGet)
			.mockImplementationOnce(() => new Promise((res) => { resolveConcA = res as typeof resolveConcA; }))
			.mockImplementationOnce(() => new Promise((res) => { resolveConcB = res as typeof resolveConcB; }));

		const concA = loadAddressBooks();
		const concB = loadAddressBooks();
		resolveConcA([{ id: 'ab-a', name: 'Book A' }]);
		await concA;
		expect(get(addressBooks).map((ab) => ab.id)).toEqual(['ab-a']);
		expect(get(selectedAddressBookId)).toBe('ab-a');

		resolveConcB([{ id: 'ab-b', name: 'Book B' }]);
		await concB;
		expect(get(addressBooks).map((ab) => ab.id)).toEqual(['ab-b']);
		expect(get(selectedAddressBookId)).toBe('ab-b');

		// Preserves current selection when still present in committed list, and clears when empty.
		vi.mocked(client.addressBookGet).mockResolvedValueOnce([
			{ id: 'ab-a', name: 'Book A' },
			{ id: 'ab-b', name: 'Book B' },
		] as never);
		await loadAddressBooks();
		expect(get(selectedAddressBookId)).toBe('ab-b');

		vi.mocked(client.addressBookGet).mockResolvedValueOnce([] as never);
		await loadAddressBooks();
		expect(get(selectedAddressBookId)).toBeNull();

		// Case 2: concurrent A & B where B completes first -> stale A is dropped instead of overwriting B.
		reset();
		let releaseA!: (list: Array<{ id: string; name: string }>) => void;
		let releaseB!: (list: Array<{ id: string; name: string }>) => void;
		vi.mocked(client.addressBookGet)
			.mockImplementationOnce(() => new Promise((res) => { releaseA = res as typeof releaseA; }))
			.mockImplementationOnce(() => new Promise((res) => { releaseB = res as typeof releaseB; }));

		const loadA = loadAddressBooks();
		const loadB = loadAddressBooks();
		releaseB([{ id: 'ab-fresh', name: 'Fresh' }]);
		await loadB;
		expect(get(addressBooks).map((ab) => ab.id)).toEqual(['ab-fresh']);

		releaseA([{ id: 'ab-stale', name: 'Stale' }]);
		await loadA;
		expect(get(addressBooks).map((ab) => ab.id)).toEqual(['ab-fresh']);

		// Case 3: reset() invalidates in-flight loads, and inactive callers do not commit or block subsequent loads.
		let releaseC!: (list: Array<{ id: string; name: string }>) => void;
		vi.mocked(client.addressBookGet).mockImplementationOnce(
			() => new Promise((res) => { releaseC = res as typeof releaseC; })
		);
		const loadC = loadAddressBooks();
		reset();
		releaseC([{ id: 'ab-after-reset', name: 'After Reset' }]);
		await loadC;
		expect(get(addressBooks)).toEqual([]);
		expect(get(selectedAddressBookId)).toBeNull();

		let active = true;
		let releaseInactive!: (list: Array<{ id: string; name: string }>) => void;
		vi.mocked(client.addressBookGet).mockImplementationOnce(
			() => new Promise((res) => { releaseInactive = res as typeof releaseInactive; })
		);
		const unmounted = loadAddressBooks({ isActive: () => active });
		active = false;
		releaseInactive([{ id: 'ab-unmounted', name: 'Unmounted' }]);
		await unmounted;
		expect(get(addressBooks)).toEqual([]);

		// Error on one attempt does not prevent a subsequent retry from committing.
		vi.mocked(client.addressBookGet)
			.mockRejectedValueOnce(new Error('temporary ab error'))
			.mockResolvedValueOnce([{ id: 'ab-recovered', name: 'Recovered' }] as never);
		await expect(loadAddressBooks()).rejects.toThrow('temporary ab error');
		await loadAddressBooks();
		expect(get(addressBooks).map((ab) => ab.id)).toEqual(['ab-recovered']);
	});

	it('keeps active address book and directory reads when cancelled requests arrive', async () => {
		const controller = new AbortController();
		controller.abort();
		const card = { id: '1', addressbookId: 'book', displayName: 'Current' };
		vi.mocked(client.contactQuery).mockResolvedValueOnce({
			ids: [card.id], accountId: '71', state: 'q1', position: 0, total: 1
		});
		vi.mocked(client.contactGet).mockResolvedValueOnce([card]);
		vi.mocked(client.galSearch).mockResolvedValueOnce([card]);
		const live = [loadContacts('book'), searchGAL('Current')];
		await Promise.all([loadContacts(null, '', controller.signal), searchGAL('', controller.signal)]);
		await Promise.all(live);
		expect(get(contacts)).toEqual([card]);
		expect(get(galResults)).toEqual([card]);
	});

	it('searchGAL drops out-of-order responses, clears on empty query or reset, and respects AbortSignal', async () => {
		let releaseFirst!: (list: Array<{ id: string; displayName: string }>) => void;
		let releaseSecond!: (list: Array<{ id: string; displayName: string }>) => void;
		vi.mocked(client.galSearch)
			.mockImplementationOnce(() => new Promise((res) => { releaseFirst = res as typeof releaseFirst; }))
			.mockImplementationOnce(() => new Promise((res) => { releaseSecond = res as typeof releaseSecond; }));

		const first = searchGAL('alice');
		const second = searchGAL('bob');
		releaseSecond([{ id: 'gal-2', displayName: 'Bob Winner' }]);
		await second;
		expect(get(galResults).map((c) => c.id)).toEqual(['gal-2']);

		releaseFirst([{ id: 'gal-1', displayName: 'Alice Stale' }]);
		await first;
		expect(get(galResults).map((c) => c.id)).toEqual(['gal-2']);

		// Clearing the query invalidates an in-flight search.
		let releaseThird!: (list: Array<{ id: string; displayName: string }>) => void;
		vi.mocked(client.galSearch).mockImplementationOnce(
			() => new Promise((res) => { releaseThird = res as typeof releaseThird; })
		);
		const third = searchGAL('carol');
		await searchGAL('');
		expect(get(galResults)).toEqual([]);
		releaseThird([{ id: 'gal-3', displayName: 'Carol Late' }]);
		await third;
		expect(get(galResults)).toEqual([]);

		// Calling reset() invalidates a pending GAL search so late results cannot resurrect.
		let releasePendingReset!: (list: Array<{ id: string; displayName: string }>) => void;
		vi.mocked(client.galSearch).mockImplementationOnce(
			() => new Promise((res) => { releasePendingReset = res as typeof releasePendingReset; })
		);
		const pendingBeforeReset = searchGAL('pending-reset');
		reset();
		releasePendingReset([{ id: 'gal-after-reset', displayName: 'Resurrected After Reset' }]);
		await pendingBeforeReset;
		expect(get(galResults)).toEqual([]);

		// An aborted signal prevents late resolution from writing either searchGAL or loadContacts.
		let releaseFourth!: (list: Array<{ id: string; displayName: string }>) => void;
		vi.mocked(client.galSearch).mockImplementationOnce(
			() => new Promise((res) => { releaseFourth = res as typeof releaseFourth; })
		);
		const galAbort = new AbortController();
		const fourth = searchGAL('dave', galAbort.signal);
		galAbort.abort();
		releaseFourth([{ id: 'gal-4', displayName: 'Dave Aborted' }]);
		await fourth;
		expect(get(galResults)).toEqual([]);

		let releaseContactQuery!: (res: { ids: string[] }) => void;
		vi.mocked(client.contactQuery).mockImplementationOnce(
			() => new Promise((res) => { releaseContactQuery = res as typeof releaseContactQuery; })
		);
		const contactAbort = new AbortController();
		const contactLoad = loadContacts('ab-1', 'eve', contactAbort.signal);
		contactAbort.abort();
		releaseContactQuery({ ids: ['1'] });
		await contactLoad;
		expect(get(contacts)).toEqual([]);
	});
});
