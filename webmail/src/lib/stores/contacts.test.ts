import { describe, it, expect, vi, beforeEach } from 'vitest';
import { get } from 'svelte/store';

vi.mock('$lib/jmap/client', () => ({
	addressBookGet: vi.fn().mockResolvedValue([]),
	contactQuery: vi.fn().mockResolvedValue({ ids: ['1'] }),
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
	addressBooks,
	contacts,
	galResults,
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

	it('findDuplicates with no clusters clears the map without a contactGet', async () => {
		(client.contactFindDuplicates as ReturnType<typeof vi.fn>).mockResolvedValueOnce([]);
		await findDuplicates();
		expect(get(duplicates)).toEqual([]);
		expect(get(duplicateContacts)).toEqual({});
		expect(client.contactGet).not.toHaveBeenCalled();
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
