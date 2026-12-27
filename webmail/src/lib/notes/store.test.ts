import { describe, expect, it, vi } from 'vitest';
import { NotesStore } from './store.svelte';
import { plainDocument, textSegments, withSegments } from './types';

vi.mock('$lib/i18n', () => ({ t: (key: string) => key }));
const calls = vi.hoisted(() => vi.fn());
vi.mock('./api', () => ({ notesApi: calls }));

describe('Notes security epoch', () => {
	it('discards mixed results, cursors and late replies synchronously', async () => {
		const store = new NotesStore(() => true);
		store.query = 'private';
		store.hits = { items: [], nextCursor: 'old' };
		store.draftSection = 'section';
		const apply = vi.fn();
		const pending = store.run(async () => apply);
		const signal = calls.mock.calls.at(-1)?.[0];
		store.invalidate(false);
		expect(signal.aborted).toBe(true);
		expect(store.hits).toBeUndefined();
		expect(store.query).toBe('');
		expect(store.draftSection).toBe('');
		await pending;
		expect(apply).not.toHaveBeenCalled();
	});

	it('does not apply responses belonging to another login', async () => {
		let current = true;
		const store = new NotesStore(() => current);
		const apply = vi.fn();
		const pending = store.run(async () => apply);
		current = false;
		await pending;
		expect(apply).not.toHaveBeenCalled();
	});

	it('keeps an attached draft and reuses its operation after an unknown outcome', async () => {
		const store = new NotesStore(() => true);
		store.newPage('section');
		const send = vi.fn().mockRejectedValue(new TypeError('connection closed'));
		store.write(send);
		await vi.waitFor(() => expect(store.retry).toBeDefined());
		const key = calls.mock.calls.at(-1)?.[1];
		expect(key).toBeTruthy();
		expect(store.page).toBeUndefined();
		expect(store.draftSection).toBe('section');
		store.retry?.();
		await vi.waitFor(() => expect(send).toHaveBeenCalledTimes(2));
		expect(calls.mock.calls.at(-1)?.[1]).toBe(key);
	});

	it('lists private IDs by category without retaining source data and clears them on logout', async () => {
		const store = new NotesStore(() => true);
		const quick = vi.fn().mockResolvedValueOnce({
			items: [{ pageId: 'one', title: 'Plan', mailRefs: [{ snippet: 'secret' }], content: plainDocument('private') }],
			nextCursor: 'more'
		}).mockResolvedValueOnce({ items: [{ pageId: 'two', title: 'Review' }] });
		calls.mockReturnValueOnce({ quick }).mockReturnValueOnce({ quick });
		store.listQuick('Board');
		await vi.waitFor(() => expect(store.quick?.nextCursor).toBe('more'));
		store.listQuick(store.category, store.quick?.nextCursor);
		await vi.waitFor(() => expect(store.quick?.items).toEqual([
			{ pageId: 'one', title: 'Plan' }, { pageId: 'two', title: 'Review' }
		]));
		expect(quick.mock.calls).toEqual([['Board', undefined], ['Board', 'more']]);
		store.invalidate(false);
		expect(store.quick).toBeUndefined();
		expect(store.category).toBe('');
	});

	it('reopens a new quick note even when there are no visible notebooks', async () => {
		const store = new NotesStore(() => true);
		const page = vi.fn().mockResolvedValue({ id: 'one', mailRefs: [], permissions: { canDownloadAttachments: false } });
		const createQuick = vi.fn().mockResolvedValue({ outcome: 'created', notebookId: 'hidden', pageId: 'one' });
		const api = { createQuick, books: async () => ({ notebooks: [] }), page };
		calls.mockReturnValueOnce(api).mockReturnValueOnce(api);
		store.newQuick();
		store.write(client => client.createQuick({ title: 'Plan' }));
		await vi.waitFor(() => expect(store.page?.id).toBe('one'));
		expect(page).toHaveBeenCalledWith('one');
		expect(store.draftQuick).toBe(false);
	});

	it('keeps author formatting and leaves the original untouched', () => {
		const doc = plainDocument('Original');
		const content = { ...doc, content: [{ type: 'paragraph', content: [
			{ type: 'text', marks: [{ type: 'bold' }], text: 'Original' }
		] }] };
		const edited = withSegments(content, ['Edited']);
		expect(textSegments(content)).toEqual(['Original']);
		expect(edited.content).toEqual([{ type: 'paragraph', content: [
			{ type: 'text', marks: [{ type: 'bold' }], text: 'Edited' }
		] }]);
	});
});
