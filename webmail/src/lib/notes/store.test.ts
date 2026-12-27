import { describe, expect, it, vi } from 'vitest';
import { NotesStore } from './store.svelte';
import { draftDocument, plainDocument } from './types';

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

	it('refreshes the active search after a confirmed write', async () => {
		const store = new NotesStore(() => true);
		store.query = 'Agenda';
		store.hits = { items: [], nextCursor: 'old' };
		const search = vi.fn().mockResolvedValue({ items: [] });
		calls.mockReturnValue({ books: async () => ({ notebooks: [] }), search });
		store.write(async () => ({ outcome: 'saved' }));
		await vi.waitFor(() => expect(search).toHaveBeenCalledWith('Agenda'));
		expect(store.hits).toEqual({ items: [] });
	});

	it('keeps author formatting and leaves the original untouched', () => {
		const doc = plainDocument('Original');
		const content = { ...doc, content: [{ type: 'paragraph', content: [
			{ type: 'text', marks: [{ type: 'bold' }], text: 'Original' }
		] }] };
		const edited = draftDocument(content);
		const leaf = edited.content?.[0].content?.[0];
		if (!leaf) throw new Error('Missing paragraph text');
		leaf.text = 'Edited';
		expect(content.content[0].content[0].text).toBe('Original');
		expect(edited.content).toEqual([{ type: 'paragraph', content: [
			{ type: 'text', marks: [{ type: 'bold' }], text: 'Edited' }
		] }]);
	});
});
