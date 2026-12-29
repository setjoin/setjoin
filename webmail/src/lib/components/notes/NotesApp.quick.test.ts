import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { httpRequest } from '$lib/http';
import { plainDocument, type Note, type Notebook } from '$lib/notes/types';
import NotesApp from './NotesApp.svelte';

vi.mock('$lib/http', () => ({ httpRequest: vi.fn() }));
vi.mock('$lib/stores/directory', () => ({ directorySearch: vi.fn() }));
vi.mock('$lib/stores/session', async () => {
	const { readable } = await import('svelte/store');
	return { discoveryRevision: readable(1) };
});
vi.mock('$lib/sync/webmail/runtime.svelte', () => ({
	getWebmailSyncCoordinator: () => ({ onNotesInvalidated: () => vi.fn() })
}));

const http = vi.mocked(httpRequest);
const reply = (data: unknown, status = 200) => http.mockResolvedValueOnce(Response.json(data, { status }));
const button = (name: string) => screen.getByRole('button', { name });
const input = (label: string, value: string) => fireEvent.input(screen.getByLabelText(label), { target: { value } });
const category = '\u00a0' + '📘'.repeat(58) + 'é Q1\u00a0';
const raw = ' \u00a0' + '📘'.repeat(58) + 'e\u0301\t  Q1\u00a0 ';
const original: Note = {
	id: 'original', notebookId: 'hidden', sectionId: 'quick', containerKind: 'quick_notes',
	title: '', categories: [category], color: null, content: plainDocument('First idea'),
	role: 'owner', isShared: false, memberScopeId: null, aclVersion: '1',
	permissions: { canEdit: true, canManage: true, canAddAttachments: false, canDownloadAttachments: false },
	createdAt: '2026-01-01T00:00:00Z', updatedAt: '2026-01-01T00:00:00Z', createdBy: null, updatedBy: null,
	parentPageId: null, position: 1, contentSchemaVersion: 1, revision: 1, treeVersion: 1,
	conflictOfPageId: null, conflictBaseRevision: null, copiedFromPageId: null, mailRefs: []
};

async function openNotes(notebooks: Notebook[] = []) {
	reply({ notebooks });
	if (notebooks.length) reply({ notebook: notebooks[0], sections: [] });
	render(NotesApp, { generation: 1 });
	await waitFor(() => expect(button('New private note')).toBeEnabled());
}

afterEach(() => {
	cleanup();
	http.mockReset();
});

describe('Reopening private notes', () => {
	it('finds a saved category after remount and reuses it on the next page and retry', async () => {
		await openNotes();
		await fireEvent.click(button('New private note'));
		await input('Page text', 'First idea');
		await input('Categories (one per line)', raw);
		reply({ outcome: 'created', pageId: original.id, notebookId: original.notebookId }, 201);
		reply({ notebooks: [] });
		reply(original);
		await fireEvent.click(button('Save'));
		await waitFor(() => expect(screen.getByLabelText('Categories (one per line)')).toHaveValue(category));
		expect(JSON.parse(String(http.mock.calls[1][1]?.body))).toMatchObject({ categories: [category] });
		cleanup();

		await openNotes();
		http.mockClear();
		const filter = screen.getByLabelText('Filter by category');
		// jsdom permits scripted values beyond maxlength even when a browser would truncate a paste.
		expect(filter).not.toHaveAttribute('maxlength');
		await fireEvent.input(filter, { target: { value: raw } });
		reply({ items: [{ pageId: 'other', title: 'Another idea' }], nextCursor: 'next' });
		await fireEvent.click(button('Show private notes'));
		reply({ status: 503 }, 503);
		await fireEvent.click(await screen.findByRole('button', { name: 'more' }));
		reply({ items: [{ pageId: original.id, title: original.title, content: plainDocument('List snapshot') }] });
		await fireEvent.click(await screen.findByRole('button', { name: 'Retry' }));
		const found = await screen.findByRole('button', { name: 'Untitled note' });
		expect(button('Another idea')).toBeInTheDocument();
		expect(http.mock.calls.map(([url]) => {
			const query = new URL(url, 'https://notes.test').searchParams;
			return [query.get('category'), query.get('cursor')];
		})).toEqual([[category, null], [category, 'next'], [category, 'next']]);
		reply({ notebooks: [] });
		reply(original);
		await fireEvent.click(found);
		expect(await screen.findByLabelText('Page text')).toHaveValue('First idea');
		expect(http.mock.calls.at(-1)?.[0]).toBe('/api/notes/original');
	});

	it('blocks invalid filters, then treats an ASCII blank as an unfiltered list', async () => {
		await openNotes();
		const filter = screen.getByLabelText('Filter by category');
		await fireEvent.input(filter, { target: { value: category + 'x' } });
		expect(filter).toHaveAccessibleDescription(/64 characters/);
		expect(button('Show private notes')).toBeDisabled();
		await fireEvent.submit(filter.closest('form')!);
		await fireEvent.input(filter, { target: { value: 'bad\0category' } });
		expect(filter).toHaveAccessibleDescription(/invalid characters/);
		expect(button('Show private notes')).toBeDisabled();
		expect(http).toHaveBeenCalledTimes(1);

		await fireEvent.input(filter, { target: { value: ' \t ' } });
		expect(filter).not.toHaveAttribute('aria-invalid');
		reply({ items: [] });
		await fireEvent.click(button('Show private notes'));
		expect(await screen.findByText('No matching pages')).toBeInTheDocument();
		expect(http.mock.calls[1][0]).toBe('/api/notes/quick');
	});

	it('names an untitled copy in another private notebook and opens the copy by its own ID', async () => {
		const first: Notebook = {
			id: 'first', title: 'Inbox', kind: 'standard', sectionCount: 0,
			role: 'owner', isShared: false, aclVersion: '1', memberScopeId: null, permissions: original.permissions
		};
		const other = { ...first, id: 'other', title: 'Projects', sectionCount: 1 };
		const notebooks = [first, other];
		const copy = {
			...original, id: 'copy', notebookId: other.id, sectionId: 'ideas', containerKind: 'standard',
			copiedFromPageId: original.id, content: plainDocument('Revised copy')
		};
		const row = { id: copy.id, title: copy.title, revision: 1, createdBy: null, updatedBy: null };
		const tree = { notebook: other, sections: [{ id: 'ideas', title: 'Ideas', treeVersion: 1, pages: [row] }] };
		await openNotes(notebooks);
		reply({ notebooks });
		reply(tree);
		await fireEvent.change(screen.getByLabelText('Notebook'), { target: { value: other.id } });
		const entry = await screen.findByRole('button', { name: 'Untitled note' });
		reply({ notebooks });
		reply(copy);
		reply(tree);
		await fireEvent.click(entry);
		expect(await screen.findByLabelText('Page text')).toHaveValue('Revised copy');
		expect(screen.getByLabelText('Title')).toHaveValue('');
		expect(button('Untitled note')).toHaveAttribute('aria-current', 'page');
		expect(http.mock.calls.slice(-2).map(([url]) => url)).toEqual([
			'/api/notes/copy', '/api/notes/notebooks/other/tree'
		]);
	});
});
