import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { afterEach, expect, it, vi } from 'vitest';
import { httpRequest } from '$lib/http';
import { plainDocument } from '$lib/notes/types';
import NotesApp from './NotesApp.svelte';

const sync = vi.hoisted(() => ({
	onNotesInvalidated: vi.fn<(listener: () => void) => () => void>(() => vi.fn())
}));
vi.mock('$lib/sync/webmail/runtime.svelte', () => ({ getWebmailSyncCoordinator: () => sync }));
vi.mock('$lib/stores/session', async () => ({ discoveryRevision: (await import('svelte/store')).readable(1) }));
vi.mock('$lib/stores/directory', () => ({ directorySearch: vi.fn() }));
vi.mock('$lib/http', () => ({ httpRequest: vi.fn() }));

afterEach(() => {
	cleanup();
	vi.clearAllMocks();
});

const http = vi.mocked(httpRequest);
const reply = (data: unknown) => http.mockResolvedValueOnce(Response.json(data));
const permissions = { canManage: true, canEdit: true, canDownloadAttachments: false, canAddAttachments: false };
const book = { id: 'team', title: 'Team', role: 'owner', permissions };
const first = { ...book, id: 'first', title: 'Personal' };
const notebooks = [first, book];
const page = { id: 'agenda', title: 'Agenda' };
const anchor = { id: 'minutes', title: 'Minutes' };
const hit = { pageId: page.id, title: page.title, notebookId: book.id, containerKind: 'standard' };

function reopen(sectionId: 'home' | 'away', home: number, away: number, snippet: string) {
	const atHome = sectionId === 'home';
	reply({ notebooks });
	reply({
		...page, notebookId: book.id, sectionId, treeVersion: atHome ? home : away,
		parentPageId: null, role: 'owner', permissions, categories: [], mailRefs: [], content: plainDocument('Plan')
	});
	reply({ notebook: book, sections: [
		{ id: 'home', title: 'Home', treeVersion: home, pages: atHome ? [page, anchor] : [anchor] },
		{ id: 'away', title: 'Away', treeVersion: away, pages: atHome ? [] : [page] }
	] });
	reply({ items: [{ ...hit, sectionId, snippet }] });
}

const select = (name: string, value: string) =>
	fireEvent.change(screen.getByRole('combobox', { name }), { target: { value } });
const openMove = () => fireEvent.click(screen.getByText('Move page', { selector: 'summary' }));
const move = () => fireEvent.click(screen.getByRole('button', { name: 'Move page' }));

it('restores the submitted search and moved page on resync, then moves it back with fresh versions', async () => {
	reply({ notebooks });
	reply({ notebook: first, sections: [] });
	render(NotesApp, { generation: 1 });
	expect(await screen.findByRole('combobox', { name: 'Notebook' })).toHaveValue(first.id);

	const search = screen.getByRole('searchbox', { name: 'Search notes' });
	await fireEvent.input(search, { target: { value: 'Plan' } });
	reply({ items: [{ ...hit, sectionId: 'home' }] });
	await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
	reopen('home', 4, 7, 'Before move');
	await fireEvent.click(await screen.findByRole('button', { name: page.title }));
	await screen.findByText('Before move');
	await openMove();
	expect(screen.getByRole('combobox', { name: 'Insert before' })).toHaveValue(anchor.id);
	await select('Section', 'away');
	const receipt = { outcome: 'moved', notebookId: book.id, pageId: page.id, parentPageId: null };
	reply({ ...receipt, sectionId: 'away', sourceTreeVersion: 5, targetTreeVersion: 8 });
	reopen('away', 5, 8, 'After move');
	await move();
	await screen.findByText('After move');

	await fireEvent.input(search, { target: { value: 'Unsubmitted' } });
	http.mockRejectedValueOnce(new TypeError('Disconnected'));
	sync.onNotesInvalidated.mock.calls[0][0]();
	const retry = await screen.findByRole('button', { name: 'Retry' });
	expect(search).toHaveValue('');
	expect(screen.queryByText('After move')).toBeNull();
	reopen('away', 6, 9, 'After reconnect');
	await fireEvent.click(retry);
	await screen.findByText('After reconnect');
	expect(http).toHaveBeenLastCalledWith('/api/notes/search?q=Plan', expect.objectContaining({ method: 'GET' }));
	expect(search).toHaveValue('Plan');
	expect(screen.getByRole('combobox', { name: 'Notebook' })).toHaveValue(book.id);
	expect(screen.getByRole('button', { name: page.title, current: 'page' })).toBeEnabled();

	await openMove();
	expect(screen.getByRole('combobox', { name: 'Section' })).toHaveValue('away');
	await select('Section', 'home');
	await select('Insert before', anchor.id);
	reply({ ...receipt, sectionId: 'home', sourceTreeVersion: 10, targetTreeVersion: 7 });
	reopen('home', 7, 10, 'Back home');
	await move();
	await screen.findByText('Back home');
	const writes = http.mock.calls.filter(([, options]) => options?.method === 'POST');
	expect(writes.map(([url]) => url)).toEqual(['/api/notes/agenda/move', '/api/notes/agenda/move']);
	expect(writes.map(([, options]) => JSON.parse(String(options?.body)))).toEqual([
		{ targetSectionId: 'away', targetParentPageId: null, beforePageId: null,
			expectedSourceTreeVersion: 4, expectedTargetTreeVersion: 7 },
		{ targetSectionId: 'home', targetParentPageId: null, beforePageId: anchor.id,
			expectedSourceTreeVersion: 9, expectedTargetTreeVersion: 6 }
	]);
	expect(screen.getByRole('button', { name: page.title, current: 'page' })).toBeEnabled();
	expect(search).toHaveValue('Plan');

	reply({ notebooks });
	reply({ notebook: first, sections: [] });
	await select('Notebook', first.id);
	await waitFor(() => expect(screen.queryByText('Back home')).toBeNull());
	expect(screen.queryByRole('button', { current: 'page' })).toBeNull();
	expect(search).toHaveValue('');
});
