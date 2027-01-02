import { describe, it, expect, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { NotesStore } from '$lib/notes/store.svelte';
import { notesApi } from '$lib/notes/api';
import { httpRequest } from '$lib/http';
import { outline } from '$lib/notes/outline';
import { draftDocument, plainDocument } from '$lib/notes/types';
import NotePageEditor from './NotePageEditor.svelte';

vi.mock('$lib/http', async importOriginal => ({
	...await importOriginal<typeof import('$lib/http')>(), httpRequest: vi.fn()
}));

function fixture(role: 'owner' | 'editor' | 'viewer') {
	const store = new NotesStore(() => true);
	store.page = {
		id: 'page', notebookId: 'book', sectionId: 'section', role,
		isShared: true, memberScopeId: '12', aclVersion: '43',
		permissions: {
			canEdit: role !== 'viewer', canManage: role === 'owner',
			canAddAttachments: false, canDownloadAttachments: false
		},
		createdBy: null, updatedBy: { displayName: 'Lee', isMe: false },
		parentPageId: null, position: 1, title: 'A note', content: plainDocument('Visible'),
		contentSchemaVersion: 1, revision: 2, treeVersion: 5, createdAt: '', updatedAt: '',
		categories: [], color: null, conflictOfPageId: null, conflictBaseRevision: null,
		copiedFromPageId: null, containerKind: 'standard', mailRefs: []
	};
	const row = (id: string, parentPageId: string | null = null) => ({
		id, title: id, parentPageId, revision: 1, createdBy: null, updatedBy: null
	});
	store.tree = {
		notebook: { ...store.page, id: 'book', kind: 'standard' },
		sections: [
			{ id: 'section', title: 'Main', treeVersion: 5,
				pages: [row('child', 'page'), row('first'), row('page'), row('last')] },
			{ id: 'other', title: 'Other', treeVersion: 9,
				pages: [row('destination'), row('anchor', 'destination')] }
		]
	};
	const api = notesApi(new AbortController().signal);
	vi.spyOn(store, 'write').mockImplementation(send => { void send(api); });
	return { store, api, row };
}

const click = (name: string) => fireEvent.click(screen.getByRole('button', { name }));
const select = (name: string, value: string) =>
	fireEvent.change(screen.getByRole('combobox', { name }), { target: { value } });

function expectPageRights(role: 'editor' | 'viewer') {
	expect(screen.queryByText('Move page')).not.toBeInTheDocument();
	expect(screen.getByText(/Unavailable.*Lee/)).toBeInTheDocument();
	expect(screen.queryByText('Attachments')).not.toBeInTheDocument();
	const save = screen.queryByRole('button', { name: 'Save' });
	if (role === 'viewer') {
		expect(save).not.toBeInTheDocument();
		expect(screen.getByText('Visible')).toBeInTheDocument();
	} else {
		expect(save).toBeDisabled();
		expect(screen.getByDisplayValue('Visible')).toBeEnabled();
	}
}

describe('Note editor', () => {
	it.each(['editor', 'viewer'] as const)('keeps attachment rights independent for %s', role => {
		const { store } = fixture(role);
		render(NotePageEditor, { store });
		expectPageRights(role);
	});

	it('keeps an invalid Quick Note draft and counts nonempty lines before case deduplication', async () => {
		const { store, api } = fixture('owner');
		store.newQuick();
		const create = vi.spyOn(api, 'createQuick').mockResolvedValue({ outcome: 'created' });
		render(NotePageEditor, { store });
		const categories = screen.getByLabelText('Categories (one per line)');
		const twenty = Array.from({ length: 20 }, (_, index) => 'Group ' + index);
		const invalid = [...twenty, '  GROUP\t0  '].join('\n');
		await fireEvent.input(screen.getByLabelText('Page text'), { target: { value: 'Draft text' } });
		await fireEvent.input(categories, { target: { value: invalid } });
		expect(categories).toHaveAttribute('aria-invalid', 'true');
		expect(categories).toHaveAccessibleDescription(/up to 20 categories/);
		expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
		await click('Save');
		expect(store.write).not.toHaveBeenCalled();
		expect(store.dirty).toBe(true);
		expect(categories).toHaveValue(invalid);
		expect(screen.getByLabelText('Page text')).toHaveValue('Draft text');

		await fireEvent.input(categories, { target: { value: ['\t ', ...twenty, '\f\v', ''].join('\n') } });
		expect(categories).not.toHaveAttribute('aria-invalid');
		expect(screen.getByRole('button', { name: 'Save' })).toBeEnabled();
		await click('Save');
		expect(create).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
			categories: twenty, content: plainDocument('Draft text'),
		}));
	});

	it('checks Quick Note revisions in NFC code points and collapses only ASCII whitespace', async () => {
		const { store, api } = fixture('owner');
		store.page = {
			...store.page!, isShared: false, containerKind: 'quick_notes',
			createdAt: '2026-01-01T00:00:00Z', updatedAt: '2026-01-02T00:00:00Z',
		};
		const save = vi.spyOn(api, 'save').mockResolvedValue({ outcome: 'saved' });
		render(NotePageEditor, { store });
		const categories = screen.getByLabelText('Categories (one per line)');
		const boundary = '😀'.repeat(63) + 'e\u0301';
		await fireEvent.input(categories, { target: { value: boundary + '\u00a0' } });
		expect(categories).toHaveAccessibleDescription(/64 characters/);
		expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
		await click('Save');
		expect(store.dirty).toBe(true);
		expect(store.write).not.toHaveBeenCalled();
		await fireEvent.input(categories, { target: { value: 'bad\0category' } });
		expect(categories).toHaveAccessibleDescription(/invalid characters/);
		expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();

		const corrected = '\t' + boundary + ' \n  Board\t \v\fQ1  \n\u00a0Finance\u00a0';
		await fireEvent.input(categories, { target: { value: corrected } });
		expect(categories).not.toHaveAttribute('aria-describedby');
		expect(categories).toHaveValue(corrected);
		await click('Save');
		expect(save).toHaveBeenCalledExactlyOnceWith('page', expect.objectContaining({
			baseRevision: 2, categories: ['😀'.repeat(63) + 'é', 'Board Q1', '\u00a0Finance\u00a0'],
		}));
	});

	it('saves a private page revision, reopens the hidden container by page ID and redacts the source', async () => {
		const store = new NotesStore(() => true);
		const page = {
			id: 'private', notebookId: 'hidden', sectionId: 'section', role: 'owner' as const,
			isShared: false, memberScopeId: null, aclVersion: '1',
			permissions: { canEdit: true, canManage: true, canAddAttachments: false, canDownloadAttachments: false },
			createdBy: null, updatedBy: null, parentPageId: null, position: 1, title: '',
			content: plainDocument('From Mail'), contentSchemaVersion: 1, revision: 2, treeVersion: 1,
			createdAt: '2026-01-01T01:00:00Z', updatedAt: '2026-01-02T02:00:00Z',
			categories: ['First'], color: 'blue', conflictOfPageId: null, conflictBaseRevision: null,
			copiedFromPageId: null, containerKind: 'quick_notes',
			mailRefs: [{ id: 'ref', state: 'inaccessible' as const, snippet: 'Hidden text', subject: 'Hidden subject' }]
		};
		store.page = page;
		const send = vi.mocked(httpRequest);
		send.mockClear();
		send.mockResolvedValueOnce(Response.json({ outcome: 'saved', pageId: page.id, notebookId: page.notebookId }))
			.mockResolvedValueOnce(Response.json({ notebooks: [] }))
			.mockResolvedValueOnce(Response.json({ ...page, revision: 3, content: plainDocument('From Notes') }));
		const { container } = render(NotePageEditor, { store });
		expect(screen.getByText('Linked email unavailable')).toBeInTheDocument();
		expect(screen.queryByText(/Hidden/)).not.toBeInTheDocument();
		expect(Array.from(container.querySelectorAll('time'), node => node.dateTime)).toEqual([page.createdAt, page.updatedAt]);
		await fireEvent.input(screen.getByDisplayValue('From Mail'), { target: { value: 'From Notes' } });
		await fireEvent.input(screen.getByDisplayValue('First'), { target: { value: 'Board, Q1\nFinance' } });
		await fireEvent.change(screen.getByRole('combobox', { name: 'Color' }), { target: { value: 'green' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(store.page?.revision).toBe(3));
		expect(store.page?.mailRefs).toEqual([{ id: 'ref', state: 'inaccessible' }]);
		expect(send.mock.calls.map(([url]) => url)).toEqual(['/api/notes/private', '/api/notes/notebooks', '/api/notes/private']);
		expect(send.mock.calls[0][1]?.method).toBe('PATCH');
		expect(JSON.parse(String(send.mock.calls[0][1]?.body))).toEqual({
			baseRevision: 2, title: '', content: plainDocument('From Notes'), categories: ['Board, Q1', 'Finance'], color: 'green'
		});
	});

	it.each(['editor', 'viewer'] as const)('shows mail status and keeps attachment rights independent for %s', role => {
		const { store } = fixture(role);
		store.page = {
			...store.page!,
			mailRefs: [{ id: 'first', state: 'available' }, { id: 'second', state: 'inaccessible' }]
		};
		render(NotePageEditor, { store });
		expectPageRights(role);
		expect(screen.getByText('Linked email')).toBeInTheDocument();
		expect(screen.getByText('Linked email unavailable')).toBeInTheDocument();
	});

	it('creates a subpage with searchable text, a link, a list and a checked task', async () => {
		const { store, api } = fixture('owner');
		const create = vi.spyOn(api, 'create').mockResolvedValue({ outcome: 'created' });
		store.newPage('section');
		const editor = render(NotePageEditor, { store });
		await select('Parent page', 'first');
		await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'E03' } });
		await fireEvent.input(screen.getByLabelText('Page text'), { target: { value: 'Guide' } });
		await click('Edit links');
		const link = screen.getByLabelText('Link URL');
		await fireEvent.input(link, { target: { value: 'javascript:invalid' } });
		expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
		await fireEvent.input(link, { target: { value: 'https://example.test/guide' } });
		await click('Add bullet');
		await fireEvent.input(screen.getAllByLabelText('Page text')[1], { target: { value: 'Agenda' } });
		await click('Add to-do');
		await fireEvent.input(screen.getAllByLabelText('Page text')[2], { target: { value: 'Review' } });
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Completed' }));
		await click('Save');
		expect(create).toHaveBeenCalledWith('section', {
			parentPageId: 'first', title: 'E03', content: { type: 'doc', content: [
				{ type: 'paragraph', content: [{ type: 'text', text: 'Guide',
					marks: [{ type: 'link', attrs: { href: 'https://example.test/guide' } }] }] },
				{ type: 'bulletList', content: [{ type: 'listItem', content: plainDocument('Agenda').content }] },
				{ type: 'taskList', content: [{ type: 'taskItem', attrs: { checked: true },
					content: plainDocument('Review').content }] }
			] }
		}, []);
		editor.unmount();
		const reader = fixture('viewer').store;
		reader.page = { ...reader.page!, content: create.mock.calls[0][1].content };
		render(NotePageEditor, { store: reader });
		expect(screen.getByRole('link', { name: 'Guide' })).toHaveAttribute('href', 'https://example.test/guide');
		expect(screen.getByText('Agenda')).toBeInTheDocument();
		expect(screen.getByText('Review')).toBeInTheDocument();
		const done = screen.getByRole('checkbox', { name: 'Completed' });
		expect(done).toBeChecked();
		expect(done).toBeDisabled();
	});

	it('clears dirty state when a plain-text edit is reverted in the link editor', async () => {
		const { store } = fixture('editor');
		render(NotePageEditor, { store });
		await fireEvent.input(screen.getByLabelText('Page text'), { target: { value: 'Temporary' } });
		await click('Edit links');
		expect(store.dirty).toBe(true);
		await fireEvent.input(screen.getByDisplayValue('Temporary'), { target: { value: 'Visible' } });
		expect(store.dirty).toBe(false);
		expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
		await click('Save');
		expect(store.write).not.toHaveBeenCalled();
		await fireEvent.input(screen.getByLabelText('Link URL'), { target: { value: 'https://example.test/' } });
		expect(store.dirty).toBe(true);
		expect(screen.getByRole('button', { name: 'Save' })).toBeEnabled();
	});

	it('restores an empty line after undoing plain text and a link across the editor switch', async () => {
		const { store } = fixture('editor');
		store.page = { ...store.page!, content: plainDocument('Keep\n') };
		render(NotePageEditor, { store });
		await fireEvent.input(screen.getByLabelText('Page text'), { target: { value: 'Keep\nTemporary' } });
		await click('Edit links');
		const link = screen.getAllByLabelText('Link URL')[1];
		await fireEvent.input(link, { target: { value: 'https://example.test/' } });
		await fireEvent.input(screen.getByDisplayValue('Temporary'), { target: { value: '' } });
		expect(store.dirty).toBe(true);
		expect(link).toHaveValue('https://example.test/');
		await fireEvent.input(link, { target: { value: '' } });
		expect(store.dirty).toBe(false);
		expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
		await click('Save');
		expect(store.write).not.toHaveBeenCalled();
	});

	it('restores sparse paragraphs and implicit task state after undoing rich edits', async () => {
		const { store, api } = fixture('editor');
		const content = { type: 'doc', content: [
			{ type: 'paragraph', content: [] },
			{ type: 'taskList', content: [{ type: 'taskItem', content: [{ type: 'paragraph' }] }] }
		] };
		store.page = { ...store.page!, content };
		const save = vi.spyOn(api, 'save').mockResolvedValue({ outcome: 'saved' });
		render(NotePageEditor, { store });
		const body = screen.getAllByLabelText('Page text')[0];
		const link = screen.getAllByLabelText('Link URL')[0];
		await fireEvent.input(body, { target: { value: 'Draft' } });
		await fireEvent.input(link, { target: { value: 'https://example.test/' } });
		await fireEvent.input(body, { target: { value: '' } });
		expect(store.dirty).toBe(true);
		expect(link).toHaveValue('https://example.test/');
		await fireEvent.input(link, { target: { value: '' } });
		expect(store.dirty).toBe(false);

		const task = screen.getByRole('checkbox', { name: 'Completed' });
		await fireEvent.click(task);
		expect(store.dirty).toBe(true);
		await fireEvent.click(task);
		expect(store.dirty).toBe(false);
		expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
		const taskBody = screen.getAllByLabelText('Page text')[1];
		await fireEvent.input(taskBody, { target: { value: 'Temporary' } });
		await fireEvent.input(taskBody, { target: { value: '' } });
		expect(store.dirty).toBe(false);
		await fireEvent.input(taskBody, { target: { value: 'Keep' } });
		await click('Save');
		expect(save).toHaveBeenCalledWith('page', expect.objectContaining({ content: { type: 'doc', content: [
			{ type: 'paragraph', content: [] },
			{ type: 'taskList', content: [{ type: 'taskItem', content: plainDocument('Keep').content }] }
		] } }));
	});

	it('restores the original mark order when a removed link is reentered', async () => {
		const { store } = fixture('editor');
		const href = 'https://example.test/';
		const marks = [{ type: 'link', attrs: { href } }, { type: 'bold' }];
		store.page = { ...store.page!, content: { type: 'doc', content: [
			{ type: 'paragraph', content: [{ type: 'text', text: 'Guide', marks }] }
		] } };
		render(NotePageEditor, { store });
		const link = screen.getByLabelText('Link URL');
		await fireEvent.input(link, { target: { value: '' } });
		expect(store.dirty).toBe(true);
		await fireEvent.input(link, { target: { value: href } });
		expect(store.dirty).toBe(false);
		expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
	});

	it.each(['\u0001', '\u007f', '\u0080'])('blocks a link containing control character %j', async control => {
		const { store } = fixture('editor');
		render(NotePageEditor, { store });
		await click('Edit links');
		await fireEvent.input(screen.getByLabelText('Link URL'), {
			target: { value: 'https://example.test/' + control }
		});
		expect(store.dirty).toBe(true);
		expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
	});

	it.each([['bulletList', 'listItem'], ['taskList', 'taskItem']])(
		'keeps adjacent marked runs on one line for each repeated %s row', (list, item) => {
			const { store } = fixture('viewer');
			const row = { type: item, content: [
				{ type: 'paragraph', content: [] },
				{ type: 'text', text: 'Tea    ', marks: [{ type: 'bold' }] },
				{ type: 'text', text: '2', marks: [
					{ type: 'italic' }, { type: 'link', attrs: { href: 'https://example.test/tea' } }
				] },
				{ type: 'paragraph', content: [{ type: 'text', text: 'Total' }] }
			] };
			const content = { type: 'doc', content: [{ type: list, content: [row, structuredClone(row)] }] };
			const original = structuredClone(content);
			store.page = { ...store.page!, content };
			render(NotePageEditor, { store });

			const links = screen.getAllByRole('link', { name: '2' });
			expect(links.map(link => link.parentElement?.textContent?.trim())).toEqual(['Tea    2', 'Tea    2']);
			expect(links[0].parentElement).not.toBe(links[1].parentElement);
			expect(screen.getAllByText('Total')).toHaveLength(2);
			expect(store.page?.content).toEqual(original);
		}
	);

	it('renders and edits direct list and task text without wrapping or dropping marks', async () => {
		const marks = [{ type: 'link', attrs: { href: 'https://example.test' } }];
		const list = { type: 'text', text: 'List', marks };
		const task = { type: 'text', text: 'Task' };
		const content = { type: 'doc', content: [
			{ type: 'bulletList', content: [{ type: 'listItem', content: [{ type: 'paragraph' }, list] }] },
			{ type: 'taskList', content: [{ type: 'taskItem', content: [{ type: 'paragraph' }, task] }] }
		] };
		const reader = fixture('viewer').store;
		reader.page = { ...reader.page!, content };
		const view = render(NotePageEditor, { store: reader });
		expect(screen.getByRole('link', { name: 'List' })).toHaveAttribute('href', 'https://example.test');
		expect(screen.getByText('Task')).toBeVisible();
		view.unmount();

		const { store, api } = fixture('editor');
		store.page = { ...store.page!, content };
		const save = vi.spyOn(api, 'save').mockResolvedValue({ outcome: 'saved' });
		render(NotePageEditor, { store });
		for (const leaf of [list, task]) {
			await fireEvent.input(screen.getByDisplayValue(leaf.text), { target: { value: leaf.text + ' edited' } });
			leaf.text += ' edited';
		}
		await click('Save');
		expect(save).toHaveBeenCalledWith('page', expect.objectContaining({ content }));
	});

	it('keeps embedded newlines in one text node when editing a page', async () => {
		const { store, api } = fixture('editor');
		const text = 'x\n'.repeat(1000);
		const content = (value: string) => ({ type: 'doc', content: [
			{ type: 'paragraph', content: [{ type: 'text', text: value }] }
		] });
		store.page = { ...store.page!, content: content(text) };
		const save = vi.spyOn(api, 'save').mockResolvedValue({ outcome: 'saved' });
		render(NotePageEditor, { store });
		const edited = text + 'Updated';
		await fireEvent.input(screen.getByLabelText('Page text'), { target: { value: edited } });
		await click('Save');
		expect(save).toHaveBeenCalledWith('page', expect.objectContaining({ content: content(edited) }));
	});

	it('blocks a new leaf at 2,000 nodes but permits editing existing leaves', async () => {
		const { store } = fixture('editor');
		store.page = { ...store.page!, content: plainDocument('x\n'.repeat(999)) };
		const { container } = render(NotePageEditor, { store });
		await click('Edit links');
		const fields = container.querySelectorAll('textarea');
		expect(fields).toHaveLength(1000);
		expect(fields[0]).toBeEnabled();
		expect(fields[999]).toBeDisabled();
		expect(container.querySelectorAll('input')[1000]).toBeDisabled();
		await fireEvent.input(fields[0], { target: { value: 'Updated' } });
		expect(store.dirty).toBe(true);
	}, 20000);

	it('keeps empty paragraphs sparse and edits only the selected paragraph', async () => {
		const large = plainDocument('\n'.repeat(1003));
		expect(draftDocument(large)).toEqual(large);
		const { store, api } = fixture('owner');
		store.page = { ...store.page!, content: plainDocument('\n') };
		const save = vi.spyOn(api, 'save').mockResolvedValue({ outcome: 'saved' });
		render(NotePageEditor, { store });
		await click('Edit links');
		await fireEvent.input(screen.getAllByLabelText('Page text')[1], { target: { value: 'Edited' } });
		await click('Save');
		expect(save).toHaveBeenCalledWith('page', expect.objectContaining({ content: plainDocument('\nEdited') }));
	});

	it.each([{ treeVersion: 4 }, { parentPageId: 'first' }])('blocks a stale source %o', async stale => {
		const { store } = fixture('owner');
		store.page = { ...store.page!, ...stale };
		render(NotePageEditor, { store });
		await fireEvent.click(screen.getByText('Move page', { selector: 'summary' }));
		expect(screen.getByRole('status')).toHaveTextContent(/latest version/);
		expect(screen.getByRole('combobox', { name: 'Insert before' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Move page' })).toBeDisabled();
		await click('Move page');
		expect(store.write).not.toHaveBeenCalled();
	});

	it.each([undefined, -1, 1.5, Number.MAX_SAFE_INTEGER + 1])('blocks invalid source and target versions %s', async version => {
		const { store } = fixture('owner');
		Object.assign(store.tree!.sections[1], { treeVersion: version });
		const view = render(NotePageEditor, { store });
		await fireEvent.click(screen.getByText('Move page', { selector: 'summary' }));
		await select('Section', 'other');
		expect(screen.getByRole('button', { name: 'Move page' })).toBeDisabled();
		expect(screen.getByRole('combobox', { name: 'Section' })).toBeEnabled();
		view.unmount();

		Object.assign(store.tree!.sections[0], { treeVersion: version });
		Object.assign(store.page!, { treeVersion: version });
		render(NotePageEditor, { store });
		await fireEvent.click(screen.getByText('Move page', { selector: 'summary' }));
		expect(screen.getByRole('combobox', { name: 'Section' })).toBeDisabled();
		expect(store.write).not.toHaveBeenCalled();
	});

	it('allows a two-level subtree under level six but excludes level seven', async () => {
		const { store, row } = fixture('owner');
		store.tree!.sections[1].pages = Array.from({ length: 7 }, (_, i) =>
			row('level' + (i + 1), i ? 'level' + i : null));
		render(NotePageEditor, { store });
		await fireEvent.click(screen.getByText('Move page', { selector: 'summary' }));
		await select('Section', 'other');
		expect(screen.getByRole('option', { name: /level6/ })).toBeEnabled();
		expect(screen.queryByRole('option', { name: /level7/ })).not.toBeInTheDocument();
	});

	it.each([
		{ outcome: 'deleted' }, { pageId: 'different-page' }, { sectionId: 'other' },
		{ parentPageId: 'wrong' }, { parentPageId: undefined },
		{ notebookId: 'wrong' }, { notebookId: undefined }, { sourceTreeVersion: 4 },
		{ targetTreeVersion: 4 }, { sourceTreeVersion: undefined }, { targetTreeVersion: 5 },
		{ outcome: 'unchanged', sourceTreeVersion: 5, targetTreeVersion: 4 }
	])('keeps the move pending for an invalid receipt %o', async invalid => {
		const { store } = fixture('owner');
		vi.mocked(store.write).mockRestore();
		vi.mocked(httpRequest).mockResolvedValueOnce(Response.json({
			outcome: 'moved', pageId: 'page', sectionId: 'section', parentPageId: null,
			notebookId: 'book', sourceTreeVersion: 6, targetTreeVersion: 6, ...invalid
		}));
		render(NotePageEditor, { store });
		await fireEvent.click(screen.getByText('Move page', { selector: 'summary' }));
		await select('Insert before', 'first');
		await click('Move page');
		await vi.waitFor(() => expect(store.retry).toBeDefined());
		expect(store.notice).toBe('');
		expect(store.page?.id).toBe('page');
		expect(screen.getByRole('button', { name: 'Move page' })).toBeDisabled();
	});

	it.each([
		{ targetSectionId: 'other', targetParentPageId: null },
		{ targetSectionId: 'section', targetParentPageId: 'first' }
	])('rejects unchanged when the move changes section or parent %o', async target => {
		const { store, api } = fixture('owner');
		vi.mocked(httpRequest).mockResolvedValueOnce(Response.json({
			outcome: 'unchanged', pageId: 'page', notebookId: 'book',
			sectionId: target.targetSectionId, parentPageId: target.targetParentPageId,
			sourceTreeVersion: 5, targetTreeVersion: 5
		}));
		await expect(api.move(store.page!, {
			...target, beforePageId: null, expectedSourceTreeVersion: 5, expectedTargetTreeVersion: 5
		})).rejects.toThrow('Invalid note move receipt');
	});

	it('recovers from a move conflict by reloading the current page and tree', async () => {
		const { store } = fixture('owner');
		vi.mocked(store.write).mockRestore();
		const tree = structuredClone(store.tree!);
		tree.sections[0].treeVersion = 6;
		vi.mocked(httpRequest)
			.mockResolvedValueOnce(Response.json({ conflictCopyId: 'unrelated' }, { status: 409 }))
			.mockResolvedValueOnce(Response.json({ notebooks: [tree.notebook] }))
			.mockResolvedValueOnce(Response.json({ ...store.page, treeVersion: 6 }))
			.mockResolvedValueOnce(Response.json(tree));
		const editor = render(NotePageEditor, { store });
		await fireEvent.click(screen.getByText('Move page', { selector: 'summary' }));
		await select('Insert before', 'first');
		await click('Move page');
		await vi.waitFor(() => expect(store.problem).toMatch(/no longer valid/));
		expect(store.retry).toBeUndefined();
		expect(store.page?.id).toBe('page');
		await click('Cancel');
		await vi.waitFor(() => expect(store.page?.treeVersion).toBe(6));
		editor.unmount();
		render(NotePageEditor, { store });
		await fireEvent.click(screen.getByText('Move page', { selector: 'summary' }));
		expect(screen.getByRole('combobox', { name: 'Insert before' })).toHaveValue('last');
		await select('Insert before', 'first');
		expect(screen.getByRole('button', { name: 'Move page' })).toBeEnabled();
		const reload = vi.spyOn(store, 'load').mockImplementation(() => {});
		vi.mocked(httpRequest).mockResolvedValueOnce(Response.json({
			outcome: 'moved', pageId: 'page', sectionId: 'section', parentPageId: null,
			notebookId: 'book', sourceTreeVersion: 7, targetTreeVersion: 7
		}));
		await click('Move page');
		await vi.waitFor(() => expect(reload).toHaveBeenCalledWith('book', 'page', ''));
		expect(httpRequest).toHaveBeenLastCalledWith('/api/notes/page/move', expect.objectContaining({
			body: expect.stringContaining('"expectedSourceTreeVersion":6')
		}));
	});

	it.each([false, true])('moves with sibling anchors and current versions (cross-section %s)', async cross => {
		const { store, api } = fixture('owner');
		const move = vi.spyOn(api, 'move');
		const receipt = { outcome: cross ? 'moved' : 'unchanged', pageId: 'page',
			notebookId: 'book', sourceTreeVersion: cross ? 6 : 5, targetTreeVersion: cross ? 10 : 5,
			sectionId: cross ? 'other' : 'section', parentPageId: cross ? 'destination' : null };
		vi.mocked(httpRequest).mockResolvedValueOnce(Response.json(receipt));
		expect(outline(store.tree!.sections[0]).map(row => [row.id, row.depth])).toEqual([
			['first', 0], ['page', 0], ['child', 1], ['last', 0]
		]);
		render(NotePageEditor, { store });
		await fireEvent.click(screen.getByText('Move page', { selector: 'summary' }));
		expect(screen.getByRole('button', { name: 'Move page' })).toBeDisabled();
		expect(screen.queryByRole('option', { name: /child/ })).not.toBeInTheDocument();
		if (cross) {
			await select('Section', 'other');
			await select('Parent page', 'destination');
		}
		await select('Insert before', cross ? 'anchor' : 'first');
		await click('Move page');
		expect(move).toHaveBeenCalledWith(store.page, {
			targetSectionId: cross ? 'other' : 'section', targetParentPageId: cross ? 'destination' : null,
			beforePageId: cross ? 'anchor' : 'first', expectedSourceTreeVersion: 5,
			expectedTargetTreeVersion: cross ? 9 : 5
		});
		await expect(move.mock.results[0].value).resolves.toEqual(receipt);
	});
});
