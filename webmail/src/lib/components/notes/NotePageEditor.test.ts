import { describe, it, expect, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { NotesStore } from '$lib/notes/store.svelte';
import { notesApi } from '$lib/notes/api';
import { outline } from '$lib/notes/outline';
import { plainDocument } from '$lib/notes/types';
import NotePageEditor from './NotePageEditor.svelte';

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
		contentSchemaVersion: 1, revision: 2, treeVersion: 1, createdAt: '', updatedAt: '',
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
	return { store, api };
}

const click = (name: string) => fireEvent.click(screen.getByRole('button', { name }));
const select = (name: string, value: string) =>
	fireEvent.change(screen.getByRole('combobox', { name }), { target: { value } });

describe('Note editor', () => {
	it.each(['editor', 'viewer'] as const)('keeps attachment rights independent for %s', role => {
		const { store } = fixture(role);
		render(NotePageEditor, { store });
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

	it.each([false, true])('moves with sibling anchors and current versions (cross-section %s)', async cross => {
		const { store, api } = fixture('owner');
		const move = vi.spyOn(api, 'move').mockResolvedValue({ outcome: 'moved' });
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
		expect(move).toHaveBeenCalledWith('page', {
			targetSectionId: cross ? 'other' : 'section', targetParentPageId: cross ? 'destination' : null,
			beforePageId: cross ? 'anchor' : 'first', expectedSourceTreeVersion: 5,
			expectedTargetTreeVersion: cross ? 9 : 5
		});
	});
});
