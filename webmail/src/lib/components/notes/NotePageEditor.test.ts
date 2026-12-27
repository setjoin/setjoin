import { describe, it, expect, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { httpRequest } from '$lib/http';
import { NotesStore } from '$lib/notes/store.svelte';
import { plainDocument } from '$lib/notes/types';
import NotePageEditor from './NotePageEditor.svelte';

vi.mock('$lib/http', async importOriginal => ({
	...await importOriginal<typeof import('$lib/http')>(), httpRequest: vi.fn()
}));

describe('Note editor', () => {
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
		const store = new NotesStore(() => true);
		store.page = {
			id: 'page', notebookId: 'book', sectionId: 'section', role,
			isShared: true, memberScopeId: '12', aclVersion: '43',
			permissions: {
				canEdit: role === 'editor', canManage: false,
				canAddAttachments: false, canDownloadAttachments: false
			},
			createdBy: null, updatedBy: { displayName: 'Lee', isMe: false },
			parentPageId: null, position: 1, title: 'A note', content: plainDocument('Visible'),
			contentSchemaVersion: 1, revision: 2, treeVersion: 1, createdAt: '', updatedAt: '',
			categories: [], color: null, conflictOfPageId: null, conflictBaseRevision: null,
			copiedFromPageId: null, containerKind: 'standard',
			mailRefs: [{ id: 'first', state: 'available' }, { id: 'second', state: 'inaccessible' }]
		};
		render(NotePageEditor, { store });
		expect(screen.getByText(/Unavailable.*Lee/)).toBeInTheDocument();
		expect(screen.getByText('Linked email')).toBeInTheDocument();
		expect(screen.getByText('Linked email unavailable')).toBeInTheDocument();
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
});
