import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/svelte/svelte5';
import { NotesStore } from '$lib/notes/store.svelte';
import { plainDocument } from '$lib/notes/types';
import NotePageEditor from './NotePageEditor.svelte';

describe('Note editor', () => {
	it.each(['editor', 'viewer'] as const)('keeps attachment rights independent for %s', role => {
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
			copiedFromPageId: null, containerKind: 'standard', mailRefs: []
		};
		render(NotePageEditor, { store });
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
});
