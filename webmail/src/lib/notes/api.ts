import { EDGE_DEFAULT_ALLOW_STATUSES, createEdgeClient, toEdgeProblemError, type components } from '$lib/edge/client';
import { validTreeVersion, type Attachment, type Mutation, type Note } from './types';

const edge = createEdgeClient({ cache: 'no-store', timeoutMs: 120_000,
	allowStatuses: [...EDGE_DEFAULT_ALLOW_STATUSES, 403] });

type Result<T> = { data?: T; error?: unknown; response: Response };
type MoveSource = Pick<Note, 'id' | 'notebookId' | 'sectionId' | 'parentPageId'>;
type PageDraft = components['schemas']['Notes.CreateAttachedPageRequest']['metadata']
	& Pick<components['schemas']['Notes.CreatePageRequest'], 'parentPageId'>;

function result<T>({ data, error, response }: Result<T>): T {
	if (!response.ok || data === undefined) throw toEdgeProblemError(error, response);
	return data;
}

function mutation(res: Result<Mutation>): Mutation {
	const problem = res.error;
	if (res.response.status === 409 && problem && typeof problem === 'object'
		&& 'conflictCopyId' in problem && typeof problem.conflictCopyId === 'string') {
		return { outcome: 'conflict_copy', pageId: problem.conflictCopyId };
	}
	return result(res);
}

function quickReceipt(res: Result<Mutation>, fromMail = false): Mutation {
	const receipt = result(res);
	if ((receipt?.outcome !== 'created' && !(fromMail && receipt?.outcome === 'existing'))
		|| typeof receipt.pageId !== 'string' || !receipt.pageId.trim()) {
		throw new Error('Invalid quick note receipt');
	}
	return receipt;
}

function removed(res: Result<unknown>): Mutation {
	if (!res.response.ok) throw toEdgeProblemError(res.error, res.response);
	return { outcome: 'deleted' };
}

function matchesVersion(actual: unknown, expected: unknown, moved: boolean) {
	return validTreeVersion(actual) && validTreeVersion(expected)
		&& actual === expected + (moved ? 1 : 0);
}

function parts(metadata: object, files: File[]) {
	const form = new FormData();
	form.append('metadata', JSON.stringify(metadata));
	for (const file of files) form.append('files', file);
	return form;
}

export function notesApi(signal: AbortSignal, key = crypto.randomUUID()) {
	const header = { 'Idempotency-Key': key };
	return {
		quick: (category: string, cursor?: string) => edge.GET('/api/notes/quick', {
			signal, params: { query: { category: category || undefined, cursor } }
		}).then(result<components['schemas']['Notes.NoteQuickList']>),
		createQuick: (body: components['schemas']['Notes.CreateQuickPageRequest']) =>
			edge.POST('/api/notes/quick', { signal, params: { header }, body }).then(quickReceipt),
		fromMail: (body: components['schemas']['Notes.QuickPageFromMailRequest']) =>
			edge.POST('/api/notes/quick/from-mail', { signal, params: { header }, body }).then(res => quickReceipt(res, true)),
		books: () => edge.GET('/api/notes/notebooks', { signal }).then(result<components['schemas']['Notes.NoteNotebookList']>),
		tree: (id: string) => edge.GET('/api/notes/notebooks/{id}/tree', {
			signal, params: { path: { id } }
		}).then(result<components['schemas']['Notes.NoteTree']>),
		page: (pageId: string) => edge.GET('/api/notes/{pageId}', {
			signal, params: { path: { pageId } }
		}).then(result<components['schemas']['Notes.NotePage']>),
		search: (q: string) => edge.GET('/api/notes/search', {
			signal, params: { query: { q } }
		}).then(result<components['schemas']['Notes.NoteSearchResult']>),
		members: (id: string) => edge.GET('/api/notes/notebooks/{id}/members', {
			signal, params: { path: { id } }
		}).then(result<components['schemas']['Notes.NoteMemberList']>),
		files: (pageId: string) => edge.GET('/api/notes/{pageId}/attachments', {
			signal, params: { path: { pageId } }
		}).then(result<components['schemas']['Notes.NoteAttachmentList']>),
		createBook: (title: string, isShared: boolean) => edge.POST('/api/notes/notebooks', {
			signal, params: { header }, body: { title, isShared }
		}).then(mutation),
		createSection: (id: string, title: string) => edge.POST('/api/notes/notebooks/{id}/sections', {
			signal, params: { path: { id }, header }, body: { title }
		}).then(mutation),
		create: (id: string, body: PageDraft, files: File[]) => {
			if (files.length && body.parentPageId) throw new Error('Subpages require separate attachment upload');
			const params = { path: { id }, header };
			return (files.length
				? edge.POST('/api/notes/sections/{id}/pages-with-attachments', {
					signal, params, body: { metadata: body, files }, bodySerializer: () => parts(body, files)
				})
				: edge.POST('/api/notes/sections/{id}/pages', { signal, params, body })
			).then(mutation);
		},
		move: async (source: MoveSource, body: components['schemas']['Notes.MovePageRequest']) => {
			const { id: pageId, notebookId, sectionId, parentPageId } = source;
			const receipt = result<Mutation>(await edge.POST('/api/notes/{pageId}/move', {
				signal, params: { path: { pageId }, header }, body
			}));
			const moved = receipt?.outcome === 'moved';
			const unchanged = receipt?.outcome === 'unchanged' && sectionId === body.targetSectionId
				&& (parentPageId ?? null) === (body.targetParentPageId ?? null);
			if ((!moved && !unchanged)
				|| !notebookId || receipt.notebookId !== notebookId
				|| !matchesVersion(receipt.sourceTreeVersion, body.expectedSourceTreeVersion, moved)
				|| !matchesVersion(receipt.targetTreeVersion, body.expectedTargetTreeVersion, moved)
				|| receipt.pageId !== pageId || receipt.sectionId !== body.targetSectionId
				|| receipt.parentPageId !== (body.targetParentPageId ?? null)) {
				throw new Error('Invalid note move receipt');
			}
			return receipt;
		},
		save: (pageId: string, body: components['schemas']['Notes.SavePageRequest']) =>
			edge.PATCH('/api/notes/{pageId}', {
				signal, params: { path: { pageId }, header }, body
			}).then(mutation),
		share: (pageId: string, targetSectionId: string, share: components['schemas']['Notes.NoteShareConfirmation']) =>
			edge.POST('/api/notes/{pageId}/copy', {
				signal, params: { path: { pageId }, header }, body: { targetSectionId, share }
			}).then(mutation),
		setMember: (id: string, body: components['schemas']['Notes.SetNoteMemberRequest']) =>
			edge.POST('/api/notes/notebooks/{id}/members', {
				signal, params: { path: { id }, header }, body
			}).then(mutation),
		revoke: (id: string, userId: string, etag: string) =>
			edge.DELETE('/api/notes/notebooks/{id}/members/{userId}', {
				signal, params: { path: { id, userId }, header: { ...header, 'If-Match': etag } }
			}).then(removed),
		add: (pageId: string, baseRevision: number, files: File[]) =>
			edge.POST('/api/notes/{pageId}/attachments', {
				signal, params: { path: { pageId }, header }, body: { metadata: { baseRevision }, files },
				bodySerializer: () => parts({ baseRevision }, files)
			}).then(mutation),
		remove: (pageId: string, attachmentId: string, etag: string) =>
			edge.DELETE('/api/notes/{pageId}/attachments/{attachmentId}', {
				signal, params: { path: { pageId, attachmentId }, header: { ...header, 'If-Match': etag } }
			}).then(removed),
		download: async (pageId: string, file: Attachment) => {
			signal.throwIfAborted();
			const { response, error } = await edge.GET(
				'/api/notes/{pageId}/attachments/{attachmentId}/content/{generation}',
				{
					signal, parseAs: 'stream',
					params: { path: { pageId, attachmentId: file.id, generation: file.generation } }
				}
			);
			signal.throwIfAborted();
			if (!response.ok) throw toEdgeProblemError(error, response);
			const bytes = await response.blob();
			signal.throwIfAborted();
			if (bytes.size !== file.sizeBytes) throw new Error('Incomplete attachment');
			return bytes;
		}
	};
}

export type NotesApi = ReturnType<typeof notesApi>;
