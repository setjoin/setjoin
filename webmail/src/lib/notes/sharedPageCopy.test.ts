import { describe, expect, it } from 'vitest';
import {
	decideSharedPageCopy, previewSharedPageCopy, type SharedPageCopyInput
} from './sharedPageCopy';

const members = [
	{ userId: 'alice', role: 'viewer', canDownloadAttachments: true },
	{ userId: 'bob', role: 'editor', canDownloadAttachments: false }
] as const;
const target = {
	notebookId: 'team', sectionId: 'minutes', isShared: true, canEdit: true, aclVersion: '7', members
} as const;
const reference = {
	kind: 'mail-ref', id: 'ref-1', authorCanRead: true, authorizedReaderIds: ['alice', 'bob'],
	subject: 'private subject', snippet: 'private snippet', messageId: 'private message'
} as const;
const source = {
	pageId: 'original', revision: 3, canRead: true, title: 'private title',
	parts: [
		{ kind: 'text', id: 'first', text: '  First paragraph' },
		{ kind: 'text', id: 'hidden', text: 'unselected text' },
		{ kind: 'mail-body', id: 'mail', text: 'private correspondence' },
		{ kind: 'attachment', id: 'file', filename: 'private.pdf' },
		reference,
		{ ...reference, id: 'ref-2' },
		{ kind: 'text', id: 'last', text: 'Last paragraph  ' }
	]
} as const;
const input = {
	syntheticPreview: true, newPageId: 'copy', source, target, audienceIds: ['bob', 'alice'],
	selectedIds: ['last', 'file', 'ref-1', 'first', 'mail']
} as const satisfies SharedPageCopyInput;
const body = '  First paragraph\nLast paragraph  ';

function review(request: SharedPageCopyInput) {
	const result = previewSharedPageCopy(request);
	if (result.kind !== 'preview') throw new Error(result.reason);
	return result;
}

function confirmedCopy(request: SharedPageCopyInput) {
	const result = decideSharedPageCopy(review(request), { kind: 'confirm', current: request });
	if (result.kind !== 'copied') throw new Error(result.kind);
	return result;
}

describe('quick note to shared page (synthetic E05)', () => {
	it('defaults off and checks private read and shared write separately', () => {
		const { newPageId, audienceIds, selectedIds } = input;
		expect(previewSharedPageCopy({ newPageId, source, target, audienceIds, selectedIds }))
			.toStrictEqual({ kind: 'blocked', reason: 'off' });
		expect(previewSharedPageCopy({ ...input, source: { ...source, canRead: false } }))
			.toStrictEqual({ kind: 'blocked', reason: 'source-unavailable' });
		for (const destination of [
			null, { ...target, sectionId: ' ' }, { ...target, notebookId: '' },
			{ ...target, isShared: false }, { ...target, canEdit: false }, { ...target, aclVersion: '' }
		]) {
			expect(previewSharedPageCopy({ ...input, target: destination }))
				.toStrictEqual({ kind: 'blocked', reason: 'invalid-target' });
		}
		expect(previewSharedPageCopy({ ...input, newPageId: source.pageId }))
			.toStrictEqual({ kind: 'blocked', reason: 'invalid-target' });
	});

	it('requires an explicit, exact audience with no duplicate or hidden members', () => {
		for (const audienceIds of [null, [], ['alice'], ['alice', 'eve'], ['alice', 'alice'], ['alice', ' ']]) {
			expect(previewSharedPageCopy({ ...input, audienceIds }))
				.toStrictEqual({ kind: 'blocked', reason: 'invalid-audience' });
		}
		const duplicate = { ...target, members: [members[0], members[0]] };
		expect(previewSharedPageCopy({ ...input, target: duplicate }))
			.toStrictEqual({ kind: 'blocked', reason: 'invalid-audience' });
		const shortIds = { ...target, members: [{ ...members[0], userId: 'a' }, { ...members[1], userId: 'b' }] };
		expect(previewSharedPageCopy({ ...input, target: shortIds, audienceIds: 'ab' as unknown as string[] }))
			.toStrictEqual({ kind: 'blocked', reason: 'invalid-audience' });
	});

	it('rejects ambiguous, unknown or empty selections without falling back to the whole note', () => {
		for (const selectedIds of [[], ['first', 'first'], ['last', 'missing'], ['file', 'mail', 'ref-1']]) {
			expect(previewSharedPageCopy({ ...input, selectedIds, includeMailRefs: true }))
				.toStrictEqual({ kind: 'blocked', reason: 'invalid-selection' });
		}
		const ambiguous = { ...source, parts: [...source.parts, { ...source.parts[1], id: 'first' }] };
		expect(previewSharedPageCopy({ ...input, source: ambiguous }))
			.toStrictEqual({ kind: 'blocked', reason: 'invalid-selection' });
		const blank = { ...source, parts: [{ ...source.parts[0], text: '  ' }] };
		expect(previewSharedPageCopy({ ...input, source: blank, selectedIds: ['first'] }))
			.toStrictEqual({ kind: 'blocked', reason: 'invalid-selection' });
	});

	it('previews the complete roster, selected text in source order and only an exclusion count', () => {
		const preview = review(input);
		expect(preview).toStrictEqual({
			kind: 'preview', sourcePageId: 'original', sourceRevision: 3, newPageId: 'copy',
			notebookId: 'team', sectionId: 'minutes', aclVersion: '7',
			members: [{ userId: 'alice', role: 'viewer' }, { userId: 'bob', role: 'editor' }],
			body, mailRefIds: [], excludedMailRefs: 2
		});
		expect([preview, preview.members, ...preview.members, preview.mailRefIds].every(Object.isFrozen)).toBe(true);
	});

	it('requires selection, opt-in and pre-existing mail access for the author and both readers', () => {
		const optedIn = { ...input, includeMailRefs: true };
		expect(review(optedIn)).toMatchObject({ mailRefIds: ['ref-1'], excludedMailRefs: 1 });
		expect(confirmedCopy(optedIn).page).toStrictEqual({
			pageId: 'copy', notebookId: 'team', sectionId: 'minutes', body, mailRefIds: ['ref-1']
		});
		for (const ref of [
			{ ...reference, authorCanRead: false },
			{ ...reference, authorizedReaderIds: 'alice2,bobby' as unknown as string[] },
			{ ...reference, authorizedReaderIds: null as unknown as string[] },
			{ ...reference, authorizedReaderIds: ['alice'] },
			{ ...reference, authorizedReaderIds: ['bob'] }
		]) {
			const parts = source.parts.map(part => part.id === reference.id ? ref : part);
			const denied = { ...optedIn, source: { ...source, parts } };
			expect(review(denied)).toStrictEqual(review(input));
			expect(confirmedCopy(denied).page).toStrictEqual({
				pageId: 'copy', notebookId: 'team', sectionId: 'minutes', body, mailRefIds: []
			});
		}
	});

	it('cancels without a page and ignores a late confirmation', () => {
		const cancelled = decideSharedPageCopy(review(input), { kind: 'cancel' });
		expect(cancelled).toStrictEqual({ kind: 'cancelled' });
		expect(decideSharedPageCopy(cancelled, { kind: 'confirm', current: input })).toBe(cancelled);
	});

	it('rechecks access, membership, revisions and the exact preview before confirmation', () => {
		const preview = review(input);
		const changes: readonly SharedPageCopyInput[] = [
			{ ...input, syntheticPreview: false },
			{ ...input, source: { ...source, canRead: false } },
			{ ...input, source: { ...source, revision: 4 } },
			{ ...input, target: { ...target, canEdit: false } },
			{ ...input, target: { ...target, sectionId: 'other' } },
			{ ...input, target: { ...target, aclVersion: '8' } },
			{ ...input, target: { ...target, members: [members[0]] }, audienceIds: ['alice'] },
			{ ...input, selectedIds: ['hidden'] },
			{ ...input, includeMailRefs: true }
		];
		for (const current of changes) {
			const result = decideSharedPageCopy(preview, { kind: 'confirm', current });
			expect(result.kind).toBe('blocked');
			expect(result).not.toHaveProperty('page');
		}
		const optedIn = { ...input, includeMailRefs: true };
		const parts = source.parts.map(part => part.id === reference.id
			? { ...reference, authorizedReaderIds: ['alice'] } : part);
		const current = { ...optedIn, source: { ...source, parts } };
		expect(decideSharedPageCopy(review(optedIn), { kind: 'confirm', current }))
			.toStrictEqual({ kind: 'blocked', reason: 'stale-preview' });
	});

	it('returns one detached page across retries and keeps later edits independent', () => {
		const text = { kind: 'text' as const, id: 'line', text: 'before' };
		const request = { ...input, source: { ...source, parts: [text] }, selectedIds: ['line'] };
		const result = confirmedCopy(request);
		expect(result.page).toStrictEqual({
			pageId: 'copy', notebookId: 'team', sectionId: 'minutes', body: 'before', mailRefIds: []
		});
		expect([result, result.page, result.page.mailRefIds].every(Object.isFrozen)).toBe(true);
		expect(decideSharedPageCopy(result, { kind: 'confirm', current: request })).toBe(result);
		text.text = 'private edit';
		expect(result.page.body).toBe('before');
		const editedPage = { ...result.page, body: 'shared edit' };
		expect(editedPage.body).toBe('shared edit');
		expect(request.source.parts[0]?.text).toBe('private edit');
	});
});
