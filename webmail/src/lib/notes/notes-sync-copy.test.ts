import { describe, expect, it } from 'vitest';
import { reconcileNote, type NoteChange, type NoteSource } from './dualEndpointSync';
import {
	decideSharedPageCopy, previewSharedPageCopy, type SharedPageCopyInput
} from './sharedPageCopy';

const request = {
	syntheticPreview: true,
	newPageId: 'minutes',
	source: {
		pageId: 'draft', revision: 1, canRead: true,
		parts: [
			{ kind: 'text', id: 'summary', text: 'Meeting summary' },
			{ kind: 'text', id: 'aside', text: 'Private reminder' },
			{ kind: 'mail-ref', id: 'agenda', authorCanRead: true, authorizedReaderIds: ['alice', 'bob'] },
			{ kind: 'mail-ref', id: 'reply', authorCanRead: true, authorizedReaderIds: ['alice'] }
		]
	},
	target: {
		notebookId: 'team', sectionId: 'weekly', isShared: true, canEdit: true, aclVersion: '1',
		members: [{ userId: 'alice', role: 'editor' }, { userId: 'bob', role: 'viewer' }]
	},
	audienceIds: ['alice', 'bob'],
	selectedIds: ['summary', 'agenda', 'reply'],
	includeMailRefs: true
} as const satisfies SharedPageCopyInput;

function sharedCreation() {
	const copy = decideSharedPageCopy(previewSharedPageCopy(request), { kind: 'confirm', current: request });
	if (copy.kind !== 'copied') throw new Error(`Unexpected copy state: ${copy.kind}`);
	return {
		source: { mailboxId: 'box', itemId: copy.page.pageId, surface: 'shared' },
		origin: 'setjoin', kind: 'create', vector: { classic: 0, setjoin: 1 }, body: copy.page.body
	} as const satisfies NoteChange;
}

describe('shared note copy and dual-endpoint reconciliation', () => {
	it('requires fresh review when mail access swaps references without changing the exclusion count', () => {
		const preview = previewSharedPageCopy(request);
		const [summary, aside, agenda, reply] = request.source.parts;
		const parts = [summary, aside,
			{ ...agenda, authorizedReaderIds: ['alice'] },
			{ ...reply, authorizedReaderIds: ['alice', 'bob'] }
		];
		const current = { ...request, source: { ...request.source, parts } };
		const fresh = previewSharedPageCopy(current);
		expect(preview).toMatchObject({ mailRefIds: ['agenda'], excludedMailRefs: 1 });
		expect(fresh).toMatchObject({ mailRefIds: ['reply'], excludedMailRefs: 1 });
		expect(decideSharedPageCopy(preview, { kind: 'confirm', current }))
			.toStrictEqual({ kind: 'blocked', reason: 'stale-preview' });
		expect(decideSharedPageCopy(fresh, { kind: 'confirm', current })).toStrictEqual({
			kind: 'copied',
			page: {
				pageId: 'minutes', notebookId: 'team', sectionId: 'weekly',
				body: 'Meeting summary', mailRefIds: ['reply']
			}
		});
	});

	it('keeps the confirmed snapshot independent of edits and deletion of its private original', () => {
		const created = sharedCreation();
		const original: NoteSource = {
			mailboxId: created.source.mailboxId, itemId: request.source.pageId, surface: 'private'
		};
		const journal: NoteChange[] = [
			{ ...created, source: original, body: 'Meeting summary\nPrivate reminder' },
			created,
			{ source: original, origin: 'classic', kind: 'edit', vector: { classic: 1, setjoin: 1 }, body: 'Private update' },
			{ source: original, origin: 'setjoin', kind: 'delete', vector: { classic: 1, setjoin: 2 } }
		];
		const grants = [original, created.source];
		expect(reconcileNote(original, grants, journal)).toMatchObject({
			state: 'deleted', outcomes: ['accepted', 'wrong-source', 'accepted', 'accepted']
		});
		expect(reconcileNote(created.source, grants, journal)).toStrictEqual({
			state: 'present', protocol: 'unverified', lastImported: null,
			outcomes: ['wrong-source', 'accepted', 'wrong-source', 'wrong-source'],
			versions: [{
				source: { mailboxId: 'box', itemId: 'minutes', surface: 'shared' },
				origin: 'setjoin', kind: 'create', vector: { classic: 0, setjoin: 1 }, body: 'Meeting summary'
			}]
		});
	});

	it('accepts an early delete only on redelivery after its update and blocks resurrection', () => {
		const created = sharedCreation();
		const { source } = created;
		const edit = {
			source, origin: 'setjoin', kind: 'edit', vector: { classic: 0, setjoin: 2 }, body: 'Updated minutes'
		} as const;
		const removal = { source, origin: 'classic', kind: 'delete', vector: { classic: 1, setjoin: 2 } } as const;
		const pending = [created, removal, edit];
		expect(reconcileNote(source, [source], pending)).toMatchObject({
			state: 'present', versions: [edit], lastImported: null,
			outcomes: ['accepted', 'missing-revision', 'accepted']
		});
		expect(reconcileNote(source, [source], [
			...pending, removal, edit, { ...edit, vector: { classic: 1, setjoin: 3 } }
		])).toStrictEqual({
			state: 'deleted', versions: [removal], protocol: 'import-only', lastImported: removal.vector,
			outcomes: ['accepted', 'missing-revision', 'accepted', 'accepted', 'duplicate', 'tombstoned']
		});
	});

	it('preserves a concurrent update when a delete attempts to settle a fork implicitly', () => {
		const created = sharedCreation();
		const { source } = created;
		const classic = {
			source, origin: 'classic', kind: 'edit', vector: { classic: 1, setjoin: 1 }, body: 'Classic update'
		} as const;
		const local = { ...created, kind: 'edit', vector: { classic: 0, setjoin: 2 }, body: 'Local update' } as const;
		const removal = { source, origin: 'classic', kind: 'delete', vector: { classic: 2, setjoin: 2 } } as const;
		const concurrent = { ...removal, vector: { classic: 2, setjoin: 1 } };
		expect(reconcileNote(source, [source], [created, classic, local, removal, concurrent])).toStrictEqual({
			state: 'conflict', versions: [concurrent, local], protocol: 'import-only', lastImported: concurrent.vector,
			outcomes: ['accepted', 'accepted', 'accepted', 'resolution-required', 'accepted']
		});
	});
});
