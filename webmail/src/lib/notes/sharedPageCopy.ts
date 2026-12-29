import { SvelteSet } from 'svelte/reactivity';
import type { Member } from './types';

type Reader = Readonly<Pick<Member, 'userId' | 'role'>>;

// Synthetic input keeps note text distinct from material owned by mail or storage.
type NotePart = Readonly<{ id: string } & (
	| { kind: 'text'; text: string }
	| { kind: 'mail-body' | 'attachment' }
	| { kind: 'mail-ref'; authorCanRead: boolean; authorizedReaderIds: readonly string[] }
)>;

export type SharedPageCopyInput = Readonly<{
	syntheticPreview?: boolean;
	/** Stable synthetic destination identity for one copy attempt, including retries. */
	newPageId: string;
	source: Readonly<{
		pageId: string;
		revision: number;
		canRead: boolean;
		parts: readonly NotePart[];
	}>;
	target: Readonly<{
		notebookId: string;
		sectionId: string;
		isShared: boolean;
		canEdit: boolean;
		aclVersion: string;
		members: readonly Reader[];
	}> | null;
	audienceIds: readonly string[] | null;
	selectedIds: readonly string[];
	includeMailRefs?: boolean;
}>;

type Blocker = 'off' | 'source-unavailable' | 'invalid-target' | 'invalid-audience'
	| 'invalid-selection' | 'stale-preview';

function blocked(reason: Blocker) {
	return Object.freeze({ kind: 'blocked' as const, reason });
}

function validId(id: string): boolean {
	return typeof id === 'string' && id.length > 0 && id.trim() === id;
}

function uniqueIds(ids: readonly string[]): ReadonlySet<string> | null {
	if (!Array.isArray(ids)) return null;
	const result = new SvelteSet<string>();
	for (const id of ids) {
		if (!validId(id) || result.has(id)) return null;
		result.add(id);
	}
	return result;
}

/** Author-only review. A shared section exposes the page to its entire membership. */
export function previewSharedPageCopy(input: SharedPageCopyInput) {
	if (input.syntheticPreview !== true) return blocked('off');
	const { source, target, newPageId, audienceIds, selectedIds } = input;
	if (source.canRead !== true || !validId(source.pageId)
		|| !Number.isSafeInteger(source.revision) || source.revision < 1) {
		return blocked('source-unavailable');
	}
	if (!target || target.isShared !== true || target.canEdit !== true
		|| !validId(target.notebookId) || !validId(target.sectionId) || !validId(target.aclVersion)
		|| !validId(newPageId) || newPageId === source.pageId) return blocked('invalid-target');

	const memberIds = target.members.map(member => member.userId);
	const audience = uniqueIds(audienceIds ?? []);
	if (!audience?.size || audience.size !== memberIds.length || !uniqueIds(memberIds)
		|| !memberIds.every(id => audience.has(id))) return blocked('invalid-audience');

	const partIds = uniqueIds(source.parts.map(part => part.id));
	const selected = uniqueIds(selectedIds);
	if (!selected?.size || !partIds || !selectedIds.every(id => partIds.has(id))) {
		return blocked('invalid-selection');
	}

	const paragraphs: string[] = [];
	const mailRefIds: string[] = [];
	let excludedMailRefs = 0;
	for (const part of source.parts) {
		if (part.kind === 'text' && selected.has(part.id)) {
			if (typeof part.text !== 'string') return blocked('invalid-selection');
			paragraphs.push(part.text);
		}
		if (part.kind === 'mail-ref') {
			if (selected.has(part.id) && input.includeMailRefs === true && part.authorCanRead === true
				&& Array.isArray(part.authorizedReaderIds)
				&& memberIds.every(id => part.authorizedReaderIds.includes(id))) {
				mailRefIds.push(part.id);
			} else {
				excludedMailRefs++;
			}
		}
	}
	const body = paragraphs.join('\n');
	if (!body.trim()) return blocked('invalid-selection');

	return Object.freeze({
		kind: 'preview' as const,
		sourcePageId: source.pageId,
		sourceRevision: source.revision,
		newPageId,
		notebookId: target.notebookId,
		sectionId: target.sectionId,
		aclVersion: target.aclVersion,
		members: Object.freeze(target.members.map(({ userId, role }) => Object.freeze({ userId, role }))),
		body,
		mailRefIds: Object.freeze(mailRefIds),
		excludedMailRefs
	});
}

type Review = ReturnType<typeof previewSharedPageCopy>;
type Preview = Extract<Review, { kind: 'preview' }>;

function samePreview(a: Preview, b: Preview): boolean {
	return a.sourcePageId === b.sourcePageId && a.sourceRevision === b.sourceRevision
		&& a.newPageId === b.newPageId && a.notebookId === b.notebookId && a.sectionId === b.sectionId
		&& a.aclVersion === b.aclVersion && a.members.length === b.members.length
		&& a.members.every(({ userId, role }, i) => userId === b.members[i]?.userId && role === b.members[i]?.role)
		&& a.body === b.body && a.excludedMailRefs === b.excludedMailRefs
		&& a.mailRefIds.length === b.mailRefIds.length
		&& a.mailRefIds.every((id, i) => id === b.mailRefIds[i]);
}

export type SharedPageCopyState = Review | Readonly<{ kind: 'cancelled' }> | Readonly<{
	kind: 'copied';
	page: Readonly<{
		pageId: string;
		notebookId: string;
		sectionId: string;
		body: string;
		mailRefIds: readonly string[];
	}>;
}>;

/** Fold decisions over one attempt. Only a matching fresh preview can produce a page. */
export function decideSharedPageCopy(
	state: SharedPageCopyState,
	decision: Readonly<{ kind: 'cancel' } | { kind: 'confirm'; current: SharedPageCopyInput }>
): SharedPageCopyState {
	if (state.kind !== 'preview') return state;
	if (decision.kind !== 'confirm') return Object.freeze({ kind: 'cancelled' as const });
	const current = previewSharedPageCopy(decision.current);
	if (current.kind === 'blocked') return current;
	if (!samePreview(state, current)) return blocked('stale-preview');

	const { newPageId, notebookId, sectionId, body, mailRefIds } = current;
	const page = Object.freeze({ pageId: newPageId, notebookId, sectionId, body, mailRefIds });
	return Object.freeze({ kind: 'copied', page });
}
