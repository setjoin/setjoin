import type { components } from '$lib/edge/client';

type Schema = components['schemas'];
export type Notebook = Schema['Notes.NoteNotebook'];
export type Tree = Schema['Notes.NoteTree'];
export type Note = Schema['Notes.NotePage'];
export type Hits = Schema['Notes.NoteSearchResult'];
export type Members = Schema['Notes.NoteMemberList'];
export type Member = Schema['Notes.NoteMember'];
export type Attachments = Schema['Notes.NoteAttachmentList'];
export type Attachment = Schema['Notes.NoteAttachment'];
export type Mutation = Schema['Notes.NoteMutation'];

export function validTreeVersion(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

export function noteText(node: unknown): string {
	if (!node || typeof node !== 'object') return '';
	if ('text' in node && typeof node.text === 'string') return node.text;
	if (!('content' in node) || !Array.isArray(node.content)) return '';
	const inline = 'type' in node && node.type === 'paragraph';
	return node.content.map(noteText).join(inline ? '' : '\n');
}

// Plain paragraphs are editable without losing marks or list structure.
export function plainDocument(text: string) {
	return {
		type: 'doc',
		content: text.split('\n').map(line => ({
			type: 'paragraph',
			content: line ? [{ type: 'text', text: line }] : []
		}))
	};
}

export function hasRichText(note: Note): boolean {
	const blocks = note.content.content;
	return !Array.isArray(blocks) || blocks.some(block => block.type !== 'paragraph'
		|| block.content?.some((leaf: NoteNode) => leaf.marks || leaf.text?.includes('\n')));
}

export type NoteNode = {
	type: string;
	content?: NoteNode[];
	text?: string;
	attrs?: { checked?: boolean; start?: number };
	marks?: { type: string; attrs?: { href: string } }[];
};

export const MAX_NOTE_NODES = 2_000;

export function nodeCount(node: NoteNode): number {
	return 1 + (node.content?.reduce((sum, child) => sum + nodeCount(child), 0) ?? 0);
}

export function draftDocument(content: Note['content']) {
	return structuredClone(content) as NoteNode;
}

export function validLink(href: string) {
	return href.length <= 2048 && /^(?:https?:\/\/[^/\s]+|mailto:.+)/i.test(href)
		&& !/[\s\p{Cc}]/u.test(href);
}

export function linksValid(node: NoteNode): boolean {
	return !node.marks?.some(mark => mark.type === 'link' && !validLink(mark.attrs?.href ?? ''))
		&& (node.content?.every(linksValid) ?? true);
}
