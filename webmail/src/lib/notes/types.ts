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
		|| block.content?.some((leaf: { marks?: unknown }) => leaf.marks));
}

// Keep node order, mark attributes and nested list structure from the
// canonical document. Replacing text never promotes markup to HTML.
export function textSegments(content: Record<string, unknown>) {
	const segments: string[] = [];
	const visit = (node: Record<string, unknown>) => {
		if (typeof node.text === 'string') segments.push(node.text);
		if (Array.isArray(node.content)) node.content.forEach(visit);
	};
	visit(content);
	return segments;
}

export function withSegments(content: Record<string, unknown>, segments: string[]) {
	const copy = structuredClone(content);
	let index = 0;
	const visit = (node: Record<string, unknown>) => {
		if (typeof node.text === 'string') node.text = segments[index++];
		if (Array.isArray(node.content)) node.content.forEach(visit);
	};
	visit(copy);
	return copy;
}
