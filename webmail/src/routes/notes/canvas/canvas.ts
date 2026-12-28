import {
	decideSharedPageCopy, previewSharedPageCopy, type SharedPageCopyInput
} from '$lib/notes/sharedPageCopy';
import { reconnectPage, type Comparison, type PageScope } from '$lib/notes/offlineConflictRecovery';
import { escapeHtml } from '$lib/utils/printWindow';

export type Note = Readonly<{
	id: string;
	body: string;
	taskId: string | null;
}>;

// A task reference is an opaque JMAP ID. Never interpret input as a URL or
// infer task visibility from a syntactically valid ID.
export function quickCapture(body: string, taskId: string) {
	if (!body.trim()) return { kind: 'empty' } as const;
	if (taskId !== '' && !/^[A-Za-z0-9_-]{1,255}$/.test(taskId)) {
		return { kind: 'invalidTask' } as const;
	}
	return { kind: 'ready', body, taskId: taskId || null } as const;
}

const sections = {
	planning: [{ userId: 'Alex', role: 'editor' }, { userId: 'Sam', role: 'viewer' }],
	minutes: [{ userId: 'Sam', role: 'viewer' }, { userId: 'Kim', role: 'editor' }]
} as const;
export type Section = keyof typeof sections;

// Only the body is selected. Neither task metadata nor the original page
// identity becomes part of the new page's content.
export function copyInput(note: Note, section: Section, newPageId: string): SharedPageCopyInput {
	const members = sections[section];
	return {
		syntheticPreview: true,
		newPageId,
		source: {
			pageId: note.id, revision: 1, canRead: true,
			parts: [{ id: 'body', kind: 'text', text: note.body }]
		},
		target: {
			notebookId: 'sample', sectionId: section, aclVersion: '1',
			isShared: true, canEdit: true, members
		},
		audienceIds: members.map(member => member.userId),
		selectedIds: ['body']
	};
}

export type Review = Extract<ReturnType<typeof previewSharedPageCopy>, { kind: 'preview' }>;

export function confirmCopy(review: Review, current: SharedPageCopyInput, accepted: boolean) {
	if (accepted !== true) return null;
	const decision = decideSharedPageCopy(review, { kind: 'confirm', current });
	return decision.kind === 'copied' ? decision.page : null;
}

export type Fork = Readonly<{ offline: string; remote: string }>;

// Each captured page is an immutable revision 1. Simulate an independent
// revision 2 on another device, without claiming a server receipt.
function recheck(note: Note, fork: Fork, reviewed?: Comparison) {
	const scope: PageScope = {
		accountId: 'sample', mailboxId: 'private', deviceId: 'local',
		surface: 'private', itemId: note.id
	};
	return reconnectPage(scope, {
		scope, base: { revision: 1, body: note.body },
		local: { operationId: note.id + '-offline', body: fork.offline }
	}, {
		scope, permission: 'edit', receipt: null,
		remote: { revision: fork.remote === note.body ? 1 : 2, body: fork.remote }
	}, reviewed && { kind: 'keep-both', reviewed });
}

export function compareFork(note: Note, fork: Fork): Comparison | null {
	const result = recheck(note, fork);
	return result.state === 'conflict' ? result.comparison : null;
}

export function preserveFork(note: Note, fork: Fork, reviewed: Comparison) {
	if (!compareFork(note, fork)) return null;
	const result = recheck(note, fork, reviewed);
	if (result.state !== 'planned' || result.write.kind !== 'create-copy') return null;
	const { local, remote } = result.comparison;
	return Object.freeze({
		offline: Object.freeze({ id: note.id + '-offline', taskId: note.taskId, body: local.body }),
		remote: Object.freeze({ id: note.id + '-remote', taskId: note.taskId, body: remote.body })
	});
}

export const formats = {
	a4: [210, 297],
	letter: [215.9, 279.4]
} as const;
export type Format = keyof typeof formats;

// All dimensions are millimetres, measured from the upper left of the page.
export function pageBounds(format: Format, landscape: boolean, margin = 15) {
	const [short, long] = formats[format];
	const [width, height] = landscape ? [long, short] : [short, long];
	if (!Number.isFinite(margin) || margin < 0 || 2 * margin >= short) {
		throw new RangeError('margin');
	}
	return {
		width, height, margin,
		printableWidth: width - 2 * margin,
		printableHeight: height - 2 * margin
	};
}

export function fitsPage(
	page: ReturnType<typeof pageBounds>, x: number, y: number, width: number, height: number
): boolean {
	return [x, y, width, height].every(Number.isFinite)
		&& x >= page.margin && y >= page.margin && width > 0 && height > 0
		&& x + width <= page.width - page.margin && y + height <= page.height - page.margin;
}

// Print just the selected text in an isolated document. Allow the browser
// to paginate long notes instead of clipping them at the preview boundary.
export function printDocument(
	note: Note, title: string, lang: string, page: ReturnType<typeof pageBounds>, font: string
) {
	return `<!doctype html>
<html lang="${escapeHtml(lang)}">
<head>
<meta charset="utf-8">
<title>${escapeHtml(title)}</title>
<style>
@page { size: ${page.width}mm ${page.height}mm; margin: ${page.margin}mm; }
body { margin: 0; white-space: pre-wrap; overflow-wrap: anywhere; }
</style>
</head>
<body dir="auto" style="font: ${escapeHtml(font)}">${escapeHtml(note.body)}</body>
</html>`;
}
