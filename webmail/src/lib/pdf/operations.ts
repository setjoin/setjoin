import type {
	PdfCommand, PdfHistory, PdfPageRef, PdfPages, RedactionEvidence, RedactionStatus
} from './types';

function pageAt(pages: PdfPages, index: number): PdfPageRef {
	if (!Number.isSafeInteger(index) || index < 0 || index >= pages.length) {
		throw new RangeError('Page index outside the page list');
	}
	return pages[index];
}

/** Both indices include soft-deleted pages. The destination is the final position. */
export function reorderPages(pages: PdfPages, from: number, to: number): PdfPages {
	const page = pageAt(pages, from);
	pageAt(pages, to);
	if (from === to) return pages;
	const next = pages.slice();
	next.splice(from, 1);
	next.splice(to, 0, page);
	return next;
}

const clockwise = { 0: 90, 90: 180, 180: 270, 270: 0 } as const;

export function rotatePage(pages: PdfPages, index: number): PdfPages {
	const page = pageAt(pages, index);
	return pages.map((item, i) => i === index
		? { ...page, rotationDeg: clockwise[page.rotationDeg] }
		: item);
}

export function toggleDeletePage(pages: PdfPages, index: number): PdfPages {
	const page = pageAt(pages, index);
	return pages.map((item, i) => i === index ? { ...page, deleted: !page.deleted } : item);
}

export function createHistory(pages: PdfPages): PdfHistory {
	const ids = new Set<string>();
	const present = Array.from(pages, (page) => {
		if (!page || typeof page.id !== 'string' || !page.id.trim() || ids.has(page.id)) {
			throw new TypeError('Each page needs a unique non-empty ID');
		}
		if (!Number.isSafeInteger(page.sourceIndex) || page.sourceIndex < 0 ||
			![0, 90, 180, 270].includes(page.rotationDeg) || typeof page.deleted !== 'boolean') {
			throw new TypeError('Invalid page metadata');
		}
		ids.add(page.id);
		return { ...page };
	});
	return { past: [], present, future: [] };
}

export function undo(history: PdfHistory): PdfHistory {
	const { past, present, future } = history;
	const previous = past.at(-1);
	if (!previous) return history;
	return { past: past.slice(0, -1), present: previous, future: [...future, present] };
}

export function redo(history: PdfHistory): PdfHistory {
	const { past, present, future } = history;
	const next = future.at(-1);
	if (!next) return history;
	return { past: [...past, present], present: next, future: future.slice(0, -1) };
}

export function applyCommand(history: PdfHistory, command: PdfCommand, index: number): PdfHistory {
	const { present, past } = history;
	let next: PdfPages;
	switch (command) {
		case 'undo': return undo(history);
		case 'redo': return redo(history);
		case 'moveEarlier': next = reorderPages(present, index, index - 1); break;
		case 'moveLater': next = reorderPages(present, index, index + 1); break;
		case 'rotate': next = rotatePage(present, index); break;
		case 'toggleDelete': next = toggleDeletePage(present, index); break;
		default: throw new TypeError('Unknown PDF command');
	}
	return { past: [...past, present], present: next, future: [] };
}

/** Display only. Saving still requires the server's audit of the exact output bytes. */
export function redactionStatus(evidence?: RedactionEvidence): RedactionStatus {
	if (!evidence) return 'none';
	if (evidence.method !== 'true_burn') return 'rejected_faux_overlay';
	const { audit } = evidence;
	if (!audit) return 'pending_true_burn';
	return audit.passed === true && audit.fauxRedactionCount === 0 && audit.recoverableTextCount === 0
		? 'verified_zero_text'
		: 'rejected_faux_overlay';
}
