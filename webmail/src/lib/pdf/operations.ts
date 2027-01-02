import { SvelteSet } from 'svelte/reactivity';
import type {
	PdfCommand, PdfHistory, PdfPageRef, PdfPages, RedactionEvidence, RedactionStatus
} from './types';

function pageAt(pages: PdfPages, index: number): PdfPageRef {
	if (!Array.isArray(pages) || !Number.isSafeInteger(index) || index < 0 || index >= pages.length ||
		!Object.hasOwn(pages, index) || !pages[index]) {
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
	if (!Array.isArray(pages)) throw new TypeError('Expected a page list');
	const ids = new SvelteSet<string>();
	const present: PdfPageRef[] = [];
	for (let i = 0; i < pages.length; i++) {
		if (!Object.hasOwn(pages, i)) throw new TypeError('Missing page');
		const page: PdfPageRef = pages[i];
		if (!page) throw new TypeError('Missing page');
		const { id, sourceIndex, rotationDeg, deleted } = page;
		if (typeof id !== 'string' || !id.trim() || ids.has(id)) {
			throw new TypeError('Each page needs a unique non-empty ID');
		}
		if (!Number.isSafeInteger(sourceIndex) || sourceIndex < 0 ||
			![0, 90, 180, 270].includes(rotationDeg) || typeof deleted !== 'boolean') {
			throw new TypeError('Invalid page metadata');
		}
		ids.add(id);
		present.push({ id, sourceIndex, rotationDeg, deleted });
	}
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

// Reserve undefined for an omitted optional field. Inherited values and accessors
// cannot supply evidence or stand in for an absent audit.
function evidenceField(record: unknown, key: string): unknown {
	if (record === null || typeof record !== 'object' || Array.isArray(record)) return null;
	const field = Object.getOwnPropertyDescriptor(record, key);
	if (!field) return key in record ? null : undefined;
	return Object.hasOwn(field, 'value') ? field.value : null;
}

/** Display only. Saving still requires the server's audit of the exact output bytes. */
export function redactionStatus(evidence?: RedactionEvidence): RedactionStatus {
	if (evidence === undefined) return 'none';
	if (evidenceField(evidence, 'method') !== 'true_burn') return 'rejected_faux_overlay';
	const audit = evidenceField(evidence, 'audit');
	if (audit === undefined) return 'pending_true_burn';
	return evidenceField(audit, 'passed') === true &&
		evidenceField(audit, 'fauxRedactionCount') === 0 &&
		evidenceField(audit, 'recoverableTextCount') === 0
		? 'verified_zero_text'
		: 'rejected_faux_overlay';
}
