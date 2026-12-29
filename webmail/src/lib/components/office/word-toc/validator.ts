import { SvelteMap, SvelteSet } from 'svelte/reactivity';

/** Word inspection uses document-wide paragraph indexes and section-relative page numbers. */
export interface Heading {
	paragraph: number;
	level: number;
	text: string;
	page_number: number;
	bookmark?: string | null;
}

export interface OutlineNode {
	heading: Heading;
	children: OutlineNode[];
}

export interface TocEntry {
	page_ref: string | null;
	hyperlink?: string | null;
	level: number | null;
	text: string;
	page_number: number | null;
}

function validPage(page: number): boolean {
	return Number.isSafeInteger(page) && page > 0;
}

/** Unbookmarked headings are still navigable by paragraph. Never invent missing levels. */
export function buildOutline(headings: readonly Heading[]): OutlineNode[] | null {
	const roots: OutlineNode[] = [];
	const path: OutlineNode[] = [];
	let previous = -1;
	for (const heading of headings) {
		const { paragraph, level, text, page_number } = heading;
		if (!Number.isSafeInteger(paragraph) || paragraph <= previous ||
			!Number.isInteger(level) || level < 1 || level > 9 ||
			!validPage(page_number) || typeof text !== 'string' || !text.trim()) return null;

		previous = paragraph;
		while (path.length && path[path.length - 1].heading.level >= level) path.pop();
		const siblings = path.at(-1)?.children ?? roots;
		const node: OutlineNode = { heading, children: [] };
		siblings.push(node);
		path.push(node);
	}
	return roots;
}

/** Compare a cached, full-depth TOC. A broken binding takes priority over stale content. */
export function validateToc(
	headings: readonly Heading[],
	entries: readonly TocEntry[],
): 'current' | 'stale' | 'broken' {
	const targets = new SvelteSet<string>();
	for (const { bookmark } of headings) {
		if (!bookmark || !/^_Toc[A-Za-z0-9_]{0,36}$/.test(bookmark) || targets.has(bookmark)) {
			return 'broken';
		}
		targets.add(bookmark);
	}

	let stale = entries.length !== headings.length;
	for (const [index, entry] of entries.entries()) {
		if (!entry.page_ref || !targets.delete(entry.page_ref) ||
			(entry.hyperlink != null && entry.hyperlink !== entry.page_ref)) return 'broken';

		const heading = headings[index];
		if (entry.page_ref !== heading.bookmark || entry.level !== heading.level ||
			entry.page_number !== heading.page_number ||
			entry.text !== heading.text.trim().replace(/[\n\r\t]/g, ' ')) stale = true;
	}
	return stale ? 'stale' : 'current';
}

type Label = 'Figure' | 'Table';

export interface Caption {
	target: string;
	label: Label;
	/** The editor's rendered label and number, including chapter numbering. */
	object: string;
	text: string;
	page?: number | null;
}

export interface CrossReference {
	id: string;
	/** Stable binding, independent of the cached field result and UI language. */
	target: string;
	label: Label;
	kind: 'object' | 'text' | 'pageNumber';
	cached: string | null;
	/** If inspected separately, the actual field bookmark must agree with the binding. */
	observedTarget?: string | null;
}

type Check =
	| { state: 'current' | 'stale'; expected: string }
	| { state: 'pending' }
	| { state: 'broken'; reason: 'missing' | 'ambiguous' | 'mismatch' };

function checkReference(ref: CrossReference, caption: Caption | null | undefined): Check {
	if (typeof ref.target !== 'string' || !ref.target.trim() || caption === undefined) return { state: 'broken', reason: 'missing' };
	if (!caption) return { state: 'broken', reason: 'ambiguous' };
	if ((ref.label !== 'Figure' && ref.label !== 'Table') || caption.label !== ref.label ||
		(ref.kind !== 'pageNumber' && ref.kind !== 'object' && ref.kind !== 'text') ||
		(ref.observedTarget !== undefined && ref.observedTarget !== ref.target)) {
		return { state: 'broken', reason: 'mismatch' };
	}

	let expected: string;
	if (ref.kind === 'pageNumber') {
		if (caption.page == null || !validPage(caption.page)) return { state: 'pending' };
		expected = String(caption.page);
	} else {
		expected = caption[ref.kind];
		if (typeof expected !== 'string') return { state: 'broken', reason: 'mismatch' };
	}
	return { state: ref.cached === expected ? 'current' : 'stale', expected };
}

/** Preserve field order and repeated references. Duplicate targets cannot be disambiguated by text. */
export function validateReferences(captions: readonly Caption[], references: readonly CrossReference[]) {
	const targets = new SvelteMap<string, Caption | null>();
	for (const caption of captions) {
		targets.set(caption.target, targets.has(caption.target) ? null : caption);
	}

	const counts = { current: 0, stale: 0, broken: 0, pending: 0 };
	const results = references.map(reference => {
		const check = checkReference(reference, targets.get(reference.target));
		counts[check.state]++;
		return { reference, check };
	});
	return { results, counts };
}
