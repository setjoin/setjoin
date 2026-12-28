// Local projections of decoded DOCX snapshots. No package edits or publication.
export interface Heading {
	readonly paragraph: number;
	readonly level: number;
	readonly text: string;
	readonly anchor: string;
	readonly page: number;
}

export interface TocEntry {
	readonly pageRef: string;
	readonly hyperlink?: string;
	readonly level: number;
	readonly text: string;
	readonly page: number;
}

interface OutlineNode extends Heading {
	parent: string | null;
	depth: number;
	skippedLevel: boolean;
}

const utf8 = new TextEncoder();
const positive = (value: number) => Number.isSafeInteger(value) && value > 0;

// B05. Gaps are warnings. Never invent a parent or flatten the original level.
export function buildOutline(headings: readonly Heading[], cached?: readonly TocEntry[]) {
	if (headings.length > 10_000 || (cached && cached.length !== headings.length)) return null;
	const nodes: OutlineNode[] = [];
	const path: OutlineNode[] = [];
	const anchors = new Set<string>();
	let previous = -1;
	let remaining = 1_000_000;
	for (const heading of headings) {
		const { paragraph, level, page, anchor } = heading;
		if (!Number.isSafeInteger(paragraph) || paragraph <= previous
			|| !positive(level) || level > 9 || !positive(page) || page > 0xffff_ffff
			|| !/^_Toc[a-zA-Z0-9_]{0,36}$/.test(anchor) || anchors.has(anchor)) return null;
		remaining -= utf8.encode(heading.text).length;
		const text = heading.text.trim().replace(/[\n\r\t]/g, ' ');
		if (!text || remaining < 0) return null;
		if (cached) {
			const entry = cached[nodes.length];
			if (!entry || entry.pageRef !== anchor || (entry.hyperlink !== undefined && entry.hyperlink !== anchor)
				|| entry.level !== level || entry.page !== page || entry.text !== text) return null;
		}
		const skippedLevel = level > (path.at(-1)?.level ?? 0) + 1;
		while (path.length && path[path.length - 1].level >= level) path.pop();
		const node = { ...heading, text, parent: path.at(-1)?.anchor ?? null, depth: path.length, skippedLevel };
		nodes.push(node);
		path.push(node);
		anchors.add(anchor);
		previous = paragraph;
	}
	return nodes;
}

type Note = { readonly kind: 'footnote' | 'endnote'; readonly id: number };
type Numbered<T> = T & { readonly number: number };

export interface References {
	readonly notes: readonly Numbered<Note>[];
	readonly definitions: readonly Note[];
	readonly citations: readonly Numbered<{ readonly key: string }>[];
	readonly sources: readonly string[];
	readonly bibliography: readonly string[];
}

function validKey(key: string) {
	return key.length > 0 && utf8.encode(key).length <= 128 && !/[\p{Cc}\s"\\\uFFFE\uFFFF]/u.test(key);
}

// B07. Stable IDs and display numbers are independent. A repeated citation
// keeps its first-use number, whereas each ordinary note has exactly one anchor.
export function referenceIssue(refs: References): 'limit' | 'note' | 'citation' | 'numbering' | null {
	const { notes, definitions, citations, sources, bibliography } = refs;
	if ([notes, definitions, citations, sources, bibliography].some(items => items.length > 8192)) {
		return 'limit';
	}
	const unmatched = new Set<string>();
	for (const { kind, id } of definitions) {
		const key = kind + ':' + id;
		if ((kind !== 'footnote' && kind !== 'endnote') || !positive(id) || id > 0x7fff_ffff
			|| unmatched.has(key)) return 'note';
		unmatched.add(key);
	}
	const count = { footnote: 0, endnote: 0 };
	for (const { kind, id, number } of notes) {
		if (!positive(id) || !unmatched.delete(kind + ':' + id)) return 'note';
		if (number !== ++count[kind]) return 'numbering';
	}
	if (unmatched.size) return 'note';

	const known = new Set(sources);
	const listed = new Set(bibliography);
	if (known.size !== sources.length || listed.size !== bibliography.length || !sources.every(validKey)
		|| bibliography.some(key => !known.has(key))) return 'citation';
	const assigned = new Map<string, number>();
	for (const { key, number } of citations) {
		if (!listed.has(key)) return 'citation';
		if (!assigned.has(key)) assigned.set(key, assigned.size + 1);
		if (assigned.get(key) !== number) return 'numbering';
	}
	return null;
}

interface Paragraph {
	readonly id: number;
	readonly text: string;
	// Includes changes invisible in accepted text, such as a new comment.
	readonly reviewChanged: boolean;
}

export interface Snapshot {
	readonly tenant: number;
	readonly space: number;
	readonly document: number;
	readonly revision: number;
	readonly headings: readonly Heading[];
	readonly toc?: readonly TocEntry[];
	readonly refs: References;
	readonly paragraphs: readonly Paragraph[];
}

type Branch = Snapshot & { readonly baseRevision: number };

export interface Review {
	readonly currentRevision: number;
	readonly base: Snapshot;
	readonly left: Branch;
	readonly right: Branch;
}

export type Issue = 'stale' | 'mismatch' | 'outline' | NonNullable<ReturnType<typeof referenceIssue>>;
type Outcome = 'base' | 'left' | 'right' | 'conflict';

function outcome(base: Paragraph, left: Paragraph, right: Paragraph): Outcome {
	const leftChanged = left.reviewChanged || left.text !== base.text;
	const rightChanged = right.reviewChanged || right.text !== base.text;
	if (leftChanged && rightChanged) return 'conflict';
	if (leftChanged) return 'left';
	return rightChanged ? 'right' : 'base';
}

function blocked(issue: Issue) {
	return { state: 'blocked', issue } as const;
}

// B17. Validate all inputs before releasing any rows, including references
// outside the visible section. A conflict has no automatic selection.
export function preview({ currentRevision, base, left, right }: Review) {
	if (!positive(base.revision) || currentRevision !== base.revision
		|| left.baseRevision !== base.revision || right.baseRevision !== base.revision) return blocked('stale');
	if (![base.tenant, base.space, base.document, left.revision, right.revision].every(positive)
		|| new Set([base.revision, left.revision, right.revision]).size !== 3) return blocked('mismatch');

	if (base.paragraphs.length > 1024) return blocked('limit');
	const ids = new Set<number>();
	for (const { id } of base.paragraphs) {
		if (!positive(id) || ids.has(id)) return blocked('mismatch');
		ids.add(id);
	}
	for (const snapshot of [base, left, right]) {
		if (snapshot.tenant !== base.tenant || snapshot.space !== base.space || snapshot.document !== base.document
			|| snapshot.paragraphs.length !== ids.size) return blocked('mismatch');
		for (const [index, paragraph] of snapshot.paragraphs.entries()) {
			if (paragraph.id !== base.paragraphs[index].id) return blocked('mismatch');
			if (paragraph.text.length > 8192 || Array.from(paragraph.text).length > 4096) return blocked('limit');
		}
		const issue = referenceIssue(snapshot.refs);
		if (issue) return blocked(issue);
		if (snapshot.headings.some(h => snapshot.paragraphs[h.paragraph]?.text !== h.text)) return blocked('outline');
		if (snapshot !== base && !buildOutline(snapshot.headings, snapshot.toc)) return blocked('outline');
	}
	const outline = buildOutline(base.headings, base.toc);
	if (!outline) return blocked('outline');

	const headings = new Map(outline.map(node => [node.paragraph, node]));
	const rows = base.paragraphs.map((paragraph, index) => {
		const a = left.paragraphs[index];
		const b = right.paragraphs[index];
		return {
			id: paragraph.id, base: paragraph.text, left: a.text, right: b.text,
			heading: headings.get(index), outcome: outcome(paragraph, a, b)
		};
	});
	const conflicts = rows.filter(row => row.outcome === 'conflict').length;
	return { state: 'compared', outline, refs: base.refs, rows, conflicts } as const;
}

export const examples = [
	'overlap', 'separate', 'gap', 'invalidLevel', 'missingNote', 'missingSource', 'misnumbered', 'staleBase'
] as const;
export type Example = typeof examples[number];

export interface SampleText {
	title: string;
	site: string;
	expandedSite: string;
	timing: string;
	morning: string;
	noon: string;
	evening: string;
	method: string;
	hourly: string;
	halfHourly: string;
}

// Illustrative data only. Keep identities and reference order stable across locale changes.
export function sampleReview(example: Example, text: SampleText): Review {
	const paragraphs = [text.title, text.site, text.timing, text.morning, text.method, text.hourly]
		.map((value, index) => ({ id: index + 1, text: value, reviewChanged: false }));
	const lastLevel = example === 'invalidLevel' ? 10 : example === 'gap' ? 4 : 3;
	const headings = [0, 2, 4].map((paragraph, index) => ({
		paragraph, text: paragraphs[paragraph].text, anchor: '_Toc' + paragraph,
		level: index === 2 ? lastLevel : index + 1, page: index + 1
	}));
	const refs: References = {
		notes: [{ kind: 'footnote', id: 8, number: 1 }, { kind: 'footnote', id: 3, number: 2 }],
		definitions: [{ kind: 'footnote', id: 3 }, { kind: 'footnote', id: 8 }],
		citations: [{ key: 'A', number: 1 }, { key: 'B', number: 2 }, { key: 'A', number: 1 }],
		sources: ['A', 'B'], bibliography: ['B', 'A']
	};
	const base: Snapshot = { tenant: 1, space: 1, document: 1, revision: 12, paragraphs, headings, refs };
	const left: Branch = {
		...base, revision: 13, baseRevision: base.revision,
		paragraphs: paragraphs.map((p, index) => {
			if (index === 1) return { ...p, text: text.expandedSite };
			if (index === 3) return { ...p, text: text.noon };
			return p;
		})
	};
	const right: Branch = {
		...base, revision: 14, baseRevision: base.revision,
		paragraphs: paragraphs.map((p, index) => {
			if (index === 3 && example === 'overlap') return { ...p, text: text.evening };
			if (index === 5) return { ...p, text: text.halfHourly };
			return p;
		}),
		refs: {
			...refs,
			definitions: example === 'missingNote' ? refs.definitions.slice(1) : refs.definitions,
			sources: example === 'missingSource' ? ['A'] : refs.sources,
			citations: example === 'misnumbered' ? [{ key: 'A', number: 2 }] : refs.citations
		}
	};
	return { currentRevision: example === 'staleBase' ? 15 : base.revision, base, left, right };
}
