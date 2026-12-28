import { describe, expect, it } from 'vitest';
import { copy } from './copy';
import {
	buildOutline, examples, preview, referenceIssue, sampleReview,
	type Heading, type References, type TocEntry
} from './outline';

const sample = () => sampleReview('overlap', copy.en.sample);

describe('B05 full-depth outline', () => {
	const heading: Heading = { paragraph: 0, level: 1, text: '  First\tline ', anchor: '_TocA', page: 7 };
	const cached: TocEntry = { pageRef: '_TocA', hyperlink: '_TocA', text: 'First line', level: 1, page: 7 };

	it('retains depth, jumps, repeated titles, page restarts and nearest lower ancestors', () => {
		const headings = [1, 3, 9, 3, 2, 1].map((level, paragraph) => ({
			...heading, paragraph, level, anchor: '_Toc' + paragraph, page: paragraph ? 1 : 7
		}));
		const nodes = buildOutline(headings);
		expect(nodes?.map(n => [n.level, n.depth, n.parent, n.skippedLevel])).toStrictEqual([
			[1, 0, null, false], [3, 1, '_Toc0', true], [9, 2, '_Toc1', true],
			[3, 1, '_Toc0', false], [2, 1, '_Toc0', false], [1, 0, null, false]
		]);
		expect(buildOutline([heading], [cached])).toStrictEqual([
			{ ...heading, text: 'First line', depth: 0, parent: null, skippedLevel: false }
		]);
		expect(buildOutline([], [])).toStrictEqual([]);
	});

	it.each([0, -1, 1.5, 10, NaN, Infinity])('rejects level %s', level => {
		expect(buildOutline([{ ...heading, level }])).toBeNull();
	});

	it('refuses duplicate or malformed bookmarks, unordered paragraphs and invalid display fields', () => {
		const second = { ...heading, paragraph: 1, anchor: '_TocB' };
		for (const change of [
			{ paragraph: 0 }, { paragraph: -1 }, { paragraph: 1.2 }, { anchor: heading.anchor },
			{ anchor: '_Toc#' }, { anchor: '_Toc' + 'a'.repeat(37) }, { anchor: 'A' },
			{ text: '\t\n' }, { page: 0 }, { page: 0x1_0000_0000 }
		]) {
			expect(buildOutline([heading, { ...second, ...change }])).toBeNull();
		}
	});

	it('rejects stale or orphaned cached fields even when the heading still exists', () => {
		expect(buildOutline([heading], [])).toBeNull();
		for (const change of [
			{ pageRef: '_TocB' }, { hyperlink: '_TocB' }, { page: 8 }, { level: 2 }, { text: 'First' }
		]) {
			expect(buildOutline([heading], [{ ...cached, ...change }])).toBeNull();
		}
	});

	it('counts UTF-8 bytes across all headings', () => {
		const full = { ...heading, text: 'é'.repeat(500_000) };
		expect(buildOutline([full])).toHaveLength(1);
		expect(buildOutline([full, { ...heading, paragraph: 1, anchor: '_TocB' }])).toBeNull();
	});
});

describe('B07 note links and citation numbers', () => {
	const refs = sample().base.refs;

	it('numbers each kind from one in reading order, independently of definition order and ID', () => {
		const endnote = { kind: 'endnote', id: 8, number: 1 } as const;
		expect(referenceIssue({
			...refs, notes: [refs.notes[0], endnote, refs.notes[1]],
			definitions: [endnote, ...refs.definitions]
		})).toBeNull();
	});

	it('requires positive IDs and a one-to-one match in both directions', () => {
		const invalid = { kind: 'footnote', id: 0, number: 1 } as const;
		const changes: Partial<References>[] = [
			{ notes: [] }, { definitions: [] }, { notes: [invalid], definitions: [invalid] },
			{ notes: [refs.notes[0], refs.notes[0]] },
			{ definitions: [...refs.definitions, refs.definitions[0]] },
			{ definitions: [{ kind: 'endnote', id: 8 }, refs.definitions[0]] }
		];
		for (const change of changes) expect(referenceIssue({ ...refs, ...change })).toBe('note');
	});

	it('rejects drift in either number sequence and renumbered repeats', () => {
		for (const number of [0, 2, -1, 1.5, NaN]) {
			expect(referenceIssue({ ...refs, notes: [{ ...refs.notes[0], number }, refs.notes[1]] })).toBe('numbering');
		}
		expect(referenceIssue({ ...refs, citations: [
			{ key: 'A', number: 1 }, { key: 'B', number: 2 }, { key: 'A', number: 3 }
		] })).toBe('numbering');
	});

	it('distinguishes case, permits uncited sources, and checks both source inventories', () => {
		expect(referenceIssue({
			...refs, sources: ['a', 'A', 'B'], bibliography: ['A', 'a'],
			citations: [{ key: 'a', number: 1 }, { key: 'A', number: 2 }, { key: 'a', number: 1 }]
		})).toBeNull();
		for (const change of [
			{ sources: ['a', 'B'] }, { sources: ['A', 'B', 'A'] }, { bibliography: ['A'] },
			{ bibliography: ['A', 'B', 'B'] }, { bibliography: ['A', 'B', 'C'] },
			{ citations: [{ key: 'a', number: 1 }] }
		]) expect(referenceIssue({ ...refs, ...change })).toBe('citation');
	});

	it('enforces key syntax and independent inventory budgets', () => {
		for (const key of ['', 'A B', 'a\\b', '"', '\u0000', 'é'.repeat(65)]) {
			expect(referenceIssue({ ...refs, sources: [...refs.sources, key] })).toBe('citation');
		}
		const citations = Array.from({ length: 8192 }, () => ({ key: 'A', number: 1 }));
		expect(referenceIssue({ ...refs, citations })).toBeNull();
		expect(referenceIssue({ ...refs, citations: [...citations, citations[0]] })).toBe('limit');
	});
});

describe('B17 read-only three-way comparison', () => {
	it('preserves paragraph order and identifies both automatic sides without resolving conflicts', () => {
		const review = sample();
		const before = structuredClone(review);
		const result = preview(review);
		if (result.state !== 'compared') throw new Error(result.issue);
		expect(result.rows.map(row => row.outcome)).toStrictEqual(['base', 'left', 'base', 'conflict', 'base', 'right']);
		expect(result.conflicts).toBe(1);
		expect(result.rows[3]).toMatchObject({
			base: copy.en.sample.morning, left: copy.en.sample.noon, right: copy.en.sample.evening
		});
		expect(review).toStrictEqual(before);
	});

	it('requires review even when both edits look identical or only annotations changed', () => {
		const { base, left, right, currentRevision } = sample();
		for (const paragraphs of [
			left.paragraphs,
			base.paragraphs.map(p => ({ ...p, reviewChanged: p.id === 2 || p.id === 4 }))
		]) {
			const result = preview({ base, currentRevision, left, right: { ...right, paragraphs } });
			expect(result).toMatchObject({ state: 'compared', conflicts: 2 });
		}
	});

	it('checks current revision and both branch bases independently', () => {
		const review = sample();
		for (const patch of [
			{ currentRevision: 13 }, { left: { ...review.left, baseRevision: 11 } },
			{ right: { ...review.right, baseRevision: 11 } }, { currentRevision: NaN }
		]) expect(preview({ ...review, ...patch })).toStrictEqual({ state: 'blocked', issue: 'stale' });
	});

	it('rejects scope and version collisions, missing rows, duplicate IDs and reordered paragraphs', () => {
		const review = sample();
		const { paragraphs } = review.right;
		for (const patch of [
			{ tenant: 2 }, { space: 2 }, { document: 2 }, { revision: 0 },
			{ revision: review.base.revision }, { revision: review.left.revision },
			{ paragraphs: paragraphs.slice(1) }, { paragraphs: [...paragraphs].reverse() },
			{ paragraphs: [paragraphs[1], ...paragraphs.slice(1)] }
		]) {
			expect(preview({ ...review, right: { ...review.right, ...patch } }))
				.toStrictEqual({ state: 'blocked', issue: 'mismatch' });
		}
	});

	it('withholds all content when any snapshot contains broken links', () => {
		const review = sample();
		for (const side of ['base', 'left', 'right'] as const) {
			const snapshot = review[side];
			const refs = { ...snapshot.refs, definitions: [] };
			expect(preview({ ...review, [side]: { ...snapshot, refs } }))
				.toStrictEqual({ state: 'blocked', issue: 'note' });
			expect(preview({ ...review, [side]: { ...snapshot, toc: [] } }))
				.toStrictEqual({ state: 'blocked', issue: 'outline' });
		}
	});
});

describe('local examples', () => {
	it.each(['en', 'zh', 'de'] as const)('keeps all outcomes stable in %s', locale => {
		const labels = copy[locale];
		expect(Object.keys(labels.examples).sort()).toStrictEqual([...examples].sort());
		expect(Object.keys(labels.issues).sort()).toStrictEqual(Object.keys(copy.en.issues).sort());
		const outcomes = examples.map(example => {
			const result = preview(sampleReview(example, labels.sample));
			if (result.state === 'blocked') return result.issue;
			return [result.conflicts, result.outline.filter(node => node.skippedLevel).length];
		});
		expect(outcomes).toStrictEqual([[1, 0], [0, 0], [0, 1], 'outline', 'note', 'citation', 'numbering', 'stale']);
	});

	it('uses formal address', () => {
		expect(copy.zh.intro).toContain('您');
		expect(copy.de.intro).toContain('Sie');
	});
});
