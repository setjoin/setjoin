import { describe, expect, it } from 'vitest';
import { buildOutline, validateReferences, validateToc } from './validator';
import type { Caption, CrossReference, Heading, TocEntry } from './validator';

const first: Heading = { paragraph: 0, level: 1, text: 'Scope', page_number: 3, bookmark: '_Toc1' };
const second: Heading = { ...first, paragraph: 4, level: 3, page_number: 1, bookmark: '_Toc2' };
const entry: TocEntry = { page_ref: '_Toc1', text: 'Scope', level: 1, page_number: 3 };
const next: TocEntry = { ...entry, page_ref: '_Toc2', level: 3, page_number: 1 };

describe('Word outline', () => {
	it('parents by the nearest preceding shallower heading, preserving order and skipped levels', () => {
		const deep = { ...second, level: 9, paragraph: 5 };
		const sibling = { ...second, level: 2, paragraph: 6 };
		const last = { ...first, paragraph: 7 };
		const headings = Object.freeze([first, second, deep, sibling, last]);
		expect(buildOutline(headings)).toEqual([
			{ heading: first, children: [
				{ heading: second, children: [{ heading: deep, children: [] }] },
				{ heading: sibling, children: [] },
			] },
			{ heading: last, children: [] },
		]);
		expect(buildOutline([])).toEqual([]);
		expect(buildOutline([second])).toEqual([{ heading: second, children: [] }]);
	});

	it.each([
		{ level: 0 }, { level: 10 }, { level: 1.5 }, { paragraph: 0 }, { paragraph: -1 },
		{ text: ' \t' }, { page_number: 0 }, { page_number: Number.NaN },
	])('rejects invalid navigation data %o', change => {
		expect(buildOutline([first, { ...second, ...change }])).toBeNull();
	});

	it('checks cached text, order, page restarts and levels even when titles coincide', () => {
		const headings = [first, second];
		expect(validateToc(headings, [entry, next])).toBe('current');
		expect(validateToc([{ ...first, text: ' A\tB\nC ' }], [{ ...entry, text: 'A B C' }])).toBe('current');
		expect(validateToc(headings, [next, entry])).toBe('stale');
		expect(validateToc(headings, [entry])).toBe('stale');
		for (const change of [{ level: 2 }, { page_number: 4 }, { text: 'Scope 2' }]) {
			expect(validateToc(headings, [entry, { ...next, ...change }])).toBe('stale');
		}
	});

	it('prioritizes duplicate, missing and conflicting TOC targets over stale entries', () => {
		expect(validateToc([first, second], [entry, entry])).toBe('broken');
		expect(validateToc([first, { ...second, bookmark: first.bookmark }], [])).toBe('broken');
		expect(validateToc([{ ...first, bookmark: null }], [entry])).toBe('broken');
		expect(validateToc([first], [{ ...entry, page_ref: null }])).toBe('broken');
		expect(validateToc([first], [{ ...entry, hyperlink: '_Toc2' }])).toBe('broken');
		expect(validateToc([first], [{ ...entry, text: 'Old' }, next])).toBe('broken');
	});
});

const figure: Caption = {
	target: '_Ref1', label: 'Figure', object: 'Figure 2-1', text: 'Totals', page: 5,
};
const table: Caption = {
	target: '_Ref3', label: 'Table', object: 'Table 1', text: 'Totals', page: 7,
};
const ref: CrossReference = {
	id: 'A', target: figure.target, label: 'Figure', kind: 'object', cached: 'Figure 2-1',
};

describe('caption cross-references', () => {
	it('compares only the requested field and keeps multiple references to one target in order', () => {
		const references: readonly CrossReference[] = [
			ref,
			{ ...ref, id: 'B', kind: 'text', cached: 'Old' },
			{ ...ref, id: 'C', kind: 'pageNumber', cached: '4' },
			{ ...ref, id: 'D', target: table.target, label: 'Table', kind: 'text', cached: 'Totals' },
		];
		const { results, counts } = validateReferences([table, figure], references);
		expect(results.map(result => result.reference)).toEqual(references);
		expect(results.map(result => result.check)).toEqual([
			{ state: 'current', expected: 'Figure 2-1' },
			{ state: 'stale', expected: 'Totals' },
			{ state: 'stale', expected: '5' },
			{ state: 'current', expected: 'Totals' },
		]);
		expect(counts).toEqual({ current: 2, stale: 2, broken: 0, pending: 0 });
	});

	it('rechecks after renumbering, deletion and replacement without rewriting cached values', () => {
		const references = Object.freeze([Object.freeze({ ...ref })]);
		const moved = { ...figure, object: 'Figure 3-5' };
		expect(validateReferences([moved], references).results[0].check)
			.toEqual({ state: 'stale', expected: 'Figure 3-5' });
		expect(validateReferences([{ ...figure, target: '_Ref5' }], references).results[0].check)
			.toEqual({ state: 'broken', reason: 'missing' });
		expect(validateReferences([figure], references).counts.current).toBe(1);
	});

	it('does not trust matching prose when identities or object types conflict', () => {
		const text: CrossReference = { ...ref, kind: 'text', cached: 'Totals' };
		const { results } = validateReferences([figure, table, table], [
			{ ...text, observedTarget: table.target },
			{ ...text, id: 'B', label: 'Table' },
			{ ...text, id: 'C', target: table.target, label: 'Table' },
			{ ...text, id: 'D', target: ' ' },
		]);
		expect(results.map(result => result.check)).toEqual([
			{ state: 'broken', reason: 'mismatch' },
			{ state: 'broken', reason: 'mismatch' },
			{ state: 'broken', reason: 'ambiguous' },
			{ state: 'broken', reason: 'missing' },
		]);
	});

	it('rejects unsupported field kinds even when the cache matches a caption property', () => {
		const invalid = { ...ref, kind: 'target' as CrossReference['kind'], cached: figure.target };
		const { results, counts } = validateReferences([figure], [invalid, ref]);
		expect(results[0].check).toEqual({ state: 'broken', reason: 'mismatch' });
		expect(counts).toEqual({ current: 1, stale: 0, broken: 1, pending: 0 });
	});

	it('distinguishes missing layout from a missing or outdated page field', () => {
		const page: CrossReference = { ...ref, kind: 'pageNumber', cached: null };
		expect(validateReferences([], [page]).counts.broken).toBe(1);
		for (const value of [undefined, null, 0, -1, 1.5]) {
			const report = validateReferences([{ ...figure, page: value }], [page, ref]);
			expect(report.counts).toEqual({ current: 1, stale: 0, broken: 0, pending: 1 });
		}
		expect(validateReferences([figure], [page]).counts.stale).toBe(1);
		expect(validateReferences([figure], [{ ...page, cached: '5' }]).counts.current).toBe(1);
	});
});
