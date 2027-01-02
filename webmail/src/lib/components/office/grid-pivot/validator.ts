import { SvelteSet } from 'svelte/reactivity';

export const aggregations = ['SUM', 'COUNT', 'AVERAGE', 'MIN', 'MAX'] as const;

export interface PivotWorkbook {
	readonly sheets: readonly string[];
	/** Current, header-inclusive source rectangles with their exact, ordered headers. */
	readonly sources: readonly { range: string; fields: readonly string[] }[];
	/** Other calculated ranges and their direct precedents, before applying this pivot. */
	readonly dependencies?: readonly { output: string; inputs: readonly string[] }[];
}

export interface GridPivotConfig {
	source: string;
	/** Full reserved result rectangle, including labels. */
	output: string;
	row: string;
	column: string;
	grouping: 'none' | 'month';
	filter: string;
	value: string;
	aggregation: typeof aggregations[number];
	chartValues: string;
	/** Empty uses point numbers. */
	chartCategories: string;
}

export type BindingIssue =
	| 'broken' | 'unknownSource' | 'headers' | 'budget' | 'circular' | 'precedent'
	| 'missingField' | 'duplicateField' | 'invalidGrouping' | 'invalidAggregation'
	| 'outside' | 'vector' | 'length';

export type ValidationResult = { fields: readonly string[] } & (
	| { ok: false; field: keyof GridPivotConfig; code: BindingIssue }
	| { ok: true; config: GridPivotConfig; points: number }
);

interface Range {
	sheet: string;
	left: number;
	right: number;
	top: number;
	bottom: number;
}

function cell(text: string) {
	const match = /^\$?([a-z]{1,3})\$?([1-9]\d{0,6})$/i.exec(text);
	if (!match) return null;
	let column = 0;
	for (const letter of match[1].toUpperCase()) column = column * 26 + letter.charCodeAt(0) - 64;
	const row = Number(match[2]);
	return row <= 1_048_576 && column <= 16_384 ? { row, column } : null;
}

// Match the chart inspector's sheet-qualified A1 subset, including escaped apostrophes.
function resolve(text: string, sheets: readonly string[]): Range | null {
	if (typeof text !== 'string' || text.length > 512 || /\p{Cc}/u.test(text)) return null;
	const match = /^(?:'((?:[^']|'')+)'|([\p{L}\p{N}_.]+))!([^:]+)(?::([^:]+))?$/u.exec(text.trim());
	if (!match) return null;
	const name = match[1]?.replaceAll("''", "'") ?? match[2];
	if (!name.trim() || [...name].length > 31 || /^'|'$|[:\\/?*[\]]/u.test(name)) return null;
	const sheet = name.toLowerCase();
	if (sheets.filter(s => s.toLowerCase() === sheet).length !== 1) return null;
	const start = cell(match[3]);
	const end = match[4] ? cell(match[4]) : start;
	if (!start || !end || start.row > end.row || start.column > end.column) return null;
	return { sheet, left: start.column, right: end.column, top: start.row, bottom: end.row };
}

function contains(outer: Range, inner: Range) {
	return outer.sheet === inner.sheet && outer.left <= inner.left && outer.top <= inner.top
		&& outer.right >= inner.right && outer.bottom >= inner.bottom;
}

function intersects(a: Range, b: Range) {
	return a.sheet === b.sheet && a.left <= b.right && b.left <= a.right
		&& a.top <= b.bottom && b.top <= a.bottom;
}

type Root = { field: 'source' | 'chartValues' | 'chartCategories'; range: Range };

// Include the proposed pivot as a producer. A chart reading its output is valid
// unless a path leads back to an active producer. Completed branches can be shared.
function checkDependencies(
	workbook: PivotWorkbook, source: string, output: Range, roots: readonly Root[]
): { field: Root['field']; code: 'circular' | 'precedent' } | null {
	if (workbook.dependencies !== undefined && !Array.isArray(workbook.dependencies)) {
		return { field: 'source', code: 'precedent' };
	}
	const nodes = Array.from(workbook.dependencies ?? [], link => ({
		range: resolve(link?.output, workbook.sheets), inputs: link?.inputs, visiting: false, done: false
	}));
	if (nodes.some(node => !node.range)) return { field: 'source', code: 'precedent' };
	nodes.push({ range: output, inputs: [source], visiting: false, done: false });
	function* edges(inputs: readonly Range[]) {
		for (const input of inputs) {
			for (const node of nodes) {
				if (node.range && intersects(input, node.range)) yield node;
			}
		}
	}
	type Node = typeof nodes[number];
	// Traverse without expanding rectangles into cells or recursing on long chains.
	const stack: { node?: Node; children: Generator<Node>; field: Root['field'] }[] =
		roots.map(({ range, field }) => ({ children: edges([range]), field })).reverse();
	while (stack.length) {
		const frame = stack[stack.length - 1];
		const { field } = frame;
		const next = frame.children.next();
		if (next.done) {
			if (frame.node) {
				frame.node.visiting = false;
				frame.node.done = true;
			}
			stack.pop();
			continue;
		}
		const node = next.value;
		if (node.done) continue;
		if (node.visiting) return { field, code: 'circular' };
		if (!Array.isArray(node.inputs)) return { field, code: 'precedent' };
		const inputs: Range[] = [];
		for (const ref of node.inputs) {
			const input = resolve(ref, workbook.sheets);
			if (!input) return { field, code: 'precedent' };
			inputs.push(input);
		}
		node.visiting = true;
		stack.push({ node, children: edges(inputs), field });
	}
	return null;
}

function vectorLength(range: Range) {
	if (range.left !== range.right && range.top !== range.bottom) return 0;
	return range.right - range.left + range.bottom - range.top + 1;
}

/** Validate one local draft against a current snapshot. No cell reads, refresh or publication. */
export function validateGridPivot(workbook: PivotWorkbook, draft: GridPivotConfig): ValidationResult {
	let fields: readonly string[] = [];
	function fail(field: keyof GridPivotConfig, code: BindingIssue): ValidationResult {
		return { ok: false, field, code, fields };
	}

	const source = resolve(draft.source, workbook.sheets);
	if (!source) return fail('source', 'broken');
	const width = source.right - source.left + 1;
	const rows = source.bottom - source.top;
	if (!rows || width > 128 || rows > 100_000 || width * rows > 500_000) {
		return fail('source', 'budget');
	}
	const matches = workbook.sources.filter(item => {
		const range = resolve(item.range, workbook.sheets);
		return range && contains(range, source) && contains(source, range);
	});
	if (matches.length !== 1) return fail('source', 'unknownSource');
	const headers = matches[0].fields;
	if (!Array.isArray(headers) || headers.length !== width) return fail('source', 'headers');
	const names = new SvelteSet<string>();
	for (const header of headers) {
		const name = typeof header === 'string' ? header.trim().toLowerCase() : '';
		if (!name || names.has(name)) return fail('source', 'headers');
		names.add(name);
	}
	fields = headers;

	const output = resolve(draft.output, workbook.sheets);
	if (!output) return fail('output', 'broken');
	if (intersects(output, source)) return fail('output', 'circular');

	const used = new SvelteSet<string>();
	for (const key of ['row', 'column', 'filter', 'value'] as const) {
		const field = draft[key];
		if (field === '' && (key === 'column' || key === 'filter')) continue;
		if (!fields.includes(field)) return fail(key, 'missingField');
		if (used.has(field)) return fail(key, 'duplicateField');
		used.add(field);
	}
	if (draft.grouping !== 'none' && (draft.grouping !== 'month' || !draft.column)) {
		return fail('grouping', 'invalidGrouping');
	}
	if (!aggregations.includes(draft.aggregation)) return fail('aggregation', 'invalidAggregation');

	const values = resolve(draft.chartValues, workbook.sheets);
	if (!values) return fail('chartValues', 'broken');
	if (!contains(output, values)) return fail('chartValues', 'outside');
	const points = vectorLength(values);
	if (!points || points > 32_768) return fail('chartValues', 'vector');
	const roots: Root[] = [{ field: 'source', range: source }, { field: 'chartValues', range: values }];
	if (typeof draft.chartCategories !== 'string') return fail('chartCategories', 'broken');
	if (draft.chartCategories.trim()) {
		const categories = resolve(draft.chartCategories, workbook.sheets);
		if (!categories) return fail('chartCategories', 'broken');
		if (!contains(output, categories)) return fail('chartCategories', 'outside');
		if (!vectorLength(categories)) return fail('chartCategories', 'vector');
		if (vectorLength(categories) !== points) return fail('chartCategories', 'length');
		roots.push({ field: 'chartCategories', range: categories });
	}
	const issue = checkDependencies(workbook, draft.source, output, roots);
	if (issue) return fail(issue.field, issue.code);

	return {
		ok: true, fields, points,
		config: {
			...draft, source: matches[0].range.trim(), output: draft.output.trim(),
			chartValues: draft.chartValues.trim(), chartCategories: draft.chartCategories.trim()
		}
	};
}
