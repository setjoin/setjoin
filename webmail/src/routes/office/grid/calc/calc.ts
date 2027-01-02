import { SvelteSet } from 'svelte/reactivity';

// Local checks mirror spreadsheet/{calc_mode,spill,limits}. No workbook access.
export const modes = ['auto', 'autoNoTable', 'manual'] as const;
export const rules = ['whole', 'decimal', 'list'] as const;
export const caps = {
	rows: 1_048_576,
	columns: 16_384,
	cells: 1_000_000,
	memoryMiB: 256,
	work: 64_000_000
} as const;
export const metrics = ['rows', 'columns', 'cells', 'memoryMiB', 'work'] as const;
export const maxIterations = 10_000;
export const maxSpill = 65_536;

// Parse the entire field. Blank inputs, hex, partial numbers and overflow must
// never silently become usable bounds. Accept either decimal separator.
function integer(raw: unknown): number {
	if (typeof raw !== 'string') return NaN;
	const value = raw.trim();
	return /^[+-]?\d+$/.test(value) && Number.isSafeInteger(Number(value)) ? Number(value) : NaN;
}

function decimal(raw: string): number {
	const value = raw.trim().replace(',', '.');
	if (!/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?$/i.test(value)) return NaN;
	const n = Number(value);
	if (n === 0 && /[1-9]/.test(value.split(/e/i)[0])) return NaN;
	return Number.isFinite(n) ? n : NaN;
}

export function checkCalculation(mode: string, count: string, tolerance: string, iterate: boolean) {
	const iterations = integer(count);
	const delta = decimal(tolerance);
	// The preview uses a narrower, positive convergence threshold than OOXML.
	const selected = modes.find((item) => item === mode);
	const countValid = iterations >= 1 && iterations <= maxIterations;
	const toleranceValid = delta >= 1e-12 && delta <= 1;
	const settings = { mode: selected, countValid, toleranceValid };
	if (!iterate || !selected || !countValid || !toleranceValid) return { ...settings, example: null };

	// A circular formula with a known fixed point, starting at zero.
	let x = 0;
	for (let step = 1; step <= iterations; step++) {
		const next = (x + 1) / 2;
		if (Math.abs(next - x) <= delta) {
			return { ...settings, example: { converged: true, step } };
		}
		x = next;
	}
	return { ...settings, example: { converged: false, step: iterations } };
}

type Cell = { row: number; column: number };

function parseCell(raw: string): Cell | null {
	const match = /^\$?([A-Za-z]{1,3})\$?([1-9]\d{0,6})$/.exec(raw.trim());
	if (!match) return null;
	let column = 0;
	for (const letter of match[1].toUpperCase()) column = column * 26 + letter.charCodeAt(0) - 64;
	const row = Number(match[2]);
	return row <= caps.rows && column <= caps.columns ? { row, column } : null;
}

function columnName(column: number): string {
	let result = '';
	while (column > 0) {
		column--;
		result = String.fromCharCode(65 + column % 26) + result;
		column = Math.floor(column / 26);
	}
	return result;
}

function address(cell: Cell): string {
	return columnName(cell.column) + cell.row;
}

function parseRange(raw: string) {
	const [from, to = from, ...extra] = raw.split(':');
	const start = parseCell(from);
	const end = parseCell(to);
	if (extra.length || !start || !end || start.row > end.row || start.column > end.column) return null;
	return { start, end };
}

export function checkSpill(input: {
	anchor: string; rows: string; columns: string; occupied: string; reserved: string;
}) {
	const start = parseCell(input.anchor);
	const rows = integer(input.rows);
	const columns = integer(input.columns);
	if (!start) return { status: 'badAnchor' } as const;
	if (!(rows > 0 && columns > 0)) return { status: 'badSize' } as const;
	if (rows * columns > maxSpill) return { status: 'spillCap' } as const;
	const end = { row: start.row + rows - 1, column: start.column + columns - 1 };
	if (end.row > caps.rows || end.column > caps.columns) return { status: 'offSheet' } as const;

	// Intersect rectangles directly, including whole-sheet obstructions. Only
	// the formula cell itself is exempt from the occupied-cell check.
	let collision: Cell | undefined;
	for (const field of ['occupied', 'reserved'] as const) {
		const raw = input[field].trim();
		if (!raw) continue;
		if (raw.length > 2048) return { status: 'badRanges' } as const;
		for (const entry of raw.split(/[,，]/)) {
			const block = parseRange(entry);
			if (!block) return { status: 'badRanges' } as const;
			const first = {
				row: Math.max(start.row, block.start.row),
				column: Math.max(start.column, block.start.column)
			};
			const lastRow = Math.min(end.row, block.end.row);
			const lastColumn = Math.min(end.column, block.end.column);
			if (first.row > lastRow || first.column > lastColumn) continue;
			if (field === 'occupied' && first.row === start.row && first.column === start.column) {
				if (first.column < lastColumn) first.column++;
				else if (first.row < lastRow) first.row++;
				else continue;
			}
			if (!collision || first.row < collision.row ||
				(first.row === collision.row && first.column < collision.column)) collision = first;
		}
	}
	const range = rows * columns === 1 ? address(start) : address(start) + ':' + address(end);
	return collision
		? { status: 'blocked', range, cell: address(collision) } as const
		: { status: 'clear', range } as const;
}

function entries(raw: string): string[] | null {
	if (raw.length > 2048) return null;
	const items = raw.split(/[,，]/).map((item) => item.trim());
	if (items.some((item) => !item || item.length > 255 || /\p{Cc}/u.test(item))) return null;
	return new SvelteSet(items.map((item) => item.toLowerCase())).size === items.length ? items : null;
}

export function checkTable(input: {
	name: string; range: string; headers: string; kind: string;
	min: string; max: string; choices: string;
}) {
	const name = input.name.trim();
	const currentColumnRow = Number(/^r(\d+)c$/i.exec(name)?.[1]);
	if (!/^[\p{L}_][\p{L}\p{N}_.]{0,254}$/u.test(name) || parseCell(name) ||
		/^(?:true|false|r|c|rc|r\d+c\d+)$/i.test(name) ||
		(currentColumnRow >= 1 && currentColumnRow <= caps.rows)) return { status: 'badName' } as const;
	const area = parseRange(input.range);
	if (!area || area.start.row === area.end.row) return { status: 'badTableRange' } as const;
	const headers = entries(input.headers);
	if (!headers || headers.length !== area.end.column - area.start.column + 1 ||
		headers.some((header) => /[[\]#'@]/.test(header))) return { status: 'badHeaders' } as const;

	if (input.kind === 'list') {
		const choices = entries(input.choices);
		if (!choices || choices.join(',').length > 255) return { status: 'badList' } as const;
	} else if (input.kind === 'whole' || input.kind === 'decimal') {
		const parse = input.kind === 'whole' ? integer : decimal;
		if (!(parse(input.min) <= parse(input.max))) return { status: 'badBounds' } as const;
	} else {
		return { status: 'badRule' } as const;
	}
	return { status: 'validRule', reference: name + '[' + headers[0] + ']' } as const;
}

export function checkLimits(input: Record<keyof typeof caps, string>) {
	return metrics.map((metric) => {
		const value = integer(input[metric]);
		const cap = caps[metric];
		const minimum = metric === 'rows' || metric === 'columns' ? 1 : 0;
		const status: 'invalidMetric' | 'overCap' | 'atCap' | 'withinCap' = !(value >= minimum) ? 'invalidMetric'
			: value > cap ? 'overCap' : value === cap ? 'atCap' : 'withinCap';
		return { metric, cap, status } as const;
	});
}

// Exact, bounded whole-unit scenario. A proposal is feasible only after
// substituting it back into the objective with safe integer arithmetic.
export function previewSolver(input: {
	lower: string; upper: string; rate: string; base: string; target: string;
}) {
	const lower = integer(input.lower);
	const upper = integer(input.upper);
	const rate = integer(input.rate);
	const base = integer(input.base);
	const target = integer(input.target);
	const difference = target - base;
	if (![lower, upper, rate, base, target, difference].every(Number.isSafeInteger) || lower > upper) {
		return { status: 'unknown' } as const;
	}
	if (rate === 0 && difference !== 0) return { status: 'infeasible' } as const;
	const units = rate === 0 ? lower : difference / rate;
	if (units < lower || units > upper || !Number.isInteger(units)) {
		return { status: 'infeasible' } as const;
	}
	const product = units * rate;
	if (!Number.isSafeInteger(product) || product + base !== target) return { status: 'unknown' } as const;
	return { status: 'feasible', units: units || 0, value: target } as const;
}
