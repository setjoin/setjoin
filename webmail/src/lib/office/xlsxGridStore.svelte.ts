export type CalculationMode = 'auto' | 'manual' | 'iterative';
export type CellError = '#SPILL!' | '#REF!' | '#DIV/0!' | '#VALUE!';

export interface XlsxCell {
	/** Display value supplied by the workbook, including cached formula results. */
	value?: string | number | boolean | null;
	formula?: string;
	error?: CellError;
	spill?: boolean;
}

export interface XlsxSheet {
	id: string;
	name: string;
	/** Workbook's saved selection, used when opening or resetting a snapshot. */
	active?: boolean;
	cells: Record<string, XlsxCell>;
}

export type XlsxChange =
	| { type: 'edit'; sheetId: string; address: string; cell: XlsxCell | null }
	| { type: 'add'; sheetId: string; name: string }
	| { type: 'rename'; sheetId: string; name: string };

const MAX_ROW = 1_048_576;
const MAX_COLUMN = 16_384;

/** Canonical, single-cell XLSX addresses only. Coordinates are one-based. */
export function parseCellReference(address: string) {
	if (typeof address !== 'string') return null;
	const parts = /^([A-Z]{1,3})([1-9][0-9]{0,6})$/.exec(address);
	if (!parts) return null;
	let column = 0;
	for (const letter of parts[1]) column = column * 26 + letter.charCodeAt(0) - 64;
	const row = Number(parts[2]);
	return column <= MAX_COLUMN && row <= MAX_ROW ? { row, column } : null;
}

function columnLabel(column: number) {
	let label = '';
	while (column > 0) {
		column--;
		label = String.fromCharCode(65 + column % 26) + label;
		column = Math.floor(column / 26);
	}
	return label;
}

function windowStart(position: number, size: number, limit: number) {
	return Math.min(1 + Math.floor((position - 1) / size) * size, limit - size + 1);
}

function windowSize(count: number, limit: number) {
	return Number.isInteger(count) && count > 0 ? Math.min(count, limit) : 1;
}

export function displayCell(cell: XlsxCell | undefined, formulas: boolean) {
	if (formulas && cell?.formula) return cell.formula;
	return cell?.error ?? String(cell?.value ?? (cell?.formula ? 'Pending' : ''));
}

function copySheets(source: readonly XlsxSheet[]): XlsxSheet[] {
	return source.length
		? source.map(({ id, name, cells }) => ({ id, name, cells: { ...cells } }))
		: [{ id: 'sheet-1', name: 'Sheet1', cells: {} }];
}

export function createXlsxGridStore(
	initialSheets: readonly XlsxSheet[],
	canEdit: () => boolean,
	onChange: (change: XlsxChange) => void,
	viewport: () => { rows: number; columns: number }
) {
	// Bound DOM work independently of the workbook's address space.
	const height = $derived(windowSize(viewport().rows, 100));
	const width = $derived(windowSize(viewport().columns, 52));
	let sheets = $state(copySheets(initialSheets));
	let index = $state(Math.max(0, initialSheets.findIndex(item => item.active)));
	const sheet = $derived(sheets[index]);
	let row = $state(1);
	let column = $state(1);
	const address = $derived(columnLabel(column) + row);
	const top = $derived(windowStart(row, height, MAX_ROW));
	const left = $derived(windowStart(column, width, MAX_COLUMN));
	const rowNumbers = $derived(Array.from({ length: height }, (_, i) => top + i));
	const columnNames = $derived(Array.from({ length: width }, (_, i) => columnLabel(left + i)));
	let draft = $state<string | null>(null);
	let formulas = $state(false);

	function refresh(source: readonly XlsxSheet[], reset: boolean) {
		const activeId = sheet.id;
		const next = reset ? -1 : source.findIndex((item) => item.id === activeId);
		draft = null;
		sheets = copySheets(source);
		index = next >= 0 ? next : Math.max(0, source.findIndex(item => item.active));
		if (next < 0) {
			row = 1;
			column = 1;
		}
		if (reset) formulas = false;
	}

	function commit() {
		const text = draft;
		draft = null;
		if (!canEdit() || text === null || text === displayCell(sheet.cells[address], true)) return;
		// Never carry over a cached value, spill or error from the previous expression.
		const cell = !text ? null : text.startsWith('=') ? { formula: text } : { value: text };
		if (cell) sheet.cells[address] = cell;
		else delete sheet.cells[address];
		onChange({ type: 'edit', sheetId: sheet.id, address, cell });
	}

	function move(nextRow: number, nextColumn: number) {
		commit();
		row = Math.min(MAX_ROW, Math.max(1, nextRow));
		column = Math.min(MAX_COLUMN, Math.max(1, nextColumn));
	}

	function select(reference: string) {
		const next = parseCellReference(reference);
		if (!next) return false;
		move(next.row, next.column);
		return true;
	}

	function navigate(key: string, reverse = false) {
		switch (key) {
			case 'ArrowUp': move(row - 1, column); break;
			case 'ArrowDown': move(row + 1, column); break;
			case 'ArrowLeft': move(row, column - 1); break;
			case 'ArrowRight': move(row, column + 1); break;
			case 'Enter': move(row + (reverse ? -1 : 1), column); break;
			case 'Tab': {
				const step = reverse ? -1 : 1;
				const next = (row - top) * width + column - left + step;
				// Leave the grid at either end of the window so Tab cannot trap focus.
				if (next < 0 || next >= width * height) {
					commit();
					return false;
				}
				move(top + Math.floor(next / width), left + next % width);
				break;
			}
			default: return false;
		}
		return true;
	}

	function selectSheet(next: number) {
		if (!Number.isInteger(next) || !sheets[next] || next === index) return;
		move(1, 1);
		index = next;
	}

	function addSheet() {
		if (!canEdit()) return;
		let n = sheets.length + 1;
		while (sheets.some((item) => item.id === `sheet-${n}` || item.name.toLowerCase() === `sheet${n}`)) n++;
		const id = `sheet-${n}`;
		const name = `Sheet${n}`;
		sheets.push({ id, name, cells: {} });
		selectSheet(sheets.length - 1);
		onChange({ type: 'add', sheetId: id, name });
	}

	function renameSheet(input: string) {
		if (!canEdit()) return;
		const name = input.trim();
		if (!name || name.length > 31 || /[\\/?*:[\]]|^'|'$|^history$/i.test(name)
			|| [...name].some((char) => char.charCodeAt(0) < 32)) {
			return 'Use 1–31 characters without / \\ ? * : [ ], outer apostrophes or the reserved name History.';
		}
		if (sheets.some((item, i) => i !== index && item.name.toLowerCase() === name.toLowerCase())) {
			return 'A sheet with this name already exists.';
		}
		if (name !== sheet.name) {
			sheet.name = name;
			onChange({ type: 'rename', sheetId: sheet.id, name });
		}
	}

	return {
		get sheets() { return sheets; },
		get sheet() { return sheet; },
		get index() { return index; },
		get rows() { return rowNumbers; },
		get columns() { return columnNames; },
		get address() { return address; },
		get editing() { return draft !== null; },
		get input() { return draft ?? displayCell(sheet.cells[address], true); },
		get formulas() { return formulas; },
		toggleFormulas() { formulas = !formulas; },
		edit(text = displayCell(sheet.cells[address], true)) { if (canEdit()) draft = text; },
		cancel() { draft = null; },
		refresh, select, navigate, commit, selectSheet, addSheet, renameSheet
	};
}
