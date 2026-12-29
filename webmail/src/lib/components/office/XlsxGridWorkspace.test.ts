import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { parseCellReference, type XlsxSheet } from '$lib/office/xlsxGridStore.svelte';
import XlsxGridWorkspace from './XlsxGridWorkspace.svelte';

vi.mock('$lib/i18n', () => ({ t: (key: string) => key, formatNumber: String }));

afterEach(cleanup);

function workbook(): XlsxSheet[] {
	return [
		{
			id: 'sales', name: 'Sales',
			cells: {
				A1: { value: 12 }, B1: { formula: '=A1*2', value: 24, spill: true },
				C1: { error: '#SPILL!', formula: '=SEQUENCE(3)' },
				A2: { error: '#REF!' }, B2: { error: '#DIV/0!' }, C2: { error: '#VALUE!' },
				XFD1048576: { value: 'Last cell' }
			}
		},
		{ id: 'costs', name: 'Costs', cells: { A1: { value: 0 } } }
	];
}

function setup() {
	const initialSheets = workbook();
	const onChange = vi.fn();
	const view = render(XlsxGridWorkspace, { initialSheets, rows: 2, columns: 3, onChange });
	return { ...view, initialSheets, onChange };
}

function cell(address: string) {
	return screen.getByRole('gridcell', { name: new RegExp('^' + address + '( |$)') });
}

function button(name: string) {
	return screen.getByRole('button', { name });
}

function editor() {
	return screen.getByRole('textbox', { name: /Value or formula for/ });
}

async function enter(input: HTMLElement, value: string) {
	await fireEvent.input(input, { target: { value } });
}

describe('XLSX grid workspace', () => {
	it('links the active tab, panel, labelled scroll region and grid with a single selected cell', () => {
		setup();
		const tabs = screen.getByRole('tablist', { name: 'Worksheets' });
		const tab = within(tabs).getByRole('tab', { name: 'Sales', selected: true });
		const panel = screen.getByRole('tabpanel', { name: 'Sales' });
		expect(tab).toHaveAttribute('aria-controls', panel.id);
		const region = within(panel).getByRole('region', { name: 'Worksheet cells' });
		expect(region).toHaveAttribute('tabindex', '0');
		const grid = within(region).getByRole('grid', { name: 'Sales' });
		expect(grid).toHaveAttribute('aria-readonly', 'false');
		expect(within(grid).getAllByRole('gridcell')).toHaveLength(6);
		expect(within(grid).getByRole('gridcell', { selected: true })).toBe(cell('A1'));
		expect(cell('A1')).toHaveAttribute('tabindex', '0');
		expect(cell('B1')).toHaveAttribute('tabindex', '-1');
		expect(screen.getByRole('status')).toHaveAttribute('aria-live', 'polite');
		expect(screen.getByRole('status')).toHaveTextContent('Sales · A1');
		expect(screen.getByText('Calculation · auto')).toBeInTheDocument();
	});

	it('switches cached values to formulas while preserving spill and error feedback', async () => {
		const { rerender, onChange } = setup();
		for (const error of ['#SPILL!', '#REF!', '#DIV/0!', '#VALUE!']) {
			expect(screen.getByText(error)).toBeInTheDocument();
		}
		expect(cell('B1')).toHaveTextContent('24');
		expect(cell('B1')).toHaveAccessibleDescription('Spill');
		await fireEvent.click(cell('B1'));
		expect(editor()).toHaveValue('=A1*2');
		const toggle = button('Show formulas');
		await fireEvent.click(toggle);
		expect(toggle).toHaveAttribute('aria-pressed', 'true');
		expect(cell('B1')).toHaveTextContent('=A1*2');
		expect(cell('C1')).toHaveTextContent('=SEQUENCE(3)');
		expect(cell('C1')).toHaveAccessibleDescription('#SPILL!');
		await fireEvent.click(toggle);
		expect(cell('B1')).toHaveTextContent('24');
		for (const calculationMode of ['manual', 'iterative'] as const) {
			await rerender({ calculationMode });
			expect(screen.getByText('Calculation · ' + calculationMode)).toBeInTheDocument();
		}
		expect(onChange).not.toHaveBeenCalled();
	});

	it('refreshes calculated values without losing the active sheet, selection or formula view', async () => {
		const { rerender, onChange } = setup();
		await fireEvent.click(screen.getByRole('tab', { name: 'Costs' }));
		await fireEvent.click(cell('B2'));
		await fireEvent.click(button('Show formulas'));

		const refreshed = workbook();
		refreshed[1].cells.B2 = { formula: '=2*3', value: 6 };
		await rerender({ initialSheets: refreshed });
		expect(screen.getByRole('tab', { selected: true })).toHaveTextContent('Costs');
		expect(cell('B2')).toHaveAttribute('aria-selected', 'true');
		expect(button('Show formulas')).toHaveAttribute('aria-pressed', 'true');
		expect(cell('B2')).toHaveTextContent('=2*3');
		await fireEvent.click(button('Show formulas'));
		expect(cell('B2')).toHaveTextContent('6');

		await rerender({ initialSheets: [...refreshed].reverse() });
		expect(screen.getByRole('tab', { selected: true })).toHaveTextContent('Costs');
		expect(cell('B2')).toHaveAttribute('aria-selected', 'true');
		expect(onChange).not.toHaveBeenCalled();
	});

	it('resets the view when a different workbook reuses sheet IDs', async () => {
		const { rerender, onChange } = setup();
		await fireEvent.click(screen.getByRole('tab', { name: 'Costs' }));
		await fireEvent.click(cell('B2'));
		await fireEvent.click(button('Show formulas'));
		await enter(editor(), 'old draft');
		await rerender({ workbookId: 'replacement', initialSheets: workbook() });
		expect(screen.getByRole('tab', { selected: true })).toHaveTextContent('Sales');
		expect(cell('A1')).toHaveAttribute('aria-selected', 'true');
		expect(editor()).toHaveValue('12');
		expect(button('Show formulas')).toHaveAttribute('aria-pressed', 'false');
		expect(onChange).not.toHaveBeenCalled();
	});

	it('moves focus, edits on Enter or Space, cancels on Escape and commits on Tab or Enter', async () => {
		const { onChange, initialSheets } = setup();
		await fireEvent.keyDown(cell('A1'), { key: 'ArrowRight' });
		expect(cell('B1')).toHaveFocus();
		await fireEvent.keyDown(cell('B1'), { key: 'Enter' });
		expect(editor()).toHaveFocus();
		await enter(editor(), 'discard');
		await fireEvent.keyDown(editor(), { key: 'Escape' });
		expect(cell('B1')).toHaveFocus();
		expect(editor()).toHaveValue('=A1*2');
		expect(onChange).not.toHaveBeenCalled();

		await fireEvent.keyDown(cell('B1'), { key: ' ' });
		await enter(editor(), '=A1+1');
		await fireEvent.keyDown(editor(), { key: 'Tab' });
		expect(cell('C1')).toHaveFocus();
		expect(cell('B1')).toHaveTextContent('Pending');
		expect(cell('B1')).not.toHaveTextContent('Spill');
		expect(onChange).toHaveBeenCalledWith({
			type: 'edit', sheetId: 'sales', address: 'B1', cell: { formula: '=A1+1' }
		});
		expect(initialSheets[0].cells.B1.value).toBe(24);

		await fireEvent.keyDown(cell('C1'), { key: 'Enter' });
		await enter(editor(), 'updated');
		await fireEvent.keyDown(editor(), { key: 'Enter' });
		expect(cell('C1')).toHaveTextContent('updated');
		expect(cell('C1')).not.toHaveTextContent('#SPILL!');
		expect(cell('C2')).toHaveFocus();
		expect(await fireEvent.keyDown(cell('C2'), { key: 'Tab' })).toBe(true);
		await fireEvent.keyDown(cell('C2'), { key: 'Tab', shiftKey: true });
		expect(cell('B2')).toHaveFocus();
		expect(onChange).toHaveBeenCalledTimes(2);
	});

	it('applies or discards text, clears cells and treats markup as text', async () => {
		const { onChange } = setup();
		await fireEvent.dblClick(cell('A1'));
		await enter(editor(), 'discard');
		await fireEvent.click(button('Cancel'));
		expect(cell('A1')).toHaveTextContent('12');
		await enter(editor(), '<b>Budget</b>');
		await fireEvent.click(button('Apply'));
		expect(cell('A1')).toHaveTextContent('<b>Budget</b>');
		expect(cell('A1').querySelector('b')).toBeNull();
		await enter(editor(), '');
		await fireEvent.click(button('Apply'));
		expect(cell('A1')).toHaveAccessibleName('A1');
		expect(cell('A1').textContent?.trim()).toBe('');
		expect(editor()).toHaveValue('');
		expect(onChange).toHaveBeenLastCalledWith({ type: 'edit', sheetId: 'sales', address: 'A1', cell: null });
	});

	it('keeps edits and selection when the window is resized and lets Tab pass through an idle editor', async () => {
		const { rerender, onChange } = setup();
		expect(await fireEvent.keyDown(editor(), { key: 'Tab' })).toBe(true);
		await fireEvent.click(cell('B2'));
		await enter(editor(), 'saved');
		await fireEvent.click(button('Apply'));
		await rerender({ rows: 3, columns: 4 });
		expect(screen.getAllByRole('gridcell')).toHaveLength(12);
		expect(cell('B2')).toHaveAttribute('aria-selected', 'true');
		expect(cell('B2')).toHaveTextContent('saved');
		expect(onChange).toHaveBeenCalledOnce();
	});

	it('rejects malformed, qualified and out-of-bounds references without moving or writing', async () => {
		const { onChange } = setup();
		const reference = screen.getByRole('textbox', { name: 'Cell reference' });
		for (const value of ['', ' A1', 'A1 ', 'a1', 'A0', 'A01', '1A', '$A$1', 'A1:B2', 'Sheet!A1', 'XFE1', 'A1048577']) {
			await enter(reference, value);
			await fireEvent.click(button('Go'));
			expect(reference).toHaveAttribute('aria-invalid', 'true');
			expect(reference).toHaveAccessibleDescription(screen.getByRole('alert').textContent ?? '');
			expect(cell('A1')).toHaveAttribute('aria-selected', 'true');
		}
		expect(parseCellReference('A1\n')).toBeNull();
		await fireEvent.keyDown(reference, { key: 'Escape' });
		expect(reference).toHaveValue('A1');
		expect(screen.queryByRole('alert')).toBeNull();
		expect(onChange).not.toHaveBeenCalled();
	});

	it('pages across Z and clamps both coordinates at the last Excel address', async () => {
		setup();
		const reference = screen.getByRole('textbox', { name: 'Cell reference' });
		await enter(reference, 'Z1');
		await fireEvent.click(button('Go'));
		await fireEvent.keyDown(cell('Z1'), { key: 'ArrowRight' });
		expect(cell('AA1')).toHaveFocus();
		await enter(reference, 'XFD1048576');
		await fireEvent.click(button('Go'));
		await fireEvent.keyDown(cell('XFD1048576'), { key: 'ArrowRight' });
		await fireEvent.keyDown(cell('XFD1048576'), { key: 'ArrowDown' });
		expect(cell('XFD1048576')).toHaveFocus();
		expect(cell('XFD1048576')).toHaveTextContent('Last cell');
		expect(screen.getAllByRole('gridcell')).toHaveLength(6);
	});

	it('commits to the original sheet, roves tabs and validates a new sheet name', async () => {
		const { onChange } = setup();
		await enter(editor(), 'North');
		const sales = screen.getByRole('tab', { name: 'Sales' });
		expect(await fireEvent.keyDown(sales, { key: 'ArrowLeft', altKey: true })).toBe(true);
		expect(await fireEvent.keyDown(sales, { key: 'ArrowRight', isComposing: true })).toBe(true);
		expect(sales).toHaveAttribute('aria-selected', 'true');
		await fireEvent.keyDown(sales, { key: 'ArrowRight' });
		expect(screen.getByRole('tab', { name: 'Costs' })).toHaveFocus();
		expect(cell('A1')).toHaveTextContent('0');
		expect(onChange).toHaveBeenCalledWith({
			type: 'edit', sheetId: 'sales', address: 'A1', cell: { value: 'North' }
		});
		await fireEvent.click(button('Add sheet'));
		expect(screen.getByRole('tab', { name: 'Sheet3', selected: true })).toHaveFocus();
		expect(onChange).toHaveBeenCalledWith({ type: 'add', sheetId: 'sheet-3', name: 'Sheet3' });
		const rename = button('Rename sheet');
		rename.focus();
		await fireEvent.click(rename);
		const dialog = screen.getByRole('dialog', { name: 'Rename sheet' });
		expect(dialog).toHaveAttribute('aria-modal', 'true');
		const input = within(dialog).getByRole('textbox', { name: 'Sheet name' });
		for (const invalid of [' ', 'sales', 'Bad/name', 'A'.repeat(32), 'History', "'Budget"]) {
			await enter(input, invalid);
			await fireEvent.click(button('Rename'));
			expect(input).toHaveAttribute('aria-invalid', 'true');
			expect(input).toHaveAccessibleDescription();
		}
		await fireEvent.keyDown(input, { key: 'Escape' });
		expect(rename).toHaveFocus();
		expect(onChange).toHaveBeenCalledTimes(2);
		await fireEvent.click(rename);
		await enter(screen.getByRole('textbox', { name: 'Sheet name' }), ' Budget ');
		await fireEvent.click(button('Rename'));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(onChange).toHaveBeenLastCalledWith({ type: 'rename', sheetId: 'sheet-3', name: 'Budget' });
		await fireEvent.keyDown(screen.getByRole('tab', { name: 'Budget' }), { key: 'Home' });
		expect(cell('A1')).toHaveTextContent('North');
	});

	it('drops drafts on a live lock but keeps navigation and formula inspection available', async () => {
		const { onChange, rerender } = setup();
		await enter(editor(), 'unsaved');
		await rerender({ readOnly: true });
		expect(screen.getByText(/Read-only workbook/)).toBeInTheDocument();
		expect(screen.getByRole('grid')).toHaveAttribute('aria-readonly', 'true');
		expect(editor()).toHaveAttribute('readonly');
		expect(editor()).toHaveValue('12');
		for (const label of ['Apply', 'Add sheet', 'Rename sheet']) expect(button(label)).toBeDisabled();
		await fireEvent.keyDown(cell('A1'), { key: 'Enter' });
		await fireEvent.keyDown(cell('A1'), { key: 'ArrowRight' });
		await fireEvent.click(button('Show formulas'));
		expect(cell('B1')).toHaveTextContent('=A1*2');
		await rerender({ readOnly: false });
		expect(button('Apply')).toBeDisabled();
		expect(onChange).not.toHaveBeenCalled();
	});

	it('keeps the cell reference and rename drafts across calculation mode changes', async () => {
		const { rerender, onChange } = setup();
		const reference = screen.getByRole('textbox', { name: 'Cell reference' });
		await enter(reference, 'B2');
		await rerender({ calculationMode: 'manual' });
		expect(reference).toHaveValue('B2');
		await fireEvent.click(button('Rename sheet'));
		await enter(screen.getByRole('textbox', { name: 'Sheet name' }), 'Budget');
		await rerender({ calculationMode: 'auto' });
		expect(screen.getByRole('textbox', { name: 'Sheet name' })).toHaveValue('Budget');
		expect(onChange).not.toHaveBeenCalled();
	});

	it('discards a pending rename when a replacement workbook arrives', async () => {
		const { onChange, rerender } = setup();
		await fireEvent.click(button('Rename sheet'));
		await enter(screen.getByRole('textbox', { name: 'Sheet name' }), 'Old draft');
		await rerender({ initialSheets: [] });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByRole('tab', { name: 'Sheet1', selected: true })).toBeInTheDocument();
		expect(editor()).toHaveValue('');
		expect(onChange).not.toHaveBeenCalled();
	});

	it('removes sheet data and the open dialog immediately on revocation', async () => {
		const { onChange, rerender } = setup();
		await fireEvent.click(button('Rename sheet'));
		await rerender({ revoked: true });
		expect(screen.getByRole('alert')).toHaveTextContent('Access revoked');
		expect(screen.getByRole('alert')).not.toHaveClass('lock');
		expect(screen.queryByRole('grid')).toBeNull();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByText('Sales')).toBeNull();
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(onChange).not.toHaveBeenCalled();
	});
});
