import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import Panel, { type XlsxEntry } from './XlsxStructuredTablePanel.svelte';

afterEach(cleanup);

const sales: XlsxEntry = {
	kind: 'table', name: 'Sales', range: '$A$1:$C$5', headerRow: true, totalsRow: false
};
const rate: XlsxEntry = { kind: 'name', name: 'Rate', scope: 'workbook', range: 'D2' };

function mount(entries: XlsxEntry[] = [], readOnly = false) {
	const onSave = vi.fn<(next: XlsxEntry[]) => void | Promise<void>>();
	const onCancel = vi.fn();
	const view = render(Panel, { entries, readOnly, onSave, onCancel, sheetNames: ['Order log', 'Data'] });
	return { ...view, onSave, onCancel };
}

const tab = (name: string) => screen.getByRole('tab', { name });
const button = (name: string) => screen.getByRole('button', { name });
const field = (name: string) => screen.getByLabelText(name);
const input = (name: string, value: string) => fireEvent.input(field(name), { target: { value } });
const choose = (name: string, value: string) => fireEvent.change(field(name), { target: { value } });
const save = () => fireEvent.click(button('Save'));

async function invalid(name: string, message: RegExp) {
	await save();
	expect(field(name)).toHaveFocus();
	expect(field(name)).toHaveAttribute('aria-invalid', 'true');
	expect(field(name)).toHaveAccessibleDescription(message);
}

// jsdom leaves the browser's default Enter and Space button activation to the test.
async function activate(target: HTMLElement, key: 'Enter' | ' ') {
	expect(target).toBeInstanceOf(HTMLButtonElement);
	target.focus();
	if (!await fireEvent.keyDown(target, { key })) return;
	if (key === ' ' && !await fireEvent.keyUp(target, { key })) return;
	await fireEvent.click(target);
}

async function startRule(type: string) {
	await fireEvent.click(tab('Data validation'));
	await fireEvent.click(button('Add rule'));
	await input('Range', 'E2:E40');
	await choose('Rule type', type);
}

describe('Workbook structure', () => {
	it('links each tab to its panel and moves the single tab stop with arrows, Home and End', async () => {
		mount([sales, rate]);
		const list = screen.getByRole('tablist', { name: 'Workbook tools' });
		const tabs = within(list).getAllByRole('tab');
		expect(tabs).toHaveLength(3);
		expect(screen.getByRole('status')).toHaveAttribute('aria-live', 'polite');
		expect(screen.getByText('Sales')).toBeInTheDocument();
		expect(screen.queryByText('Rate')).toBeNull();
		for (const item of tabs) {
			const panel = document.getElementById(item.getAttribute('aria-controls')!);
			expect(panel).toHaveAttribute('aria-labelledby', item.id);
			expect(item.tabIndex).toBe(item === tabs[0] ? 0 : -1);
		}
		tabs[0].focus();
		expect(await fireEvent.keyDown(tabs[0], { key: 'ArrowLeft', altKey: true })).toBe(true);
		expect(await fireEvent.keyDown(tabs[0], { key: 'ArrowRight', isComposing: true })).toBe(true);
		expect(tabs[0]).toHaveAttribute('aria-selected', 'true');
		for (const [key, index] of [['ArrowLeft', 2], ['ArrowRight', 0], ['ArrowRight', 1], ['End', 2], ['Home', 0]] as const) {
			await fireEvent.keyDown(document.activeElement!, { key });
			expect(tabs[index]).toHaveFocus();
			expect(tabs[index]).toHaveAttribute('aria-selected', 'true');
			expect(tabs.filter((item) => item.tabIndex === 0)).toEqual([tabs[index]]);
			expect(screen.getByRole('tabpanel').id).toBe(tabs[index].getAttribute('aria-controls'));
		}
		await activate(tab('Defined names'), ' ');
		expect(screen.getByText('Rate')).toBeInTheDocument();
	});

	it('traps focus in the editor, cancels with Escape and discards the draft', async () => {
		const { onSave, onCancel } = mount();
		const trigger = button('Create table');
		await activate(trigger, 'Enter');
		const dialog = screen.getByRole('dialog', { name: 'Create table' });
		expect(dialog).toHaveAttribute('aria-modal', 'true');
		expect(dialog).toHaveFocus();
		await fireEvent.keyDown(dialog, { key: 'Tab', shiftKey: true });
		expect(button('Save')).toHaveFocus();
		await input('Table name', 'Discard');
		await fireEvent.keyDown(field('Table name'), { key: 'Escape' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(trigger).toHaveFocus();
		expect(onCancel).toHaveBeenCalledOnce();
		expect(onSave).not.toHaveBeenCalled();
		await fireEvent.click(trigger);
		expect(field('Table name')).toHaveValue('');
	});

	it('creates and renames a table, changing both row settings without mutating props', async () => {
		const initial = [rate];
		const { onSave, rerender } = mount(initial);
		await fireEvent.click(button('Create table'));
		expect(field('Header row')).toBeChecked();
		await input('Table name', ' Sales ');
		await input('Range', 'A1:C5');
		await save();
		expect(onSave).toHaveBeenCalledWith([rate, { ...sales, range: 'A1:C5' }]);
		expect(screen.getByRole('status')).toHaveTextContent('Changes saved.');
		await rerender({ sheetNames: ['Order log', 'Data', 'Archive'] });
		await fireEvent.click(button('Edit Sales'));
		await input('Table name', 'Revenue');
		await fireEvent.click(field('Header row'));
		await fireEvent.click(field('Totals row'));
		await save();
		expect(onSave).toHaveBeenLastCalledWith([rate, {
			kind: 'table', name: 'Revenue', range: 'A1:C5', headerRow: false, totalsRow: true
		}]);
		expect(button('Edit Revenue')).toBeEnabled();
		expect(initial).toEqual([rate]);
	});

	it('announces saves and restores delete focus when the parent publishes entries before resolving', async () => {
		const { onSave, rerender } = mount([rate]);
		onSave.mockImplementation(async (next) => {
			await rerender({ entries: next });
		});
		const status = screen.getByRole('status');
		await fireEvent.click(tab('Defined names'));
		await activate(button('Edit Rate · Workbook'), 'Enter');
		await input('Name', 'TaxRate');
		await save();
		expect(await screen.findByText('Changes saved.')).toBe(status);
		expect(screen.queryByRole('dialog')).toBeNull();

		await activate(button('Delete TaxRate · Workbook'), 'Enter');
		await activate(button('Delete'), 'Enter');
		expect(await screen.findByText('Deleted TaxRate.')).toBe(status);
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByText('TaxRate')).toBeNull();
		expect(button('Add name')).toHaveFocus();
		await rerender({ entries: [rate] });
		expect(screen.getByText('Rate')).toBeVisible();
		expect(status).toBeEmptyDOMElement();
	});

	it('rejects collisions, out-of-grid and reversed ranges, overlap and missing data rows', async () => {
		const { onSave } = mount([sales]);
		await fireEvent.click(button('Create table'));
		await input('Table name', 'SALES');
		await invalid('Table name', /already in use/);
		await input('Table name', 'Expenses');
		for (const value of ['C3:A4', 'XFE1:XFE5', 'A0:B2', 'A1:A1048577', 'A1:B3:C4', 'Data!D1:D3']) {
			await input('Range', value);
			await invalid('Range', /ordered range/);
		}
		await input('Range', 'C5:D9');
		await invalid('Range', /overlaps the table Sales/);
		await input('Range', 'XFD1048575:XFD1048576');
		await fireEvent.click(field('Totals row'));
		await invalid('Range', /at least one data row/);
		expect(onSave).not.toHaveBeenCalled();
		await fireEvent.click(field('Header row'));
		await save();
		expect(onSave).toHaveBeenCalledOnce();
	});

	it('validates identifiers, sheet references and scope, then edits and deletes the correct name', async () => {
		const { onSave } = mount([sales, rate]);
		await fireEvent.click(tab('Defined names'));
		await fireEvent.click(button('Add name'));
		for (const name of ['9bad', 'two words', 'a'.repeat(256)]) {
			await input('Name', name);
			await invalid('Name', /Start with a letter/);
		}
		for (const name of ['R1C2', 'TRUE', 'xfd1048576']) {
			await input('Name', name);
			await invalid('Name', /reserved word/);
		}
		await input('Name', 'rate');
		await invalid('Name', /already in use/);
		await choose('Scope', 'sheet');
		for (const ref of ['Missing!A1', "'[Other.xlsx]Data'!A1", '#REF!', 'A3:A2', '$B$0']) {
			await input('Refers to', ref);
			await invalid('Refers to', /worksheet in this workbook/);
		}
		expect(onSave).not.toHaveBeenCalled();
		await input('Refers to', "='Order log'!$B$2:$B$20");
		await save();
		expect(onSave).toHaveBeenCalledWith([sales, rate, {
			kind: 'name', name: 'rate', scope: 'sheet', range: "'Order log'!$B$2:$B$20"
		}]);
		expect(button('Edit Rate · Workbook')).toBeEnabled();
		await fireEvent.click(button('Edit rate · This worksheet'));
		await input('Name', 'Local_Rate');
		await input('Refers to', 'Data!D4');
		await save();
		expect(onSave).toHaveBeenLastCalledWith([sales, rate, {
			kind: 'name', name: 'Local_Rate', scope: 'sheet', range: 'Data!D4'
		}]);
		await fireEvent.click(button('Delete Local_Rate · This worksheet'));
		await fireEvent.click(button('Cancel'));
		expect(onSave).toHaveBeenCalledTimes(2);
		await fireEvent.click(button('Delete Local_Rate · This worksheet'));
		await fireEvent.click(button('Delete'));
		expect(onSave).toHaveBeenLastCalledWith([sales, rate]);
		expect(button('Add name')).toHaveFocus();
		expect(screen.queryByText('Local_Rate')).toBeNull();
	});

	it('requires a unique worksheet match for a qualified name', async () => {
		const onSave = vi.fn<(next: XlsxEntry[]) => void>();
		render(Panel, { entries: [rate], sheetNames: ['Data', 'DATA'], onSave });
		await fireEvent.click(tab('Defined names'));
		await fireEvent.click(button('Edit Rate · Workbook'));
		await input('Refers to', 'Data!A1');
		await invalid('Refers to', /worksheet in this workbook/);
		expect(onSave).not.toHaveBeenCalled();
	});

	it('checks quoted worksheet names even without a sheet list', async () => {
		const onSave = vi.fn<(next: XlsxEntry[]) => void>();
		render(Panel, { entries: [rate], onSave });
		await fireEvent.click(tab('Defined names'));
		await fireEvent.click(button('Edit Rate · Workbook'));
		for (const ref of ["'''Data'!A1", "'Data'''!A1", "'Da\tta'!A1", "'Data\u007f'!A1"]) {
			await input('Refers to', ref);
			await invalid('Refers to', /worksheet in this workbook/);
		}
		expect(onSave).not.toHaveBeenCalled();
		const range = "'O''Brien'!A1";
		await input('Refers to', range);
		await save();
		expect(onSave).toHaveBeenCalledWith([{ ...rate, range }]);
	});

	it('requires complete list items and a bounded stop message, then edits and removes a rule', async () => {
		const { onSave } = mount();
		await startRule('list');
		await input('Allowed values', 'Open, , Closed');
		await invalid('Allowed values', /empty items/);
		await input('Allowed values', 'Open, Closed');
		await invalid('Error message', /1 to 225/);
		await input('Error message', 'a'.repeat(226));
		await invalid('Error message', /1 to 225/);
		expect(onSave).not.toHaveBeenCalled();
		await input('Error message', 'Pick a status.');
		await fireEvent.click(field('Allow blank cells'));
		await save();
		expect(onSave).toHaveBeenCalledWith([{
			kind: 'rule', range: 'E2:E40', criteria: { type: 'list', values: ['Open', 'Closed'] },
			errorMessage: 'Pick a status.', allowBlank: true
		}]);
		await fireEvent.click(button('Edit List · E2:E40'));
		expect(field('Allowed values')).toHaveValue('Open, Closed');
		await input('Range', 'F2:F5');
		await save();
		await fireEvent.click(button('Delete List · F2:F5'));
		await fireEvent.click(button('Delete'));
		expect(onSave).toHaveBeenLastCalledWith([]);
	});

	it('accepts finite ordered decimal bounds only', async () => {
		const { onSave } = mount();
		await startRule('number');
		await input('Minimum', '0x10');
		await invalid('Minimum', /finite minimum/);
		await input('Minimum', '-1.5');
		await input('Maximum', '1e900');
		await invalid('Maximum', /finite maximum/);
		await input('Maximum', '-2');
		await invalid('Maximum', /at least the minimum/);
		expect(onSave).not.toHaveBeenCalled();
		await input('Maximum', '0');
		await input('Error message', 'Outside the interval.');
		await save();
		expect(onSave.mock.calls[0][0][0]).toMatchObject({ criteria: { type: 'number', min: -1.5, max: 0 } });
	});

	it('checks calendar dates, leap days and date order without timezone conversion', async () => {
		const { onSave } = mount();
		await startRule('date');
		await input('Start date', '2025-02-29');
		await invalid('Start date', /real start date/);
		await input('Start date', '2024-02-29');
		await input('End date', '2024-04-31');
		await invalid('End date', /real end date/);
		await input('End date', '2024-02-28');
		await invalid('End date', /on or after/);
		expect(onSave).not.toHaveBeenCalled();
		await input('End date', '2024-03-01');
		await input('Error message', 'Outside the reporting period.');
		await save();
		expect(onSave.mock.calls[0][0][0]).toMatchObject({
			criteria: { type: 'date', min: '2024-02-29', max: '2024-03-01' }
		});
	});

	it('distinguishes comparison operators from quoted text and sheet names', async () => {
		const { onSave } = mount();
		await startRule('custom');
		await input('Error message', 'Check the value.');
		await input('Formula', '=E2==3');
		await invalid('Formula', /operator/);
		await input('Formula', "=E2='text'");
		await invalid('Formula', /quotation/);
		expect(onSave).not.toHaveBeenCalled();
		const formula = "=AND(E2=\"==\",'Order log'!A1=3)";
		await input('Formula', formula);
		await save();
		expect(onSave.mock.calls[0][0][0]).toMatchObject({ criteria: { type: 'custom', formula } });
	});

	it('checks custom formula structure and passes the condition as text', async () => {
		const { onSave } = mount();
		await startRule('custom');
		await input('Formula', 'E2>0');
		await invalid('Formula', /Start with =/);
		await input('Formula', '=AND(E2>0');
		await invalid('Formula', /parenthesis/);
		await input('Formula', '=E2>');
		await invalid('Formula', /operator/);
		await input('Formula', '=[Other.xlsx]Data!D4');
		await invalid('Formula', /in this workbook/);
		await input('Formula', `='A"'!A1+'[Other.xlsx]Data'!B2+'B"'!C3`);
		await invalid('Formula', /in this workbook/);
		await input('Formula', `='A"'!A1+SUM('B"'!C3`);
		await invalid('Formula', /parenthesis/);
		expect(onSave).not.toHaveBeenCalled();
		const formula = '=AND(E2>0,E2<10)';
		await input('Formula', formula);
		await input('Error message', 'Choose a value between 0 and 10.');
		await save();
		expect(onSave.mock.calls[0][0][0]).toMatchObject({ criteria: { type: 'custom', formula } });
		expect(screen.getByText(formula)).toBeInTheDocument();
	});

	it('keeps tabs usable in read-only mode, drops open drafts and hides revoked content', async () => {
		const { onSave, rerender } = mount([sales, rate]);
		await fireEvent.click(button('Edit Sales'));
		await input('Table name', 'Unsaved');
		await rerender({ readOnly: true });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(button('Edit Sales')).toBeDisabled();
		expect(button('Create table')).toBeDisabled();
		await fireEvent.click(tab('Defined names'));
		expect(button('Delete Rate · Workbook')).toBeDisabled();
		expect(screen.getByRole('tabpanel')).toHaveAttribute('tabindex', '0');
		expect(button('Add name')).toBeDisabled();
		await fireEvent.click(tab('Data validation'));
		expect(button('Add rule')).toBeDisabled();
		expect(screen.getByRole('status')).toHaveTextContent('Read-only');
		await rerender({ revoked: true, readOnly: false });
		expect(screen.getByRole('status')).toHaveTextContent('access revoked');
		expect(screen.queryByRole('tablist')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(onSave).not.toHaveBeenCalled();
	});

	it('drops a stale draft when a new worksheet snapshot replaces the original', async () => {
		const { rerender, onSave } = mount([sales]);
		await fireEvent.click(button('Edit Sales'));
		await input('Table name', 'Draft');
		await rerender({ entries: [{ ...sales, name: 'Archive' }] });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(button('Edit Archive')).toBeEnabled();
		expect(onSave).not.toHaveBeenCalled();
	});

	it('retires an in-flight deletion when a different worksheet replaces its snapshot', async () => {
		const { rerender, onSave } = mount([rate]);
		const status = screen.getByRole('status');
		const pending = Promise.withResolvers<void>();
		onSave.mockReturnValueOnce(pending.promise);
		await fireEvent.click(tab('Defined names'));
		await fireEvent.click(button('Delete Rate · Workbook'));
		await fireEvent.click(button('Delete'));
		expect(onSave).toHaveBeenCalledExactlyOnceWith([]);

		await rerender({ entries: [{ ...rate, name: 'Budget' }] });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(button('Edit Budget · Workbook')).toBeEnabled();
		await fireEvent.click(button('Edit Budget · Workbook'));
		await input('Name', 'NewBudget');
		pending.resolve();
		await pending.promise;
		await tick();
		expect(field('Name')).toHaveValue('NewBudget');
		expect(status).toBeEmptyDOMElement();
		expect(button('Save')).toBeEnabled();
	});

	it('keeps failed edits for retry and prevents duplicate saves or stale success after revocation', async () => {
		const { onSave, rerender } = mount([sales]);
		onSave.mockRejectedValueOnce(new Error('internal detail'));
		await fireEvent.click(button('Edit Sales'));
		await input('Table name', 'Orders');
		await save();
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not save changes');
		expect(field('Table name')).toHaveValue('Orders');
		let finish!: () => void;
		onSave.mockImplementationOnce(() => new Promise<void>((resolve) => { finish = resolve; }));
		await save();
		expect(button('Saving…')).toBeDisabled();
		expect(field('Table name')).toBeDisabled();
		await fireEvent.submit(field('Table name').closest('form')!);
		expect(onSave).toHaveBeenCalledTimes(2);
		await rerender({ revoked: true });
		expect(screen.queryByText('Sales')).toBeNull();
		expect(screen.queryByRole('dialog')).toBeNull();
		finish();
		await rerender({ revoked: false });
		expect(button('Edit Sales')).toBeEnabled();
		expect(screen.queryByText('Orders')).toBeNull();
		expect(screen.getByRole('status')).not.toHaveTextContent('Changes saved');
	});
});
