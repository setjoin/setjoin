import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick, type ComponentProps } from 'svelte';
import XlsxPivotBuilderPanel, { type PivotAggregation, type PivotLayout, type PivotSource } from './XlsxPivotBuilderPanel.svelte';

const source = { name: 'Orders', fields: ['Region', 'Month', 'Sales', 'Units', 'Channel'], rowCount: 24 };
const initialLayout: PivotLayout = {
	pages: ['Channel'], columns: ['Month'], rows: ['Region'], values: [['Sales', 'AVERAGE']]
};

function setup(overrides: Partial<ComponentProps<typeof XlsxPivotBuilderPanel>> = {}) {
	const panelProps = {
		source, mode: 'inline' as const,
		onSave: vi.fn(), onRefresh: vi.fn(), onCancel: vi.fn(),
		...overrides
	};
	return { ...render(XlsxPivotBuilderPanel, panelProps), ...panelProps };
}

const button = (name: string) => screen.getByRole('button', { name });
const zone = (name: string) => screen.getByRole('region', { name });
const picker = (name: string) => screen.getByRole('combobox', { name: `Aggregation for ${name}` });
const search = () => screen.getByRole('searchbox', { name: 'Search fields' });
const status = () => screen.getByRole('status');

// Match OfficeEntry's native button activation in jsdom.
async function activate(control: HTMLElement, key: 'Enter' | ' ') {
	expect(control).toBeInstanceOf(HTMLButtonElement);
	control.focus();
	expect(control).toHaveFocus();
	if (!await fireEvent.keyDown(control, { key })) return;
	if (key === ' ' && !await fireEvent.keyUp(control, { key })) return;
	await fireEvent.click(control);
}

describe('XlsxPivotBuilderPanel', () => {
	it('names the inline panel, source, field controls, areas and empty-layout requirement', () => {
		setup();
		expect(screen.getByRole('complementary', { name: 'Pivot table fields' })).toHaveTextContent('Orders');
		expect(screen.getByText('Up to date')).toBeVisible();
		expect(status()).toHaveAttribute('aria-live', 'polite');
		expect(status()).toHaveAttribute('aria-atomic', 'true');
		expect(search()).toHaveAccessibleName('Search fields');
		expect(within(screen.getByRole('group', { name: 'Source fields' })).getAllByRole('button')).toHaveLength(5);
		for (const name of ['Filters', 'Columns', 'Rows', 'Values']) {
			expect(within(zone(name)).getByRole('button', { name: `Move Region to ${name}` })).toBeEnabled();
		}
		expect(button('Save')).toBeDisabled();
		expect(button('Save')).toHaveAccessibleDescription('Add at least one field to Values.');
	});

	it('moves a field without duplicating it, filters the list only and restores focus after removal', async () => {
		setup();
		await fireEvent.click(button('Move Region to Filters'));
		expect(button('Move Region to Filters')).toBeDisabled();
		await fireEvent.click(button('Move Region to Rows'));
		expect(status()).toHaveTextContent('Region moved to Rows.');
		expect(within(zone('Filters')).queryByText('Region')).toBeNull();
		await fireEvent.input(search(), { target: { value: ' sAL ' } });
		expect(screen.getByText('1 of 5 fields')).toBeVisible();
		expect(button('Sales')).toHaveAttribute('aria-pressed', 'true');
		expect(within(zone('Rows')).getByText('Region')).toBeVisible();
		await fireEvent.click(button('Move Sales to Values'));
		expect(button('Save')).toBeEnabled();
		await fireEvent.input(search(), { target: { value: 'missing' } });
		expect(screen.getByText('No matching fields.')).toBeVisible();
		expect(button('Move field to Columns')).toBeDisabled();
		await fireEvent.click(button('Remove Sales from Values'));
		expect(search()).toHaveFocus();
		expect(status()).toHaveTextContent('Sales removed from Values.');
		expect(button('Save')).toBeDisabled();
	});

	it('saves ordered placements and independent aggregations without modifying the input layout', async () => {
		const { onSave } = setup({ initialLayout });
		expect(picker('Sales')).toHaveValue('AVERAGE');
		expect(within(picker('Sales')).getAllByRole('option').map((option) => option.textContent))
			.toEqual(['SUM', 'COUNT', 'AVERAGE', 'MIN', 'MAX']);
		await fireEvent.click(button('Units'));
		await fireEvent.click(button('Move Units to Values'));
		expect(picker('Units')).toHaveValue('SUM');
		await fireEvent.change(picker('Units'), { target: { value: 'MAX' } });
		await fireEvent.change(picker('Sales'), { target: { value: 'COUNT' } });
		expect(status()).toHaveTextContent('Sales summarized by COUNT.');
		await fireEvent.click(button('Save'));
		expect(onSave).toHaveBeenCalledExactlyOnceWith({
			pages: ['Channel'], columns: ['Month'], rows: ['Region'],
			values: [['Sales', 'COUNT'], ['Units', 'MAX']]
		});
		expect(initialLayout.values).toEqual([['Sales', 'AVERAGE']]);
		expect(status()).toHaveTextContent('Pivot table saved.');
	});

	it('keeps the search and selection when the parent publishes the saved layout before resolving', async () => {
		let finish!: () => void;
		const save = new Promise<void>((resolve) => { finish = resolve; });
		const { rerender } = setup({
			initialLayout,
			onSave: async (layout) => {
				await rerender({ initialLayout: layout });
				await save;
			}
		});
		await fireEvent.input(search(), { target: { value: 's' } });
		await fireEvent.click(button('Units'));
		await fireEvent.click(button('Move Units to Rows'));
		await fireEvent.click(button('Save'));
		expect(status()).toHaveTextContent('Saving pivot table');
		expect(button('Save')).toBeDisabled();
		finish();
		await screen.findByText('Pivot table saved.');
		expect(search()).toHaveValue('s');
		expect(button('Units Rows')).toHaveAttribute('aria-pressed', 'true');
		expect(button('Save')).toBeEnabled();
	});

	it('resets for a different layout and ignores completion of the superseded save', async () => {
		let finish!: () => void;
		const save = new Promise<void>((resolve) => { finish = resolve; });
		const { rerender } = setup({ initialLayout, onSave: () => save });
		await fireEvent.input(search(), { target: { value: 's' } });
		await fireEvent.change(picker('Sales'), { target: { value: 'MAX' } });
		await fireEvent.click(button('Save'));
		await rerender({ initialLayout: { ...initialLayout, values: [['Sales', 'MIN']] } });
		expect(search()).toHaveValue('');
		expect(picker('Sales')).toHaveValue('MIN');
		expect(button('Save')).toBeEnabled();
		finish();
		await save;
		await tick();
		expect(status()).not.toHaveTextContent('Pivot table saved.');
	});

	it('supports arrow navigation, native activation, search Escape and modal Escape', async () => {
		const { onCancel } = setup({ mode: 'overlay' });
		const dialog = screen.getByRole('dialog', { name: 'Pivot table fields' });
		expect(dialog).toHaveAttribute('aria-modal', 'true');
		expect(dialog).toHaveFocus();
		await fireEvent.keyDown(search(), { key: 'ArrowDown' });
		expect(button('Region')).toHaveFocus();
		await fireEvent.keyDown(button('Region'), { key: 'ArrowUp' });
		expect(button('Channel')).toHaveFocus();
		await fireEvent.keyDown(button('Channel'), { key: 'Home' });
		await fireEvent.keyDown(button('Region'), { key: 'ArrowDown' });
		expect(button('Month')).toHaveFocus();
		await activate(button('Month'), ' ');
		await activate(button('Move Month to Columns'), 'Enter');
		expect(within(zone('Columns')).getByText('Month')).toBeVisible();
		expect(button('Month Columns')).toHaveFocus();
		await fireEvent.input(search(), { target: { value: 'Month' } });
		await fireEvent.keyDown(search(), { key: 'Escape' });
		expect(search()).toHaveValue('');
		expect(onCancel).not.toHaveBeenCalled();
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		expect(onCancel).toHaveBeenCalledOnce();
	});

	it('accepts local drags and ignores drops with no active source field', async () => {
		setup();
		await fireEvent.drop(zone('Values'));
		expect(screen.queryByRole('combobox')).toBeNull();
		await fireEvent.dragStart(button('Sales'));
		await fireEvent.dragOver(zone('Values'));
		await fireEvent.drop(zone('Values'));
		expect(picker('Sales')).toHaveValue('SUM');
		await fireEvent.drop(zone('Rows'));
		expect(within(zone('Rows')).queryByText('Sales')).toBeNull();
	});

	it.each<[PivotSource | null, string]>([
		[null, 'Select a valid worksheet range or table.'],
		[{ ...source, name: null as unknown as string }, 'Select a valid worksheet range or table.'],
		[{ ...source, valid: 'false' as unknown as boolean }, 'Select a valid worksheet range or table.'],
		[{ ...source, valid: false }, 'Select a valid worksheet range or table.'],
		[{ ...source, fields: [] }, 'Select a source with headers and data rows.'],
		[{ ...source, fields: 'Sales' as unknown as string[] }, 'Select a source with headers and data rows.'],
		[{ ...source, rowCount: 0 }, 'Select a source with headers and data rows.'],
		[{ ...source, rowCount: 100_001 }, 'Select a smaller source'],
		[{ ...source, fields: ['Sales'].concat(Array<string>(1)) }, 'unique, non-empty header'],
		[{ ...source, fields: ['Sales', null as unknown as string] }, 'unique, non-empty header'],
		[{ ...source, fields: ['Sales', ' sales '] }, 'unique, non-empty header'],
		[{ ...source, fields: ['Sales', ' '] }, 'unique, non-empty header']
	])('guards an unavailable or invalid source %#', (invalid, message) => {
		setup({ source: invalid });
		expect(status()).toHaveTextContent(message);
		expect(screen.queryByRole('searchbox')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Refresh' })).toBeNull();
		expect(screen.queryByRole('button', { name: 'Save' })).toBeNull();
		expect(button('Cancel')).toBeEnabled();
	});

	it('blocks an unsupported imported aggregation until the layout is replaced', async () => {
		const { rerender, onSave } = setup({
			initialLayout: { ...initialLayout, values: [['Sales', 'PRODUCT' as PivotAggregation]] }
		});
		expect(status()).toHaveTextContent('unsupported aggregation');
		expect(screen.queryByRole('button', { name: 'Save' })).toBeNull();
		expect(onSave).not.toHaveBeenCalled();
		await rerender({ initialLayout });
		expect(picker('Sales')).toHaveValue('AVERAGE');
		await fireEvent.click(button('Save'));
		expect(onSave).toHaveBeenCalledExactlyOnceWith(initialLayout);
	});

	it('discards drafts on a source switch and reports missing bound headers', async () => {
		const { rerender } = setup();
		await fireEvent.click(button('Move Region to Values'));
		await rerender({ source: { ...source, name: 'Other table' } });
		expect(button('Save')).toBeDisabled();
		expect(screen.queryByRole('combobox')).toBeNull();
		await rerender({ initialLayout, source: { ...source, fields: ['Sales'] } });
		expect(status()).toHaveTextContent('Source headers changed');
	});

	it('prevents overlapping submissions, preserves edits on failure and waits for workbook freshness', async () => {
		let finish!: () => void;
		const refresh = vi.fn().mockRejectedValueOnce(new Error('private details'))
			.mockImplementationOnce(() => new Promise<void>((resolve) => { finish = resolve; }));
		const { rerender, onSave } = setup({ initialLayout, stale: true, onRefresh: refresh });
		expect(screen.getByText('Source changed')).toBeVisible();
		await fireEvent.change(picker('Sales'), { target: { value: 'MIN' } });
		await fireEvent.click(button('Refresh'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not refresh the pivot table.');
		expect(screen.queryByText(/private details/)).toBeNull();
		await fireEvent.click(button('Refresh'));
		expect(status()).toHaveTextContent('Refreshing pivot table');
		expect(picker('Sales')).toBeDisabled();
		await fireEvent.click(button('Refresh'));
		await fireEvent.click(button('Save'));
		expect(refresh).toHaveBeenCalledTimes(2);
		expect(onSave).not.toHaveBeenCalled();
		finish();
		await screen.findByText('Refresh completed.');
		expect(screen.getByText('Source changed')).toBeVisible();
		await rerender({ stale: false });
		expect(screen.getByText('Up to date')).toBeVisible();
		expect(picker('Sales')).toHaveValue('MIN');
	});

	it('keeps read-only inspection available and hides the entire source when revoked', async () => {
		const { rerender, onSave, onRefresh, onCancel } = setup({ initialLayout, readOnly: true });
		expect(status()).toHaveTextContent('Read-only');
		expect(search()).toBeEnabled();
		expect(picker('Sales')).toBeDisabled();
		for (const name of ['Move Region to Values', 'Remove Sales from Values', 'Save', 'Refresh']) {
			expect(button(name)).toBeDisabled();
			await fireEvent.click(button(name));
		}
		expect(onSave).not.toHaveBeenCalled();
		expect(onRefresh).not.toHaveBeenCalled();
		await rerender({ revoked: true, readOnly: false });
		expect(status()).toHaveTextContent('Access revoked');
		expect(screen.queryByText('Orders')).toBeNull();
		expect(screen.queryByText('Sales')).toBeNull();
		expect(screen.queryByRole('searchbox')).toBeNull();
		await fireEvent.click(button('Cancel'));
		expect(onCancel).toHaveBeenCalledOnce();
	});

	it('ignores a late save after revocation and starts a fresh draft on renewed access', async () => {
		let finish!: () => void;
		const save = new Promise<void>((resolve) => { finish = resolve; });
		const { rerender } = setup({ initialLayout, onSave: () => save });
		await fireEvent.change(picker('Sales'), { target: { value: 'MAX' } });
		await fireEvent.click(button('Save'));
		expect(status()).toHaveTextContent('Saving pivot table');
		await rerender({ revoked: true });
		await rerender({ revoked: false });
		finish();
		await save;
		expect(picker('Sales')).toHaveValue('AVERAGE');
		expect(status()).not.toHaveTextContent('Pivot table saved.');
		expect(button('Save')).toBeEnabled();
	});
});
