import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import XlsxChartInspector, { type XlsxChartConfig } from './XlsxChartInspector.svelte';

function setup(overrides: Partial<XlsxChartConfig> = {}, readOnly = false) {
	const chart: XlsxChartConfig = {
		type: 'column', title: 'Signups', subtitle: 'First quarter', legend: 'right', axis: null,
		series: [{ label: 'Online', range: 'Data!B2:B4', categories: 'Data!A2:A4', visible: true }],
		...overrides
	};
	const cells: Record<string, (number | string | null)[]> = {
		'Data!A2:A4': [1, 2, 5],
		'Data!B2:B4': [8, 12, 10],
		'Data!C2:C4': [-3, null, 6],
		"'Sam''s sales'!$A$1:$C$1": [2, 4, 7]
	};
	const readRange = vi.fn((range: string) => cells[range]);
	const onSave = vi.fn<(value: XlsxChartConfig) => Promise<void>>().mockResolvedValue(undefined);
	const onCancel = vi.fn();
	const view = render(XlsxChartInspector, { chart, readRange, onSave, onCancel, readOnly });
	return { ...view, chart, readRange, onSave, onCancel };
}

const button = (name: string) => screen.getByRole('button', { name });
const tab = (name: string) => screen.getByRole('tab', { name });
const field = (name: string) => screen.getByRole('textbox', { name });
const edit = (name: string, value: string) => fireEvent.input(field(name), { target: { value } });
const select = (name: string, value: string) =>
	fireEvent.change(screen.getByRole('combobox', { name }), { target: { value } });

// jsdom dispatches keyboard events without the browser's default button click.
async function activate(target: HTMLElement, key: 'Enter' | ' ') {
	expect(target).toBeInstanceOf(HTMLButtonElement);
	target.focus();
	if (!await fireEvent.keyDown(target, { key })) return;
	if (key === ' ' && !await fireEvent.keyUp(target, { key })) return;
	await fireEvent.click(target);
}

describe('XlsxChartInspector', () => {
	it('names the modal, live preview, legend and tabular alternative', async () => {
		setup();
		const dialog = screen.getByRole('dialog', { name: 'Chart inspector' });
		expect(dialog).toHaveAttribute('aria-modal', 'true');
		expect(dialog).toHaveFocus();
		expect(screen.getByRole('status')).toHaveAttribute('aria-live', 'polite');
		expect(screen.getByRole('status')).toHaveTextContent('1 of 1 series visible');
		const image = screen.getByRole('img', { name: /Signups.*Column chart.*First quarter/ });
		expect(image.querySelector('title')).toHaveTextContent('Signups');
		expect(screen.getByRole('list', { name: 'Chart legend' })).toHaveTextContent('Online');
		await fireEvent.click(screen.getByText('Chart data'));
		const table = screen.getByRole('table', { name: 'Chart data' });
		expect(within(table).getByRole('rowheader')).toHaveTextContent('Online');
		expect(table).toHaveTextContent('Data!B2:B4');
		expect(table).toHaveTextContent('1 · 8, 2 · 12, 5 · 10');
	});

	it.each([{ type: 'radar' }, { type: '' }, { legend: 'topRight' }])(
		'withholds preview and save for unsupported settings %o until a supported chart arrives', async settings => {
			const { chart, readRange, onSave, rerender } = setup(settings as Partial<XlsxChartConfig>);
			expect(screen.getByRole('status')).toHaveTextContent('Unsupported chart type or legend position');
			expect(screen.queryByRole('img')).toBeNull();
			expect(screen.queryByRole('button', { name: 'Save chart' })).toBeNull();
			expect(readRange).not.toHaveBeenCalled();
			expect(onSave).not.toHaveBeenCalled();
			await rerender({ chart: { ...chart, type: 'column', legend: 'right' } });
			expect(screen.getByRole('img')).toHaveAccessibleName(/Column chart/);
			expect(button('Save chart')).toBeEnabled();
		}
	);

	it('withholds range reads and save when series visibility is not a boolean', async () => {
		const series = { label: 'Online', range: 'Data!B2:B4', visible: 'false' as unknown as boolean };
		const { chart, readRange, rerender } = setup({ series: [series] });
		expect(screen.getByRole('status')).toHaveTextContent('Invalid chart series');
		expect(screen.queryByRole('img')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Save chart' })).toBeNull();
		expect(readRange).not.toHaveBeenCalled();
		await rerender({ chart: { ...chart, series: [{ ...series, visible: true }] } });
		expect(readRange).toHaveBeenCalledWith(series.range);
		expect(button('Save chart')).toBeEnabled();
	});

	it.each([
		{ title: 42 }, { subtitle: null }, { axis: { min: 1, max: null } }, { axis: { max: 10 } }
	])('rejects malformed titles or bounds before creating a chart draft %o', settings => {
		const { readRange } = setup(settings as unknown as Partial<XlsxChartConfig>);
		expect(screen.getByRole('status')).toHaveTextContent('Invalid chart titles or axis bounds');
		expect(screen.queryByRole('img')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Save chart' })).toBeNull();
		expect(readRange).not.toHaveBeenCalled();
	});

	it('keeps finite axis endpoints when rounding would overflow', () => {
		setup({ axis: { min: -Number.MAX_VALUE, max: Number.MAX_VALUE } });
		const ticks = screen.getByRole('img').querySelectorAll('text');
		expect(ticks[0]).toHaveTextContent(String(-Number.MAX_VALUE));
		expect(ticks[1]).toHaveTextContent(String(Number.MAX_VALUE));
	});

	it('updates chart geometry, titles and legend without mutating the supplied chart', async () => {
		const { chart, onSave } = setup();
		const svg = screen.getByRole('img');
		const column = svg.querySelector('rect');
		expect(Number(column?.getAttribute('width'))).toBeLessThan(Number(column?.getAttribute('height')));
		await select('Chart type', 'bar');
		const bar = svg.querySelector('rect');
		expect(Number(bar?.getAttribute('width'))).toBeGreaterThan(Number(bar?.getAttribute('height')));
		await select('Chart type', 'line');
		expect(svg.querySelectorAll('line[stroke-width="2"]')).toHaveLength(2);
		await select('Chart type', 'area');
		expect(svg.querySelectorAll('polygon')).toHaveLength(2);
		await select('Chart type', 'pie');
		expect(svg.querySelectorAll('circle[stroke-dasharray]')).toHaveLength(3);
		await fireEvent.click(tab('Axis'));
		expect(screen.getByText('Pie charts have no value axis.')).toBeVisible();
		await fireEvent.click(tab('Chart'));
		await select('Chart type', 'scatter');
		expect(Array.from(svg.querySelectorAll('circle'), p => Number(p.getAttribute('cx')))).toEqual([0, 66, 264]);
		await select('Legend position', 'hidden');
		expect(screen.queryByRole('list', { name: 'Chart legend' })).toBeNull();
		await edit('Title', '  Orders  ');
		await edit('Subtitle', 'By day');
		expect(svg).toHaveAccessibleName(/Orders.*Scatter chart.*By day/);
		await fireEvent.click(button('Save chart'));
		expect(onSave).toHaveBeenCalledWith({ ...chart, type: 'scatter', legend: 'hidden', title: 'Orders', subtitle: 'By day' });
		expect(chart.title).toBe('Signups');
	});

	it('adds a series, validates labels and lengths, then hides and removes series', async () => {
		const { chart, onSave } = setup();
		await fireEvent.click(tab('Series'));
		await activate(button('Add series'), ' ');
		const second = within(screen.getByRole('group', { name: 'Series 2' }));
		const label = second.getByLabelText('Label');
		expect(label).toHaveFocus();
		expect(label).toHaveAttribute('aria-invalid', 'true');
		expect(button('Save chart')).toBeDisabled();
		await fireEvent.input(label, { target: { value: '  ' } });
		expect(label).toHaveAccessibleDescription('Enter a name.');
		await fireEvent.input(label, { target: { value: 'Store' } });
		const range = "'Sam''s sales'!$A$1:$C$1";
		await fireEvent.input(second.getByLabelText('Values range'), { target: { value: range } });
		const categories = second.getByLabelText('Categories range');
		await fireEvent.input(categories, { target: { value: 'Data!A2:A3' } });
		expect(categories).toHaveAccessibleDescription('Match the values range length.');
		expect(button('Save chart')).toBeDisabled();
		await fireEvent.input(categories, { target: { value: 'Data!A2:A4' } });
		expect(screen.getByRole('img').querySelectorAll('rect')).toHaveLength(6);
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Visible series 1' }));
		expect(screen.getByRole('status')).toHaveTextContent('1 of 2 series visible');
		expect(screen.getByRole('img').querySelectorAll('rect')).toHaveLength(3);
		await fireEvent.click(button('Save chart'));
		expect(onSave).toHaveBeenCalledWith({ ...chart, series: [
			{ ...chart.series[0], visible: false },
			{ label: 'Store', range, categories: 'Data!A2:A4', visible: true }
		] });
		expect(chart.series[0].visible).toBe(true);
		await fireEvent.click(button('Remove series 2'));
		expect(field('Label')).toHaveFocus();
		expect(button('Save chart')).toBeDisabled();
		await fireEvent.click(button('Remove series 1'));
		expect(button('Add series')).toHaveFocus();
		expect(screen.getByRole('status')).toHaveTextContent('Add or show at least one series.');
	});

	it('rejects malformed, unqualified, reversed, rectangular and out-of-bounds references before lookup', async () => {
		const { readRange, onSave } = setup();
		await fireEvent.click(tab('Series'));
		readRange.mockClear();
		for (const range of ['B2:B4', 'Data!B0:B2', 'Data!B4:B2', 'Data!B2:C3', 'Data!XFE1:XFE3',
			'Data!B1048575:B1048577', "'[Other]Data'!B2:B4", 'Data!B2:B4+1']) {
			await edit('Values range', range);
			expect(field('Values range')).toHaveAttribute('aria-invalid', 'true');
			expect(button('Save chart')).toBeDisabled();
		}
		await fireEvent.click(button('Save chart'));
		expect(onSave).not.toHaveBeenCalled();
		expect(readRange).not.toHaveBeenCalled();
		await edit('Values range', 'Data!C2:C4');
		expect(button('Save chart')).toBeEnabled();
		expect(screen.getByRole('img').querySelectorAll('rect')).toHaveLength(2);
		await edit('Values range', 'Data!D2:D4');
		expect(screen.getByText('No numeric data to preview.')).toBeVisible();
		expect(screen.getByRole('img').querySelectorAll('rect')).toHaveLength(0);
	});

	it('enforces UTF-8 label and total point limits even for hidden series', async () => {
		const { readRange } = setup({ series: [
			{ label: 'One', range: 'Data!A1:A32768', visible: true },
			{ label: 'Two', range: 'Data!XFD1048576', visible: false }
		] });
		expect(screen.getByRole('status')).toHaveTextContent('32,768 points');
		expect(readRange).not.toHaveBeenCalled();
		await fireEvent.click(tab('Series'));
		await fireEvent.click(button('Remove series 2'));
		expect(button('Save chart')).toBeEnabled();
		expect(screen.getByText(/first 24 positions/)).toBeVisible();
		await edit('Label', '界'.repeat(342));
		expect(field('Label')).toHaveAccessibleDescription('Use at most 1,024 bytes.');
		expect(button('Save chart')).toBeDisabled();
	});

	it('guards invalid manual bounds, rescales the preview and restores automatic bounds', async () => {
		const { chart, onSave } = setup();
		await fireEvent.click(tab('Axis'));
		const auto = screen.getByRole('checkbox', { name: 'Automatic value axis' });
		expect(auto).toBeChecked();
		expect(field('Minimum')).toBeDisabled();
		await fireEvent.click(auto);
		await edit('Maximum', '8');
		for (const value of ['8', '10', '', '1e999', 'abc']) {
			await edit('Minimum', value);
			expect(field('Minimum')).toHaveAttribute('aria-invalid', 'true');
			expect(button('Save chart')).toBeDisabled();
		}
		await edit('Minimum', '9');
		expect(field('Maximum')).toHaveAccessibleDescription('Minimum must be less than maximum.');
		await edit('Minimum', '-4');
		await edit('Maximum', '20');
		const rect = screen.getByRole('img').querySelector('rect');
		expect(Number(rect?.getAttribute('height'))).toBeCloseTo(52);
		await fireEvent.click(button('Save chart'));
		expect(onSave).toHaveBeenCalledWith({ ...chart, axis: { min: -4, max: 20 } });
		await fireEvent.click(auto);
		await fireEvent.click(button('Save chart'));
		expect(onSave).toHaveBeenLastCalledWith(chart);
	});

	it('clips line segments and omits out-of-scale markers without changing the underlying values', async () => {
		setup({ type: 'line', axis: { min: 9, max: 11 } });
		const svg = screen.getByRole('img');
		expect(svg.querySelectorAll('circle')).toHaveLength(1);
		expect(svg.querySelectorAll('g[clip-path] line')).toHaveLength(2);
		await select('Chart type', 'scatter');
		expect(svg.querySelectorAll('circle')).toHaveLength(1);
		await fireEvent.click(screen.getByText('Chart data'));
		expect(screen.getByRole('table')).toHaveTextContent('1 · 8, 2 · 12, 5 · 10');
		await fireEvent.click(tab('Axis'));
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Automatic value axis' }));
		expect(svg.querySelectorAll('circle')).toHaveLength(3);
	});

	it('uses the first visible series for pie and explains unplottable values', async () => {
		setup({ type: 'pie', series: [
			{ label: 'Net', range: 'Data!C2:C4', visible: true },
			{ label: 'Gross', range: 'Data!B2:B4', visible: true }
		] });
		expect(screen.getByText(/first visible series only/)).toBeVisible();
		expect(screen.getByText('Pie charts need nonnegative values and a positive total.')).toBeVisible();
		expect(screen.getByRole('img').querySelectorAll('circle')).toHaveLength(0);
		await fireEvent.click(tab('Series'));
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Visible series 1' }));
		expect(screen.getByRole('img').querySelectorAll('circle')).toHaveLength(3);
		expect(screen.queryByText(/first visible series only/)).toBeNull();
	});

	it('moves focus through linked tabs, wraps, cancels with Escape and restores focus', async () => {
		const trigger = document.createElement('button');
		document.body.append(trigger);
		try {
			trigger.focus();
			const { onCancel, onSave, unmount } = setup();
			expect(screen.getByRole('tablist')).toHaveAccessibleName('Chart settings');
			expect(await fireEvent.keyDown(tab('Chart'), { key: 'ArrowLeft', altKey: true })).toBe(true);
			expect(await fireEvent.keyDown(tab('Chart'), { key: 'ArrowRight', isComposing: true })).toBe(true);
			expect(tab('Chart')).toHaveAttribute('aria-selected', 'true');
			await fireEvent.keyDown(tab('Chart'), { key: 'ArrowLeft' });
			expect(tab('Axis')).toHaveFocus();
			expect(tab('Axis')).toHaveAttribute('aria-selected', 'true');
			expect(tab('Axis')).toHaveAttribute('aria-controls', screen.getByRole('tabpanel').id);
			await fireEvent.keyDown(tab('Axis'), { key: 'ArrowRight' });
			expect(tab('Chart')).toHaveFocus();
			await fireEvent.keyDown(tab('Chart'), { key: 'End' });
			await fireEvent.keyDown(tab('Axis'), { key: 'Home' });
			expect(tab('Chart')).toHaveFocus();
			await activate(tab('Series'), 'Enter');
			expect(screen.getByRole('tabpanel')).toHaveAccessibleName('Series');
			await fireEvent.keyDown(field('Label'), { key: 'Escape' });
			expect(onCancel).toHaveBeenCalledOnce();
			expect(onSave).not.toHaveBeenCalled();
			unmount();
			expect(trigger).toHaveFocus();
		} finally {
			trigger.remove();
		}
	});

	it('leaves inspection available in read-only mode and suppresses workbook content on revocation', async () => {
		const { rerender, onSave, onCancel, readRange } = setup({}, true);
		expect(screen.getByRole('status')).toHaveTextContent('Read-only');
		expect(field('Title')).toBeDisabled();
		expect(screen.getByRole('combobox', { name: 'Chart type' })).toBeDisabled();
		await fireEvent.click(tab('Series'));
		expect(field('Label')).toBeDisabled();
		expect(button('Add series')).toBeDisabled();
		expect(button('Remove series 1')).toBeDisabled();
		expect(screen.getByRole('checkbox', { name: 'Visible series 1' })).toBeDisabled();
		await fireEvent.click(button('Save chart'));
		expect(onSave).not.toHaveBeenCalled();
		await rerender({ readOnly: false });
		await edit('Label', 'Private draft');
		readRange.mockClear();
		await rerender({ revoked: true });
		expect(screen.getByRole('status')).toHaveTextContent('revoked');
		expect(screen.queryByRole('img')).toBeNull();
		expect(screen.queryByRole('tablist')).toBeNull();
		expect(screen.getByRole('dialog')).not.toHaveTextContent(/Signups|Data!|Private draft/);
		expect(screen.queryByRole('button', { name: 'Save chart' })).toBeNull();
		expect(readRange).not.toHaveBeenCalled();
		await fireEvent.click(button('Done'));
		expect(onCancel).toHaveBeenCalledOnce();
	});

	it('blocks duplicate saves and retains edits after a failed save', async () => {
		const { onSave, rerender } = setup();
		let fail!: () => void;
		onSave.mockImplementationOnce(() => new Promise<void>((_, reject) => { fail = () => reject(new Error()); }));
		await edit('Title', 'Revised');
		await fireEvent.click(button('Save chart'));
		expect(button('Save chart')).toBeDisabled();
		await rerender({ readRange: () => [2, 3, 4] });
		expect(field('Title')).toHaveValue('Revised');
		expect(field('Title')).toBeDisabled();
		await fireEvent.click(button('Save chart'));
		expect(onSave).toHaveBeenCalledOnce();
		fail();
		expect(await screen.findByRole('alert')).toHaveTextContent('Try again');
		expect(field('Title')).toHaveValue('Revised');
		await fireEvent.click(button('Save chart'));
		expect(onSave).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('alert')).toBeNull();
	});
});
