import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import GridPivotPanel from './GridPivotPanel.svelte';
import type { GridPivotConfig, PivotWorkbook } from './validator';

const config: GridPivotConfig = {
	source: 'Sales!A1:D20', output: 'Report!A1:D6',
	row: 'Dept', column: 'When', grouping: 'month', filter: '',
	value: 'Amount', aggregation: 'SUM',
	chartValues: 'Report!B2:B6', chartCategories: 'Report!A2:A6'
};
const workbook: PivotWorkbook = {
	sheets: ['Sales', 'Report'],
	sources: [
		{ range: config.source, fields: ['Dept', 'When', 'Amount', 'Region'] },
		{ range: 'Sales!F1:H8', fields: ['Dept', 'When', 'Units'] }
	]
};

function setup() {
	const onApply = vi.fn<(next: GridPivotConfig) => void | Promise<void>>();
	return { ...render(GridPivotPanel, { workbook, config, onApply }), onApply };
}

const status = () => screen.getByRole('status');
const action = () => screen.getByRole('button');
const select = (name: string) => screen.getByRole('combobox', { name });
const range = (name: string) => screen.getByRole('textbox', { name });
const network = vi.fn();

beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
});

afterEach(() => {
	try {
		cleanup();
		setLocale('en');
		expect(network).not.toHaveBeenCalled();
	} finally {
		vi.unstubAllGlobals();
	}
});

describe('GridPivotPanel', () => {
	it('applies an edited monthly layout and linked series as an independent snapshot', async () => {
		const { onApply } = setup();
		const live = status();
		expect(live).toHaveAttribute('aria-live', 'polite');
		expect(live).toHaveAttribute('aria-atomic', 'true');
		expect(live).toHaveTextContent('Ready to apply');
		expect(select('Group columns by')).toHaveDisplayValue('Month');
		await fireEvent.change(select('Filter'), { target: { value: 'Region' } });
		await fireEvent.change(select('Summarize by'), { target: { value: 'AVERAGE' } });
		await fireEvent.input(range('Chart values'), { target: { value: 'Report!C2:C6' } });
		expect(live).toHaveTextContent('Average (Amount)');
		expect(live).toHaveTextContent('Report!C2:C6');
		expect(action()).toHaveAccessibleName('Apply settings');
		await fireEvent.click(action());
		expect(onApply).toHaveBeenCalledExactlyOnceWith({
			...config, filter: 'Region', aggregation: 'AVERAGE', chartValues: 'Report!C2:C6'
		});
		expect(config.aggregation).toBe('SUM');
		expect(status()).toBe(live);
		expect(live).toHaveTextContent('Settings applied.');
		expect(action()).toBeDisabled();
		await fireEvent.change(select('Rows'), { target: { value: 'Region' } });
		expect(live).toHaveTextContent('already in use');
		await fireEvent.change(select('Filter'), { target: { value: '' } });
		expect(action()).toBeEnabled();
	});

	it('blocks circular output, broken references and mismatched category counts until repaired', async () => {
		const { onApply } = setup();
		const live = status();
		const output = range('Pivot output range');
		await fireEvent.input(output, { target: { value: 'Sales!D20:H25' } });
		expect(output).toHaveAttribute('aria-invalid', 'true');
		expect(output).toHaveAccessibleDescription(/Circular reference/);
		expect(action()).toBeDisabled();
		await fireEvent.click(action());
		await fireEvent.input(output, { target: { value: config.output } });
		const categories = range('Category labels (optional)');
		await fireEvent.input(categories, { target: { value: 'Missing!A2:A6' } });
		expect(live).toHaveTextContent('Broken reference');
		expect(categories).toHaveAttribute('aria-describedby', live.id);
		await fireEvent.input(categories, { target: { value: 'Report!A2:A4' } });
		expect(live).toHaveTextContent('one category label for each chart value');
		expect(action()).toBeDisabled();
		await fireEvent.click(action());
		expect(onApply).not.toHaveBeenCalled();
		await fireEvent.input(categories, { target: { value: '' } });
		expect(categories).toHaveAttribute('aria-invalid', 'false');
		expect(live).toHaveTextContent('Ready to apply');
		expect(action()).toBeEnabled();
	});

	it('requires explicit field repair after switching sources and rechecks dependencies on refresh', async () => {
		const { rerender } = setup();
		await fireEvent.change(select('Source range'), { target: { value: 'Sales!F1:H8' } });
		expect(select('Values')).toHaveDisplayValue('Amount');
		expect(status()).toHaveTextContent('select a field from the current source');
		expect(action()).toBeDisabled();
		await fireEvent.change(select('Values'), { target: { value: 'Units' } });
		expect(action()).toBeEnabled();
		const dependencies = [{ output: 'Sales!G2', inputs: ['Report!C4'] }];
		await rerender({ workbook: { ...workbook, dependencies } });
		expect(status()).toHaveTextContent('Circular reference');
		expect(action()).toBeDisabled();
		await rerender({ workbook });
		expect(select('Values')).toHaveDisplayValue('Units');
		expect(action()).toBeEnabled();
	});

	it('translates the same live error, controls and recovery without resetting the draft or focus', async () => {
		setup();
		const live = status();
		const values = range('Chart values');
		values.focus();
		await fireEvent.input(values, { target: { value: '#REF!' } });
		expect(live).toHaveTextContent('Broken reference');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: '数据透视表和图表' })).toHaveAttribute('lang', 'zh');
		expect(range('图表数值')).toBe(values);
		expect(select('汇总方式')).toHaveDisplayValue('求和');
		expect(live).toHaveTextContent('请您输入现有工作表中的有效区域');
		expect(action()).toHaveAccessibleName('应用设置');
		setLocale('de');
		await tick();
		expect(status()).toBe(live);
		expect(live).toHaveTextContent('Ungültiger Bezug. Geben Sie');
		expect(range('Diagrammwerte')).toHaveValue('#REF!');
		expect(values).toHaveFocus();
		expect(action()).toBeDisabled();
		await fireEvent.input(values, { target: { value: config.chartValues } });
		expect(live).toHaveTextContent('Bereit zum Anwenden');
		expect(action()).toHaveAccessibleName('Einstellungen anwenden');
		await fireEvent.click(action());
		expect(live).toHaveTextContent('Einstellungen angewendet.');
		setLocale('en');
		await tick();
		expect(live).toHaveTextContent('Settings applied.');
	});

	it('prevents duplicate application, handles failure locally and allows retry', async () => {
		const { onApply } = setup();
		let reject!: () => void;
		const request = new Promise<void>((_, fail) => {
			reject = () => fail(new Error('Unexpected detail'));
		});
		onApply.mockReturnValueOnce(request);
		await fireEvent.click(action());
		expect(status()).toHaveTextContent('Applying settings');
		expect(range('Chart values')).toBeDisabled();
		await fireEvent.click(action());
		expect(onApply).toHaveBeenCalledTimes(1);
		reject();
		await expect(request).rejects.toThrow('Unexpected detail');
		await tick();
		expect(status()).toHaveTextContent('Please try again.');
		expect(status()).not.toHaveTextContent('Unexpected detail');
		await fireEvent.click(action());
		expect(onApply).toHaveBeenCalledTimes(2);
		expect(status()).toHaveTextContent('Settings applied.');
	});

	it.each(['SUM', 'MAX'] as const)('clears a failed %s submission only when the host publishes it', async aggregation => {
		const { onApply, rerender } = setup();
		if (aggregation !== config.aggregation) {
			await fireEvent.change(select('Summarize by'), { target: { value: aggregation } });
		}
		onApply.mockRejectedValueOnce(new Error('Apply failed'));
		await fireEvent.click(action());
		expect(status()).toHaveTextContent('Please try again.');
		await rerender({ workbook: { ...workbook } });
		expect(status()).toHaveTextContent('Please try again.');
		await rerender({ config: { ...config, aggregation } });
		expect(status()).toHaveTextContent('Ready to apply');
		expect(action()).toBeEnabled();
		expect(onApply).toHaveBeenCalledExactlyOnceWith({ ...config, aggregation });
	});

	it('keeps one apply in flight while workbook refreshes revalidate the same draft', async () => {
		const { onApply, rerender } = setup();
		const pending = Promise.withResolvers<void>();
		onApply.mockReturnValueOnce(pending.promise);
		await fireEvent.click(action());
		await rerender({ workbook: { ...workbook, dependencies: [{ output: 'Sales!B2', inputs: ['Report!C4'] }] } });
		expect(status()).toHaveTextContent('Circular reference');
		await rerender({ workbook: { ...workbook } });
		expect(status()).toHaveTextContent('Applying settings');
		expect(range('Chart values')).toBeDisabled();
		expect(action()).toBeDisabled();
		await fireEvent.click(action());
		expect(onApply).toHaveBeenCalledOnce();
		pending.resolve();
		await pending.promise;
		await tick();
		expect(status()).toHaveTextContent('Settings applied.');
		expect(action()).toBeDisabled();
	});

	it('preserves edits and the apply lock across equivalent configuration snapshots', async () => {
		const { onApply, rerender } = setup();
		const pending = Promise.withResolvers<void>();
		onApply.mockReturnValueOnce(pending.promise);
		await fireEvent.input(range('Chart values'), { target: { value: 'Report!C2:C6' } });
		await rerender({ config: { ...config } });
		expect(range('Chart values')).toHaveValue('Report!C2:C6');
		await fireEvent.click(action());
		const { chartValues, ...rest } = config;
		await rerender({ config: { chartValues, ...rest } });
		expect(action()).toBeDisabled();
		await fireEvent.click(action());
		expect(onApply).toHaveBeenCalledExactlyOnceWith({ ...config, chartValues: 'Report!C2:C6' });
		pending.resolve();
		await pending.promise;
		await tick();
		expect(status()).toHaveTextContent('Settings applied.');
	});

	it('keeps Apply locked when the host publishes the submitted changes before resolving', async () => {
		const { onApply, rerender } = setup();
		const pending = Promise.withResolvers<void>();
		onApply.mockReturnValueOnce(pending.promise);
		await fireEvent.input(range('Chart values'), { target: { value: 'Report!C2:C6' } });
		await fireEvent.click(action());
		const { chartValues, ...rest } = onApply.mock.calls[0][0];
		await rerender({ config: { chartValues, ...rest } });
		expect(status()).toHaveTextContent('Applying settings');
		expect(action()).toBeDisabled();
		await fireEvent.click(action());
		expect(onApply).toHaveBeenCalledExactlyOnceWith({ ...config, chartValues: 'Report!C2:C6' });
		pending.resolve();
		await pending.promise;
		await tick();
		expect(status()).toHaveTextContent('Settings applied.');
		expect(action()).toBeDisabled();
	});

	it('ignores a late completion after the host replaces the configuration', async () => {
		const { onApply, rerender } = setup();
		let finish!: () => void;
		const request = new Promise<void>(resolve => { finish = resolve; });
		onApply.mockReturnValueOnce(request);
		await fireEvent.click(action());
		await rerender({ config: { ...config, aggregation: 'MAX' } });
		expect(action()).toBeEnabled();
		finish();
		await request;
		await tick();
		expect(status()).toHaveTextContent('Maximum (Amount)');
		expect(action()).toBeEnabled();
	});
});
