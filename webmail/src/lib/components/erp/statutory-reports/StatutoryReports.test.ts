import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import StatutoryReports from './StatutoryReports.svelte';
import * as preview from './preview';
import { validateBalanceSheet } from './validator';

describe('StatutoryReports', () => {
	beforeEach(() => {
		setLocale('en');
		vi.stubGlobal('fetch', vi.fn());
	});

	afterEach(() => {
		try {
			cleanup();
			expect(globalThis.fetch).not.toHaveBeenCalled();
		} finally {
			vi.restoreAllMocks();
			vi.unstubAllGlobals();
			setLocale('en');
		}
	});

	it('renders nothing by default and removes the preview when disabled', async () => {
		const { container, rerender } = render(StatutoryReports);
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true });
		expect(screen.getByRole('table')).toBeInTheDocument();
		await rerender({ enabled: false });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it('resets the report and simulated discrepancy after capability loss', async () => {
		const { rerender } = render(StatutoryReports, { enabled: true });
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'trialBalance' } });
		await fireEvent.click(screen.getByRole('checkbox'));
		expect(screen.getByRole('combobox')).toHaveDisplayValue('Trial balance');
		expect(screen.getByRole('checkbox')).toBeChecked();
		expect(screen.getByRole('status')).toHaveTextContent('Difference 0.01');

		await rerender({ enabled: false });
		expect(screen.queryByRole('region', { name: 'Statutory reports' })).toBeNull();
		await rerender({ enabled: true });
		expect(screen.getByRole('combobox')).toHaveDisplayValue('Balance sheet');
		expect(screen.getByRole('checkbox')).not.toBeChecked();
		expect(screen.getByRole('status')).toHaveTextContent('Balanced');
		expect(screen.getByRole('status')).toHaveTextContent('Difference 0.00');
		expect(screen.getByRole('row', { name: 'Total equity 53,000.00' })).toBeInTheDocument();
	});

	it('distinguishes adjacent fen at the safe integer boundary in the localized equation', async () => {
		const sample = preview.previewReports(false);
		const balance = {
			assets: 9_007_199_254_740_990n,
			liabilities: 9_007_199_254_740_991n,
			equity: 0n
		};
		vi.spyOn(preview, 'previewReports').mockReturnValue({
			...sample,
			balance,
			check: validateBalanceSheet(balance)
		});

		render(StatutoryReports, { enabled: true });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('90,071,992,547,409.90 ≠ 90,071,992,547,409.91 + 0.00');
		expect(status).toHaveTextContent('Difference -0.01');

		setLocale('de');
		await tick();
		expect(status).toHaveTextContent('90.071.992.547.409,90 ≠ 90.071.992.547.409,91 + 0,00');
		expect(status).toHaveTextContent('Differenz -0,01');
	});

	it('shows each report with its period, amounts and named scroll region', async () => {
		render(StatutoryReports, { enabled: true });
		const select = screen.getByRole('combobox', { name: 'Report' });
		const status = screen.getByRole('status');
		expect(select).toHaveDisplayValue('Balance sheet');
		expect(screen.getAllByRole('option')).toHaveLength(5);
		expect(screen.getByRole('row', { name: 'Total assets 70,000.00' })).toBeInTheDocument();
		expect(screen.getByText('Dec 31, 2026')).toHaveAttribute('datetime', '2026-12-31');
		expect(screen.queryByText('Jan 1, 2026')).toBeNull();

		await fireEvent.change(select, { target: { value: 'profitLoss' } });
		expect(status).toHaveTextContent('Profit and loss');
		expect(screen.getByText('Jan 1, 2026')).toHaveAttribute('datetime', '2026-01-01');
		expect(screen.getByRole('row', { name: 'Net income 28,000.00' })).toBeInTheDocument();

		await fireEvent.change(select, { target: { value: 'cashFlow' } });
		expect(status).toHaveTextContent('Cash flow');
		expect(screen.getByRole('row', { name: 'Investing activities -15,000.00' })).toBeInTheDocument();
		expect(screen.getByRole('row', { name: 'Closing cash balance 43,000.00' })).toBeInTheDocument();

		await fireEvent.change(select, { target: { value: 'trialBalance' } });
		expect(screen.queryByText('Jan 1, 2026')).toBeNull();
		expect(screen.getByRole('row', { name: 'Line item Debit Credit' })).toBeInTheDocument();
		expect(screen.getByRole('row', { name: 'Total 122,000.00 122,000.00' })).toBeInTheDocument();

		await fireEvent.change(select, { target: { value: 'aging' } });
		const aging = screen.getByRole('region', { name: 'Receivables and payables aging' });
		expect(aging).toHaveAttribute('tabindex', '0');
		expect(within(aging).getByRole('columnheader', { name: 'Accounts receivable' })).toBeInTheDocument();
		expect(within(aging).getByRole('columnheader', { name: 'Accounts payable' })).toBeInTheDocument();
		expect(within(aging).getByRole('row', { name: 'Over 90 days 500.00 200.00' })).toBeInTheDocument();
		expect(within(aging).getByRole('row', { name: 'Total 12,000.00 7,000.00' })).toBeInTheDocument();
	});

	it('announces a missing credit and its reversal in the same live region', async () => {
		render(StatutoryReports, { enabled: true });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveTextContent('Balanced');
		expect(status).toHaveTextContent('70,000.00 = 17,000.00 + 53,000.00');
		const toggle = screen.getByRole('checkbox', { name: /missing credit/ });

		await fireEvent.click(toggle);
		expect(status).toHaveTextContent('Out of balance');
		expect(status).toHaveTextContent('70,000.00 ≠ 17,000.00 + 52,999.99');
		expect(status).toHaveTextContent('Difference 0.01');
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'trialBalance' } });
		expect(screen.getByRole('row', { name: 'Total 122,000.00 121,999.99' })).toBeInTheDocument();

		await fireEvent.click(toggle);
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Balanced');
		expect(status).toHaveTextContent('Difference 0.00');
		expect(screen.getByRole('row', { name: 'Total 122,000.00 122,000.00' })).toBeInTheDocument();
	});

	it('switches languages, dates and numbers without losing the selection or discrepancy', async () => {
		render(StatutoryReports, { enabled: true });
		const region = screen.getByRole('region', { name: 'Statutory reports' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(within(region).getByRole('heading', { name: 'Statutory reports' })).toBeInTheDocument();
		const select = screen.getByRole('combobox');
		await fireEvent.change(select, { target: { value: 'profitLoss' } });
		await fireEvent.click(screen.getByRole('checkbox'));
		const status = screen.getByRole('status');

		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('法定财务报表');
		expect(within(region).getByRole('heading', { name: '法定财务报表' })).toBeInTheDocument();
		expect(select).toHaveDisplayValue('利润表');
		expect(status).toHaveTextContent('资产负债表不平衡');
		expect(screen.getByText('2026年12月31日')).toBeInTheDocument();

		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName('Gesetzliche Finanzberichte');
		expect(select).toHaveDisplayValue('Gewinn- und Verlustrechnung');
		expect(screen.getByText('31.12.2026')).toBeInTheDocument();
		expect(screen.getByRole('row', { name: 'Jahresüberschuss 28.000,00' })).toBeInTheDocument();
		expect(status).toHaveTextContent('Bilanz nicht ausgeglichen');
		expect(status).toHaveTextContent('Differenz 0,01');
		expect(screen.getByRole('checkbox')).toBeChecked();
	});
});
