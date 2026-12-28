import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import FiscalPeriods from './FiscalPeriods.svelte';
import type { FiscalPeriod, FxSnapshot } from './validator';

const period: FiscalPeriod = {
	id: 'FY24-Q1', start: '2024-01-01', end: '2024-03-31', state: 'open'
};
const fx: FxSnapshot = {
	baseCurrency: 'USD', requiredCurrencies: ['EUR', 'CNY'],
	asOf: '2024-03-31T23:59:59Z', maxAgeMs: 3_600_000,
	rates: [
		{ currency: 'EUR', rate: '1.0800', quotedAt: '2024-03-31T23:00:00Z' },
		{ currency: 'CNY', rate: '0.14', quotedAt: '2024-03-31T23:50:00Z' }
	]
};
const props = { enabled: true, actorId: 'reviewer', period, fx };
const closed = { ...period, state: 'closed' } as const;
const fetchSpy = vi.fn();

beforeEach(() => {
	vi.stubGlobal('fetch', fetchSpy);
	setLocale('en');
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(fetchSpy).not.toHaveBeenCalled();
	fetchSpy.mockClear();
});

describe('FiscalPeriods', () => {
	it('defaults off and hides period, actor, quotes and actions', () => {
		const { container } = render(FiscalPeriods, { period, fx, actorId: 'reviewer', canReopen: true });
		expect(screen.getByRole('status')).toHaveTextContent('Fiscal periods are disabled.');
		expect(container).not.toHaveTextContent(/FY24|reviewer|EUR|CNY/);
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('textbox')).toBeNull();
	});

	it('keeps malformed dates out of the formatter and disables the workflow', () => {
		render(FiscalPeriods, { ...props, period: { ...period, end: '2024-02-31' } });
		expect(screen.getByRole('status')).toHaveTextContent('Please check the period');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('announces each change and records a reason only on authorized reopening', async () => {
		render(FiscalPeriods, { ...props, canReopen: true });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Open');
		expect(screen.getByText('1 EUR = 1.0800 USD')).toBeInTheDocument();
		expect(screen.getByText('1 CNY = 0.14 USD')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Start closing' }));
		expect(status).toHaveTextContent('Closing');
		await fireEvent.click(screen.getByRole('button', { name: 'Close period' }));
		expect(status).toHaveTextContent('Closed');
		expect(status).toHaveTextContent('Please enter a reason');
		const reason = screen.getByRole('textbox', { name: 'Reason for reopening' });
		const reopen = screen.getByRole('button', { name: 'Reopen period' });
		await fireEvent.input(reason, { target: { value: '   ' } });
		expect(reopen).toBeDisabled();
		await fireEvent.click(reopen);
		expect(status).toHaveTextContent('Closed');
		await fireEvent.input(reason, { target: { value: '  Correct accrual  ' } });
		expect(reopen).toBeEnabled();
		await fireEvent.click(reopen);
		expect(status).toHaveTextContent('Open');
		expect(screen.queryByRole('textbox')).toBeNull();

		const history = screen.getByRole('list', { name: 'Audit history' });
		const entries = within(history).getAllByRole('listitem');
		expect(entries).toHaveLength(3);
		expect(entries[2]).toHaveTextContent('Closed → Open');
		expect(entries[2]).toHaveTextContent('reviewer');
		expect(entries[2]).toHaveTextContent('UTC');
		expect(within(entries[2]).getByText('Correct accrual').textContent).toBe('Correct accrual');
		expect(period.state).toBe('open');
	});

	it('requires explicit permission and forgets the draft when permission is revoked', async () => {
		const view = render(FiscalPeriods, { ...props, period: closed });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('You do not have permission');
		expect(screen.getByRole('button')).toBeDisabled();
		expect(screen.queryByRole('textbox')).toBeNull();
		await view.rerender({ canReopen: true });
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'Draft' } });
		await view.rerender({ canReopen: false });
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.getByRole('button')).toBeDisabled();
		await view.rerender({ canReopen: true });
		expect(screen.getByRole('textbox')).toHaveValue('');
		expect(screen.getByRole('button')).toBeDisabled();
		expect(screen.queryByRole('list', { name: 'Audit history' })).toBeNull();
	});

	it('blocks closing until every required quote is valid and current', async () => {
		const view = render(FiscalPeriods, props);
		await fireEvent.click(screen.getByRole('button', { name: 'Start closing' }));
		const status = screen.getByRole('status');
		const close = screen.getByRole('button', { name: 'Close period' });
		await view.rerender({ fx: { ...fx, maxAgeMs: 1 } });
		expect(status).toHaveTextContent('EUR · The exchange rate exceeds the age limit.');
		expect(close).toBeDisabled();
		await view.rerender({ fx: { ...fx, rates: [fx.rates[0], { ...fx.rates[1], rate: 0 }] } });
		expect(status).toHaveTextContent('CNY · Please provide a positive decimal exchange rate.');
		expect(close).toBeDisabled();
		await view.rerender({ fx });
		expect(status).toHaveTextContent('Exchange rate checks passed.');
		expect(close).toBeEnabled();
		await fireEvent.click(close);
		expect(status).toHaveTextContent('Closed');
	});

	it('switches language and UTC date formatting in place without losing the draft', async () => {
		render(FiscalPeriods, { ...props, period: closed, canReopen: true });
		const status = screen.getByRole('status');
		const region = screen.getByRole('region');
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getByText('Mar 31, 2024')).toHaveAttribute('datetime', period.end);

		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(status).toHaveTextContent('已结账');
		expect(status).toHaveTextContent('请您填写');
		const input = screen.getByRole('textbox', { name: '重新开放的原因' });
		await fireEvent.input(input, { target: { value: 'Audit adjustment' } });

		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(status).toHaveTextContent('Abgeschlossen');
		const end = new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' });
		expect(screen.getByText(end.format(Date.parse(period.end)))).toHaveAttribute('datetime', period.end);
		expect(screen.getByRole('textbox', { name: 'Grund für die Wiedereröffnung' })).toBe(input);
		expect(input).toHaveValue('Audit adjustment');
		await fireEvent.click(screen.getByRole('button', { name: 'Periode wieder öffnen' }));
		expect(status).toHaveTextContent('Offen');
		expect(screen.getByRole('list', { name: 'Prüfprotokoll' })).toHaveTextContent('Audit adjustment');
	});

	it('resets the preview on actor changes and feature revocation', async () => {
		const view = render(FiscalPeriods, props);
		await fireEvent.click(screen.getByRole('button'));
		await view.rerender({ actorId: 'other' });
		expect(screen.getByRole('status')).toHaveTextContent('Open');
		expect(screen.queryByRole('list', { name: 'Audit history' })).toBeNull();
		await fireEvent.click(screen.getByRole('button'));
		await view.rerender({ enabled: false });
		expect(screen.getByRole('status')).toHaveTextContent('disabled');
		expect(screen.queryByText(period.id)).toBeNull();
		await view.rerender({ enabled: true });
		expect(screen.getByRole('status')).toHaveTextContent('Open');
		expect(screen.queryByRole('list', { name: 'Audit history' })).toBeNull();
	});
});
