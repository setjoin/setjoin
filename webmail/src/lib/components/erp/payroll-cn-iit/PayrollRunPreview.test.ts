import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import PayrollRunPreview from './PayrollRunPreview.svelte';
import { copy } from './copy';
import { basic, insured, run, scope } from './fixtures';

const enabled = { enabled: true, scope, run };

beforeEach(() => {
	vi.stubGlobal('fetch', vi.fn());
});

afterEach(() => {
	try {
		cleanup();
		expect(globalThis.fetch).not.toHaveBeenCalled();
	} finally {
		vi.unstubAllGlobals();
		setLocale('en');
	}
});

describe('PayrollRunPreview', () => {
	it('renders nothing by default or when the gate closes', async () => {
		const { rerender } = render(PayrollRunPreview, { scope, run });
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('status')).toBeNull();
		await rerender({ enabled: true });
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.valid);
		await rerender({ enabled: false });
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByText(insured.employeeId)).toBeNull();
	});

	it('updates the same live region as the payroll run is corrected', async () => {
		const { rerender } = render(PayrollRunPreview, { ...enabled, run: { ...run, employees: [] } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent(copy.en.empty);
		await rerender({ run: { ...run, employees: [basic, basic] } });
		expect(status).toHaveTextContent('Row 2');
		expect(status).toHaveTextContent(copy.en.duplicate);
		expect(screen.queryByRole('combobox')).toBeNull();
		await rerender({ run });
		expect(status).toHaveTextContent(copy.en.valid);
		expect(screen.getByText(/22,860\.00/)).toBeVisible();
		await rerender({ run: { ...run, employees: [{ ...insured, grossFen: -1n }] } });
		expect(status).toHaveTextContent(copy.en.invalidAmount);
		expect(screen.queryByText(/22,860\.00/)).toBeNull();
	});

	it('keeps the selected employee across language changes and formats the UTC month and CNY', async () => {
		render(PayrollRunPreview, enabled);
		const panel = screen.getByRole('region', { name: copy.en.title });
		const status = screen.getByRole('status');
		const select = screen.getByRole('combobox', { name: copy.en.employee });
		expect(status).toHaveTextContent(basic.employeeId);
		await fireEvent.change(select, { target: { value: insured.employeeId } });
		expect(status).toHaveTextContent(insured.employeeId);
		expect(status).toHaveTextContent('17,860.00');
		for (const language of ['en', 'zh', 'de'] as const) {
			setLocale(language);
			await tick();
			const text = copy[language];
			expect(panel).toHaveAttribute('lang', language);
			expect(panel).toHaveAccessibleName(text.title);
			expect(screen.getByRole('heading', { level: 2, name: text.title })).toBeVisible();
			expect(select).toHaveAccessibleName(text.employee);
			expect(select).toHaveValue(insured.employeeId);
			expect(status).toHaveTextContent(text.valid);
			expect(status).toHaveTextContent(text.netFen);
			expect(status).toHaveTextContent(insured.employeeId);
			const month = new Intl.DateTimeFormat(localeCode(), {
				timeZone: 'UTC', year: 'numeric', month: 'long'
			}).format(Date.UTC(2026, 0, 1));
			expect(panel).toHaveTextContent(month);
			expect(screen.getByText(text.note)).toBeVisible();
		}
		expect(status).toHaveTextContent('17.860,00');
		expect(panel).toHaveTextContent('Sie');
	});

	it('clears all payroll details on revocation or a mixed-company snapshot', async () => {
		const { rerender } = render(PayrollRunPreview, enabled);
		const panel = screen.getByRole('region');
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: insured.employeeId } });
		await rerender({ scope: null });
		expect(panel).toHaveTextContent(copy.en.unavailable);
		expect(panel).not.toHaveTextContent(insured.employeeId);
		expect(panel).not.toHaveTextContent('17,860.00');
		expect(screen.queryByRole('combobox')).toBeNull();
		await rerender({ scope, run: { ...run, employees: [basic, { ...insured, companyId: 'other' }] } });
		expect(panel).toHaveTextContent(copy.en.unavailable);
		expect(panel).not.toHaveTextContent(basic.employeeId);
		await rerender({ run });
		expect(screen.getByRole('combobox')).toHaveValue(basic.employeeId);
	});

	it('displays the last fen without converting gross pay to a floating point number', () => {
		render(PayrollRunPreview, {
			...enabled, run: { ...run, employees: [{ ...basic, grossFen: 10_000_000_000_500_001n }] }
		});
		expect(screen.getByRole('region')).toHaveTextContent('100,000,000,005,000.01');
	});
});
