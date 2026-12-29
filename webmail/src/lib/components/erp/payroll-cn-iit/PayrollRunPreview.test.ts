import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import PayrollRunPreview from './PayrollRunPreview.svelte';
import { copy } from './copy';
import { basic, insured, run, scope, scopeChanges } from './fixtures';

const enabled = { enabled: true, scope, run };

function expectUnavailable() {
	expect(screen.getByRole('status').textContent?.trim()).toBe(copy.en.unavailable);
	expect(screen.getByRole('region').textContent?.replace(/\s/g, '')).toBe(
		(copy.en.title + copy.en.unavailable).replace(/\s/g, '')
	);
	expect(screen.queryByRole('combobox')).toBeNull();
}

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

	it('keeps the selection across equivalent props and resets it for a new month', async () => {
		const { rerender } = render(PayrollRunPreview, { ...enabled });
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: insured.employeeId } });
		await rerender({ scope: { ...scope }, run: { ...run, employees: [...run.employees] } });
		expect(screen.getByRole('combobox')).toHaveValue(insured.employeeId);
		expect(screen.getByRole('status')).toHaveTextContent('17,860.00');

		await rerender({ run: { ...run, period: '2026-02' } });
		expect(screen.getByRole('combobox')).toHaveValue(basic.employeeId);
		expect(screen.getByRole('status')).toHaveTextContent(basic.employeeId);
	});

	it.each(scopeChanges)('resets overlapping employee IDs on a direct switch to %o', async change => {
		const { rerender } = render(PayrollRunPreview, { ...enabled });
		const nextScope = { ...scope, ...change };
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: insured.employeeId } });
		expect(screen.getByRole('status')).toHaveTextContent(insured.employeeId);

		await rerender({
			scope: nextScope,
			run: {
				...run, ...nextScope,
				employees: [{ ...basic, ...nextScope, grossFen: 400_000n }, { ...insured, ...nextScope }]
			}
		});
		expect(screen.getByRole('combobox')).toHaveValue(basic.employeeId);
		expect(screen.getByRole('status')).toHaveTextContent(basic.employeeId);
		expect(screen.getByRole('status')).toHaveTextContent('4,000.00');
	});

	it.each(scopeChanges)('hides retained runs and mixed rows after %o', async change => {
		const { rerender } = render(PayrollRunPreview, { ...enabled });
		const nextScope = { ...scope, ...change };
		const nextBasic = { ...basic, ...nextScope };
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: insured.employeeId } });
		expect(screen.getByRole('status')).toHaveTextContent('17,860.00');

		await rerender({ scope: nextScope });
		expectUnavailable();
		await rerender({
			run: { ...run, ...nextScope, employees: [{ ...nextBasic, grossFen: -1n }, insured] }
		});
		expectUnavailable();
		await rerender({
			run: { ...run, ...nextScope, employees: [nextBasic, { ...insured, ...nextScope }] }
		});
		expect(screen.getByRole('combobox')).toHaveValue(basic.employeeId);
		expect(screen.getByRole('status')).toHaveTextContent(basic.employeeId);
		await rerender({ run });
		expectUnavailable();
	});

	it('clears all payroll details on revocation and rejects the retained run on restoration', async () => {
		const { rerender } = render(PayrollRunPreview, { ...enabled });
		const restored = { ...scope, capabilityGeneration: scope.capabilityGeneration + 1 };
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: insured.employeeId } });
		await rerender({ scope: null });
		expectUnavailable();
		await rerender({ scope: restored });
		expectUnavailable();
		await rerender({
			run: { ...run, ...restored, employees: run.employees.map(row => ({ ...row, ...restored })) }
		});
		expect(screen.getByRole('combobox')).toHaveValue(basic.employeeId);
	});

	it('displays the last fen without converting gross pay to a floating point number', () => {
		render(PayrollRunPreview, {
			...enabled, run: { ...run, employees: [{ ...basic, grossFen: 10_000_000_000_500_001n }] }
		});
		expect(screen.getByRole('region')).toHaveTextContent('100,000,000,005,000.01');
	});
});
