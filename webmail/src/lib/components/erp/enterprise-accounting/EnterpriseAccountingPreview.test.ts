import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { switchLocale } from '$lib/i18n';
import EnterpriseAccountingPreview from './EnterpriseAccountingPreview.svelte';

const network = vi.fn();

beforeEach(async () => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
	await switchLocale('en');
});

afterEach(async () => {
	try {
		cleanup();
		await switchLocale('en');
		expect(network).not.toHaveBeenCalled();
	} finally {
		vi.unstubAllGlobals();
	}
});

async function edit(label: string, value: string) {
	await fireEvent.input(screen.getByLabelText(label), { target: { value } });
}

async function choose(label: string, value: string) {
	await fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

describe('enterprise accounting preview', () => {
	it('renders nothing by default and discards edits on revocation or a context change', async () => {
		const { rerender } = render(EnterpriseAccountingPreview);
		expect(screen.queryByRole('heading')).toBeNull();
		expect(screen.queryByRole('status')).toBeNull();
		await rerender({ enabled: true, contextRevision: 1 });
		await edit('Deferred amount', '456');
		await rerender({ enabled: true, contextRevision: 2 });
		expect(screen.getByLabelText('Deferred amount')).toHaveValue('12000');
		await choose('Calculation', 'budget');
		await edit('Analytic account', 'Project A');
		await rerender({ enabled: false, contextRevision: 2 });
		expect(screen.queryByRole('region')).toBeNull();
		await rerender({ enabled: true, contextRevision: 2 });
		await choose('Calculation', 'budget');
		expect(screen.getByLabelText('Analytic account')).toHaveValue('A-100');
	});

	it('updates one live summary and removes stale rows until the input is valid', async () => {
		render(EnterpriseAccountingPreview, { enabled: true });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveTextContent('Deferred revenue');
		await choose('Calculation', 'expense');
		await edit('Months', '0');
		expect(status).toHaveTextContent('Enter a whole number from 1 to 600');
		expect(screen.getByLabelText('Months')).toHaveAttribute('aria-invalid', 'true');
		expect(screen.queryByRole('table')).toBeNull();
		await edit('Months', '3');
		await edit('Deferred amount', '10.01');
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Deferred expense');
		expect(status).toHaveTextContent('10.01');
		expect(screen.getByRole('region', { name: 'Deferred expense' })).toHaveAttribute('tabindex', '0');
		const rows = screen.getAllByRole('row');
		expect(rows).toHaveLength(4);
		expect(rows[1]).toHaveTextContent('3.34');
		expect(rows[3]).toHaveTextContent('3.33');
	});

	it('recalculates depreciation as the method changes and validates only visible fields', async () => {
		render(EnterpriseAccountingPreview, { enabled: true });
		const status = screen.getByRole('status');
		await choose('Calculation', 'asset');
		expect(status).toHaveTextContent('Straight-line');
		expect(screen.getAllByRole('row')[1]).toHaveTextContent('3,600.00');
		await choose('Depreciation method', 'declining');
		expect(status).toHaveTextContent('Declining balance');
		expect(screen.getAllByRole('row')[1]).toHaveTextContent('8,000.00');
		await edit('Annual rate (%)', '30');
		expect(status).toHaveTextContent(/First period amount.*6,000\.00/);
		await edit('Annual rate (%)', '100');
		expect(status).toHaveTextContent('Enter a rate');
		await choose('Depreciation method', 'straight');
		expect(screen.queryByLabelText('Annual rate (%)')).toBeNull();
		expect(screen.getAllByRole('row')[5]).toHaveTextContent('2,000.00');
		await edit('Residual value', '20000');
		expect(status).toHaveTextContent('below acquisition cost');
		expect(screen.queryByRole('table')).toBeNull();
	});

	it('announces the available amount and overspend for the selected analytic account', async () => {
		render(EnterpriseAccountingPreview, { enabled: true });
		const status = screen.getByRole('status');
		await choose('Calculation', 'budget');
		expect(screen.queryByRole('table')).toBeNull();
		expect(status).toHaveTextContent(/Available budget.*7,500\.00/);
		await edit('Analytic account', 'Project A');
		await edit('Open commitments', '12000.01');
		expect(status).toHaveTextContent('Project A');
		expect(status).toHaveTextContent(/Over budget.*0\.01/);
		await edit('Actual spend', '-1');
		expect(status).toHaveTextContent('Enter zero or a positive amount');
		expect(status).not.toHaveTextContent('Over budget');
	});

	it('keeps the worksheet mounted while switching language, currency formatting and UTC dates', async () => {
		render(EnterpriseAccountingPreview, { enabled: true });
		const region = screen.getByRole('region', { name: 'Enterprise accounting preview' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(within(region).getByRole('heading', { level: 2 })).toHaveTextContent('Enterprise accounting preview');
		const status = screen.getByRole('status');
		const amount = screen.getByLabelText('Deferred amount');
		await choose('Currency', 'EUR');
		await edit('Deferred amount', '1234,56');
		await edit('First month', '2024-02');
		await edit('Months', '1');
		expect(status).toHaveTextContent('Feb 29, 2024');
		expect(status).toHaveTextContent('€1,234.56');

		await switchLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(screen.getByRole('region', { name: '企业会计预览' })).toBe(region);
		expect(screen.getByLabelText('递延金额')).toBe(amount);
		expect(status).toHaveTextContent('递延收入');
		expect(status).toHaveTextContent('2024年2月29日');

		await switchLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(screen.getByRole('heading', { name: 'Vorschau der Unternehmensbuchhaltung' })).toBeVisible();
		expect(screen.getByLabelText('Abgrenzungsbetrag')).toHaveValue('1234,56');
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Abgegrenzte Erträge');
		expect(status).toHaveTextContent(/1\.234,56\s*€/);
		expect(screen.getByRole('table')).toHaveTextContent('1.234,56');
	});
});
