import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { switchLocale } from '$lib/i18n';
import EnterpriseAccountingPreview from './EnterpriseAccountingPreview.svelte';

const network = vi.fn();
const contextRevision = { company: 1, identity: 2, capability: 3, scope: 4 };

function renderEnabled() {
	return render(EnterpriseAccountingPreview, { enabled: true, contextRevision });
}

function expectHidden(container: HTMLElement) {
	expect(container.childElementCount).toBe(0);
	expect(container.textContent).toBe('');
}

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
	it('renders nothing by default and discards edits on disablement', async () => {
		const { rerender, container } = render(EnterpriseAccountingPreview, { contextRevision });
		expect(screen.queryByRole('heading')).toBeNull();
		expect(screen.queryByRole('status')).toBeNull();
		await rerender({ enabled: true, contextRevision });
		await choose('Calculation', 'budget');
		await edit('Analytic account', 'Project A');
		await rerender({ enabled: false, contextRevision });
		expectHidden(container);
		await rerender({ enabled: true, contextRevision });
		await choose('Calculation', 'budget');
		expect(screen.getByLabelText('Analytic account')).toHaveValue('A-100');
	});

	it.each(['company', 'identity', 'capability', 'scope'] as const)(
		'clears visible and hidden edits when only the %s revision changes while enabled', async (key) => {
			const { rerender } = renderEnabled();
			await choose('Currency', 'EUR');
			await edit('Deferred amount', '456');
			await choose('Calculation', 'budget');
			await edit('Analytic account', 'Project A');
			await rerender({ enabled: true, contextRevision: { ...contextRevision } });
			expect(screen.getByRole('status')).toHaveTextContent('Project A');

			await rerender({ enabled: true, contextRevision: { ...contextRevision, [key]: 5 } });
			expect(screen.getByLabelText('Currency')).toHaveValue('CNY');
			expect(screen.getByLabelText('Calculation')).toHaveValue('revenue');
			expect(screen.getByLabelText('Deferred amount')).toHaveValue('12000');
			expect(screen.getByRole('status')).not.toHaveTextContent('Project A');
			await choose('Calculation', 'budget');
			expect(screen.getByLabelText('Analytic account')).toHaveValue('A-100');
		}
	);

	it('leaves no worksheet or identifying text on revocation or an invalid revision', async () => {
		const { rerender, container } = renderEnabled();
		await edit('Deferred amount', '456');
		await rerender({ enabled: true, contextRevision: null });
		expectHidden(container);
		await rerender({ enabled: true, contextRevision: { ...contextRevision, scope: NaN } });
		expectHidden(container);
		await rerender({ enabled: true, contextRevision });
		expect(screen.getByLabelText('Deferred amount')).toHaveValue('12000');
	});

	it('updates one live summary and removes stale rows until the input is valid', async () => {
		renderEnabled();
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

	it('updates the schedule across year 99 without adding 1900 years', async () => {
		renderEnabled();
		await edit('Months', '3');
		await edit('First month', '0099-12');
		const rows = screen.getAllByRole('row');
		expect(rows).toHaveLength(4);
		expect(within(rows[1]).getAllByRole('cell')[0]).toHaveTextContent(/^Dec 31, 99$/);
		expect(screen.getByRole('status')).toHaveTextContent('Feb 28, 100');
	});

	it('recalculates depreciation as the method changes and validates only visible fields', async () => {
		renderEnabled();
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

	it('rounds a half cent up at a high declining rate and preserves the residual cent', async () => {
		renderEnabled();
		await choose('Calculation', 'asset');
		await choose('Currency', 'USD');
		await choose('Depreciation method', 'declining');
		await edit('Acquisition cost', '9999999950.00');
		await edit('Residual value', '0.01');
		await edit('Annual rate (%)', '99,99');
		expect(screen.getByRole('status')).toHaveTextContent('First period amount $9,998,999,950.01');
		const rows = screen.getAllByRole('row');
		expect(within(rows[1]).getAllByRole('cell')[3]).toHaveTextContent('$999,999.99');
		const last = within(rows[5]).getAllByRole('cell');
		expect(last[2]).toHaveTextContent('$9,999,999,949.99');
		expect(last[3]).toHaveTextContent('$0.01');

		// One more cent of cost puts the next charge just below the half-cent boundary.
		await edit('Acquisition cost', '9999999950.01');
		expect(screen.getByRole('status')).toHaveTextContent('First period amount $9,998,999,950.01');
		const first = within(screen.getAllByRole('row')[1]).getAllByRole('cell');
		expect(first[3]).toHaveTextContent('$1,000,000.00');
	});

	it('announces the available amount and overspend for the selected analytic account', async () => {
		renderEnabled();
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
		renderEnabled();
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
