import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { messages } from '$lib/components/erp/bank-reconciliation/messages';
import type { LedgerEntry } from '$lib/components/erp/bank-reconciliation/reconciliation';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

const { en } = messages;
const scope = { tenantId: 'T', companyId: 'C', identityId: 'U', accountId: 'A', capabilityKey: 'grant-1' };
const ledger: LedgerEntry[] = [{
	...scope, id: 'L1', date: '2026-01-01', amountMinor: -1250n, currency: 'USD', reference: 'R8', status: 'open'
}];
const fetchMock = vi.fn();

beforeEach(() => {
	setLocale('en');
	fetchMock.mockClear();
	vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	expect(fetchMock).not.toHaveBeenCalled();
});

describe('/erp/banking', () => {
	it('renders nothing by default or when the enable flag is missing', async () => {
		const { container, rerender } = render(Page, { props: {} });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');

		await rerender({ data: { scope, ledger } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it('mounts the enabled panel but withholds statement input without a scope', () => {
		render(Page, { props: { data: { enabled: true } } });
		expect(screen.getByRole('region', { name: en.title })).toBeVisible();
		expect(screen.getByRole('status')).toHaveTextContent(en.errors.scope);
		expect(screen.queryByRole('textbox')).toBeNull();
	});

	it('preselects a matching ledger entry locally and discards the review when disabled', async () => {
		const data = { enabled: true, scope, ledger };
		const { container, rerender } = render(Page, { props: { data } });
		const csv = 'id,date,amount,currency,reference\nS1,2026-01-01,-12.50,USD,R8';
		await fireEvent.input(screen.getByRole('textbox', { name: en.input }), { target: { value: csv } });
		await fireEvent.click(screen.getByRole('button', { name: en.parse }));
		expect(screen.getByRole('combobox', { name: en.entry + ' S1' })).toHaveValue('L1');

		await rerender({ data: { ...data, enabled: false } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');

		await rerender({ data });
		expect(screen.getByRole('textbox', { name: en.input })).toHaveValue('');
		expect(screen.queryByRole('list')).toBeNull();
	});
});
