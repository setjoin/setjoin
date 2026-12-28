import { cleanup, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { companyId, documents } from '$lib/components/erp/three-way-match/fixture';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

const network = vi.fn<typeof fetch>();

beforeEach(() => {
	vi.stubGlobal('fetch', network.mockClear());
	setLocale('en');
});

afterEach(() => {
	try {
		cleanup();
		expect(network).not.toHaveBeenCalled();
	} finally {
		vi.unstubAllGlobals();
	}
});

describe('Purchasing page', () => {
	it('renders nothing by default', () => {
		const { container } = render(Page, { props: {} });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it.each([false, 'true', 1])('stays empty for enabled = %j', (enabled) => {
		const { container } = render(Page, { props: { data: { enabled } } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it('mounts the purchasing panels without inventing records or actions', () => {
		render(Page, { props: { data: { enabled: true } } });
		expect(screen.getByRole('heading', { level: 1, name: 'Purchasing' })).toBeInTheDocument();
		expect(screen.getByRole('region', { name: 'Request for quotation' })).toBeInTheDocument();
		expect(screen.getByRole('region', { name: 'Purchase order budget' })).toBeInTheDocument();
		expect(screen.getByRole('region', { name: 'Three-way match' })).toBeInTheDocument();
		expect(screen.getByRole('region', { name: 'Vendor bills and debit notes' })).toBeInTheDocument();
		// Payment details, including the panel title, require a current grant.
		expect(screen.getByRole('region', { name: 'This item is unavailable.' })).toBeInTheDocument();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('table')).toBeNull();
	});

	it('hides stale match documents on company change and clears the page when disabled', async () => {
		const match = documents();
		const data = { enabled: true, threeWayMatch: { activeCompanyId: companyId, match } };
		const { container, rerender } = render(Page, { props: { data } });
		expect(screen.getByText(match.purchaseOrder.id)).toBeInTheDocument();
		expect(screen.queryByRole('button')).toBeNull();

		await rerender({ data: { enabled: true, threeWayMatch: { activeCompanyId: null, match } } });
		expect(screen.queryByText(match.purchaseOrder.id)).toBeNull();
		expect(screen.getByRole('region', { name: 'Three-way match' })).toBeInTheDocument();

		await rerender({ data: { ...data, enabled: false } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});
});
