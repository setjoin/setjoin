import { cleanup, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fixture } from '$lib/components/erp/cn-seal-contracts/sealLedger.fixtures';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

const fetchSpy = vi.fn();

function previewData() {
	const { context, snapshot } = fixture();
	return {
		enabled: true,
		companyContext: context,
		canPreviewInvoice: true,
		invoiceSnapshot: {
			kind: 'available',
			scope: context,
			originals: [],
			bank: { status: 'disconnected', checkedAtMs: null }
		},
		sealSnapshot: snapshot
	} as const;
}

describe('/erp/compliance-cn', () => {
	beforeEach(() => {
		setLocale('en');
		vi.stubGlobal('fetch', fetchSpy.mockClear());
	});

	afterEach(() => {
		cleanup();
		vi.unstubAllGlobals();
		expect(fetchSpy).not.toHaveBeenCalled();
	});

	it('renders nothing by default', () => {
		const { container } = render(Page, { props: {} });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it('defaults to the CN pack without granting access to company records', () => {
		render(Page, { props: { data: { enabled: true } } });
		expect(screen.getByRole('radio', { name: 'China (CN)' })).toBeChecked();
		expect(screen.getByText('This preview is unavailable.')).toBeInTheDocument();
		expect(screen.getByText('Record unavailable')).toBeInTheDocument();
		expect(screen.queryByRole('combobox')).toBeNull();
	});

	it('shows the authorized previews and clears the entire page when disabled', async () => {
		const data = previewData();
		const { container, rerender } = render(Page, { props: { data } });
		expect(screen.getByRole('region', { name: 'Jurisdiction packs' })).toBeInTheDocument();
		expect(screen.getByRole('region', { name: 'Digital e-invoice preview' })).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Preview entry' })).toBeInTheDocument();

		await rerender({ data: { ...data, enabled: false } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it('withholds a snapshot with a cyclic array independently of the other preview', () => {
		const data = previewData();
		const cycle: unknown[] = [];
		cycle.push(cycle);
		Reflect.set(data.invoiceSnapshot, 'extra', cycle);
		render(Page, { props: { data } });
		expect(screen.getByText('This preview is unavailable.')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Preview entry' })).toBeInTheDocument();
	});

	it('hides both snapshots when the active company changes', async () => {
		const data = previewData();
		const { rerender } = render(Page, { props: { data } });
		const companyContext = { ...data.companyContext, companyId: 'company-b' };
		await rerender({ data: { ...data, companyContext } });
		expect(screen.getByText('This preview is unavailable.')).toBeInTheDocument();
		expect(screen.getByText('Record unavailable')).toBeInTheDocument();
		expect(screen.queryByRole('combobox')).toBeNull();
	});
});
