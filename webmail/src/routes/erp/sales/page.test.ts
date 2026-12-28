import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { access, quote } from '$lib/components/erp/quotations/quotation.fixture';
import { draft } from '$lib/components/erp/sales-orders/fixtures';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

const network = vi.fn<typeof fetch>();

beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
	setLocale('en');
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

function expectEmpty(container: HTMLElement) {
	expect(container.childElementCount).toBe(0);
	expect(container.textContent).toBe('');
}

describe('ERP Sales page', () => {
	it('renders nothing by default', () => {
		const { container } = render(Page, { props: {} });
		expectEmpty(container);
	});

	it.each([undefined, false, 'true', 1])('rejects enabled=%j even with a quotation', (enabled) => {
		const { container } = render(Page, { props: { data: { enabled, quotation: { access, quote } } } });
		expectEmpty(container);
	});

	it('mounts all five previews without granting access to missing records', () => {
		render(Page, { props: { data: { enabled: true } } });
		expect(screen.getByRole('heading', { level: 1, name: 'Sales' })).toBeInTheDocument();
		for (const name of [
			'Sales pipeline', 'Sales quotation', 'Sales order confirmation',
			'Customer invoice preview', 'Credit note reconciliation'
		]) {
			expect(screen.getByRole('region', { name })).toHaveTextContent(/unavailable/i);
		}
	});

	it('withdraws scoped records when the host clears them while Sales stays enabled', async () => {
		const { tenantId, companyId, identityKey: identityId } = draft.access;
		const scope = { tenantId, companyId, userId: 1, authGeneration: 1, capabilityGeneration: 1 };
		const record = { ...scope, access: 'active', id: 'lead-1', title: 'Renewal', kind: 'lead', stage: 'new' } as const;
		const documentScope = { tenantId, companyId, identityId, currency: 'USD' } as const;
		const data = {
			enabled: true,
			pipeline: { scope, record },
			salesOrder: draft,
			invoicing: {
				activeCompanyId: companyId, revoked: false,
				invoice: {
					companyId, issueDate: '2028-03-01', currency: 'USD', totalMinor: 4600,
					terms: [{ days: 30, shareBps: 10_000 }]
				}
			},
			reconciliation: {
				session: { tenantId, activeCompanyId: companyId, identityId },
				invoice: { ...documentScope, id: 'INV-5', issuedOn: '2028-03-01', totalMinor: 4600n, appliedMinor: 0n },
				creditNote: {
					...documentScope, id: 'CN-1', originalInvoiceId: 'INV-5',
					amountMinor: 500n, refundedMinor: 0n, receiptStatus: 'none'
				}
			}
		} as const;
		const { container, rerender } = render(Page, { props: { data } });
		expect(screen.getByText(record.title)).toBeInTheDocument();
		expect(screen.getByText(draft.order.orderId)).toBeInTheDocument();
		expect(screen.getByText('Payment schedule')).toBeInTheDocument();
		expect(screen.getByText('CN-1')).toBeInTheDocument();

		await rerender({ data: { enabled: true } });
		expect(container).not.toHaveTextContent(/Renewal|SO-42|Payment schedule|INV-5|CN-1/);
		expect(screen.getByRole('heading', { level: 1, name: 'Sales' })).toBeInTheDocument();
	});

	it('clears the page and discards local edits when switched off', async () => {
		const data = { enabled: true, quotation: { access, quote } };
		const { container, rerender } = render(Page, { props: { data } });
		await fireEvent.input(screen.getByLabelText('Quantity'), { target: { value: '9' } });
		expect(screen.getByLabelText('Quantity')).toHaveValue('9');

		await rerender({ data: { ...data, enabled: false } });
		expectEmpty(container);

		await rerender({ data });
		expect(screen.getByLabelText('Quantity')).toHaveValue('1');
	});
});
