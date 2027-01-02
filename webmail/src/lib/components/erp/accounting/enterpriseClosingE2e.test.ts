import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { afterEach, assert, beforeEach, describe, expect, it, vi } from 'vitest';
import { createV031AccountingClient, type V031AccountingRoutes } from '$lib/api/erp/v031Accounting';
import { httpRequest } from '$lib/http';
import { switchLocale } from '$lib/i18n';
import { validateVoucher } from '../double-entry/voucher';
import { exampleDraft, validateAccounting } from '../enterprise-accounting/accounting';
import EnterpriseAccountingPreview from '../enterprise-accounting/EnterpriseAccountingPreview.svelte';
import { canPost, transitionPeriod, type FiscalPeriod } from '../fiscal-periods/validator';
import { validateQuotation } from '../quotations/quotation';
import { access, quote, standard } from '../quotations/quotation.fixture';

vi.mock('$lib/http', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/http')>(),
	httpRequest: vi.fn()
}));

const send = vi.mocked(httpRequest);
const routes = {
	erp_account_create: '/api/fixtures/accounts',
	erp_journal_create: '/api/fixtures/journals',
	erp_party_create: '/api/fixtures/parties',
	erp_sequence_next: '/api/fixtures/sequences',
	erp_fiscal_period_transition: '/api/fixtures/periods',
	erp_journal_entry_post: '/api/fixtures/post',
	erp_journal_entry_reverse: '/api/fixtures/reverse'
} satisfies V031AccountingRoutes;
const client = createV031AccountingClient(routes);
const companyId = '42';
const scope = {
	enabled: true, activeCompanyId: companyId, actorId: '17',
	membership: { companyId, actorId: '17', revoked: false }
};
const december: FiscalPeriod = {
	companyId, id: '12', start: '2026-12-01', end: '2026-12-31', state: 'open'
};

async function edit(label: string, value: string) {
	await fireEvent.input(screen.getByLabelText(label), { target: { value } });
}

async function choose(label: string, value: string) {
	await fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

beforeEach(() => {
	send.mockReset();
});

afterEach(cleanup);

describe('enterprise accounting at year end (#1972)', () => {
	it.each(['revenue', 'expense'] as const)('admits only the December installment of deferred %s', (kind) => {
		const schedule = validateAccounting({
			...exampleDraft(), kind, start: '2026-11', months: '3', amount: '100.01'
		});
		assert('rows' in schedule);
		expect(schedule.kind).toBe(kind);
		expect(schedule.total).toBe(10001n);
		expect(schedule.rows).toHaveLength(3);
		const eligible = schedule.rows.filter(row =>
			canPost(december, row.end + 'T23:59:59Z', true, scope)
		);
		expect(eligible).toStrictEqual([
			{ end: '2026-12-31', charge: 3334n, accumulated: 6668n, balance: 3333n }
		]);
		const january: FiscalPeriod = { ...december, id: '13', start: '2027-01-01', end: '2027-01-31' };
		const last = schedule.rows[2];
		expect(canPost(january, last.end + 'T00:00:00Z', true, scope)).toBe(true);
		expect(last).toStrictEqual({
			end: '2027-01-31', charge: eligible[0].balance, accumulated: schedule.total, balance: 0n
		});
	});

	it('applies the first annual depreciation charge to the 2026 analytic budget', async () => {
		await switchLocale('en');
		render(EnterpriseAccountingPreview, {
			enabled: true, contextRevision: { company: 1, identity: 1, capability: 1, scope: 1 }
		});
		await choose('Currency', 'USD');
		await choose('Calculation', 'asset');
		await edit('First month', '2026-01');
		await edit('Useful life in years', '2');
		await edit('Acquisition cost', '201.01');
		await edit('Residual value', '201.01');
		expect(screen.getByLabelText('Residual value')).toHaveAttribute('aria-invalid', 'true');
		expect(screen.queryByRole('table')).toBeNull();

		await edit('Residual value', '20');
		const rows = within(screen.getByRole('table')).getAllByRole('row').slice(1);
		const cells = rows.map(row =>
			within(row).getAllByRole('cell').map(cell => (cell.textContent ?? '').trim())
		);
		expect(cells).toStrictEqual([
			['Dec 31, 2026', '$90.51', '$90.51', '$110.50'],
			['Dec 31, 2027', '$90.50', '$181.01', '$20.00']
		]);

		await choose('Calculation', 'budget');
		await edit('Months', '12');
		await edit('Analytic account', 'Equipment');
		await edit('Planned budget', '100');
		await edit('Actual spend', cells[0][1].slice(1));
		await edit('Open commitments', '9.49');
		const summary = screen.getByRole('status');
		expect(summary).toHaveTextContent('Equipment');
		expect(summary).toHaveTextContent('Period end Dec 31, 2026');
		expect(summary).toHaveTextContent('Available budget $0.00');
		await edit('Open commitments', '9.50');
		expect(summary).toHaveTextContent('Spend and commitments $100.01');
		expect(summary).toHaveTextContent('Over budget $0.01');
		expect(screen.queryByRole('table')).toBeNull();
		expect(send).not.toHaveBeenCalled();
	});

	it('transfers rounded output tax to payable before closing the period', async () => {
		const sale = validateQuotation({
			enabled: true, access: { ...access, activeCompanyId: companyId },
			quote: { ...quote, companyId, priceLists: [{ ...standard, companyId }] },
			priceListId: standard.id, lines: [{ sku: 'A', quantity: '1', discountPercent: '5.50' }]
		});
		assert(sale.ok && sale.canProceed);
		const { currency, totals } = sale.calculation;
		// The discounted net is 94.50. Its 13% tax rounds up from 12.285.
		expect(totals).toMatchObject({ netMinor: 9450n, taxMinor: 1229n, grossMinor: 10679n });
		const output = { account: '51', debit: String(totals.taxMinor), credit: '' };
		const payable = { account: '52', debit: '', credit: String(totals.taxMinor) };
		expect(validateVoucher([output, { ...payable, credit: '1228' }])).toStrictEqual({
			valid: false, issues: [null, null], totals: { debit: 1229n, credit: 1228n }
		});
		const voucher = validateVoucher([output, payable]);
		assert(voucher.valid && voucher.totals);

		const target = { tenantId: '1', companyId, periodId: december.id };
		const postedAt = december.end + 'T23:59:59Z';
		expect(canPost(december, postedAt, true, scope)).toBe(true);
		send.mockResolvedValueOnce(Response.json('81'));
		await expect(client.journalEntryPost({
			...target, journalId: '7', postingDate: december.end, currencyCode: currency,
			lines: [
				{ account_id: output.account, debit_minor: voucher.totals.debit },
				{ account_id: payable.account, credit_minor: voucher.totals.credit }
			]
		}, { enabled: true })).resolves.toBe('81');

		const at = '2027-01-01T00:00:00Z';
		const closing = transitionPeriod({ ...scope, period: december, to: 'closing', at });
		assert(closing.ok);
		const closed = transitionPeriod({
			...scope, period: closing.period, to: 'closed', at: '2027-01-01T00:01:00Z',
			fx: { companyId, baseCurrency: currency, requiredCurrencies: [currency], rates: [], asOf: at, maxAgeMs: 0 }
		});
		assert(closed.ok);
		for (const { period } of [closing, closed]) {
			expect(canPost(period, postedAt, true, scope)).toBe(false);
			send.mockResolvedValueOnce(Response.json(null));
			await expect(client.fiscalPeriodTransition({ ...target, state: period.state }, { enabled: true }))
				.resolves.toBeNull();
		}
		expect(send.mock.calls.map(([path, options]) => {
			expect(options?.method).toBe('POST');
			expect(options?.headers).toMatchObject({ 'X-Tenant-Id': '1', 'X-Company-Id': '42' });
			return [path, JSON.parse(String(options?.body))];
		})).toStrictEqual([
			[routes.erp_journal_entry_post, {
				...target, journalId: '7', postingDate: '2026-12-31', currencyCode: 'CNY',
				lines: [{ account_id: '51', debit_minor: 1229 }, { account_id: '52', credit_minor: 1229 }]
			}],
			[routes.erp_fiscal_period_transition, { ...target, state: 'closing' }],
			[routes.erp_fiscal_period_transition, { ...target, state: 'closed' }]
		]);
	});
});
