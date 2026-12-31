import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createV031AccountingClient, type JournalEntryPostRequest } from '$lib/api/erp/v031Accounting';
import { httpRequest } from '$lib/http';
import { switchLocale } from '$lib/i18n';
import { previewReversal, type Voucher } from '../double-entry/voucher';
import { exampleDraft, validateAccounting } from '../enterprise-accounting/accounting';
import EnterpriseAccountingPreview from '../enterprise-accounting/EnterpriseAccountingPreview.svelte';

vi.mock('$lib/http', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/http')>();
	return { ...actual, httpRequest: vi.fn() };
});

const send = vi.mocked(httpRequest);

beforeEach(() => {
	send.mockReset();
});

async function edit(label: string, value: string) {
	await fireEvent.input(screen.getByLabelText(label), { target: { value } });
}

async function choose(label: string, value: string) {
	await fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

function scheduleCells() {
	return within(screen.getByRole('table')).getAllByRole('row').slice(1).map((row) =>
		within(row).getAllByRole('cell').map((cell) => cell.textContent?.trim())
	);
}

describe('enterprise accounting worksheet (#1972)', () => {
	beforeEach(async () => {
		await switchLocale('en');
		render(EnterpriseAccountingPreview, {
			enabled: true,
			contextRevision: { company: 1, identity: 1, capability: 1, scope: 1 }
		});
		await choose('Currency', 'USD');
	});

	afterEach(() => {
		cleanup();
		expect(send).not.toHaveBeenCalled();
	});

	it('preserves the month-end schedule when switching from deferred revenue to expense', async () => {
		await edit('First month', '2099-12');
		await edit('Months', '4');
		await edit('Deferred amount', '12,05');
		const expected = [
			['Dec 31, 2099', '$3.02', '$3.02', '$9.03'],
			['Jan 31, 2100', '$3.01', '$6.03', '$6.02'],
			['Feb 28, 2100', '$3.01', '$9.04', '$3.01'],
			['Mar 31, 2100', '$3.01', '$12.05', '$0.00']
		];
		expect(screen.getByRole('status')).toHaveTextContent('Deferred revenue');
		expect(scheduleCells()).toEqual(expected);

		await choose('Calculation', 'expense');
		expect(screen.getByRole('status')).toHaveTextContent('Deferred expense');
		expect(scheduleCells()).toEqual(expected);
		await edit('Months', '1');
		expect(scheduleCells()).toEqual([['Dec 31, 2099', '$12.05', '$12.05', '$0.00']]);
	});

	it('recalculates full years from cost when switching depreciation methods', async () => {
		await choose('Calculation', 'asset');
		await edit('First month', '2023-03');
		await edit('Useful life in years', '4');
		await edit('Acquisition cost', '100.04');
		await edit('Residual value', '5');
		const straight = scheduleCells();
		expect(straight.map((row) => row[1])).toEqual(['$23.76', '$23.76', '$23.76', '$23.76']);

		await choose('Depreciation method', 'declining');
		await edit('Annual rate (%)', '37,50');
		// Two half-cent ties, then straight-line recovers more over the last two years.
		expect(scheduleCells()).toEqual([
			['Feb 29, 2024', '$37.52', '$37.52', '$62.52'],
			['Feb 28, 2025', '$23.45', '$60.97', '$39.07'],
			['Feb 28, 2026', '$17.04', '$78.01', '$22.03'],
			['Feb 28, 2027', '$17.03', '$95.04', '$5.00']
		]);
		await choose('Depreciation method', 'straight');
		expect(scheduleCells()).toEqual(straight);
	});

	it('preserves a one-cent budget overrun when a commitment becomes actual spend', async () => {
		await edit('First month', '2027-12');
		await edit('Months', '3');
		await edit('Deferred amount', '0');
		expect(screen.getByLabelText('Deferred amount')).toHaveAttribute('aria-invalid', 'true');

		await choose('Calculation', 'budget');
		await edit('Analytic account', 'Project B');
		await edit('Planned budget', '10');
		await edit('Actual spend', '6.10');
		await edit('Open commitments', '3.91');
		const summary = screen.getByRole('status');
		expect(summary).toHaveTextContent('Project B');
		expect(summary).toHaveTextContent('Period end Feb 29, 2028');
		expect(summary).toHaveTextContent('Spend and commitments $10.01');
		expect(summary).toHaveTextContent('Over budget $0.01');
		expect(screen.queryByRole('table')).toBeNull();

		await edit('Open commitments', '0');
		expect(summary).toHaveTextContent('Available budget $3.90');
		await edit('Actual spend', '10.01');
		expect(summary).toHaveTextContent('Over budget $0.01');
		await edit('Actual spend', '10');
		expect(summary).toHaveTextContent('Available budget $0.00');
		expect(summary).not.toHaveTextContent('Over budget');

		await choose('Calculation', 'revenue');
		expect(screen.getByLabelText('Deferred amount')).toHaveAttribute('aria-invalid', 'true');
		expect(summary).not.toHaveTextContent('Project B');
	});
});

it.each([
	{ kind: 'revenue', amount: '10.01', original: 1001n, charges: [334n, 334n, 333n] },
	{ kind: 'expense', amount: '0.01', original: 1n, charges: [1n, 0n, 0n] }
] as const)('previews reversals only for positive deferred $kind installments', ({
	kind, amount, original, charges
}) => {
	const preview = validateAccounting({ ...exampleDraft(), kind, amount, start: '2024-01', months: '3' });
	if (!('rows' in preview)) throw new Error('Expected a monthly schedule');
	expect(preview.kind).toBe(kind);
	expect(preview.rows.map(row => row.charge)).toEqual(charges);
	let net: bigint = original;
	for (const { end, charge } of preview.rows) {
		const voucher: Voucher = {
			companyId: '2', reference: end, date: end, currency: 'USD', status: 'posted',
			lines: [
				{ account: '5', debit: String(charge), credit: '' },
				{ account: '6', debit: '', credit: String(charge) }
			]
		};
		const red = previewReversal(voucher, 'red-storno');
		if (charge === 0n) {
			expect(red).toBeNull();
			continue;
		}
		if (!red) throw new Error('Expected a reversal preview');
		expect(red.totals).toEqual({ debit: -charge, credit: -charge });
		expect(previewReversal({ ...voucher, lines: red.lines }, 'red-storno')).toBeNull();
		net += red.totals.debit;
	}
	expect(net).toBe(0n);
	expect(send).not.toHaveBeenCalled();
});

it('keeps asset schedule fields out of an explicit V031 journal entry', async () => {
	const client = createV031AccountingClient({
		erp_account_create: '/api/fixtures/accounts',
		erp_journal_create: '/api/fixtures/journals',
		erp_party_create: '/api/fixtures/parties',
		erp_sequence_next: '/api/fixtures/sequences',
		erp_fiscal_period_transition: '/api/fixtures/periods',
		erp_journal_entry_post: '/api/fixtures/post',
		erp_journal_entry_reverse: '/api/fixtures/reverse'
	});
	const preview = validateAccounting({
		...exampleDraft(), kind: 'asset', start: '2026-01', cost: '80.01', residual: '20',
		method: 'declining', rate: '80', years: '2'
	});
	if (preview.kind !== 'asset') throw new Error('Expected an asset schedule');
	expect(preview.rows).toEqual([
		{ end: '2026-12-31', charge: 6001n, accumulated: 6001n, balance: 2000n },
		{ end: '2027-12-31', charge: 0n, accumulated: 6001n, balance: 2000n }
	]);

	const [first] = preview.rows;
	const entry: JournalEntryPostRequest = {
		tenantId: '1', companyId: '2', journalId: '3', periodId: '4',
		postingDate: first.end, currencyCode: 'USD',
		lines: [
			{ account_id: '5', debit_minor: first.charge },
			{ account_id: '6', credit_minor: first.charge }
		]
	};
	const mixed = { ...entry, lines: [{ ...entry.lines[0], ...first }, entry.lines[1]] };
	await expect(client.journalEntryPost(mixed, { enabled: true }))
		.rejects.toThrow('Unexpected accounting field');
	expect(send).not.toHaveBeenCalled();

	send.mockResolvedValueOnce(Response.json('7'));
	await expect(client.journalEntryPost(entry, { enabled: true })).resolves.toBe('7');
	expect(send).toHaveBeenCalledOnce();
	const [path, options] = send.mock.calls[0];
	expect(path).toBe('/api/fixtures/post');
	expect(JSON.parse(String(options?.body))).toStrictEqual({
		...entry, postingDate: '2026-12-31',
		lines: [{ account_id: '5', debit_minor: 6001 }, { account_id: '6', credit_minor: 6001 }]
	});
});
