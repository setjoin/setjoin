import { SvelteMap } from 'svelte/reactivity';
import { assert, beforeEach, describe, expect, it, vi } from 'vitest';
import { httpRequest } from '$lib/http';
import { createV031AccountingClient, type V031AccountingRoutes } from '$lib/api/erp/v031Accounting';
import { previewReversal, validateVoucher, type Voucher } from '../double-entry/voucher';

vi.mock('$lib/http', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/http')>();
	return { ...actual, httpRequest: vi.fn() };
});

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
const enabled = { enabled: true };
const scope = { tenantId: '17', companyId: '42' };
const chart = [
	{ code: '1122', name: 'Accounts receivable', accountType: 'asset' },
	{ code: '6001', name: 'Sales revenue', accountType: 'revenue' },
	{ code: '2221', name: 'Tax payable', accountType: 'liability' }
];
const sale: Voucher = {
	companyId: scope.companyId, reference: 'JV-000021', date: '2026-01-31',
	currency: 'CNY', status: 'posted',
	lines: [
		{ account: '1122', debit: '11300', credit: '' },
		{ account: '6001', debit: '', credit: '10000' },
		{ account: '2221', debit: '0', credit: '1300' }
	]
};
const target = { ...scope, periodId: '2', postingDate: '2026-02-01' };

beforeEach(() => {
	send.mockReset();
});

describe('M0 chart of accounts and journal entries (#1937)', () => {
	it('posts a split sale with the generated account IDs and reverses by posting receipt', async () => {
		// The first two account IDs would collide as JS numbers.
		send.mockResolvedValueOnce(Response.json('9007199254740992'))
			.mockResolvedValueOnce(Response.json('9007199254740993'))
			.mockResolvedValueOnce(Response.json('9007199254740994'))
			.mockResolvedValueOnce(Response.json('8'))
			.mockResolvedValueOnce(Response.json('9007199254740995'))
			.mockResolvedValueOnce(Response.json('9007199254740996'));
		const accounts = new SvelteMap<string, string>();
		for (const account of chart) {
			accounts.set(account.code, await client.accountCreate({ ...scope, ...account }, enabled));
		}
		const journal = { ...scope, code: 'S', name: 'Sales', journalKind: 'sales' };
		const journalId = await client.journalCreate(journal, enabled);
		expect(validateVoucher(sale.lines)).toEqual({
			valid: true, issues: [null, null, null], totals: { debit: 11300n, credit: 11300n }
		});
		const lines = sale.lines.map(({ account, debit, credit }) => {
			const id = accounts.get(account);
			assert(id);
			return { account_id: id, debit_minor: BigInt(debit), credit_minor: BigInt(credit) };
		});
		const entryId = await client.journalEntryPost({
			...scope, journalId, periodId: '1', postingDate: sale.date, currencyCode: sale.currency, lines
		}, enabled);
		await expect(client.journalEntryReverse({ ...target, entryId }, enabled))
			.resolves.toBe('9007199254740996');

		const commands = send.mock.calls.map(([path, options]) => {
			expect(options?.method).toBe('POST');
			expect(options?.headers).toMatchObject({ 'X-Tenant-Id': '17', 'X-Company-Id': '42' });
			return [path, JSON.parse(String(options?.body))];
		});
		expect(commands).toStrictEqual([
			...chart.map(account => [routes.erp_account_create, { ...scope, ...account }]),
			[routes.erp_journal_create, journal],
			[routes.erp_journal_entry_post, {
				...scope, journalId: '8', periodId: '1', postingDate: '2026-01-31', currencyCode: 'CNY',
				lines: [
					{ account_id: '9007199254740992', debit_minor: 11300, credit_minor: 0 },
					{ account_id: '9007199254740993', debit_minor: 0, credit_minor: 10000 },
					{ account_id: '9007199254740994', debit_minor: 0, credit_minor: 1300 }
				]
			}],
			[routes.erp_journal_entry_reverse, { ...target, entryId: '9007199254740995' }]
		]);
	});

	it('detects a one-fen shortfall even when both totals round to the same number', () => {
		const lines = [
			{ ...sale.lines[0], debit: '9007199254740993' },
			{ ...sale.lines[1], credit: '9007199254740991' },
			{ ...sale.lines[2], credit: '1' }
		];
		expect(validateVoucher(lines)).toEqual({
			valid: false, issues: [null, null, null],
			totals: { debit: 9007199254740993n, credit: 9007199254740992n }
		});
		expect(previewReversal({ ...sale, lines }, 'red-storno')).toBeNull();
	});

	it.each([
		{ code: 'missing', revenue: '10000', line: { ...sale.lines[2], account: '  ' } },
		{ code: 'both', revenue: '10000', line: { ...sale.lines[2], debit: '1', credit: '1301' } },
		{ code: 'empty', revenue: '11300', line: { ...sale.lines[2], credit: '' } }
	])('rejects a $code line even when the voucher balances', ({ code, revenue, line }) => {
		const lines = [sale.lines[0], { ...sale.lines[1], credit: revenue }, line];
		const result = validateVoucher(lines);
		expect(result).toMatchObject({
			valid: false, issues: [null, null, { code }]
		});
		assert(result.totals);
		expect(result.totals.debit).toBe(result.totals.credit);
		expect(previewReversal({ ...sale, lines }, 'red-storno')).toBeNull();
	});
});

describe('red-storno preview (#1937)', () => {
	it('reconciles CN and standard reversals per account while distinguishing turnover (#1934)', () => {
		const red = previewReversal(sale, 'red-storno');
		const swap = previewReversal(sale, 'credit-note');
		assert(red && swap);
		expect(red.lines).toHaveLength(sale.lines.length);
		expect(swap.lines).toHaveLength(sale.lines.length);
		for (const [i, line] of sale.lines.entries()) {
			const debit = BigInt(line.debit);
			const credit = BigInt(line.credit);
			const amount = debit + credit;
			// Original plus reversal. V031 swaps sides even when the currency is CNY.
			for (const reversal of [red.lines[i], swap.lines[i]]) {
				expect(reversal.account).toBe(line.account);
				expect(BigInt(reversal.debit) - BigInt(reversal.credit)).toBe(credit - debit);
			}
			expect(debit + BigInt(red.lines[i].debit)).toBe(0n);
			expect(credit + BigInt(red.lines[i].credit)).toBe(0n);
			expect(debit + BigInt(swap.lines[i].debit)).toBe(amount);
			expect(credit + BigInt(swap.lines[i].credit)).toBe(amount);
		}
	});

	it('cancels each original column without swapping sides or editing the posted sale', () => {
		const original = structuredClone(sale);
		expect(previewReversal({ ...sale, status: 'draft' }, 'red-storno')).toBeNull();
		const red = previewReversal(sale, 'red-storno');
		assert(red);
		expect(red).toEqual({
			method: 'red-storno', originalReference: 'JV-000021',
			lines: [
				{ account: '1122', debit: '-11300', credit: '0' },
				{ account: '6001', debit: '0', credit: '-10000' },
				{ account: '2221', debit: '0', credit: '-1300' }
			],
			totals: { debit: -11300n, credit: -11300n }
		});
		expect(validateVoucher(red.lines)).toEqual({
			valid: false, totals: null,
			issues: [
				{ code: 'amount', fields: ['debit'] },
				{ code: 'amount', fields: ['credit'] },
				{ code: 'amount', fields: ['credit'] }
			]
		});
		expect(previewReversal({ ...sale, lines: red.lines }, 'red-storno')).toBeNull();
		expect(sale).toEqual(original);
	});

	it('refuses caller-supplied red lines on the V031 reversal command before dispatch', async () => {
		const red = previewReversal(sale, 'red-storno');
		assert(red);
		const request = { ...target, entryId: '21', lines: red.lines };
		await expect(client.journalEntryReverse(request, enabled))
			.rejects.toThrow('Unexpected accounting field');
		expect(send).not.toHaveBeenCalled();
	});

	it('refuses a preview method on the V031 reversal command before dispatch', async () => {
		const request = { ...target, entryId: '21', method: 'red-storno' };
		await expect(client.journalEntryReverse(request, enabled))
			.rejects.toThrow('Unexpected accounting field');
		expect(send).not.toHaveBeenCalled();
	});
});
