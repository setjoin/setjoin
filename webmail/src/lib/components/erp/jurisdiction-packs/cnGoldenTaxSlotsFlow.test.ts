import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
	createV033OpsCnClient,
	type CnEinvoiceIssueRequest,
	type V033Routes,
} from '$lib/api/erp/v033OpsCn';
import { httpRequest } from '$lib/http';
import { locale } from '$lib/i18n';
import { validateDraft, vatRates, type OriginalInvoice } from '../cn-einvoice-bank/validator';
import { previewReversal, type Voucher } from '../double-entry/voucher';
import JurisdictionPackSelector from './JurisdictionPackSelector.svelte';
import { defaultPack } from './jurisdictionPacks';

vi.mock('$lib/http', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/http')>(),
	httpRequest: vi.fn(),
}));

// The host binds these commands independently. Only the issue route should receive a fapiao.
const routes = {
	erp_bom_edge_add: '/api/fixtures/bom',
	erp_expense_claim_submit: '/api/fixtures/submit',
	erp_expense_claim_approve: '/api/fixtures/approve',
	erp_timesheet_log: '/api/fixtures/time',
	erp_jurisdiction_pack_activate: '/api/fixtures/pack',
	erp_bank_statement_import: '/api/fixtures/bank',
	erp_subscription_transition: '/api/fixtures/subscription',
	erp_cn_einvoice_issue: '/api/fixtures/invoice',
	erp_cn_seal_record: '/api/fixtures/seal',
} satisfies V033Routes;

const api = createV033OpsCnClient(routes);
const send = vi.mocked(httpRequest);
const invoice = {
	tenantId: '9007199254740992',
	companyId: '9007199254740993',
	invoiceId: '9007199254740994',
	fapiaoCode: '0000123456',
	fapiaoNumber: '00000042',
	vatRateBp: 1300,
} satisfies CnEinvoiceIssueRequest;

beforeEach(() => {
	send.mockReset();
	vi.stubGlobal('fetch', vi.fn());
});

afterEach(() => {
	cleanup();
	locale.set('en');
	const network = globalThis.fetch;
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

describe('CN Golden Tax and e-invoice preview boundaries (#1963)', () => {
	it('keeps the CAS chart, red-storno vouchers and reserved invoice slot informational', async () => {
		locale.set('zh');
		const onchange = vi.fn();
		render(JurisdictionPackSelector, { enabled: true, onchange });
		expect(screen.getByRole('status')).toHaveTextContent('中国 (CN) · 增强版');
		expect(screen.getByText('会计科目表').nextElementSibling).toHaveTextContent('企业会计准则（CAS）');
		expect(screen.getByText('增值税税率').nextElementSibling).toHaveTextContent('13% / 9% / 6% / 0%');
		expect(screen.getByText('冲销方式').nextElementSibling).toHaveTextContent('红字冲销凭证');
		expect(screen.getByText('电子发票').nextElementSibling).toHaveTextContent('已预留数电票及红字确认信息接口');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();

		await fireEvent.click(screen.getByRole('radio', { name: '欧盟 (EU)' }));
		expect(screen.queryByText(/数电票/)).toBeNull();
		await fireEvent.click(screen.getByRole('radio', { name: '中国 (CN)' }));
		expect(screen.getByText(/已预留数电票/)).toBeVisible();
		expect(onchange.mock.calls).toEqual([['EU'], ['CN']]);
		expect(send).not.toHaveBeenCalled();
	});

	it('negates the receivable, revenue and output VAT in their original columns without issuing', () => {
		const sale: Voucher = {
			companyId: invoice.companyId, reference: 'JV-42', date: '2026-01-12', currency: 'CNY', status: 'posted',
			lines: [
				{ account: '1122', debit: '11300', credit: '' },
				{ account: '6001', debit: '', credit: '10000' },
				{ account: '2221', debit: '', credit: '1300' },
			],
		};
		expect(previewReversal(sale, 'red-storno')).toEqual({
			method: 'red-storno', originalReference: 'JV-42',
			lines: [
				{ account: '1122', debit: '-11300', credit: '0' },
				{ account: '6001', debit: '0', credit: '-10000' },
				{ account: '2221', debit: '0', credit: '-1300' },
			],
			totals: { debit: -11300n, credit: -11300n },
		});
		expect(send).not.toHaveBeenCalled();
	});

	it('keeps basis points and unlisted rates out of the percentage picker', () => {
		expect(vatRates).toEqual(defaultPack.vatRates);
		for (const vat of ['1300', '900', '600', '3']) {
			const draft = { kind: 'blue', vat, originalNumber: '', reason: '' };
			expect(validateDraft(draft, [])).toEqual({ ok: false, issue: 'vat' });
		}
	});

	it('requires the original VAT rate even for a zero-rated red-letter preview', () => {
		const original: OriginalInvoice = {
			number: '00000000000000000042', vatRate: 0, redLetterStatus: 'eligible',
		};
		const draft = { kind: 'red', vat: '0', originalNumber: original.number, reason: 'return' };
		expect(validateDraft(draft, [original])).toEqual({
			ok: true, preview: { kind: 'red', vatRate: 0, originalNumber: original.number, reason: 'return' },
		});
		expect(validateDraft({ ...draft, vat: '13' }, [original])).toEqual({ ok: false, issue: 'vat' });
		expect(validateDraft(draft, [{ ...original, redLetterStatus: 'confirmed' }]))
			.toEqual({ ok: false, issue: 'blocked' });
		expect(send).not.toHaveBeenCalled();
	});
});

describe('explicit V033 e-invoice issuance', () => {
	it.each([
		{ percent: 13, bp: 1300 },
		{ percent: 9, bp: 900 },
		{ percent: 6, bp: 600 },
		{ percent: 0, bp: 0 },
	])('preserves $percent% VAT as $bp basis points and defaults to blue', async ({ percent, bp }) => {
		expect(defaultPack.vatRates).toContain(percent);
		const draft = { kind: 'blue', vat: String(percent), originalNumber: '', reason: '' };
		const result = validateDraft(draft, []);
		if (!result.ok) throw new Error(result.issue);
		expect(result.preview).toEqual({ kind: 'blue', vatRate: percent });
		expect(send).not.toHaveBeenCalled();

		// The host supplies basis points. V033 must preserve the integer, including zero.
		const request = { ...invoice, vatRateBp: result.preview.vatRate * 100 };
		send.mockResolvedValueOnce(Response.json('9007199254740995'));
		await expect(api.cnEinvoiceIssue(request, { enabled: true })).resolves.toBe('9007199254740995');
		expect(send).toHaveBeenCalledTimes(1);
		expect(send).toHaveBeenCalledWith(routes.erp_cn_einvoice_issue, expect.objectContaining({
			method: 'POST',
			cache: 'no-store',
			headers: {
				'Content-Type': 'application/json',
				'X-Tenant-Id': invoice.tenantId,
				'X-Company-Id': invoice.companyId,
			},
			body: JSON.stringify({ ...invoice, vatRateBp: bp, isRedLetter: false }),
		}));
	});

	it('rejects disabled issuance and fields reserved for the host or the preview', async () => {
		await expect(api.cnEinvoiceIssue(invoice)).rejects.toThrow('ERP is disabled');
		for (const extra of [{ goldenTax: true }, { redStorno: true }, { reason: 'return' }, { totalMinor: 11300 }]) {
			const request = { ...invoice, ...extra };
			await expect(api.cnEinvoiceIssue(request, { enabled: true })).rejects.toThrow('Unexpected ERP request field');
		}
		expect(send).not.toHaveBeenCalled();
	});

	it('sends an explicit red-letter flag once and refuses a pending receipt', async () => {
		const red = { ...invoice, isRedLetter: true };
		send.mockResolvedValueOnce(Response.json('43', { status: 202 }));
		await expect(api.cnEinvoiceIssue(red, { enabled: true })).rejects.toThrow('Unconfirmed ERP command');
		expect(send).toHaveBeenCalledTimes(1);
		expect(send).toHaveBeenCalledWith(routes.erp_cn_einvoice_issue, expect.objectContaining({
			body: JSON.stringify(red),
		}));
	});

	it('requires a scalar e-invoice ID even when a provider returns a confirmation', async () => {
		send.mockResolvedValueOnce(Response.json({ id: '43', confirmed: true }));
		await expect(api.cnEinvoiceIssue(invoice, { enabled: true })).rejects.toThrow('Invalid ERP ID');
		expect(send).toHaveBeenCalledTimes(1);
	});
});
