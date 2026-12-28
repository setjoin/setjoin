import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createV033OpsCnClient, type V033Routes } from '$lib/api/erp/v033OpsCn';
import { httpRequest } from '$lib/http';
import { context as shiftContext, snapshot as attendance } from '../cn-attendance-batch/fixtures';
import {
	batchRows, previewData, validateDistribution, validateReview
} from '../cn-attendance-batch/validator';
import {
	validateDraft, visibleSnapshot as visibleInvoices, type OriginalInvoice
} from '../cn-einvoice-bank/validator';
import { validateTravel, type ExpenseSnapshot } from '../cn-expense-travel/validator';
import { projectLedger, validatePreview } from '../cn-seal-contracts/sealLedger';
import { fixture } from '../cn-seal-contracts/sealLedger.fixtures';
import { defaultPack } from './jurisdictionPacks';

vi.mock('$lib/http', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/http')>(),
	httpRequest: vi.fn()
}));

const routes = {
	erp_bom_edge_add: '/api/fixtures/bom',
	erp_expense_claim_submit: '/api/fixtures/submit',
	erp_expense_claim_approve: '/api/fixtures/approve',
	erp_timesheet_log: '/api/fixtures/time',
	erp_jurisdiction_pack_activate: '/api/fixtures/pack',
	erp_bank_statement_import: '/api/fixtures/bank',
	erp_subscription_transition: '/api/fixtures/subscription',
	erp_cn_einvoice_issue: '/api/fixtures/invoice',
	erp_cn_seal_record: '/api/fixtures/seal'
} satisfies V033Routes;
const api = createV033OpsCnClient(routes);
const send = vi.mocked(httpRequest);
const company = { tenantId: '41', companyId: '9007199254740993' };
const scope = { ...company, identityId: 'reviewer' };
const enabled = { enabled: true };

beforeEach(() => {
	send.mockReset();
});

function expectCommand(path: string, body: object) {
	expect(send).toHaveBeenCalledTimes(1);
	const [url, options] = send.mock.calls[0];
	expect(url).toBe(path);
	expect(options).toMatchObject({
		method: 'POST', cache: 'no-store',
		headers: { 'X-Tenant-Id': company.tenantId, 'X-Company-Id': company.companyId }
	});
	expect(JSON.parse(String(options?.body))).toStrictEqual(body);
}

describe('CN corporate seal and contract evidence (#1989)', () => {
	it('requires a receipt for the current approval even when the archived bytes still match', () => {
		const { context, snapshot, entry, usage } = fixture();
		const approval = { ...entry.approval, id: 'renewed' };
		const pdfSet = { ...entry.pdfSet, id: 'new-receipt', approvalId: approval.id };
		const stale = projectLedger(true, context, {
			...snapshot, entries: [{ ...entry, approval }]
		});
		expect(stale?.rows[0]).toMatchObject({ stage: 'mismatch', evidence: null });
		expect(validatePreview(stale, entry.id, 'Checked')).toBeNull();

		const renewed = { ...entry, approval, pdfSet };
		const ready = projectLedger(true, context, { ...snapshot, entries: [renewed] });
		expect(validatePreview(ready, entry.id, ' Checked ')).toStrictEqual({
			contractId: entry.id, sealId: entry.seal.id, approvalId: 'renewed',
			pdfSetReceiptId: 'new-receipt', driveVersionId: entry.driveVersion.id,
			signedSha256: entry.driveVersion.sha256, note: 'Checked'
		});
		const recorded = projectLedger(true, context, {
			...snapshot, entries: [{ ...renewed, usage }]
		});
		expect(recorded?.rows[0]).toMatchObject({ stage: 'recorded', evidence: { usage } });
		expect(validatePreview(recorded, entry.id, 'Checked')).toBeNull();
	});

	it('sends the requester exactly and leaves the approver to CompanyTx', async () => {
		const request = {
			...company, sealKind: 'company', contractDigestSha256: 'ab'.repeat(32),
			requestedBy: '9007199254740995'
		};
		const extra = { ...request, approvedBy: '42' };
		await expect(api.cnSealRecord(extra, enabled)).rejects.toThrow('Unexpected ERP request field');
		expect(send).not.toHaveBeenCalled();
		send.mockResolvedValueOnce(Response.json('9007199254740997'));
		await expect(api.cnSealRecord(request, enabled)).resolves.toBe('9007199254740997');
		expectCommand(routes.erp_cn_seal_record, request);
	});
});

// Adjacent digital invoice numbers must remain distinct through both previews.
const originalNumber = '00123456789012345678';
const otherNumber = '00123456789012345679';

describe('CN digital invoice red-letter information (#1990)', () => {
	it.each([
		{ vatRate: 13, basisPoints: 1300 }, { vatRate: 9, basisPoints: 900 },
		{ vatRate: 6, basisPoints: 600 }, { vatRate: 0, basisPoints: 0 }
	] as const)('keeps correction details local for $vatRate% VAT', async ({ vatRate, basisPoints }) => {
		expect(defaultPack.vatRates).toContain(vatRate);
		const original: OriginalInvoice = { number: originalNumber, vatRate, redLetterStatus: 'eligible' };
		const view = visibleInvoices(scope, true, {
			kind: 'available', scope, bank: { status: 'disconnected', checkedAtMs: null },
			originals: [{ ...original, number: otherNumber, redLetterStatus: 'issued' }, original]
		});
		if (!view) throw new Error('Expected the current invoice projection');
		const draft = { kind: 'red', vat: String(vatRate), originalNumber, reason: 'discount' };
		expect(validateDraft({ ...draft, originalNumber: otherNumber }, view.originals))
			.toStrictEqual({ ok: false, issue: 'blocked' });
		const result = validateDraft(draft, view.originals);
		expect(result).toStrictEqual({
			ok: true, preview: { kind: 'red', originalNumber, vatRate, reason: 'discount' }
		});
		if (!result.ok) throw new Error(result.issue);

		// Issuance has its own document number and no correction reason field.
		const invoice = { ...company, invoiceId: '67', fapiaoCode: '0031', fapiaoNumber: '00000000000000000089' };
		const request = {
			...invoice, vatRateBp: result.preview.vatRate * 100, isRedLetter: result.preview.kind === 'red'
		};
		const extra = { ...request, reason: draft.reason };
		await expect(api.cnEinvoiceIssue(extra, enabled)).rejects.toThrow('Unexpected ERP request field');
		expect(send).not.toHaveBeenCalled();
		send.mockResolvedValueOnce(Response.json('82'));
		await expect(api.cnEinvoiceIssue(request, enabled)).resolves.toBe('82');
		expectCommand(routes.erp_cn_einvoice_issue, { ...invoice, vatRateBp: basisPoints, isRedLetter: true });
	});
});

describe('CN travel controls (#1988)', () => {
	it('deducts only the posted card charge and catches a previously claimed formatted receipt', () => {
		const policy: ExpenseSnapshot = {
			...scope, kind: 'available', dailyLimitFen: 8000, usedFapiao: [],
			charges: [{
				id: 'rail', reference: 'Train', transactionDate: '2028-02-29',
				currency: 'CNY', status: 'posted', amountFen: 12501
			}]
		};
		const trip = {
			start: '2028-02-29', end: '2028-03-01', dailyRate: '80.00',
			lines: [
				{ fapiao: originalNumber, amount: '125.01', chargeId: 'rail' },
				{ fapiao: otherNumber, amount: '15.09', chargeId: '' }
			]
		};
		expect(validateTravel(trip, policy)).toStrictEqual({
			ok: true, preview: {
				start: trip.start, end: trip.end, days: 2, dailyFen: 8000n, allowanceFen: 16000n,
				expensesFen: 14010n, cardFen: 12501n, reimbursementFen: 17509n,
				lines: [
					{ fapiao: originalNumber, amountFen: 12501n, chargeId: 'rail' },
					{ fapiao: otherNumber, amountFen: 1509n, chargeId: null }
				]
			}
		});
		expect(validateTravel({ ...trip, dailyRate: '80.01' }, policy)).toStrictEqual({ ok: false, issue: 'limit' });
		expect(validateTravel(trip, { ...policy, usedFapiao: ['001234567890-12345679'] }))
			.toStrictEqual({ ok: false, issue: 'duplicate', line: 1 });
	});
});

describe('CN shift review and batch expiry (#1991)', () => {
	it('rechecks shelf life when dispatch moves to the end of the overnight shift', () => {
		const view = previewData(shiftContext, attendance);
		const shift = view?.exceptions?.[0];
		const order = view?.orders?.[0];
		if (!shift || !order) throw new Error('Expected both attendance and distribution access');
		expect(validateReview(shift, 'return', '  Verify clock-out  ')).toStrictEqual({
			intent: { kind: 'review', exceptionId: shift.id, decision: 'return', note: 'Verify clock-out' }
		});
		expect(validateDistribution(order, '7')).toStrictEqual({
			intent: {
				kind: 'distribution', orderId: order.id,
				allocations: [{ batchId: 'first', units: 3 }, { batchId: 'later', units: 4 }]
			}
		});

		const delayed = { ...order, dispatchOn: shift.endUtc.slice(0, 10) };
		const shortage = validateDistribution(delayed, '7');
		expect(shortage).toStrictEqual({ error: 'insufficientStock' });
		expect(batchRows(delayed, shortage).map(({ batch, state, allocated }) => [batch.id, state, allocated]))
			.toStrictEqual([
				['expired', 'expired', 0], ['short', 'expired', 0], ['held', 'held', 0],
				['first', 'shortLife', 0], ['later', 'eligible', 0]
			]);
		expect(validateDistribution(delayed, '6')).toStrictEqual({
			intent: { kind: 'distribution', orderId: order.id, allocations: [{ batchId: 'later', units: 6 }] }
		});
	});
});
