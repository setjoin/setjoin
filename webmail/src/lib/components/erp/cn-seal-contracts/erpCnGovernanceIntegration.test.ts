// @vitest-environment node
import { describe, expect, it } from 'vitest';
import { assertErpEnabled, buildCompanyHeaders } from '$lib/api/erp/shared-types';
import { exception, order } from '../cn-attendance-batch/fixtures';
import { previewData, validateReview, type ActiveSnapshot } from '../cn-attendance-batch/validator';
import {
	validateDraft, vatRates, visibleSnapshot as visibleInvoices,
	type CompanyScope, type OriginalInvoice, type Snapshot as InvoiceSnapshot
} from '../cn-einvoice-bank/validator';
import {
	validateTravel, visibleSnapshot as visibleExpenses, type ExpenseSnapshot
} from '../cn-expense-travel/validator';
import {
	defaultPack, jurisdictionPacks, validateJurisdictionPack
} from '../jurisdiction-packs/jurisdictionPacks';
import { insured } from '../payroll-cn-iit/fixtures';
import { validatePayrollRun, type PayrollRun } from '../payroll-cn-iit/payroll';
import { projectLedger, validatePreview } from './sealLedger';
import { fixture, tombstone } from './sealLedger.fixtures';

// These adjacent CompanyTx IDs would coincide if converted to JS numbers.
const companyId = buildCompanyHeaders('9007199254740993')['X-Company-Id'];
const otherCompanyId = buildCompanyHeaders('9007199254740992')['X-Company-Id'];
const { enabled, context, snapshot, entry, usage } = fixture(companyId);
const scope: CompanyScope = { tenantId: context.tenantId, companyId, identityId: context.identityId };

const original: OriginalInvoice = {
	number: '00123456789012345678', vatRate: 6, redLetterStatus: 'eligible'
};
const invoices = {
	kind: 'available', scope, originals: [original],
	bank: { status: 'disconnected', checkedAtMs: null }
} satisfies InvoiceSnapshot;
const expenses: ExpenseSnapshot = {
	...scope, kind: 'available', dailyLimitFen: 8000, usedFapiao: [], charges: []
};
const attendance: ActiveSnapshot = {
	...scope, state: 'active', exceptions: [{ ...exception, companyId }], orders: []
};
const reviewer = { ...scope, canReviewAttendance: true, canDistribute: false };
const payrollScope = { ...scope, authGeneration: 1, capabilityGeneration: 1 };
const run: PayrollRun = {
	...payrollScope, period: '2026-01', currency: 'CNY', employees: [{ ...insured, ...payrollScope }]
};

describe('CN governance across CompanyTx previews', () => {
	it.each([
		{ tenantId: 'tenant-b' }, { companyId: otherCompanyId }, { identityId: 'reviewer-b' }
	])('discards the previous projections after a scope change to %o', change => {
		const next = { ...scope, ...change };
		expect(projectLedger(true, { ...context, ...next }, snapshot)).toBeNull();
		expect(visibleInvoices(next, true, invoices)).toBeNull();
		expect(visibleExpenses(true, true, next, expenses)).toBeNull();
		expect(previewData({ ...reviewer, ...next }, attendance)).toBeNull();
		expect(validatePayrollRun({ ...payrollScope, ...next }, run)).toStrictEqual({ status: 'unavailable' });
	});

	it('keeps each preview permission independent of the suite gate', () => {
		expect(() => assertErpEnabled()).toThrow('ERP is disabled');
		assertErpEnabled(enabled);
		const readOnly = projectLedger(enabled, { ...context, capability: 'read' }, snapshot);
		expect(readOnly?.canPreview).toBe(false);
		expect(validatePreview(readOnly, entry.id, 'Checked')).toBeNull();
		expect(visibleInvoices(scope, false, invoices)).toBeNull();
		expect(visibleExpenses(enabled, false, scope, expenses)).toBeNull();
		expect(previewData({ ...reviewer, canReviewAttendance: false }, attendance)).toBeNull();
		expect(validatePayrollRun({ ...payrollScope, capabilityGeneration: 2 }, run))
			.toStrictEqual({ status: 'unavailable' });
	});

	it('hides a foreign seal log and rejects mixed payroll and distribution batches', () => {
		const foreignUse = fixture(otherCompanyId).usage;
		const ledger = projectLedger(true, context, {
			...snapshot, entries: [{ ...entry, usage: foreignUse }]
		});
		expect(ledger?.rows).toStrictEqual([tombstone]);

		const foreignEmployee = { ...run.employees[0], companyId: otherCompanyId };
		expect(validatePayrollRun(payrollScope, { ...run, employees: [...run.employees, foreignEmployee] }))
			.toStrictEqual({ status: 'unavailable' });

		const mixed = {
			...attendance,
			orders: [{ ...order, companyId, batches: [{ ...order.batches[0], companyId: otherCompanyId }] }]
		};
		expect(previewData(reviewer, mixed)).toStrictEqual({ exceptions: attendance.exceptions, orders: null });
		expect(previewData({ ...reviewer, canDistribute: true }, mixed)).toBeNull();
	});

	it('drops revoked snapshots and limits a revoked DriveSet link to an opaque ledger row', () => {
		expect(projectLedger(true, context, tombstone)).toBeNull();
		const ledger = projectLedger(true, context, {
			...snapshot, entries: [{ ...entry, driveVersion: tombstone }]
		});
		expect(ledger?.rows).toStrictEqual([{ access: 'revoked' }]);
		expect(validatePreview(ledger, entry.id, 'Checked')).toBeNull();
		expect(visibleInvoices(scope, true, { kind: 'revoked' })).toBeNull();
		expect(visibleExpenses(true, true, scope, { kind: 'revoked' })).toBeNull();
		expect(previewData(reviewer, { state: 'revoked' })).toBeNull();
		expect(validatePayrollRun(payrollScope, null)).toStrictEqual({ status: 'unavailable' });
	});

	it('keeps attendance decisions separate from seal approvals and their signed evidence', () => {
		const view = previewData(reviewer, attendance);
		expect(view?.orders).toBeNull();
		const shift = view?.exceptions?.[0];
		if (!shift) throw new Error('Expected a visible shift exception');
		const note = '  Checked supporting records  ';
		expect(validateReview(shift, 'approve', note)).toStrictEqual({
			intent: { kind: 'review', exceptionId: exception.id, decision: 'approve', note: note.trim() }
		});

		const ledger = projectLedger(true, context, snapshot);
		expect(validatePreview(ledger, shift.id, note)).toBeNull();
		const preview = validatePreview(ledger, entry.id, note);
		expect(preview).toStrictEqual({
			contractId: entry.id, sealId: entry.seal.id, approvalId: entry.approval.id,
			pdfSetReceiptId: entry.pdfSet.id, driveVersionId: entry.driveVersion.id,
			signedSha256: entry.driveVersion.sha256, note: note.trim()
		});
	});

	it('binds a recorded seal use to the PdfSet output and prevents repeat previews', () => {
		const projectUse = (signedSha256: string) => projectLedger(true, context, {
			...snapshot, entries: [{ ...entry, usage: { ...usage, signedSha256 } }]
		});
		const recorded = projectUse(entry.pdfSet.signedSha256);
		expect(recorded?.rows[0]).toMatchObject({
			stage: 'recorded', evidence: { pdfSet: entry.pdfSet, driveVersion: entry.driveVersion, usage }
		});
		expect(validatePreview(recorded, entry.id, 'Repeat')).toBeNull();
		const mismatch = projectUse(entry.sourceSha256);
		expect(mismatch?.rows[0]).toMatchObject({ stage: 'mismatch', evidence: null });
		expect(validatePreview(mismatch, entry.id, 'Repeat')).toBeNull();
	});
});

describe('CN jurisdiction pack and digital invoices', () => {
	it('offers exactly the invoice VAT choices in the enhanced pack alone', () => {
		expect(validateJurisdictionPack('CN')).toBe(defaultPack);
		expect(defaultPack.tier).toBe('enhanced');
		expect(jurisdictionPacks.map(pack => pack.code)).toStrictEqual(['CN', 'US', 'EU']);
		expect(jurisdictionPacks.filter(pack => 'vatRates' in pack)).toStrictEqual([defaultPack]);
		expect(defaultPack.features).toContain('eInvoiceSlot');
		expect(defaultPack.vatRates).toStrictEqual([13, 9, 6, 0]);
		expect(vatRates).toStrictEqual(defaultPack.vatRates);
		expect(validateJurisdictionPack({ ...defaultPack, vatRates: [99] })).toBeNull();
	});

	it.each(defaultPack.vatRates)('matches blue and red previews at %i%% even when disconnected', rate => {
		const draft = { kind: 'blue', vat: String(rate), originalNumber: original.number, reason: 'error' };
		const blue = validateDraft(draft, []);
		expect(blue).toStrictEqual({ ok: true, preview: { kind: 'blue', vatRate: rate } });
		if (!blue.ok) throw new Error(blue.issue);

		const view = visibleInvoices(scope, true, {
			...invoices, originals: [{ ...original, vatRate: blue.preview.vatRate }]
		});
		if (!view) throw new Error('Expected a visible invoice');
		const red = { ...draft, kind: 'red' };
		expect(validateDraft(red, view.originals)).toStrictEqual({
			ok: true, preview: { kind: 'red', vatRate: rate, originalNumber: original.number, reason: 'error' }
		});
		expect(validateDraft({ ...red, vat: rate === 0 ? '6' : '0' }, view.originals))
			.toStrictEqual({ ok: false, issue: 'vat' });
	});

	it('preserves leading zeros across a travel receipt and a red letter with independent reuse checks', () => {
		const view = visibleInvoices(scope, true, invoices);
		if (!view) throw new Error('Expected a visible invoice');
		const invoice = view.originals[0];
		const draft = {
			start: '2026-01-08', end: '2026-01-08', dailyRate: '0',
			lines: [{ fapiao: invoice.number, amount: '10.01', chargeId: '' }]
		};
		const claim = validateTravel(draft, visibleExpenses(true, true, scope, expenses));
		if (!claim.ok) throw new Error(claim.issue);
		expect(claim.preview.reimbursementFen).toBe(1001n);
		const originalNumber = claim.preview.lines[0].fapiao;
		const red = { kind: 'red', vat: String(invoice.vatRate), originalNumber, reason: 'return' };
		expect(validateDraft(red, view.originals)).toStrictEqual({
			ok: true, preview: { kind: 'red', vatRate: 6, originalNumber: original.number, reason: 'return' }
		});
		expect(validateTravel(draft, { ...expenses, usedFapiao: [originalNumber] }))
			.toStrictEqual({ ok: false, issue: 'duplicate', line: 0 });
		expect(validateDraft(red, [{ ...invoice, redLetterStatus: 'pending' }]))
			.toStrictEqual({ ok: false, issue: 'blocked' });
	});
});

describe('CN payroll and cumulative IIT', () => {
	it('carries personal deductions and prior withholding into the next IIT bracket', () => {
		const january = validatePayrollRun(payrollScope, run);
		if (january.status !== 'valid') throw new Error(january.status);
		expect(january.totals).toStrictEqual({
			grossFen: 2_000_000n, employeeInsuranceFen: 105_000n, employerInsuranceFen: 255_000n,
			employeeHousingFen: 70_000n, employerHousingFen: 70_000n, iitFen: 39_000n, netFen: 1_786_000n
		});
		const slip = january.payslips[0];
		const employee = run.employees[0];
		const prior = {
			through: january.period, months: 1, grossFen: slip.grossFen, withheldFen: slip.iitFen,
			deductionsFen: slip.employeeInsuranceFen + slip.employeeHousingFen + employee.otherDeductionsFen
		};
		const february = { ...run, period: '2026-02', employees: [{ ...employee, prior, grossFen: 3_100_000n }] };
		expect(validatePayrollRun(payrollScope, february)).toMatchObject({
			status: 'valid', payslips: [{
				allowanceFen: 1_000_000n, taxableFen: 3_700_000n, ratePercent: 10n,
				quickDeductionFen: 252_000n, cumulativeIitFen: 118_000n,
				previouslyWithheldFen: 39_000n, iitFen: 79_000n, netFen: 2_846_000n
			}]
		});
		expect(validatePayrollRun({ ...payrollScope, authGeneration: 2 }, february))
			.toStrictEqual({ status: 'unavailable' });
	});
});
