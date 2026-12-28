import { describe, expect, it } from 'vitest';
import { assertErpEnabled, buildCompanyHeaders, validateTenantId } from '$lib/api/erp/shared-types';
import { previewReversal, validateVoucher, type Voucher, type VoucherLine } from './voucher';
import {
	canPost, transitionPeriod, type CompanyScope, type FiscalPeriod, type FxSnapshot
} from '../fiscal-periods/validator';
import { previewReports } from '../statutory-reports/preview';
import { validateBalanceSheet } from '../statutory-reports/validator';
import {
	validateConsolidationPreview, type ConsolidationScope, type ConsolidationSnapshot,
	type IntercompanyBalance
} from '../group-consolidation/preview';

// These adjacent company IDs would collide if converted to numbers.
const companyId = buildCompanyHeaders('9007199254740993')['X-Company-Id'];
const counterpartyId = buildCompanyHeaders('9007199254740992')['X-Company-Id'];
const tenantId = String(validateTenantId('9223372036854775807'));
const actorId = 'accountant';
const scope = {
	activeCompanyId: companyId, actorId, membership: { companyId, actorId, revoked: false }
} satisfies CompanyScope;
const period: FiscalPeriod = {
	companyId, id: 'FY2026', start: '2026-01-01', end: '2026-12-31', state: 'open'
};
const loan: Voucher = {
	companyId, reference: 'IC-101', date: period.end, currency: 'CNY', status: 'posted',
	lines: [
		{ account: 'intercompany receivable', debit: '125001', credit: '' },
		{ account: 'cash', debit: '', credit: '125001' }
	]
};
const payable: Voucher = {
	...loan, companyId: counterpartyId,
	lines: [
		{ account: 'cash', debit: '125001', credit: '' },
		{ account: 'intercompany payable', debit: '', credit: '125001' }
	]
};
const postedAt = loan.date + 'T23:59:59.999Z';
const context = { scopeKey: 'group-v1', tenantId, activeCompanyId: companyId };
const group: ConsolidationScope = {
	...context, role: 'group_consolidation', readOnly: true, companyIds: [companyId, counterpartyId]
};
const balance: IntercompanyBalance = Object.freeze({
	tenantId, creditorId: loan.companyId, debtorId: payable.companyId, reference: loan.reference,
	currency: loan.currency,
	receivableMinor: Number(loan.lines[0].debit), payableMinor: Number(payable.lines[1].credit)
});
const snapshot: ConsolidationSnapshot = Object.freeze({
	...context, asOf: period.end, currency: loan.currency, balances: Object.freeze([balance])
});

describe('year-end accounting previews', () => {
	it.each([false, true])('reconciles trial balance lines with the sheet, omitCredit=%s', omitCredit => {
		const { reports, check } = previewReports(omitCredit);
		const lines: VoucherLine[] = reports.trialBalance
			.filter(([account]) => account !== 'total')
			.map(([account, debit, credit]) => ({ account, debit: String(debit), credit: String(credit) }));
		const result = validateVoucher(lines);
		const difference = omitCredit ? 1n : 0n;
		expect(check).toEqual({ balanced: !omitCredit, difference });
		expect(result.valid).toBe(check.balanced);
		expect(result.issues).toEqual(lines.map(() => null));
		expect(result.totals).toEqual({ debit: 12_200_000n, credit: 12_200_000n - difference });
		if (!result.totals) throw new Error('Missing trial balance totals');
		const { debit, credit } = result.totals;
		expect(reports.trialBalance).toContainEqual(['total', debit, credit]);
		expect(debit - credit).toBe(check.difference);
	});

	it('keeps posting and group disclosure off without explicit enablement', () => {
		expect(() => assertErpEnabled()).toThrow('ERP is disabled');
		expect(canPost(period, postedAt, undefined, scope)).toBe(false);
		expect(validateConsolidationPreview(false, group, snapshot)).toEqual({ status: 'off' });
	});

	it('denies posting and hides the retained snapshot when access is revoked', () => {
		const revoked = { ...scope, membership: { ...scope.membership, revoked: true } };
		expect(canPost(period, postedAt, true, revoked)).toBe(false);
		expect(validateConsolidationPreview(true, null, snapshot)).toEqual({ status: 'unavailable' });
	});

	it('withholds retained period and group data after switching to the counterparty', () => {
		expect(companyId).toBe('9007199254740993');
		const switched = {
			activeCompanyId: counterpartyId, actorId,
			membership: { companyId: counterpartyId, actorId, revoked: false }
		};
		expect(canPost(period, postedAt, true, switched)).toBe(false);
		expect(transitionPeriod({
			...switched, enabled: true, period, to: 'closing', at: postedAt
		})).toEqual({ ok: false, issue: { code: 'unavailable' } });
		expect(validateConsolidationPreview(true, { ...group, activeCompanyId: counterpartyId }, snapshot))
			.toEqual({ status: 'unavailable' });
	});

	it('allows reversal previews during close but requires an audited reopen to post again', () => {
		const at = '2027-01-01T00:00:00Z';
		const fx: FxSnapshot = {
			companyId, baseCurrency: loan.currency, requiredCurrencies: [loan.currency, 'EUR'],
			rates: [{ currency: 'EUR', rate: '7.5', quotedAt: postedAt }], asOf: at, maxAgeMs: 1
		};
		const change = { ...scope, enabled: true, at };
		expect(canPost(period, postedAt, true, scope)).toBe(true);
		expect(canPost(period, at, true, scope)).toBe(false);
		const closing = transitionPeriod({ ...change, period, to: 'closing' });
		if (!closing.ok) throw new Error(closing.issue.code);
		expect(canPost(closing.period, postedAt, true, scope)).toBe(false);
		expect(transitionPeriod({
			...change, period: closing.period, to: 'closed', fx: { ...fx, maxAgeMs: 0 }
		})).toEqual({ ok: false, issue: { code: 'staleRate', currency: 'EUR' } });
		const closed = transitionPeriod({ ...change, period: closing.period, to: 'closed', fx });
		if (!closed.ok) throw new Error(closed.issue.code);
		expect(canPost(closed.period, postedAt, true, scope)).toBe(false);
		const reversal = previewReversal(loan, 'credit-note');
		if (!reversal) throw new Error('Missing credit note');
		expect(reversal.originalReference).toBe(loan.reference);
		expect(reversal.lines[0]).toEqual({ account: 'intercompany receivable', debit: '0', credit: '125001' });
		expect(validateVoucher(reversal.lines)).toEqual(validateVoucher(loan.lines));

		const reason = 'Correct ' + reversal.originalReference;
		const reopen = { ...change, period: closed.period, to: 'open', reason } as const;
		expect(transitionPeriod(reopen)).toEqual({ ok: false, issue: { code: 'reopenDenied' } });
		const reopened = transitionPeriod({ ...reopen, canReopen: true });
		if (!reopened.ok) throw new Error(reopened.issue.code);
		expect(reopened.audit).toEqual({
			companyId, periodId: period.id, actorId, at, from: 'closed', to: 'open', reason
		});
		expect(canPost(reopened.period, postedAt, true, scope)).toBe(true);
	});
});

describe('read-only intercompany reconciliation', () => {
	it('eliminates the matching loan once without granting posting access', () => {
		const creditor = validateVoucher(loan.lines);
		const debtor = validateVoucher(payable.lines);
		expect(creditor.valid).toBe(true);
		expect(debtor.valid).toBe(true);
		expect(canPost(period, postedAt, true, group)).toBe(false);
		const result = validateConsolidationPreview(true, group, snapshot);
		expect(result).toEqual({
			status: 'matched', asOf: loan.date, currency: loan.currency, reviewCount: 0, totalMinor: 125001n,
			rows: [{
				reference: loan.reference, creditorId: loan.companyId, debtorId: payable.companyId,
				receivableMinor: 125001, payableMinor: 125001, eliminationMinor: 125001
			}]
		});
		if (!('rows' in result)) throw new Error(result.status);
		expect(result.totalMinor).toBe(creditor.totals?.debit);
		expect(result.totalMinor).toBe(debtor.totals?.credit);
		expect(validateConsolidationPreview(true, { ...group, readOnly: false }, snapshot))
			.toEqual({ status: 'unavailable' });
	});

	it('leaves a one-fen discrepancy for review and preserves the matched amount exactly', () => {
		const other = { ...balance, reference: 'IC-102', payableMinor: balance.payableMinor - 1 };
		const result = validateConsolidationPreview(true, group, { ...snapshot, balances: [balance, other] });
		expect(result).toMatchObject({
			status: 'review', reviewCount: 1, totalMinor: 125001n,
			rows: [{ eliminationMinor: 125001 }, { reference: other.reference, eliminationMinor: null }]
		});
	});

	it('keeps large borrowings exact in the books but withholds a rounded group row', () => {
		const amount = '9007199254740993';
		const borrowing = validateVoucher([
			{ ...payable.lines[0], debit: amount },
			{ ...payable.lines[1], credit: amount }
		]);
		expect(borrowing.valid).toBe(true);
		if (!borrowing.totals) throw new Error('Missing borrowing totals');
		const { debit, credit } = borrowing.totals;
		expect(debit).toBe(9_007_199_254_740_993n);
		expect(validateBalanceSheet({ assets: debit, liabilities: credit, equity: 0n }))
			.toEqual({ balanced: true, difference: 0n });
		const rounded = {
			...balance, reference: 'IC-103', receivableMinor: Number(debit), payableMinor: Number(credit)
		};
		expect(validateConsolidationPreview(true, group, { ...snapshot, balances: [balance, rounded] }))
			.toEqual({ status: 'unavailable' });
	});
});
