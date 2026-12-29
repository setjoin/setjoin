import { describe, expect, it } from 'vitest';
import { expenseChoices, validateExpenseClaim, type ExpenseContext, type ExpenseDraft } from './expenseClaim';

const scope = { tenantId: 'tenant-a', companyId: 'company-a' };
const link = { fileId: 'train', sha256: 'AB'.repeat(32) };
const receipt = { ...scope, ...link, name: 'Train ticket', available: true };
const reviewer = { ...scope, userId: 'reviewer', name: 'Reviewer', canApprove: true };
const context: ExpenseContext = {
	...scope, requesterId: 'claimant', canSubmit: true, receipts: [receipt], approvers: [reviewer]
};
const draft: ExpenseDraft = {
	purpose: '  Client visit  ', expenseDate: '2028-02-29', amount: '12,30', currency: 'EUR',
	receipt: link, approverId: reviewer.userId
};

describe('validateExpenseClaim', () => {
	it('projects only the claim, DriveSet link and requested reviewer into a fresh snapshot', () => {
		const input = { ...draft, ...scope, requesterId: 'other', approved: true };
		const result = validateExpenseClaim(context, input);
		expect(result).toEqual({
			ok: true,
			claim: {
				purpose: 'Client visit', expenseDate: '2028-02-29', amountMinor: 1230n, currency: 'EUR',
				receipt: { fileId: 'train', sha256: 'ab'.repeat(32) }, approverId: 'reviewer'
			}
		});
		expect(input.purpose).toBe('  Client visit  ');
		expect(input.receipt?.sha256).toBe('AB'.repeat(32));
	});

	it.each([
		['0.01', 1n], ['0.29', 29n], ['13', 1300n], ['13,5', 1350n],
		['90071992547409.91', 9007199254740991n],
		['90071992547409.92', 9007199254740992n],
		['9007199254740993,07', 900719925474099307n],
		['00092233720368547758.07', 9_223_372_036_854_775_807n]
	] as const)('converts %s without rounding', (amount, amountMinor) => {
		expect(validateExpenseClaim(context, { ...draft, amount })).toMatchObject({
			ok: true, claim: { amountMinor }
		});
	});

	it('rejects amounts beyond signed 64-bit minor units without rounding or wrapping', () => {
		for (const amount of ['92233720368547758,08', '100000000000000000', '9'.repeat(4096)]) {
			expect(validateExpenseClaim(context, { ...draft, amount })).toEqual({
				ok: false, issue: 'invalidAmount'
			});
		}
	});

	it.each(['', '0', '-1', '0,00', '1e2', '1.234', '1,000.00', 'NaN', '90071992547409.925'])(
		'rejects invalid amounts (%s)', amount => {
			expect(validateExpenseClaim(context, { ...draft, amount })).toEqual({
				ok: false, issue: 'invalidAmount'
			});
		}
	);

	it.each(['2027-02-29', '2028-04-31', '0000-01-01', '2028-01-01T00:00:00Z', ''])(
		'rejects an invalid calendar date (%s)', expenseDate => {
			expect(validateExpenseClaim(context, { ...draft, expenseDate })).toEqual({
				ok: false, issue: 'invalidDate'
			});
		}
	);

	it('requires a purpose and a supported currency', () => {
		expect(validateExpenseClaim(context, { ...draft, purpose: '  ' })).toEqual({
			ok: false, issue: 'purposeRequired'
		});
		expect(validateExpenseClaim(context, { ...draft, currency: 'XYZ' })).toEqual({
			ok: false, issue: 'invalidCurrency'
		});
	});

	it('fails closed without an active company and submission grant', () => {
		for (const denied of [null, { ...context, canSubmit: false }, { ...context, tenantId: '' },
			{ ...context, companyId: ' ' }, { ...context, requesterId: '' }]) {
			expect(validateExpenseClaim(denied, draft)).toEqual({ ok: false, issue: 'unavailable' });
		}
	});

	it('withholds both lists when the session projection lacks a usable collection', () => {
		for (const fields of [{ receipts: null }, { approvers: {} }]) {
			const malformed = { ...context, ...fields } as unknown as ExpenseContext;
			expect(expenseChoices(malformed)).toEqual({ receipts: [], approvers: [] });
			expect(validateExpenseClaim(malformed, draft)).toEqual({ ok: false, issue: 'unavailable' });
		}
	});

	it('excludes malformed rows and digests that only match after string coercion', () => {
		const malformed = {
			...context,
			receipts: [null, { ...receipt, name: null }, { ...receipt, fileId: 'other', sha256: [link.sha256] }],
			approvers: [null, { ...reviewer, name: null }]
		} as unknown as ExpenseContext;
		expect(expenseChoices(malformed)).toEqual({ receipts: [], approvers: [] });
		expect(validateExpenseClaim(malformed, draft)).toEqual({ ok: false, issue: 'missingReceipt' });
	});

	it('requires a matching DriveSet file and digest, including when a file gets a new version', () => {
		for (const selection of [null, { ...link, fileId: 'other' }, { ...link, sha256: '1'.repeat(64) }]) {
			expect(validateExpenseClaim(context, { ...draft, receipt: selection })).toEqual({
				ok: false, issue: 'missingReceipt'
			});
		}
	});

	it.each(['', 'a'.repeat(63), 'a'.repeat(65), 'g'.repeat(64), 'a'.repeat(64) + ' '])(
		'rejects malformed SHA-256 even when the source and draft match (%s)', sha256 => {
			const row = { ...receipt, sha256 };
			expect(validateExpenseClaim({ ...context, receipts: [row] }, { ...draft, receipt: row }))
				.toEqual({ ok: false, issue: 'missingReceipt' });
		}
	);

	it('rejects cross-tenant, cross-company and revoked native references', () => {
		for (const overrides of [{ tenantId: 'tenant-b' }, { companyId: 'company-b' },
			{ available: false, canApprove: false }]) {
			expect(validateExpenseClaim({ ...context, receipts: [{ ...receipt, ...overrides }] }, draft))
				.toEqual({ ok: false, issue: 'missingReceipt' });
			expect(validateExpenseClaim({ ...context, approvers: [{ ...reviewer, ...overrides }] }, draft))
				.toEqual({ ok: false, issue: 'missingApprover' });
		}
	});

	it('rejects conflicting in-company records instead of using the first row', () => {
		const receipts = [receipt, { ...receipt, sha256: 'd'.repeat(64) }];
		const approvers = [reviewer, { ...reviewer, canApprove: false }];
		expect(validateExpenseClaim({ ...context, receipts }, draft))
			.toEqual({ ok: false, issue: 'missingReceipt' });
		expect(validateExpenseClaim({ ...context, approvers }, draft))
			.toEqual({ ok: false, issue: 'missingApprover' });
	});

	it.each(['REVIEWER', ' reviewer '])('rejects a conflicting grant for %s in either order', userId => {
		const revoked = { ...reviewer, userId, canApprove: false };
		for (const approvers of [[reviewer, revoked], [revoked, reviewer]]) {
			expect(validateExpenseClaim({ ...context, approvers }, draft))
				.toEqual({ ok: false, issue: 'missingApprover' });
		}
		expect(validateExpenseClaim({
			...context, approvers: [reviewer, { ...revoked, companyId: 'company-b' }]
		}, draft)).toMatchObject({ ok: true, claim: { approverId: reviewer.userId } });
	});

	it('blocks self-approval even with a reviewer grant and rejects invented reviewers', () => {
		for (const userId of ['claimant', 'CLAIMANT', ' claimant ']) {
			const granted = { ...context, approvers: [{ ...reviewer, userId }] };
			expect(validateExpenseClaim(granted, { ...draft, approverId: userId })).toEqual({
				ok: false, issue: 'selfApproval'
			});
		}
		expect(validateExpenseClaim(context, { ...draft, approverId: 'other' }))
			.toEqual({ ok: false, issue: 'missingApprover' });
	});
});
