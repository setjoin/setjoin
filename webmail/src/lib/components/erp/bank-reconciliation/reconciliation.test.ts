import { describe, expect, it } from 'vitest';
import { parseStatement } from './statement';
import { hasScope, reconcile, validateSelection, type LedgerEntry } from './reconciliation';

const scope = { tenantId: 'T', companyId: 'C', accountId: 'A' };
const ledger: LedgerEntry = {
	...scope, id: 'L1', amountMinor: -1250, currency: 'USD', status: 'open',
	date: '2026-01-01', reference: 'R8'
};

function statement(extra = '') {
	const parsed = parseStatement('CSV', 'id,date,amount,currency,reference\nS1,2026-01-01,-12.50,USD,r8' + extra);
	if (!parsed.ok) throw new Error(parsed.error);
	return parsed;
}

function rank(entries: readonly LedgerEntry[], extra = '') {
	const result = reconcile(scope, statement(extra), entries);
	if (!result.ok) throw new Error(result.error);
	return result.rows;
}

describe('reconciliation preview', () => {
	it('requires the complete active scope and refuses a different bank account', () => {
		expect(hasScope(null)).toBe(false);
		expect(hasScope({ ...scope, companyId: ' ' })).toBe(false);
		expect(reconcile(scope, { ...statement(), accountId: 'B' }, [ledger]))
			.toEqual({ ok: false, error: 'scope' });
	});

	it('excludes other tenants, companies and accounts before looking at ledger data', () => {
		const rows = rank([
			{ ...ledger, tenantId: 'other' }, { ...ledger, companyId: 'other' },
			{ ...ledger, accountId: 'other' }, ledger
		]);
		expect(rows[0].candidates).toEqual([{ entry: ledger, confidence: 100 }]);
	});

	it.each([
		{ status: 'reconciled' as const }, { amountMinor: 1250 }, { amountMinor: -1249 },
		{ currency: 'EUR' }, { date: '2026-01-05' }, { date: '2025-12-28' }
	])('requires an open exact signed amount and currency within three days %#', change => {
		expect(rank([{ ...ledger, ...change }])[0]).toMatchObject({ kind: 'unmatched', candidates: [] });
	});

	it('ranks independent of input order and leaves weaker matches open', () => {
		const similar = { ...ledger, id: 'L2', reference: '' };
		const near = { ...ledger, date: '2025-12-29' };
		const rows = rank([similar, near]);
		expect(rows[0].kind).toBe('suggested');
		expect(rows[0].candidates).toEqual([
			{ entry: near, confidence: 90 }, { entry: similar, confidence: 70 }
		]);
		expect(rank([near, similar])).toEqual(rows);
		expect(rank([similar])[0].kind).toBe('review');
		expect(rank([{ ...similar, date: '2026-01-04' }])[0].candidates[0].confidence).toBe(60);
	});

	it('does not choose among tied entries and validates a manual override', () => {
		const rows = rank([{ ...ledger, id: 'L2' }, ledger]);
		expect(rows[0].kind).toBe('ambiguous');
		expect(rows[0].candidates.map(item => item.entry.id)).toEqual(['L1', 'L2']);
		expect(validateSelection(rows, ['L2'])).toEqual([{ statementId: 'S1', ledgerId: 'L2', confidence: 100 }]);
		expect(validateSelection(rows, ['missing'])).toBeNull();
		expect(validateSelection(rows, [])).toBeNull();
	});

	it('prevents two movements claiming one entry even with different scores', () => {
		const rows = rank([ledger], '\nS2,2026-01-02,-12.50,USD,r8');
		expect(rows.map(row => row.kind)).toEqual(['ambiguous', 'ambiguous']);
		expect(validateSelection(rows, ['L1', 'L1'])).toBeNull();
		expect(validateSelection(rows, ['', 'L1'])).toEqual([{ statementId: 'S2', ledgerId: 'L1', confidence: 90 }]);
	});

	it('fails closed on duplicate or invalid in-scope ledger records', () => {
		for (const entries of [[ledger, ledger], [{ ...ledger, amountMinor: 0.1 }], [{ ...ledger, date: '2026-11-31' }]]) {
			expect(reconcile(scope, statement(), entries)).toEqual({ ok: false, error: 'ledger' });
		}
	});
});
