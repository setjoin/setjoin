import { describe, expect, it } from 'vitest';
import { parseStatement } from './statement';
import { hasScope, reconcile, validateSelection, type LedgerEntry } from './reconciliation';

const scope = { tenantId: 'T', companyId: 'C', accountId: 'A', identityId: 'U', capabilityKey: 'grant-1' };
const ledger: LedgerEntry = {
	...scope, id: 'L1', amountMinor: -1250n, currency: 'USD', status: 'open',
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
		expect(hasScope({ revoked: true })).toBe(false);
		expect(hasScope({ ...scope, identityId: '' })).toBe(false);
		expect(hasScope({ ...scope, capabilityKey: ' ' })).toBe(false);
		expect(reconcile({ revoked: true }, statement(), [ledger])).toEqual({ ok: false, error: 'scope' });
		expect(hasScope({ ...scope, companyId: ' ' })).toBe(false);
		expect(reconcile(scope, { ...statement(), accountId: 'B' }, [ledger]))
			.toEqual({ ok: false, error: 'scope' });
	});

	it.each([null, 0, ''])('refuses malformed revocation flags on the scope and ledger at runtime %#', revoked => {
		const malformed = { ...scope, revoked } as unknown as typeof scope;
		expect(reconcile(malformed, statement(), [ledger])).toStrictEqual({ ok: false, error: 'scope' });
		expect(rank([{ ...ledger, ...malformed }])[0]).toMatchObject({ kind: 'unmatched', candidates: [] });
	});

	it('accepts explicit false revocation flags on the scope and ledger', () => {
		expect(reconcile({ ...scope, revoked: false }, statement(), [{ ...ledger, revoked: false }]))
			.toMatchObject({ ok: true, rows: [{ kind: 'suggested' }] });
	});

	it.each(['X\uFFFD', 'X\uD800', 'X\uDC00'])('rejects damaged company and ledger IDs before matching %#', id => {
		const damaged = { ...scope, companyId: id };
		expect(reconcile(damaged, statement(), [{ ...ledger, ...damaged }]))
			.toStrictEqual({ ok: false, error: 'scope' });
		expect(reconcile(scope, statement(), [{ ...ledger, id }])).toStrictEqual({ ok: false, error: 'ledger' });
	});

	it.each([null, undefined, false, 0])('refuses malformed account IDs at runtime %#', accountId => {
		const malformed = { ...statement(), accountId } as unknown as ReturnType<typeof statement>;
		expect(reconcile(scope, malformed, [ledger])).toStrictEqual({ ok: false, error: 'scope' });
	});

	it('excludes other tenants, companies, identities, capabilities and accounts before looking at ledger data', () => {
		const rows = rank([
			{ ...ledger, tenantId: 'other' }, { ...ledger, companyId: 'other' },
			{ ...ledger, identityId: 'other' }, { ...ledger, capabilityKey: 'other' },
			{ ...ledger, accountId: 'other' }, ledger
		]);
		expect(rows[0].candidates).toEqual([{ entry: ledger, confidence: 100 }]);
	});

	it.each([
		{ status: 'reconciled' as const }, { amountMinor: 1250n }, { amountMinor: -1249n },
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

	it('rejects overlapping statement rows even when they claim distinct ledger entries', () => {
		const other = { ...ledger, id: 'L2' };
		const rows = [...rank([ledger]), ...rank([other])];
		const combined = { ...statement(), lines: rows.map(row => row.line) };
		expect(reconcile(scope, combined, [ledger, other])).toStrictEqual({ ok: false, error: 'duplicate', row: 2 });
		expect(validateSelection(rows, ['L1', 'L2'])).toBeNull();
		expect(validateSelection(rows, ['', 'L2'])).toBeNull();
	});

	it.each([
		[{ date: 'invalid' }, 'date'],
		[{ date: '2026-01-01T00:00:00Z' }, 'date'],
		[{ amountMinor: '-1250' }, 'amount'],
		[{ amountMinor: -1250 }, 'amount'],
		[{ amountMinor: 0n }, 'amount'],
		[{ currency: ['USD'] }, 'currency'],
		[{ id: '' }, 'structure'],
		[{ reference: null }, 'structure']
	] satisfies [object, string][])('rejects malformed statement data before ranking movement two %#', (change, error) => {
		const parsed = statement('\nS2,2026-01-01,-12.50,USD,r8');
		const second = { ...parsed.lines[1], ...change };
		const malformed = { ...parsed, lines: [parsed.lines[0], second] } as unknown as typeof parsed;
		expect(reconcile(scope, malformed, [ledger])).toStrictEqual({ ok: false, error, row: 2 });
	});

	it.each([null, 'invalid'])('rejects a malformed ledger collection at runtime %#', value => {
		const malformed = value as unknown as readonly LedgerEntry[];
		expect(reconcile(scope, statement(), malformed)).toStrictEqual({ ok: false, error: 'ledger' });
	});

	it('fails closed on duplicate or invalid in-scope ledger records', () => {
		for (const entries of [[ledger, ledger], [{ ...ledger, date: '2026-11-31' }]]) {
			expect(reconcile(scope, statement(), entries)).toEqual({ ok: false, error: 'ledger' });
		}
	});

	it.each([undefined, null, 'OPEN'])('rejects a competing ledger entry with an invalid status %#', status => {
		const invalid = { ...ledger, id: 'L2', status } as unknown as LedgerEntry;
		expect(reconcile(scope, statement(), [ledger, invalid])).toStrictEqual({ ok: false, error: 'ledger' });
		expect(rank([ledger, { ...invalid, companyId: 'other' }])).toEqual(rank([ledger]));
	});

	it('rejects an invalid ledger date without coercing an object to a string', () => {
		const invalid = { ...ledger, id: 'L2', date: { toString: null } } as unknown as LedgerEntry;
		expect(reconcile(scope, statement(), [ledger, invalid])).toStrictEqual({ ok: false, error: 'ledger' });
		expect(rank([ledger, { ...invalid, companyId: 'other' }])).toEqual(rank([ledger]));
	});

	it.each([-1250, 0.1, '-1250'])('refuses non-bigint ledger amounts at runtime %#', amountMinor => {
		const invalid = { ...ledger, amountMinor } as unknown as LedgerEntry;
		expect(reconcile(scope, statement(), [invalid])).toEqual({ ok: false, error: 'ledger' });
	});

	it.each([{ currency: ['USD'] }, { currency: 'usd' }, { currency: 'ZZZ' }])(
		'rejects invalid ledger currency before constructing a match key %#', change => {
			const invalid = { ...ledger, id: 'L2', ...change } as unknown as LedgerEntry;
			expect(reconcile(scope, statement(), [ledger, invalid])).toStrictEqual({ ok: false, error: 'ledger' });
			expect(rank([ledger, { ...invalid, companyId: 'other' }])).toEqual(rank([ledger]));
		}
	);
});
