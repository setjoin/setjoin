import { describe, expect, it } from 'vitest';
import { parseStatement, type StatementFormat } from '../bank-reconciliation/statement';
import {
	reconcile, validateSelection, type BankScope, type LedgerEntry
} from '../bank-reconciliation/reconciliation';

const scope: BankScope = {
	tenantId: '10', companyId: '9007199254740993', identityId: 'operator',
	capabilityKey: 'revision-2', accountId: 'A1'
};
const debit: LedgerEntry = {
	...scope, id: 'payment', date: '2026-03-01', currency: 'EUR', amountMinor: -1250n,
	reference: ' INV-42 ', status: 'open'
};

function camt(entries: string) {
	return `<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08">
		<BkToCstmrStmt><Stmt><Acct><Id><Othr><Id>A1</Id></Othr></Id></Acct>
		${entries}</Stmt></BkToCstmrStmt></Document>`;
}

function camtDebit(id: string, amount: string, status = 'BOOK') {
	return `<Ntry>
		<AcctSvcrRef>${id}</AcctSvcrRef><Amt Ccy="EUR">${amount}</Amt>
		<CdtDbtInd>DBIT</CdtDbtInd><Sts><Cd>${status}</Cd></Sts>
		<BookgDt><DtTm>2026-03-01T23:30:00-05:00</DtTm></BookgDt>
		<NtryDtls><TxDtls><Refs><EndToEndId>inv-42</EndToEndId></Refs></TxDtls></NtryDtls>
	</Ntry>`;
}

function debits(format: StatementFormat, ids: string[], amount = '12.50') {
	switch (format) {
		case 'CSV':
			return ['id,date,amount,currency,reference',
				...ids.map(id => `${id},2026-03-01,-${amount},EUR,inv-42`)].join('\n');
		case 'OFX':
			return '<OFX><STMTRS><CURDEF>EUR</CURDEF><BANKACCTFROM><ACCTID>A1</ACCTID></BANKACCTFROM>'
				+ '<BANKTRANLIST>' + ids.map(id => `<STMTTRN>
					<DTPOSTED>20260301233000[-5:EST]</DTPOSTED><TRNAMT>-${amount}</TRNAMT>
					<FITID>${id}</FITID><CHECKNUM>inv-42</CHECKNUM>
				</STMTTRN>`).join('') + '</BANKTRANLIST></STMTRS></OFX>';
		case 'CAMT':
			return camt(ids.map(id => camtDebit(id, amount)).join(''));
	}
}

function parsed(format: StatementFormat, source: string) {
	const result = parseStatement(format, source);
	if (!result.ok) throw new Error(`${format} row ${result.row}: ${result.error}`);
	return result;
}

function matches(statement: ReturnType<typeof parsed>, ledger: readonly LedgerEntry[]) {
	const result = reconcile(scope, statement, ledger);
	if (!result.ok) throw new Error(result.error);
	return result.rows;
}

describe.each(['OFX', 'CSV', 'CAMT'] as const)('%s statement to reconciliation (#1966)', format => {
	it('accepts 250 movements and 256,000 input characters, rejecting one more of either', () => {
		const ids = Array.from({ length: 250 }, (_, i) => `S${i + 1}`);
		const source = debits(format, ids).padEnd(256_000);
		expect(parsed(format, source).lines.map(line => line.id)).toEqual(ids);
		expect(parseStatement(format, source + ' ')).toEqual({ ok: false, error: 'limit' });
		expect(parseStatement(format, debits(format, [...ids, 'S251'])))
			.toEqual({ ok: false, error: 'limit' });
	});

	it('preserves 15 significant minor digits and refuses overflow, rounding and zero', () => {
		const statement = parsed(format, debits(format, ['large'], '9999999999999.990'));
		expect(statement.lines[0].amountMinor).toBe(-999_999_999_999_999n);
		for (const amount of ['10000000000000.00', '12.501', '0.00']) {
			expect(parseStatement(format, debits(format, ['invalid'], amount)))
				.toEqual({ ok: false, error: 'amount', row: 1 });
		}
	});

	it('rejects the whole import on a repeated movement ID', () => {
		expect(parseStatement(format, debits(format, ['S1', 'S2', 'S1'])))
			.toEqual({ ok: false, error: 'duplicate', row: 3 });
	});

	it('ranks a normalized reference at three days above a same-day amount alone', () => {
		const statement = parsed(format, debits(format, ['S1']));
		expect(statement.accountId).toBe(format === 'CSV' ? '' : 'A1');
		expect(statement.lines).toEqual([{
			id: 'S1', date: '2026-03-01', amountMinor: -1250n, currency: 'EUR',
			reference: 'inv-42', description: ''
		}]);
		const near = { ...debit, date: '2026-02-26' };
		const sameDay = { ...debit, id: 'other', reference: 'INV-43' };
		const rows = matches(statement, [
			sameDay, { ...debit, id: 'late', date: '2026-03-05' },
			{ ...debit, id: 'credit', amountMinor: 1250n },
			{ ...debit, id: 'foreign', currency: 'USD' },
			{ ...debit, id: 'closed', status: 'reconciled' },
			{ ...debit, id: 'prior', capabilityKey: 'revision-1' },
			{ ...debit, id: 'unrelated', companyId: '9007199254740992' }, near
		]);
		expect(rows[0].kind).toBe('suggested');
		expect(rows[0].candidates).toEqual([
			{ entry: near, confidence: 90 }, { entry: sameDay, confidence: 70 }
		]);
		expect(validateSelection(rows, ['payment'])).toEqual([
			{ statementId: 'S1', ledgerId: 'payment', confidence: 90 }
		]);
		expect(validateSelection(rows, ['late'])).toBeNull();
	});
});

it('accepts CSV fields at their limits and rejects each overlong field without truncation', () => {
	const fields = { id: 'S'.repeat(128), reference: 'R'.repeat(256), description: 'D'.repeat(1024) };
	const source = ({ id, reference, description }: typeof fields) =>
		'id,date,amount,currency,reference,description\nS1,2026-03-01,1,EUR,,\n'
		+ `${id},2026-03-01,2,EUR,${reference},${description}`;
	expect(parsed('CSV', source(fields)).lines[1]).toMatchObject(fields);
	for (const key of ['id', 'reference', 'description'] as const) {
		const overlong = { ...fields, [key]: fields[key] + 'x' };
		expect(parseStatement('CSV', source(overlong))).toEqual({ ok: false, error: 'structure', row: 2 });
	}
});

describe('CAMT.053 booking evidence', () => {
	it.each([
		['a batch', '<TxDtls><Refs><EndToEndId>INV-42</EndToEndId></Refs></TxDtls><TxDtls/>', 'INV-42'],
		['a placeholder', '<TxDtls><Refs><EndToEndId>NOTPROVIDED</EndToEndId></Refs></TxDtls>', 'NOTPROVIDED']
	])('keeps a credit with %s for review even when the ledger echoes the reference', (_, details, reference) => {
		const statement = parsed('CAMT', camt(`<Ntry>
			<NtryRef>C1</NtryRef><Amt Ccy="EUR">12.50</Amt><CdtDbtInd>CRDT</CdtDbtInd>
			<Sts>BOOK</Sts><BookgDt><Dt>2026-03-01</Dt></BookgDt>
			<NtryDtls>${details}</NtryDtls>
		</Ntry>`));
		const credit = { ...debit, id: 'refund', amountMinor: 1250n, reference };
		expect(matches(statement, [debit, credit])).toMatchObject([{
			line: { id: 'C1', reference: '', amountMinor: 1250n },
			kind: 'review', candidates: [{ entry: credit, confidence: 70 }]
		}]);
	});

	it('rejects a pending movement even after a booked debit', () => {
		const pending = camt(camtDebit('S1', '12.50') + camtDebit('S2', '1.00', 'PDNG'));
		expect(parseStatement('CAMT', pending)).toEqual({ ok: false, error: 'structure', row: 2 });
	});

	it('rejects a different bank account and drops stale candidates after a grant changes', () => {
		const statement = parsed('CAMT', debits('CAMT', ['S1']));
		expect(reconcile({ ...scope, accountId: 'A2' }, statement, [debit]))
			.toEqual({ ok: false, error: 'scope' });
		expect(matches(statement, [debit])[0].kind).toBe('suggested');
		const refreshed = reconcile({ ...scope, capabilityKey: 'revision-3' }, statement, [debit]);
		if (!refreshed.ok) throw new Error(refreshed.error);
		expect(refreshed.rows).toEqual([{ line: statement.lines[0], kind: 'unmatched', candidates: [] }]);
		expect(validateSelection(refreshed.rows, ['payment'])).toBeNull();
	});
});

describe('one-to-one preview allocation', () => {
	it('counts every tied leader as a claim even when another row has a unique best match', () => {
		const source = debits('CSV', ['S1']) + '\nS2,2026-03-01,-12.50,EUR,';
		const statement = parsed('CSV', source);
		const other = { ...debit, id: 'other', reference: 'INV-43' };
		const rows = matches(statement, [debit, other]);
		expect(matches(statement, [other, debit])).toEqual(rows);
		expect(rows.map(row => row.kind)).toEqual(['ambiguous', 'ambiguous']);
		expect(rows[1].candidates).toEqual([
			{ entry: other, confidence: 70 }, { entry: debit, confidence: 70 }
		]);
		expect(validateSelection(rows, ['payment', 'payment'])).toBeNull();
		expect(validateSelection(rows, ['payment', 'other'])).toEqual([
			{ statementId: 'S1', ledgerId: 'payment', confidence: 100 },
			{ statementId: 'S2', ledgerId: 'other', confidence: 70 }
		]);
	});

	it('allows 2,500 eligible pairs across the statement and rejects the 2,501st', () => {
		const ids = Array.from({ length: 249 }, (_, i) => `S${i}`);
		const statement = parsed('CSV', debits('CSV', ids) + '\nfee,2026-03-01,-1.00,EUR,');
		const ledger = Array.from({ length: 10 }, (_, i) => [
			{ ...debit, id: `payment-${i}` }, { ...debit, id: `fee-${i}`, amountMinor: -100n }
		]).flat();
		const rows = matches(statement, ledger);
		expect(rows).toHaveLength(250);
		expect(rows.flatMap(row => row.candidates)).toHaveLength(2500);
		expect(reconcile(scope, statement, [...ledger, { ...debit, id: 'extra', amountMinor: -100n }]))
			.toEqual({ ok: false, error: 'limit' });
	});
});
