import { describe, expect, it, vi } from 'vitest';
import { parseStatement } from './statement';

const csv = 'id,date,amount,currency';
const transaction = '<STMTTRN><DTPOSTED>20240229230000.000[-5:EST]<TRNAMT>-12.30<FITID>T1<REFNUM>R8<NAME>Books</STMTTRN>';
const ofx = 'OFXHEADER:100\nDATA:OFXSGML\n\n<OFX><STMTRS><CURDEF>USD<BANKACCTFROM><ACCTID>A1</BANKACCTFROM>'
	+ '<BANKTRANLIST>' + transaction + '</BANKTRANLIST></STMTRS></OFX>';
const entry = `<Ntry>
	<NtryRef>T1</NtryRef><Amt Ccy="EUR">12.30</Amt><CdtDbtInd>DBIT</CdtDbtInd>
	<Sts><Cd>BOOK</Cd></Sts><BookgDt><DtTm>2024-02-29T23:55:00-05:00</DtTm></BookgDt>
	<NtryDtls><TxDtls><Refs><EndToEndId>R8</EndToEndId></Refs>
	<RmtInf><Ustrd>Books &amp; paper</Ustrd></RmtInf></TxDtls></NtryDtls>
</Ntry>`;
const camt = `<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08">
	<BkToCstmrStmt><Stmt><Acct><Id><IBAN>A1</IBAN></Id></Acct>${entry}</Stmt></BkToCstmrStmt>
</Document>`;

describe('statement parser', () => {
	it('handles BOM, reordered CSV columns, CRLF, escaped quotes and multiline fields', () => {
		const text = '\uFEFFDate,id,currency,amount,description,reference\r\n'
			+ '2024-02-29,T1,USD,-12.30,"Books, ""paper""\nmore",R8\r\n';
		expect(parseStatement('CSV', text)).toEqual({
			ok: true, accountId: '', lines: [{
				id: 'T1', date: '2024-02-29', currency: 'USD', amountMinor: -1230n,
				description: 'Books, "paper"\nmore', reference: 'R8'
			}]
		});
	});

	it('uses the currency exponent without floating point rounding', () => {
		const result = parseStatement('CSV', csv + '\nA,2026-01-01,1.15,USD\nB,2026-01-02,15,JPY\nC,2026-01-03,-1.005,KWD');
		expect(result.ok && result.lines.map(line => line.amountMinor)).toEqual([115n, 15n, -1005n]);
	});

	it('applies the import bound to significant minor units', () => {
		expect(parseStatement('CSV', csv + '\nA,2026-01-01,-009999999999999.990,USD'))
			.toMatchObject({ ok: true, lines: [{ amountMinor: -999_999_999_999_999n }] });
		expect(parseStatement('CSV', csv + '\nA,2026-01-01,10000000000000,USD'))
			.toEqual({ ok: false, error: 'amount', row: 1 });
	});

	it.each([
		['', 'empty'], [csv, 'empty'], ['id,amount,currency\nA,5,USD', 'structure'],
		['""', 'structure'],
		[csv + ',id\nT,2026-02-03,5,USD,T', 'structure'],
		[csv + ',companyId\nT,2026-02-03,5,USD,X', 'structure'],
		[csv + '\nT,2026-02-03,5,"USD', 'structure'],
		[csv + '\nT,2026-02-03,5,USD,', 'structure'],
		[csv + '\nT,2026-02-03,5,ZZZ', 'currency'],
		[csv + '\nT,2026-02-29,5,CNY', 'date'],
		[csv + '\nT,2026-02-01,0.00,CNY', 'amount'],
		[csv + '\nT,2026-02-01,1.001,CNY', 'amount'],
		[csv + '\nT,2026-02-01,5.1,JPY', 'amount'],
		[csv + '\nT,2026-02-01,1e5,CNY', 'amount'],
		[csv + '\nT,2026-02-01,9007199254740993,CNY', 'amount'],
		['x'.repeat(256_001), 'limit'],
		[csv + '\nA,2026-01-01,1,USD'.repeat(251), 'limit']
	])('rejects invalid CSV case %#', (input, error) => {
		expect(parseStatement('CSV', input)).toMatchObject({ ok: false, error });
	});

	it('rejects the entire statement on a repeated transaction ID', () => {
		const repeated = csv + '\nA,2026-01-01,1,USD\nA,2026-01-02,2,USD';
		expect(parseStatement('CSV', repeated)).toEqual({ ok: false, error: 'duplicate', row: 2 });
	});

	it('reads SGML OFX without shifting the posted calendar date', () => {
		expect(parseStatement('OFX', ofx)).toEqual({
			ok: true, accountId: 'A1', lines: [{
				id: 'T1', date: '2024-02-29', currency: 'USD', amountMinor: -1230n,
				reference: 'R8', description: 'Books'
			}]
		});
		expect(parseStatement('OFX', ofx.replace(transaction, transaction.repeat(2))))
			.toMatchObject({ ok: false, error: 'duplicate' });
	});

	it('reads XML OFX and rejects conflicting amounts', () => {
		const xml = `<?xml version="1.0"?><OFX><STMTRS><CURDEF>CNY</CURDEF><BANKTRANLIST>
			<STMTTRN><DTPOSTED>20261201</DTPOSTED><TRNAMT>17</TRNAMT><FITID>A1</FITID></STMTTRN>
		</BANKTRANLIST></STMTRS></OFX>`;
		expect(parseStatement('OFX', xml)).toMatchObject({ ok: true, lines: [{ amountMinor: 1700n }] });
		expect(parseStatement('OFX', xml.replace('</TRNAMT>', '</TRNAMT><TRNAMT>4</TRNAMT>')))
			.toMatchObject({ ok: false, error: 'structure' });
	});

	it('reads namespaced CAMT.053 credits and debits as separate booked entries', () => {
		const credit = entry.replace('T1', 'T2').replace('DBIT', 'CRDT')
			.replace(/<DtTm>.*<\/DtTm>/, '<Dt>2024-03-01</Dt>');
		expect(parseStatement('CAMT', camt.replace(entry, entry + credit))).toMatchObject({
			ok: true, accountId: 'A1', lines: [
				{ id: 'T1', currency: 'EUR', amountMinor: -1230n, date: '2024-02-29', reference: 'R8', description: 'Books & paper' },
				{ id: 'T2', amountMinor: 1230n, date: '2024-03-01' }
			]
		});
	});

	it.each([
		['external', '<!ENTITY source SYSTEM "urn:example:unavailable">'],
		['nested', '<!ENTITY seed "x"><!ENTITY source "&seed;&seed;">']
	])('blocks CAMT %s entities before invoking the XML parser', (_, declaration) => {
		const input = `<!DOCTYPE Document [${declaration}]>` + camt.replace('Books', '&source;');
		const parse = vi.spyOn(DOMParser.prototype, 'parseFromString');
		try {
			expect(parseStatement('CAMT', input)).toEqual({ ok: false, error: 'structure' });
			expect(parse).not.toHaveBeenCalled();
		} finally {
			parse.mockRestore();
		}
	});

	it('requires CAMT bookings to match the declared account currency', () => {
		const declared = camt.replace('</Acct>', '<Ccy>EUR</Ccy></Acct>');
		expect(parseStatement('CAMT', declared)).toMatchObject({
			ok: true, lines: [{ currency: 'EUR', amountMinor: -1230n }]
		});
		for (const input of [
			declared.replace('<Ccy>EUR</Ccy>', '<Ccy/>'),
			declared.replace('Ccy="EUR"', 'Ccy="USD"'),
			declared.replace(' Ccy="EUR"', '')
		]) {
			expect(parseStatement('CAMT', input)).toEqual({ ok: false, error: 'currency', row: 1 });
		}
	});

	it.each([
		['EUR', 2], ['ZZZ', 1], ['', 1]
	] as const)('rejects invalid or mixed CAMT currencies without an account currency %#', (first, row) => {
		const bookings = entry.replace('EUR', first) + entry.replace('T1', 'T2').replace('EUR', 'USD');
		expect(parseStatement('CAMT', camt.replace(entry, bookings)))
			.toEqual({ ok: false, error: 'currency', row });
	});

	it.each([
		entry.replace('T1', ' T&#49; '),
		entry.replaceAll('NtryRef', 'AcctSvcrRef'),
		entry.replace('<NtryRef>T1</NtryRef>', '').replace('<Refs>', '<Refs><AcctSvcrRef>T1</AcctSvcrRef>')
	])('rejects duplicate resolved CAMT IDs across reference sources %#', second => {
		const changed = second.replace('12.30', '42.00').replace('R8', 'R9');
		expect(parseStatement('CAMT', camt.replace(entry, entry + changed)))
			.toEqual({ ok: false, error: 'duplicate', row: 2 });
	});

	it.each(['', '<Sts/>', '<Sts>PDNG</Sts>', '<Sts><Cd>PDNG</Cd></Sts>'])(
		'rejects the entire statement when the second entry lacks explicit BOOK status %#', status => {
			const second = entry.replace('T1', 'T2').replace('<Sts><Cd>BOOK</Cd></Sts>', status);
			expect(parseStatement('CAMT', camt.replace(entry, entry + second)))
				.toEqual({ ok: false, error: 'structure', row: 2 });
		}
	);

	it.each([
		camt.replace('DBIT', 'OTHER'), camt.replace('12.30', '-12.30'),
		camt.replace('</Stmt>', '</Stmt><Stmt/>'), camt.replace('</Ntry>', ''),
		'<!DOCTYPE Document>' + camt, camt.replace('2024-02-29T23:55:00-05:00', '2024-01-01Tbad')
	])('rejects unsupported or malformed XML case %#', input => {
		expect(parseStatement('CAMT', input).ok).toBe(false);
	});
});
