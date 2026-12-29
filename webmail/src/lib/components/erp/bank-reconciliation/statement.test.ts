import { describe, expect, it } from 'vitest';
import { parseStatement, type StatementFormat } from './statement';

const csv = 'id,date,amount,currency';
const transaction = '<STMTTRN><DTPOSTED>20240229230000.000[-5:EST]<TRNAMT>-12.30<FITID>T1<REFNUM>R8<NAME>Books</STMTTRN>';
const ofx = 'OFXHEADER:100\nDATA:OFXSGML\n\n<OFX><STMTRS><CURDEF>USD<BANKACCTFROM><ACCTID>A1</BANKACCTFROM>'
	+ '<BANKTRANLIST>' + transaction + '</BANKTRANLIST></STMTRS></OFX>';
const xmlTransaction = '<STMTTRN><DTPOSTED>20261201</DTPOSTED><TRNAMT>17</TRNAMT><FITID>A1</FITID></STMTTRN>';
const xmlOfx = '<OFX><STMTRS><CURDEF>CNY</CURDEF><BANKTRANLIST>' + xmlTransaction + '</BANKTRANLIST></STMTRS></OFX>';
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

	it('escapes CSV descriptions after unquoting without changing signed amounts or quoted keys', () => {
		const text = [
			csv + ',reference,description',
			'"A,1",2026-01-01,"-0.010",USD,"R,1"," \t=SUM(1,2)"',
			'B,2026-01-02,+1.000,JPY,,+2+3',
			'C,2026-01-03,-0.001,KWD,,-1+2',
			'D,2026-01-04,1,EUR,,"\u200B @SUM(1)"',
			"E,2026-01-05,2,EUR,,'=1+2"
		].join('\r\n');
		const result = parseStatement('CSV', text);
		expect(result.ok && result.lines.map(({ id, reference, description, amountMinor }) =>
			[id, reference, description, amountMinor])).toEqual([
			['A,1', 'R,1', "'=SUM(1,2)", -1n],
			['B', '', "'+2+3", 1n],
			['C', '', "'-1+2", -1n],
			['D', '', "'\u200B @SUM(1)", 100n],
			['E', '', "'=1+2", 200n]
		]);
	});

	it.each([
		['"=SUM(1,2)",2026-01-02,1,USD,R2', 'structure'],
		['B,2026-01-02,1,USD,"\t@SUM(1)"', 'structure'],
		['B,2026-01-02,1,USD,R,2', 'structure'],
		['B;2026-01-02;1;USD;R2', 'structure'],
		['B,2026-01-02,1,USD,"R2"x', 'structure'],
		['""', 'structure'],
		['B,2026-01-02,"1,25",USD,R2', 'amount'],
		['B,2026-01-02,"1,000.00",USD,R2', 'amount'],
		['B,2026-01-02,(1.25),USD,R2', 'amount'],
		['B,2026-01-02,1.25-,USD,R2', 'amount'],
		['B,2026-01-02,--1.25,USD,R2', 'amount'],
		['B,2026-01-02,-1+2,USD,R2', 'amount'],
		['B,2026-01-02,-0.000,USD,R2', 'amount'],
		['B,2026-01-02,-1.001,USD,R2', 'amount'],
		['B,2026-01-02,1,usd,R2', 'currency']
	])('rejects the entire CSV at the invalid second movement %#', (invalid, error) => {
		const text = [
			csv + ',reference', 'A,2026-01-01,1,USD,"R,1"', '', invalid, 'C,2026-01-03,3,USD,R3'
		].join('\r\n');
		expect(parseStatement('CSV', text)).toStrictEqual({ ok: false, error, row: 2 });
	});

	it('rejects a description that would exceed its limit after formula escaping', () => {
		const text = csv + ',description\nA,2026-01-01,1,USD,=' + '1'.repeat(1023);
		expect(parseStatement('CSV', text)).toStrictEqual({ ok: false, error: 'structure', row: 1 });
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

	it.each([
		['CSV', csv + '\nA,2026-01-01,1,USD\nB\uFFFD,2026-01-02,2,USD'],
		['CSV', csv + ',reference\nA,2026-01-01,1,USD,R\0X'],
		['CSV', csv + '\nA\uD800,2026-01-01,1,USD'],
		['CAMT', camt.replace('A1', 'A\uFFFD')],
		['CAMT', camt.replace('T1', 'T&#xFFFD;')]
	] satisfies [StatementFormat, string][])('rejects damaged %s identifiers and references before matching %#', (format, input) => {
		expect(parseStatement(format, input)).toStrictEqual({ ok: false, error: 'structure', row: undefined });
	});

	it('reads SGML OFX without shifting the posted calendar date', () => {
		expect(parseStatement('OFX', ofx)).toEqual({
			ok: true, accountId: 'A1', lines: [{
				id: 'T1', date: '2024-02-29', currency: 'USD', amountMinor: -1230n,
				reference: 'R8', description: 'Books'
			}]
		});
	});

	it.each([
		ofx.replace('-12.30', '-12<!--split-->.30'),
		ofx.replace('A1', 'A1<![CDATA[2]]>'),
		ofx.replace('T1', 'T1<?split?>2')
	])('rejects interrupted SGML values instead of importing only their prefix %#', input => {
		expect(parseStatement('OFX', input)).toStrictEqual({ ok: false, error: 'structure', row: undefined });
	});

	it('keeps the full amount across a comment in explicitly closed OFX XML', () => {
		expect(parseStatement('OFX', xmlOfx.replace('17', '1<!--split-->7')))
			.toMatchObject({ ok: true, lines: [{ amountMinor: 1700n }] });
	});

	it.each([
		['OFX', xmlOfx.replace('17</TRNAMT>', '12</TRNAMT>.30')],
		['CAMT', camt.replace('12.30</Amt>', '12</Amt><![CDATA[.30]]>')],
		['CAMT', camt.replace('A1</IBAN>', 'A1</IBAN>2')]
	] satisfies [StatementFormat, string][])('rejects %s values split across a closing tag %#', (format, input) => {
		expect(parseStatement(format, input)).toStrictEqual({ ok: false, error: 'structure', row: undefined });
	});

	it.each(['0', '+5.5:IST', '+14'])('preserves the OFX posted day with offset %s', zone => {
		expect(parseStatement('OFX', ofx.replace('-5:EST', zone)))
			.toMatchObject({ ok: true, lines: [{ date: '2024-02-29' }] });
	});

	it.each(['EST', '14.1', '-99:GMT', '-5:'])('rejects an invalid OFX posted offset %s on the second movement', zone => {
		const second = transaction.replace('T1', 'T2').replace('-5:EST', zone);
		expect(parseStatement('OFX', ofx.replace(transaction, transaction + second)))
			.toStrictEqual({ ok: false, error: 'date', row: 2 });
	});

	it.each([transaction, transaction.replace('T1', ' T1 ').replace('-12.30', '+1.00')])(
		'rejects a repeated OFX FITID on the second movement %#', second => {
			expect(parseStatement('OFX', ofx.replace(transaction, transaction + second)))
				.toEqual({ ok: false, error: 'duplicate', row: 2 });
		}
	);

	it('reads XML OFX and rejects conflicting amounts', () => {
		const xml = '<?xml version="1.0" encoding="UTF-8"?>' + xmlOfx;
		expect(parseStatement('OFX', xml)).toMatchObject({ ok: true, lines: [{ amountMinor: 1700n }] });
		expect(parseStatement('OFX', xml.replace('</TRNAMT>', '</TRNAMT><TRNAMT>4</TRNAMT>')))
			.toMatchObject({ ok: false, error: 'structure' });
	});

	it.each(['<ACCTID> </ACCTID>', ''])('rejects an OFX account with no usable ID %#', id => {
		const input = xmlOfx.replace('<BANKTRANLIST>', '<BANKACCTFROM>' + id + '</BANKACCTFROM><BANKTRANLIST>');
		expect(parseStatement('OFX', input)).toStrictEqual({ ok: false, error: 'structure', row: undefined });
	});

	it.each([
		['OFX', ofx.replace('<BANKACCTFROM>', '').replace('</BANKACCTFROM>', '')],
		['CAMT', camt.replace('<Acct>', '').replace('</Acct>', '')],
		['CAMT', camt.replace('<Acct><Id>', '').replace('</Id></Acct>', '')],
		['CAMT', camt.replace('<Acct><Id><IBAN>A1</IBAN></Id></Acct>', '<Othr><Id>A2</Id></Othr>')]
	] satisfies [StatementFormat, string][])('rejects an unwrapped %s account instead of returning an empty account ID %#', (format, input) => {
		expect(parseStatement(format, input)).toStrictEqual({ ok: false, error: 'structure', row: undefined });
	});

	it('keeps a scalar CAMT statement ID separate from the account ID', () => {
		expect(parseStatement('CAMT', camt.replace('<Stmt>', '<Stmt><Id>Statement1</Id>')))
			.toMatchObject({ ok: true, accountId: 'A1' });
	});

	it.each([
		['OFX', xmlOfx.replace('<STMTRS>', '<ACCTID>B</ACCTID><STMTRS>')],
		['CAMT', camt.replace('<Stmt><Acct><Id><IBAN>A1</IBAN></Id></Acct>', '<Id><IBAN>B</IBAN></Id><Stmt>')],
		['CAMT', camt.replace('<Stmt>', '<IBAN>B</IBAN><Stmt>')],
		['OFX', xmlOfx.replace('<STMTRS>', '<BANKACCTFROM><ACCTID>B</ACCTID></BANKACCTFROM><STMTRS>')],
		['CAMT', camt.replace('<Stmt><Acct>', '<Acct>').replace('</Acct>', '</Acct><Stmt>')],
		['CAMT', camt.replace('</Stmt>', '</Stmt><Acct><Id><IBAN>B</IBAN></Id></Acct>')]
	] satisfies [StatementFormat, string][])('rejects a %s account outside the statement %#', (format, input) => {
		expect(parseStatement(format, input)).toStrictEqual({ ok: false, error: 'structure', row: undefined });
	});

	it.each([
		['OFX', xmlOfx.replace('<BANKTRANLIST>', '<BANKTRANLIST><BANKACCTFROM><ACCTID>B</ACCTID></BANKACCTFROM>')],
		['CAMT', camt.replace('<Acct><Id><IBAN>A1</IBAN></Id></Acct>', '')
			.replace('<Ntry>', '<Ntry><Acct><Id><IBAN>B</IBAN></Id></Acct>')],
		['CAMT', camt.replace('<Ntry>', '<Ntry><Acct><Id><IBAN>B</IBAN></Id></Acct>')]
	] satisfies [StatementFormat, string][])('rejects a %s statement account nested among movements %#', (format, input) => {
		expect(parseStatement(format, input)).toStrictEqual({ ok: false, error: 'structure', row: undefined });
	});

	it.each([
		xmlOfx.replace('<BANKTRANLIST>', '<BANKACCTFROM xmlns="urn:other"><ACCTID>B</ACCTID></BANKACCTFROM><BANKTRANLIST>'),
		xmlOfx.replace('</OFX>', '<STMTRS xmlns="urn:other"/></OFX>')
	])('rejects an OFX account or extra statement hidden by a namespace change %#', input => {
		expect(parseStatement('OFX', input)).toStrictEqual({ ok: false, error: 'structure', row: undefined });
	});

	it.each(['DELETE', 'REPLACE'])('does not import an OFX %s correction as another movement', action => {
		const correction = xmlTransaction.replace('A1', 'A2').replace('</STMTTRN>',
			'<CORRECTFITID>A1</CORRECTFITID><CORRECTACTION>' + action + '</CORRECTACTION></STMTTRN>');
		expect(parseStatement('OFX', xmlOfx.replace(xmlTransaction, xmlTransaction + correction)))
			.toStrictEqual({ ok: false, error: 'structure', row: 2 });
	});

	it('preserves decoded OFX text with a BOM, CRLF headers and escaped characters', () => {
		const input = '\uFEFF' + ofx.replace('OFXSGML', 'OFXSGML\nENCODING:USASCII\nCHARSET:1252')
			.replaceAll('\n', '\r\n').replace('Books', 'Café &amp; Bücher');
		expect(parseStatement('OFX', input)).toMatchObject({
			ok: true, lines: [{ id: 'T1', description: 'Café & Bücher' }]
		});
	});

	it('uses the signed OFX amount without applying the transaction type a second time', () => {
		const debit = transaction.replace('<DTPOSTED>', '<TRNTYPE>DEBIT<DTPOSTED>').replace('-12.30', '-0.01');
		const credit = debit.replace('DEBIT', 'CREDIT').replace('-0.01', '+0.01').replace('T1', 'T2');
		const headerless = ofx.slice(ofx.indexOf('<OFX>')).replace(transaction, debit + credit);
		expect(parseStatement('OFX', headerless)).toMatchObject({
			ok: true, lines: [{ id: 'T1', amountMinor: -1n }, { id: 'T2', amountMinor: 1n }]
		});
	});

	it.each(['--1', '+-1', '-+1', '1-', '- 1', '−1', '(1)', '-0.00', '+0', '-0.001', '1e2'])(
		'rejects the entire OFX statement on invalid second amount %s', amount => {
			const second = xmlTransaction.replace('A1', 'A2').replace('17', amount);
			expect(parseStatement('OFX', xmlOfx.replace(xmlTransaction, xmlTransaction + second)))
				.toEqual({ ok: false, error: 'amount', row: 2 });
		}
	);

	it.each([
		ofx.replace('T1', 'T\uFFFD'), xmlOfx.replace('A1', 'A\uD800'), ofx.replace('Books', 'B\0ooks'),
		xmlOfx.replace('A1', 'A&#xFFFD;'), ofx.replace('OFXSGML', 'OFXSGML\nENCODING:US\0ASCII'),
		ofx.replace('OFXHEADER:100', 'OFXHEADER:200'), ofx.replace('OFXSGML', 'OFXXML'),
		ofx.replace('OFXSGML', 'OFXSGML\nENCODING:USASCII\nencoding:UNICODE'),
		ofx.replace('<OFX>', '<!DOCTYPE OFX><OFX>'), ofx.replace('</STMTTRN>', ''),
		ofx.replace('<FITID>T1', '<FITID>T1<FITID>T2'), xmlOfx.replace('<FITID>A1</FITID>', ''),
		xmlOfx.replace('</TRNAMT>', ''), xmlOfx.replace('</DTPOSTED>', '</FITID>'),
		xmlOfx.replace('</STMTTRN>', xmlTransaction + '</STMTTRN>'),
		xmlOfx.replace('</BANKTRANLIST>', '</BANKTRANLIST>' + xmlTransaction),
		'<!DOCTYPE OFX [<!ENTITY id "A1">]>' + xmlOfx.replace('A1', '&id;')
	])('rejects malformed OFX without returning partial movements %#', input => {
		expect(parseStatement('OFX', input)).toMatchObject({ ok: false, error: 'structure' });
	});

	it('bounds SGML input before trimming and counts movements before duplicate checks', () => {
		const rows = Array.from({ length: 250 }, (_, index) => transaction.replace('T1', 'T' + index)).join('');
		const input = ofx.replace(transaction, rows).padEnd(256_000);
		const result = parseStatement('OFX', input);
		expect(result.ok && result.lines.length).toBe(250);
		expect(parseStatement('OFX', input + ' ')).toEqual({ ok: false, error: 'limit' });
		expect(parseStatement('OFX', ofx.replace(transaction, rows + transaction)))
			.toEqual({ ok: false, error: 'limit' });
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

	it.each(['<NtryRef>T2</NtryRef>', ''])(
		'rejects a repeated CAMT entry servicer reference regardless of NtryRef %#', id => {
			const first = entry.replace('</BookgDt>', '</BookgDt><AcctSvcrRef>B1</AcctSvcrRef>');
			const second = first.replace('<NtryRef>T1</NtryRef>', id).replace('B1', ' B1 ');
			expect(parseStatement('CAMT', camt.replace(entry, first + second)))
				.toStrictEqual({ ok: false, error: 'duplicate', row: 2 });
			expect(parseStatement('CAMT', camt.replace(entry, first + second.replace('B1', 'B2'))))
				.toMatchObject({ ok: true, lines: [{ id: 'T1' }, { id: id ? 'T2' : 'B2' }] });
		}
	);

	it.each(['</BookgDt>', '<Refs>'])('rejects an invalid CAMT servicer ID after %s even with a valid entry ID', tag => {
		const first = entry.replace('</BookgDt>', '</BookgDt><AcctSvcrRef>B1</AcctSvcrRef>');
		const second = entry.replace('T1', 'T2').replace(tag, tag + '<AcctSvcrRef>B&#x200B;1</AcctSvcrRef>');
		expect(parseStatement('CAMT', camt.replace(entry, first + second)))
			.toStrictEqual({ ok: false, error: 'structure', row: 2 });
	});

	it('checks single-transaction CAMT servicer references even when entry IDs take precedence', () => {
		const first = entry.replace('<NtryDtls>', '<NtryDtls><Btch><NbOfTxs>1</NbOfTxs></Btch>')
			.replace('<Refs>', '<Refs><AcctSvcrRef>B1</AcctSvcrRef>');
		const second = entry.replace('T1', 'T2');
		for (const repeated of [
			second.replace('<Refs>', '<Refs><AcctSvcrRef> B1 </AcctSvcrRef>'),
			second.replace('</BookgDt>', '</BookgDt><AcctSvcrRef>B1</AcctSvcrRef>')
		]) {
			expect(parseStatement('CAMT', camt.replace(entry, first + repeated)))
				.toStrictEqual({ ok: false, error: 'duplicate', row: 2 });
		}
		const mirrored = first.replace('</BookgDt>', '</BookgDt><AcctSvcrRef>B1</AcctSvcrRef>');
		expect(parseStatement('CAMT', camt.replace(entry, mirrored + second)))
			.toMatchObject({ ok: true, lines: [{ id: 'T1' }, { id: 'T2' }] });
	});

	it('checks all CAMT batch servicer references across entries without attributing a single transaction', () => {
		const batch = entry.replace('<Refs>', '<Refs><AcctSvcrRef>B1</AcctSvcrRef>')
			.replace('</NtryDtls>', '<TxDtls><Refs><AcctSvcrRef>B2</AcctSvcrRef></Refs></TxDtls></NtryDtls>');
		const other = entry.replace('T1', 'T2').replace('</BookgDt>', '</BookgDt><AcctSvcrRef>B2</AcctSvcrRef>');
		for (const movements of [batch + other, other + batch]) {
			expect(parseStatement('CAMT', camt.replace(entry, movements)))
				.toStrictEqual({ ok: false, error: 'duplicate', row: 2 });
		}
		expect(parseStatement('CAMT', camt.replace(entry, batch + other.replace('B2', 'B3'))))
			.toMatchObject({ ok: true, lines: [{ id: 'T1', reference: '', description: '' }, { id: 'T2' }] });
	});

	it.each([
		'<Btch><NbOfTxs>2</NbOfTxs></Btch>',
		'<Btch><NbOfTxs>1</NbOfTxs></Btch></NtryDtls><NtryDtls>'
	])('does not attribute a CAMT batch to its only itemized transaction %#', batch => {
		const input = camt.replace('<NtryDtls>', '<NtryDtls>' + batch)
			.replace('<Refs>', '<Refs><AcctSvcrRef>B1</AcctSvcrRef>');
		expect(parseStatement('CAMT', input)).toMatchObject({
			ok: true, lines: [{ id: 'T1', amountMinor: -1230n, reference: '', description: '' }]
		});
		expect(parseStatement('CAMT', input.replace('<NtryRef>T1</NtryRef>', '')))
			.toStrictEqual({ ok: false, error: 'structure', row: 1 });
	});

	it('accepts a single alternative CAMT account identifier', () => {
		const input = camt.replace('<IBAN>A1</IBAN>', '<Othr><Id>A2</Id></Othr>');
		expect(parseStatement('CAMT', input)).toMatchObject({ ok: true, accountId: 'A2' });
	});

	it.each([
		camt.replace('<Acct>', '<Acct xmlns="">'),
		camt.replace('</Stmt>', '</Stmt><Stmt xmlns=""/>')
	])('rejects a CAMT account or extra statement hidden by a namespace reset %#', input => {
		expect(parseStatement('CAMT', input)).toStrictEqual({ ok: false, error: 'structure', row: undefined });
	});

	it.each(['23:55:00.123Z', '23:55:00+14:00', '23:55:00-13:59', '23:55:00'])(
		'preserves the CAMT booking day for time %s', time => {
			expect(parseStatement('CAMT', camt.replace('23:55:00-05:00', time)))
				.toMatchObject({ ok: true, lines: [{ date: '2024-02-29' }] });
		}
	);

	it.each([
		'<DtTm>2024-02-29T23:55Z</DtTm>', '<DtTm>2024-02-29T23:55:00+14:01</DtTm>',
		'<DtTm>2024-02-29T23:55:00-1500</DtTm>', '<Dt>2024-02-29</Dt><DtTm/>',
		'<Dt/><DtTm>2024-02-29T23:55:00Z</DtTm>'
	])('rejects an invalid or ambiguous CAMT booking date on the second movement %#', booking => {
		const second = entry.replace('T1', 'T2').replace(/<DtTm>.*<\/DtTm>/, booking);
		expect(parseStatement('CAMT', camt.replace(entry, entry + second)))
			.toStrictEqual({ ok: false, error: 'date', row: 2 });
	});

	it.each([
		'', '<Id/>', '<Id><IBAN> </IBAN></Id>', '<Id><Othr><Id/></Othr></Id>',
		'<Id><IBAN>A1</IBAN><Othr><Id>A2</Id></Othr></Id>'
	])('rejects an empty or ambiguous CAMT account identifier %#', id => {
		expect(parseStatement('CAMT', camt.replace('<Id><IBAN>A1</IBAN></Id>', id)))
			.toStrictEqual({ ok: false, error: 'structure', row: undefined });
	});

	it.each([
		camt.replace('</Stmt>', '</Stmt>' + entry),
		camt.replace('</Ntry>', entry + '</Ntry>'),
		camt.replace(entry, entry + entry.replace('<Ntry>', '<Ntry xmlns="">'))
	])('rejects the entire CAMT when a movement falls outside the statement or namespace %#', input => {
		expect(parseStatement('CAMT', input)).toStrictEqual({ ok: false, error: 'structure', row: undefined });
	});

	it.each([
		'', '<Sts/>', '<Sts>PDNG</Sts>', '<Sts><Cd>PDNG</Cd></Sts>',
		'<Sts><Cd>BOOK</Cd><Prtry>PDNG</Prtry></Sts>', '<Sts>PDNG<Cd>BOOK</Cd></Sts>'
	])(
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
