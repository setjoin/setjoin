import { SvelteDate, SvelteMap, SvelteSet } from 'svelte/reactivity';

export type StatementFormat = 'CSV' | 'OFX' | 'CAMT';
export type StatementError = 'empty' | 'limit' | 'structure' | 'date' | 'amount' | 'currency' | 'duplicate';

export interface StatementLine {
	id: string;
	date: string;
	amountMinor: bigint;
	currency: string;
	reference: string;
	description: string;
}

export type StatementResult =
	| { ok: true; lines: StatementLine[]; accountId: string }
	| { ok: false; error: StatementError; row?: number };

const maxRows = 250;
const currencies = new SvelteSet(Intl.supportedValuesOf('currency'));

export function validCurrency(currency: string): boolean {
	return currencies.has(currency);
}

export function fractionDigits(currency: string): number {
	return new Intl.NumberFormat(undefined, { style: 'currency', currency })
		.resolvedOptions().maximumFractionDigits ?? 2;
}

export function validDate(date: string): boolean {
	if (typeof date !== 'string' || !/^[1-9]\d{3}-\d{2}-\d{2}$/.test(date)) return false;
	const day = Date.parse(date);
	return Number.isFinite(day) && new SvelteDate(day).toISOString().slice(0, 10) === date;
}

export function validId(id: string): boolean {
	return typeof id === 'string' && !!id && id.length <= 128 && id === id.trim()
		&& !/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\uFFFD]/u.test(id);
}

class InvalidStatement extends Error {
	readonly code: StatementError;
	readonly row?: number;

	constructor(code: StatementError, row?: number) {
		super(code);
		this.code = code;
		this.row = row;
	}
}

// Convert decimal text directly to minor units. Never round a bank amount.
function amountMinor(text: string, currency: string, row: number): bigint {
	const parts = /^([+-]?)(\d+)(?:\.(\d+))?$/.exec(text);
	if (!parts) throw new InvalidStatement('amount', row);
	const digits = fractionDigits(currency);
	const fraction = parts[3] ?? '';
	// Keep the 15-digit import bound before constructing a potentially large BigInt.
	const units = (parts[2] + fraction.slice(0, digits).padEnd(digits, '0')).replace(/^0+/, '');
	if (/[1-9]/.test(fraction.slice(digits)) || !units || units.length > 15) {
		throw new InvalidStatement('amount', row);
	}
	const magnitude = BigInt(units);
	return parts[1] === '-' ? -magnitude : magnitude;
}

function csvRows(source: string): string[][] {
	const rows: string[][] = [];
	let row: string[] = [];
	let field = '';
	let quoted = false;
	let closed = false;
	for (let i = 0; i <= source.length; i++) {
		const char = source[i] ?? '\n';
		if (quoted) {
			if (char !== '"') field += char;
			else if (source[i + 1] === '"') {
				field += '"';
				i++;
			} else {
				quoted = false;
				closed = true;
			}
		} else if (char === ',' || char === '\n' || char === '\r') {
			row.push(field.trim());
			if (char !== ',') {
				// A quoted empty field is a record and must pass the column count check.
				if (closed || row.length > 1 || row[0]) rows.push(row);
				if (rows.length > maxRows + 1) throw new InvalidStatement('limit');
				row = [];
				if (char === '\r' && source[i + 1] === '\n') i++;
			}
			field = '';
			closed = false;
		} else if (closed || (char === '"' && field)) {
			throw new InvalidStatement('structure', rows.length);
		} else if (char === '"') quoted = true;
		else field += char;
	}
	if (quoted) throw new InvalidStatement('structure', rows.length);
	return rows;
}

const formulaPrefix = /^[\s\p{Cc}\p{Cf}]*[=+@-]/u;

function csv(source: string) {
	const [header, ...records] = csvRows(source);
	if (!header) throw new InvalidStatement('structure');
	const names = header.map(name => name.toLowerCase());
	const required = ['id', 'date', 'amount', 'currency'];
	if (new SvelteSet(names).size !== names.length || required.some(key => !names.includes(key))
		|| names.some(name => ![...required, 'reference', 'description'].includes(name))) {
		throw new InvalidStatement('structure');
	}
	const rows = records.map((fields, index) => {
		if (fields.length !== names.length) throw new InvalidStatement('structure', index + 1);
		const get = (name: string) => fields[names.indexOf(name)] ?? '';
		const id = get('id');
		const reference = get('reference');
		const description = get('description');
		// Escaping a key could change which transaction matches. Only escape free text.
		if (formulaPrefix.test(id) || formulaPrefix.test(reference)) {
			throw new InvalidStatement('structure', index + 1);
		}
		return {
			id, date: get('date'), amount: get('amount'), currency: get('currency'), reference,
			description: formulaPrefix.test(description) ? "'" + description : description
		};
	});
	return { rows, accountId: '' };
}

// Parse into a detached XML document only. Never load a DTD or expand declared entities.
function xml(source: string, root: string): Element {
	if (/<!DOCTYPE|<!ENTITY/i.test(source)) throw new InvalidStatement('structure');
	const doc = new DOMParser().parseFromString(source, 'application/xml');
	if (doc.documentElement.localName !== root || doc.getElementsByTagNameNS('*', 'parsererror').length) {
		throw new InvalidStatement('structure');
	}
	// XML character references can also introduce a replacement character.
	if (doc.documentElement.textContent?.includes('\uFFFD')) throw new InvalidStatement('structure');
	return doc.documentElement;
}

function checkContainer(parent: Element) {
	// Text outside a field must not silently truncate an amount or identifier.
	for (const node of parent.childNodes) {
		if ((node.nodeType === Node.TEXT_NODE || node.nodeType === Node.CDATA_SECTION_NODE)
			&& node.textContent?.trim()) throw new InvalidStatement('structure');
	}
}

function children(parent: Element, name: string): Element[] {
	checkContainer(parent);
	const found = Array.from(parent.children).filter(el => el.localName === name);
	if (found.some(el => el.namespaceURI !== parent.namespaceURI)) throw new InvalidStatement('structure');
	return found;
}

function child(parent: Element, name: string): Element | undefined {
	const found = children(parent, name);
	if (found.length > 1) throw new InvalidStatement('structure');
	return found[0];
}

function statementAccount(statement: Element, name: 'BANKACCTFROM' | 'Acct') {
	for (let parent: Element | null = statement; parent; parent = parent.parentElement) {
		if (name === 'BANKACCTFROM') {
			if (child(parent, 'ACCTID')) throw new InvalidStatement('structure');
		} else if (child(parent, 'IBAN') || child(parent, 'Othr') || child(parent, 'Id')?.childElementCount) {
			// Stmt/Id is a scalar statement ID. An account identifier requires its Acct wrapper.
			throw new InvalidStatement('structure');
		}
	}
	const account = child(statement, name);
	if (statement.ownerDocument.getElementsByTagNameNS('*', name).length !== (account ? 1 : 0)) {
		throw new InvalidStatement('structure');
	}
	return account;
}

function optionalValue(parent: Element | undefined, name: string): string | undefined {
	const node = parent && child(parent, name);
	if (node?.childElementCount) throw new InvalidStatement('structure');
	return node?.textContent?.trim();
}

function value(parent: Element | undefined, name: string): string {
	return optionalValue(parent, name) ?? '';
}

function ofxBody(source: string): string {
	if (/^OFXHEADER:/i.test(source)) {
		// The first markup after the headers must be the OFX root.
		const start = source.indexOf('<');
		if (start < 0 || !/^<OFX>/i.test(source.slice(start))) throw new InvalidStatement('structure');
		const headers = new SvelteMap<string, string>();
		for (const line of source.slice(0, start).trim().split(/\r\n?|\n/)) {
			const field = /^([A-Z]+):[ \t]*([A-Z0-9._{}-]+)$/.exec(line.trim().toUpperCase());
			if (!field || headers.has(field[1])) throw new InvalidStatement('structure');
			headers.set(field[1], field[2]);
		}
		if (headers.get('OFXHEADER') !== '100' || (headers.has('DATA') && headers.get('DATA') !== 'OFXSGML')) {
			throw new InvalidStatement('structure');
		}
		source = source.slice(start);
	} else if (!/^<OFX>/i.test(source) || /<\/(?:CURDEF|DTPOSTED|TRNAMT|FITID)\s*>/i.test(source)) {
		// Only infer headerless SGML when all required leaves omit their closing tags.
		return source;
	}
	source = source.replace(/<(\/?[\w.]+)>/g, tag => tag.toUpperCase());
	return source.replace(/<([\w.]+)>([^<]+)/g,
		(whole: string, tag: string, text: string, offset: number) => {
			const end = offset + whole.length;
			if (!text.trim() || source.startsWith('</' + tag + '>', end)) return whole;
			// A comment, CDATA section or processing instruction can split a single value.
			if (source.startsWith('<!', end) || source.startsWith('<?', end)) throw new InvalidStatement('structure');
			return whole + '</' + tag + '>';
		});
}

const ofxZone = /^[+-]?(?:(?:0?\d|1[0-3])(?:\.\d+)?|14(?:\.0+)?)(?::[\w.+-]+)?$/;

function ofx(source: string) {
	const root = xml(ofxBody(source), 'OFX');
	const statements = root.getElementsByTagNameNS('*', 'STMTRS');
	if (statements.length !== 1 || statements[0].namespaceURI !== root.namespaceURI) {
		throw new InvalidStatement('structure');
	}
	const statement = statements[0];
	const currency = value(statement, 'CURDEF');
	const account = statementAccount(statement, 'BANKACCTFROM');
	const accountId = value(account, 'ACCTID');
	if (account && !validId(accountId)) throw new InvalidStatement('structure');
	const list = child(statement, 'BANKTRANLIST');
	if (!list) throw new InvalidStatement('structure');
	const count = root.getElementsByTagNameNS('*', 'STMTTRN').length;
	if (count > maxRows) throw new InvalidStatement('limit');
	const transactions = children(list, 'STMTTRN');
	if (transactions.length !== count) throw new InvalidStatement('structure');
	const rows = transactions.map((transaction, index) => {
		// Corrections refer to an earlier FITID and cannot be ranked as new movements.
		if (child(transaction, 'CORRECTFITID') || child(transaction, 'CORRECTACTION')) {
			throw new InvalidStatement('structure', index + 1);
		}
		const posted = value(transaction, 'DTPOSTED');
		const date = /^(\d{4})(\d{2})(\d{2})(?:(?:[01]\d|2[0-3])[0-5]\d[0-5]\d(?:\.\d+)?(?:\[([^\]]+)\])?)?$/.exec(posted);
		if (!date || (date[4] && !ofxZone.test(date[4]))) throw new InvalidStatement('date', index + 1);
		if (child(transaction, 'CURRENCY')) throw new InvalidStatement('currency', index + 1);
		return {
			id: value(transaction, 'FITID'), date: date.slice(1, 4).join('-'),
			amount: value(transaction, 'TRNAMT'), currency,
			reference: value(transaction, 'REFNUM') || value(transaction, 'CHECKNUM'),
			description: [value(transaction, 'NAME'), value(transaction, 'MEMO')].filter(Boolean).join(' · ')
		};
	});
	return { rows, accountId };
}

const bookingTimestamp = /^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-](?:(?:0\d|1[0-3]):[0-5]\d|14:00))?$/;

function camt(source: string) {
	const root = xml(source, 'Document');
	const report = child(root, 'BkToCstmrStmt');
	const statement = report && child(report, 'Stmt');
	if (!statement) throw new InvalidStatement('structure');
	const account = statementAccount(statement, 'Acct');
	const identifier = account && child(account, 'Id');
	const iban = optionalValue(identifier, 'IBAN');
	const other = identifier && child(identifier, 'Othr');
	const accountId = iban ?? value(other, 'Id');
	if (account && (!validId(accountId) || (iban !== undefined && other))) {
		throw new InvalidStatement('structure');
	}
	const count = root.getElementsByTagNameNS('*', 'Ntry').length;
	if (count > maxRows) throw new InvalidStatement('limit');
	const entries = children(statement, 'Ntry');
	if (entries.length !== count) throw new InvalidStatement('structure');
	// Only an omitted account currency allows the first booking to establish it.
	let statementCurrency = optionalValue(account, 'Ccy');
	const servicerRefs = new SvelteSet<string>();
	const rows = entries.map((entry, index) => {
		const amount = child(entry, 'Amt');
		const direction = value(entry, 'CdtDbtInd');
		const booking = child(entry, 'BookgDt');
		const dateTime = optionalValue(booking, 'DtTm');
		const date = optionalValue(booking, 'Dt');
		// Date.parse accepts missing seconds and offsets beyond the XML Schema limit.
		if (dateTime !== undefined && (date !== undefined || !bookingTimestamp.test(dateTime))) {
			throw new InvalidStatement('date', index + 1);
		}
		const status = child(entry, 'Sts');
		if (!status || status.childElementCount > 1 || status.textContent?.trim() !== 'BOOK'
			|| (status.childElementCount === 1 && value(status, 'Cd') !== 'BOOK')) {
			throw new InvalidStatement('structure', index + 1);
		}
		const text = value(entry, 'Amt');
		if (!/^(CRDT|DBIT)$/.test(direction) || !/^\d/.test(text)) {
			throw new InvalidStatement('amount', index + 1);
		}
		const currency = amount?.getAttribute('Ccy') ?? '';
		if (!validCurrency(currency)) throw new InvalidStatement('currency', index + 1);
		statementCurrency ??= currency;
		if (currency !== statementCurrency) throw new InvalidStatement('currency', index + 1);
		// One entry is one bank movement. Do not attribute a batch to its first transaction.
		const groups = children(entry, 'NtryDtls');
		const details = groups.flatMap(detail => children(detail, 'TxDtls'));
		const batchSize = groups.length === 1 ? optionalValue(child(groups[0], 'Btch'), 'NbOfTxs') : undefined;
		const tx = groups.length === 1 && details.length === 1
			&& (batchSize === undefined || /^0*1$/.test(batchSize)) ? details[0] : undefined;
		const refs = details.map(detail => child(detail, 'Refs'));
		const reference = tx ? value(refs[0], 'EndToEndId') : '';
		const servicerRef = value(entry, 'AcctSvcrRef');
		const transactionRefs = refs.map(ref => value(ref, 'AcctSvcrRef'));
		for (const ref of new SvelteSet([servicerRef, ...transactionRefs])) {
			if (!ref) continue;
			if (!validId(ref)) throw new InvalidStatement('structure', index + 1);
			if (servicerRefs.has(ref)) throw new InvalidStatement('duplicate', index + 1);
			servicerRefs.add(ref);
		}
		return {
			id: value(entry, 'NtryRef') || servicerRef || (tx ? transactionRefs[0] : ''),
			date: date ?? dateTime?.slice(0, 10) ?? '',
			currency, amount: (direction === 'DBIT' ? '-' : '') + text,
			reference: reference === 'NOTPROVIDED' ? '' : reference,
			description: value(entry, 'AddtlNtryInf') || value(tx && child(tx, 'RmtInf'), 'Ustrd')
		};
	});
	return { rows, accountId };
}

/** All-or-nothing preview. Row numbers count bank movements, excluding CSV headers. */
export function parseStatement(format: StatementFormat, input: string): StatementResult {
	if (input.length > 256_000) return { ok: false, error: 'limit' };
	const source = input.trim();
	if (!source) return { ok: false, error: 'empty' };
	try {
		// Pasted text is already decoded. Reject damaged input before using bank identifiers.
		if (source.includes('\0') || /[\p{Cs}\uFFFD]/u.test(source)) throw new InvalidStatement('structure');
		const { rows, accountId } = { CSV: csv, CAMT: camt, OFX: ofx }[format](source);
		if (!rows.length) throw new InvalidStatement('empty');
		const ids = new SvelteSet<string>();
		const lines = rows.map(({ amount, ...line }, index) => {
			const row = index + 1;
			if (!validId(line.id) || line.reference.length > 256 || line.description.length > 1024) {
				throw new InvalidStatement('structure', row);
			}
			if (ids.has(line.id)) throw new InvalidStatement('duplicate', row);
			ids.add(line.id);
			if (!validDate(line.date)) throw new InvalidStatement('date', row);
			if (!validCurrency(line.currency)) throw new InvalidStatement('currency', row);
			return { ...line, amountMinor: amountMinor(amount, line.currency, row) };
		});
		return { ok: true, lines, accountId };
	} catch (error) {
		if (!(error instanceof InvalidStatement)) throw error;
		return { ok: false, error: error.code, row: error.row };
	}
}
