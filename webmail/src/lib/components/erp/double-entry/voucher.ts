import { SvelteDate } from 'svelte/reactivity';

/** Raw input stays textual all the way to BigInt, including the unused side. */
export interface VoucherLine {
	readonly account: string;
	readonly debit: string;
	readonly credit: string;
}

/** Revocation carries no company or identity metadata. */
export type CompanyAccess =
	| { readonly status: 'active'; readonly companyId: string; readonly identityId: string }
	| { readonly status: 'revoked' };

/** The host supplies one immutable snapshot for a single company and currency. */
export interface Voucher {
	readonly companyId: string;
	readonly reference: string;
	readonly date: string; // YYYY-MM-DD
	readonly currency: string;
	readonly status: 'draft' | 'posted';
	readonly lines: readonly VoucherLine[];
}

export type ReversalMethod = 'red-storno' | 'credit-note';

interface LineIssue {
	code: 'missing' | 'amount' | 'both' | 'empty';
	fields: (keyof VoucherLine)[];
}

export function isNonblank(value: unknown): value is string {
	return typeof value === 'string' && /[^\s\p{Cc}\p{Cf}\p{Cs}\p{Default_Ignorable_Code_Point}\u2800]/u.test(value);
}

export function validateVoucherHeader(voucher: Voucher) {
	if (!voucher || !['companyId', 'reference', 'currency', 'date', 'status', 'lines']
		.every(field => Object.hasOwn(voucher, field))) return null;
	const { companyId, reference, currency, date } = voucher;
	if (![companyId, reference, currency].every(isNonblank)) return null;
	if (typeof date !== 'string' || !/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(date) || date.startsWith('0000')) {
		return null;
	}
	// Date parsing can silently roll an impossible day into the next month.
	const midnight = date + 'T00:00:00.000Z';
	const day = new SvelteDate(midnight);
	return Number.isFinite(day.getTime()) && day.toISOString() === midnight ? day.getTime() : null;
}

export function hasLineFields(lines: readonly VoucherLine[]) {
	if (!Array.isArray(lines)) return false;
	for (let index = 0; index < lines.length; index++) {
		if (!Object.hasOwn(lines, index)) return false;
		const line = lines[index];
		if (!line || !Object.hasOwn(line, 'account') || typeof line.account !== 'string'
			|| !Object.hasOwn(line, 'debit') || typeof line.debit !== 'string'
			|| !Object.hasOwn(line, 'credit') || typeof line.credit !== 'string') return false;
	}
	return true;
}

export function snapshotLines(lines: readonly VoucherLine[]) {
	if (!hasLineFields(lines)) return null;
	// Only the checked indices belong to the voucher. A supplied map or iterator can return other rows.
	return Array.from({ length: lines.length }, (_, index) => lines[index]);
}

function minorUnits(text: string): bigint | null {
	if (text === '') return 0n;
	return typeof text === 'string' && /^[0-9]+$/.test(text) ? BigInt(text) : null;
}

export function validateVoucher(lines: readonly VoucherLine[]) {
	const rows = snapshotLines(lines);
	if (!rows) return { valid: false, issues: [], totals: null };
	return validateRows(rows);
}

function validateRows(lines: readonly VoucherLine[]) {
	let debit = 0n;
	let credit = 0n;
	let invalidAmount = false;
	const issues = lines.map(({ account, debit: dr, credit: cr }): LineIssue | null => {
		const left = minorUnits(dr);
		const right = minorUnits(cr);
		if (left === null || right === null) {
			invalidAmount = true;
			const fields: (keyof VoucherLine)[] = [];
			if (left === null) fields.push('debit');
			if (right === null) fields.push('credit');
			return { code: 'amount', fields };
		}
		debit += left;
		credit += right;
		if (!isNonblank(account)) return { code: 'missing', fields: ['account'] };
		if (left > 0n && right > 0n) return { code: 'both', fields: ['debit', 'credit'] };
		if (left === 0n && right === 0n) return { code: 'empty', fields: ['debit', 'credit'] };
		return null;
	});

	// Never show a partial sum when a field failed to parse.
	const totals = invalidAmount ? null : { debit, credit };
	const valid = lines.length >= 2 && issues.every(issue => issue === null)
		&& debit === credit && debit > 0n;
	return { valid, issues, totals };
}

/** Signed red entries are display-only and never accepted as normal draft inputs. */
export function previewReversal(voucher: Voucher, method: ReversalMethod) {
	if (voucher?.status !== 'posted' || (method !== 'red-storno' && method !== 'credit-note')) {
		return null;
	}
	if (validateVoucherHeader(voucher) === null) return null;
	const rows = snapshotLines(voucher.lines);
	if (!rows) return null;
	const { valid, totals } = validateRows(rows);
	if (!valid || !totals) return null;

	const red = method === 'red-storno';
	const lines = rows.map(({ account, debit, credit }) => ({
		account,
		debit: String(red ? -BigInt(debit) : BigInt(credit)),
		credit: String(red ? -BigInt(credit) : BigInt(debit))
	}));
	return {
		method,
		originalReference: voucher.reference,
		lines,
		totals: red ? { debit: -totals.debit, credit: -totals.credit } : totals
	};
}
