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

function minorUnits(text: string): bigint | null {
	if (text === '') return 0n;
	return typeof text === 'string' && /^[0-9]+$/.test(text) ? BigInt(text) : null;
}

export function validateVoucher(lines: readonly VoucherLine[]) {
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
		if (!account.trim()) return { code: 'missing', fields: ['account'] };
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
	if (voucher.status !== 'posted' || (method !== 'red-storno' && method !== 'credit-note')) {
		return null;
	}
	const { valid, totals } = validateVoucher(voucher.lines);
	if (!valid || !totals) return null;

	const red = method === 'red-storno';
	const lines = voucher.lines.map(({ account, debit, credit }) => ({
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
