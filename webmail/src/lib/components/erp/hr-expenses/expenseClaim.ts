// ERP-25 preview only. CompanyTx and native Approvals must recheck live access and duties.
import { SvelteDate, SvelteMap } from 'svelte/reactivity';

type Scope = Readonly<{ tenantId: string; companyId: string }>;
type ReceiptLink = Readonly<{ fileId: string; sha256: string }>;
type Receipt = Scope & ReceiptLink & Readonly<{ name: string; available: boolean }>;
type Approver = Scope & Readonly<{ userId: string; name: string; canApprove: boolean }>;

/** Session projection. The requester is the claimant and cannot be edited in the draft. */
export type ExpenseContext = Scope & Readonly<{
	requesterId: string;
	canSubmit: boolean;
	receipts: readonly Receipt[];
	approvers: readonly Approver[];
}>;

export const currencies = ['CNY', 'EUR', 'USD'] as const;

export type ExpenseDraft = Readonly<{
	purpose: string;
	expenseDate: string;
	amount: string;
	currency: string;
	receipt: ReceiptLink | null;
	approverId: string;
}>;

export type ExpenseClaim = Readonly<{
	purpose: string;
	expenseDate: string;
	amountMinor: bigint;
	currency: (typeof currencies)[number];
	receipt: ReceiptLink;
	approverId: string;
}>;

type Validation =
	| { ok: true; claim: ExpenseClaim }
	| { ok: false; issue: 'unavailable' | 'purposeRequired' | 'invalidDate' | 'invalidAmount'
		| 'invalidCurrency' | 'missingReceipt' | 'missingApprover' | 'selfApproval' };

function validId(id: string): boolean {
	return typeof id === 'string' && id.length > 0 && id === id.trim();
}

export function canSubmit(context: ExpenseContext | null): context is ExpenseContext {
	return context?.canSubmit === true && validId(context.tenantId) &&
		validId(context.companyId) && validId(context.requesterId) &&
		Array.isArray(context.receipts) && Array.isArray(context.approvers);
}

function userKey(id: string): string {
	return typeof id === 'string' ? id.trim().toLowerCase() : '';
}

// Conflicting rows must not let list order decide which grant or file version wins.
function unambiguous<T>(rows: readonly T[], id: (row: T) => string): T[] {
	const entries = new SvelteMap<string, T | null>();
	for (const row of rows) {
		const key = id(row);
		entries.set(key, entries.has(key) ? null : row);
	}
	return [...entries.values()].filter((row): row is T => row !== null);
}

export function expenseChoices(context: ExpenseContext | null) {
	if (!canSubmit(context)) return { receipts: [], approvers: [] };
	const { tenantId, companyId, requesterId } = context;
	const inScope = (row: Scope) => row?.tenantId === tenantId && row.companyId === companyId;

	const receipts = unambiguous(context.receipts.filter(inScope), row => row.fileId)
		.filter(row => row.available === true && validId(row.fileId) &&
			typeof row.name === 'string' && row.name.trim() &&
			typeof row.sha256 === 'string' && /^[a-f0-9]{64}$/i.test(row.sha256));
	const approvers = unambiguous(context.approvers.filter(inScope), row => userKey(row.userId))
		.filter(row => row.canApprove === true && validId(row.userId) &&
			typeof row.name === 'string' && row.name.trim() && userKey(row.userId) !== userKey(requesterId));
	return { receipts, approvers };
}

function validDate(value: string): boolean {
	if (!/^\d{4}-\d{2}-\d{2}$/.test(value) || value.startsWith('0000')) return false;
	const date = new SvelteDate(value + 'T00:00:00Z');
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

// All preview currencies have two minor digits. Never round a floating-point amount.
function parseMinorUnits(value: string): bigint | null {
	const parts = /^(\d+)(?:[.,](\d{1,2}))?$/.exec(value.trim());
	if (!parts) return null;
	// V033 totalMinor is signed i64. Bound the input before converting it to bigint.
	const whole = parts[1].replace(/^0+/, '');
	if (whole.length > 17) return null;
	const minor = BigInt(whole + (parts[2] ?? '').padEnd(2, '0'));
	return minor > 0n && minor <= 9_223_372_036_854_775_807n ? minor : null;
}

export function validateExpenseClaim(context: ExpenseContext | null, draft: ExpenseDraft): Validation {
	if (!canSubmit(context)) return { ok: false, issue: 'unavailable' };
	const purpose = draft.purpose.trim();
	if (!purpose) return { ok: false, issue: 'purposeRequired' };
	if (!validDate(draft.expenseDate)) return { ok: false, issue: 'invalidDate' };
	const amountMinor = parseMinorUnits(draft.amount);
	if (amountMinor === null) return { ok: false, issue: 'invalidAmount' };
	const currency = currencies.find(code => code === draft.currency);
	if (!currency) return { ok: false, issue: 'invalidCurrency' };

	const { receipts, approvers } = expenseChoices(context);
	const link = draft.receipt;
	const receipt = link && receipts.find(row => row.fileId === link.fileId && row.sha256 === link.sha256);
	if (!receipt) return { ok: false, issue: 'missingReceipt' };
	if (userKey(draft.approverId) === userKey(context.requesterId)) return { ok: false, issue: 'selfApproval' };
	const approver = approvers.find(row => row.userId === draft.approverId);
	if (!approver) return { ok: false, issue: 'missingApprover' };

	return {
		ok: true,
		claim: {
			purpose, expenseDate: draft.expenseDate, amountMinor, currency,
			receipt: { fileId: receipt.fileId, sha256: receipt.sha256.toLowerCase() },
			approverId: approver.userId
		}
	};
}
