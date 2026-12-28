// ARCH-049 §4 and State Taxation Administration Announcement No. 11 (2024),
// 全国推广应用全面数字化电子发票. Preview only, never an issuance or approval decision.
export const vatRates = [13, 9, 6, 0] as const;
export type VatRate = (typeof vatRates)[number];
export const reasons = ['return', 'error', 'termination', 'discount'] as const;
type Reason = (typeof reasons)[number];

export interface CompanyScope {
	tenantId: string;
	companyId: string;
	identityId: string;
}

export interface OriginalInvoice {
	number: string;
	vatRate: VatRate;
	redLetterStatus: 'eligible' | 'pending' | 'confirmed' | 'issued';
}

export interface BankConnection {
	status: 'connected' | 'pending' | 'disconnected' | 'error';
	checkedAtMs: number | null;
}

// The host supplies one authenticated CompanyTx projection. A revocation of
// the projection or a linked record replaces it with the metadata-free case.
export type Snapshot =
	| { kind: 'revoked' }
	| {
		kind: 'available';
		scope: CompanyScope;
		originals: readonly OriginalInvoice[];
		bank: BankConnection;
	};

export interface Draft {
	kind: string;
	vat: string;
	originalNumber: string;
	reason: string;
}

export type InvoicePreview =
	| { kind: 'blue'; vatRate: VatRate }
	| { kind: 'red'; vatRate: VatRate; originalNumber: string; reason: Reason };

type Issue = 'kind' | 'vat' | 'original' | 'blocked' | 'reason';
export type Validation = { ok: false; issue: Issue } | { ok: true; preview: InvoicePreview };

function validId(value: string): boolean {
	return typeof value === 'string' && value.trim() !== '' && value === value.trim();
}

function validNumber(value: string): boolean {
	return typeof value === 'string' && /^[0-9]{20}$/.test(value);
}

// Presentation fence only. Scope never becomes part of a callback payload.
export function visibleSnapshot(
	scope: CompanyScope | null,
	canPreview: boolean,
	snapshot: Snapshot | null
) {
	if (canPreview !== true || !scope || snapshot?.kind !== 'available') return null;
	if (!validId(scope.tenantId) || !validId(scope.companyId) || !validId(scope.identityId)
		|| snapshot.scope?.tenantId !== scope.tenantId
		|| snapshot.scope.companyId !== scope.companyId
		|| snapshot.scope.identityId !== scope.identityId) return null;

	const { bank, originals } = snapshot;
	if (!bank || !['connected', 'pending', 'disconnected', 'error'].includes(bank.status)
		|| !Array.isArray(originals)) return null;
	const numbers = new Set<string>();
	for (const invoice of originals) {
		if (!invoice || !validNumber(invoice.number)
			|| numbers.has(invoice.number) || !vatRates.includes(invoice.vatRate)
			|| !['eligible', 'pending', 'confirmed', 'issued'].includes(invoice.redLetterStatus)) {
			return null;
		}
		numbers.add(invoice.number);
	}
	return snapshot;
}

export function validateDraft(draft: Draft, originals: readonly OriginalInvoice[]): Validation {
	if (draft.kind !== 'blue' && draft.kind !== 'red') return { ok: false, issue: 'kind' };
	const vatRate = vatRates.find(rate => String(rate) === draft.vat);
	if (draft.kind === 'blue') {
		if (vatRate === undefined) return { ok: false, issue: 'vat' };
		return { ok: true, preview: { kind: 'blue', vatRate } };
	}

	if (!validNumber(draft.originalNumber)) return { ok: false, issue: 'original' };
	const matches = originals.filter(invoice => invoice.number === draft.originalNumber);
	if (matches.length !== 1) return { ok: false, issue: 'original' };
	const original = matches[0];
	if (original.redLetterStatus !== 'eligible') return { ok: false, issue: 'blocked' };
	if (vatRate === undefined || vatRate !== original.vatRate) return { ok: false, issue: 'vat' };
	const reason = reasons.find(value => value === draft.reason);
	if (!reason) return { ok: false, issue: 'reason' };
	return {
		ok: true,
		preview: { kind: 'red', vatRate, originalNumber: original.number, reason }
	};
}
