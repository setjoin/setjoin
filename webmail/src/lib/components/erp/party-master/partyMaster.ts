export interface Party {
	readonly companyId: string;
	readonly name: string;
	readonly taxId: string;
	readonly customer: boolean;
	readonly vendor: boolean;
	readonly employee: boolean;
}

export interface DocumentSequence {
	readonly companyId: string;
	readonly series: string;
	readonly lastNumber: number;
	/** Epoch milliseconds of the supplied sequence snapshot. */
	readonly asOfMs: number;
}

type PartyError = 'unavailable' | 'missingName' | 'missingRole' | 'invalidTaxId';
type PreviewError = PartyError | 'invalidSequence' | 'stale' | 'exhausted';

export interface PreviewStep {
	readonly ok: true;
	readonly companyId: string;
	readonly series: string;
	readonly issuedThrough: number;
	readonly number: number;
	readonly documentId: string;
}

type Preview = PreviewStep | { readonly ok: false; readonly error: PreviewError };

function hasVisibleText(value: string): boolean {
	return /[^\s\u2800\p{Cc}\p{Cf}\p{Cs}\p{M}\p{Default_Ignorable_Code_Point}]/u.test(value);
}

export function validScopeId(value: string): boolean {
	return typeof value === 'string' && value.trim() === value &&
		!/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u2800]/u.test(value) && hasVisibleText(value);
}

/** The host supplies the active company independently of the records. */
export function inCompany(companyId: string, record: { readonly companyId: string }): boolean {
	return validScopeId(companyId) && record.companyId === companyId;
}

/** Incomplete host records cannot safely populate the bound form controls. */
export function hasPartyFields(party: Party): boolean {
	return typeof party.name === 'string' && typeof party.taxId === 'string' &&
		typeof party.customer === 'boolean' && typeof party.vendor === 'boolean' &&
		typeof party.employee === 'boolean';
}

/** Optional, jurisdiction-neutral syntax check only. */
export function validateParty(companyId: string, party: Party): PartyError | null {
	if (!inCompany(companyId, party) || !hasPartyFields(party)) return 'unavailable';
	if (!hasVisibleText(party.name)) return 'missingName';
	if (party.customer !== true && party.vendor !== true && party.employee !== true) return 'missingRole';
	const id = party.taxId.trim();
	if (id && (!/^[A-Za-z0-9]{6,20}$/.test(id) || !/[0-9]/.test(id))) return 'invalidTaxId';
	return null;
}

export function validSequence({ series, lastNumber, asOfMs }: DocumentSequence): boolean {
	return typeof series === 'string' && hasVisibleText(series) && series.trim() === series &&
		!/[\u2800\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/u.test(series) &&
		Number.isSafeInteger(lastNumber) && lastNumber >= 0 &&
		Number.isSafeInteger(asOfMs) && Math.abs(asOfMs) <= 8_640_000_000_000_000;
}

/**
 * highestIssued tracks valid snapshots in this scope, including those never previewed.
 * A rejected preview has no number to consume.
 * Only a server transaction can reserve a number across concurrent clients.
 */
export function previewDocument(
	companyId: string,
	party: Party,
	sequence: DocumentSequence,
	previous: PreviewStep | null = null,
	highestIssued = 0
): Preview {
	if (!inCompany(companyId, sequence) || (previous && !inCompany(companyId, previous))) {
		return { ok: false, error: 'unavailable' };
	}
	const error = validateParty(companyId, party);
	if (error) return { ok: false, error };
	if (!validSequence(sequence)) return { ok: false, error: 'invalidSequence' };

	const { series, lastNumber } = sequence;
	if (!Number.isSafeInteger(highestIssued) || highestIssued < 0 || lastNumber < highestIssued) {
		return { ok: false, error: 'stale' };
	}
	if (previous && (
		previous.ok !== true ||
		previous.series !== series ||
		!Number.isSafeInteger(previous.issuedThrough) ||
		previous.issuedThrough < 0 ||
		previous.issuedThrough > lastNumber ||
		!Number.isSafeInteger(previous.number) ||
		previous.number <= previous.issuedThrough ||
		previous.documentId !== `${series}-${previous.number}`
	)) {
		return { ok: false, error: 'stale' };
	}

	// A newer snapshot may already have passed the local preview.
	const last = Math.max(lastNumber, previous?.number ?? 0);
	if (last === Number.MAX_SAFE_INTEGER) return { ok: false, error: 'exhausted' };
	const number = last + 1;
	return {
		ok: true, companyId, series, issuedThrough: lastNumber,
		number, documentId: `${series}-${number}`
	};
}
