// Preview policy only. CompanyTx, Drive authorization and ledger rules remain server-owned.
export const DEFAULT_MIN_CONFIDENCE_BPS = 9000;
export const voucherFields = ['supplier', 'reference', 'date', 'currency', 'total'] as const;
export type VoucherField = (typeof voucherFields)[number];

export interface VoucherExtraction {
	/** Opaque session/company generation supplied by the host. Never a request identity. */
	readonly scopeKey: string;
	readonly extractionId: string;
	readonly access: 'readable' | 'revoked';
	readonly fileName: string;
	readonly sha256: string;
	readonly fields: Readonly<Record<VoucherField, {
		readonly value: string;
		readonly confidenceBps: number;
	}>>;
}

export interface GlDraftPreview {
	readonly extractionId: string;
	readonly sha256: string;
	readonly supplier: string;
	readonly reference: string;
	readonly date: string;
	readonly currency: string;
	/** Exact decimal text. No floating-point conversion or implied currency scale. */
	readonly total: string;
}

function nonblank(value: string): boolean {
	return typeof value === 'string' && value.trim().length > 0;
}

function canReview(voucher: VoucherExtraction, activeScope: string): boolean {
	return nonblank(activeScope) && voucher.scopeKey === activeScope
		&& voucher.access === 'readable' && nonblank(voucher.extractionId) && nonblank(voucher.fileName);
}

export function reviewableVouchers(
	vouchers: readonly VoucherExtraction[],
	activeScope: string,
): VoucherExtraction[] {
	// An ambiguous reference cannot safely identify the file the reviewer chose.
	const unique = new Map<string, VoucherExtraction | null>();
	for (const item of vouchers) {
		if (!canReview(item, activeScope)) continue;
		unique.set(item.extractionId, unique.has(item.extractionId) ? null : item);
	}
	return [...unique.values()].filter((item) => item !== null);
}

function validValue(field: VoucherField, value: string): boolean {
	if (!nonblank(value)) return false;
	switch (field) {
		case 'date': {
			if (!/^\d{4}-\d{2}-\d{2}$/.test(value) || value.startsWith('0000')) return false;
			const day = Date.parse(value + 'T00:00:00Z');
			return Number.isFinite(day) && new Date(day).toISOString().slice(0, 10) === value;
		}
		case 'currency':
			return /^[A-Z]{3}$/.test(value);
		case 'total':
			return /^(0|[1-9]\d*)(\.\d+)?$/.test(value) && /[1-9]/.test(value);
		default:
			return true;
	}
}

export type FieldIssue = 'invalid' | 'low';
export interface VoucherReview {
	readonly status: 'unavailable' | 'invalid' | 'low' | 'unconfirmed' | 'ready';
	readonly issues: Partial<Record<VoucherField, FieldIssue>>;
	readonly draft: GlDraftPreview | null;
}

export function validateVoucher(
	voucher: VoucherExtraction | undefined,
	activeScope: string,
	minimumBps = DEFAULT_MIN_CONFIDENCE_BPS,
	confirmed = false,
): VoucherReview {
	const issues: VoucherReview['issues'] = {};
	if (!voucher || !canReview(voucher, activeScope)) {
		return { status: 'unavailable', issues, draft: null };
	}
	const validPolicy = Number.isInteger(minimumBps) && minimumBps >= 1 && minimumBps <= 10000;
	const validSource = typeof voucher.sha256 === 'string' && /^[a-f0-9]{64}$/i.test(voucher.sha256);
	const { fields } = voucher;
	for (const key of voucherFields) {
		const field = fields?.[key];
		if (!field || !validValue(key, field.value) || !Number.isInteger(field.confidenceBps)
			|| field.confidenceBps < 0 || field.confidenceBps > 10000) {
			issues[key] = 'invalid';
		} else if (validPolicy && field.confidenceBps < minimumBps) {
			issues[key] = 'low';
		}
	}
	const failures = Object.values(issues);
	if (!validPolicy || !validSource || failures.includes('invalid')) {
		return { status: 'invalid', issues, draft: null };
	}
	if (failures.length) return { status: 'low', issues, draft: null };
	if (confirmed !== true) return { status: 'unconfirmed', issues, draft: null };

	return {
		status: 'ready',
		issues,
		draft: {
			extractionId: voucher.extractionId,
			sha256: voucher.sha256,
			supplier: fields.supplier.value,
			reference: fields.reference.value,
			date: fields.date.value,
			currency: fields.currency.value,
			total: fields.total.value,
		},
	};
}
