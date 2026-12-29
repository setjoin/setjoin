import { untrack } from 'svelte';
import { SvelteDate, SvelteMap } from 'svelte/reactivity';

// Preview policy only. CompanyTx, Drive authorization and ledger rules remain server-owned.
export const DEFAULT_MIN_CONFIDENCE_BPS = 9000;
export const voucherFields = ['supplier', 'reference', 'date', 'currency', 'total'] as const;
export type VoucherField = (typeof voucherFields)[number];

interface VoucherKey {
	/** Opaque identity, company and capability generation supplied by the host. */
	readonly scopeKey: string;
	readonly extractionId: string;
}

export type VoucherExtraction = ReadableVoucher | (VoucherKey & { readonly access: 'revoked' });

export interface ReadableVoucher extends VoucherKey {
	readonly access: 'readable';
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
	/** Exact decimal text at the currency's minor-unit scale. */
	readonly total: string;
}

function nonblank(value: string): boolean {
	return typeof value === 'string' && value.trim().length > 0;
}

function canReview(voucher: VoucherExtraction, activeScope: string): voucher is ReadableVoucher {
	return nonblank(activeScope) && voucher.scopeKey === activeScope
		&& voucher.access === 'readable' && nonblank(voucher.extractionId) && nonblank(voucher.fileName);
}

export function reviewableVouchers(
	vouchers: readonly VoucherExtraction[],
	activeScope: string,
): ReadableVoucher[] {
	// A null tombstone suppresses every copy of a revoked or ambiguous ID in this scope.
	const unique = new SvelteMap<string, ReadableVoucher | null>();
	for (const item of vouchers) {
		if (item.scopeKey !== activeScope) continue;
		const id = item.extractionId;
		const readable = canReview(item, activeScope) ? item : null;
		// Track the host fields above, keeping local map writes outside the caller's derivation.
		untrack(() => unique.set(id, unique.has(id) ? null : readable));
	}
	return [...unique.values()].filter((item) => item !== null);
}

function validDate(value: string): boolean {
	if (!/^\d{4}-\d{2}-\d{2}$/.test(value) || value.startsWith('0000')) return false;
	const day = Date.parse(value + 'T00:00:00Z');
	return Number.isFinite(day) && new SvelteDate(day).toISOString().slice(0, 10) === value;
}

// ISO 4217 minor units for preview. Never assume two decimals for an unknown code.
const currencyScales = new SvelteMap<string, number>();
for (const [scale, codes] of [
	[0, 'BIF CLP DJF GNF ISK JPY KMF KRW PYG RWF UGX UYI VND VUV XAF XOF XPF'],
	[2, `AED AFN ALL AMD AOA ARS AUD AWG AZN BAM BBD BDT BMD BND BOB BOV BRL BSD BTN BWP BYN BZD
		CAD CDF CHE CHF CHW CNY COP COU CRC CUP CVE CZK DKK DOP DZD EGP ERN ETB EUR FJD FKP
		GBP GEL GHS GIP GMD GTQ GYD HKD HNL HTG HUF IDR ILS INR IRR JMD KES KGS KHR KPW KYD KZT
		LAK LBP LKR LRD LSL MAD MDL MGA MKD MMK MNT MOP MRU MUR MVR MWK MXN MXV MYR MZN
		NAD NGN NIO NOK NPR NZD PAB PEN PGK PHP PKR PLN QAR RON RSD RUB SAR SBD SCR SDG SEK SGD
		SHP SLE SOS SRD SSP STN SVC SYP SZL THB TJS TMT TOP TRY TTD TWD TZS UAH USD USN UYU UZS
		VED VES WST XCD XCG YER ZAR ZMW ZWG`],
	[3, 'BHD IQD JOD KWD LYD OMR TND'],
	[4, 'CLF UYW'],
] as const) {
	for (const code of codes.split(/\s+/)) currencyScales.set(code, scale);
}

function draftTotal(value: string, scale: number | undefined): string | null {
	if (typeof value !== 'string' || !/^(0|[1-9]\d*)(\.\d+)?$/.test(value) || !/[1-9]/.test(value)) return null;
	if (scale === undefined) return value;
	const [whole, fraction = ''] = value.split('.');
	if (fraction.length > scale) return null;
	const minor = BigInt(whole + fraction.padEnd(scale, '0'));
	if (scale === 0) return minor.toString();
	const unit = 10n ** BigInt(scale);
	return `${minor / unit}.${(minor % unit).toString().padStart(scale, '0')}`;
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
		if (!field || !nonblank(field.value) || (key === 'date' && !validDate(field.value))
			|| !Number.isInteger(field.confidenceBps)
			|| field.confidenceBps < 0 || field.confidenceBps > 10000) {
			issues[key] = 'invalid';
		} else if (validPolicy && field.confidenceBps < minimumBps) {
			issues[key] = 'low';
		}
	}
	const scale = currencyScales.get(fields?.currency?.value);
	const total = draftTotal(fields?.total?.value, scale);
	if (scale === undefined) issues.currency = 'invalid';
	if (total === null) issues.total = 'invalid';
	const failures = Object.values(issues);
	if (!validPolicy || !validSource || total === null || failures.includes('invalid')) {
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
			total,
		},
	};
}
