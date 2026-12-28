// ARCH-049 §4. The dates identify the legal references cited in the preview.
export const defaultPack = {
	code: 'CN',
	tier: 'enhanced',
	features: ['cas', 'redStorno', 'eInvoiceSlot', 'extensions'],
	vatRates: [13, 9, 6, 0],
	referenceDate: '2026-01-01', // PRC VAT Law, effective date
} as const;

export const jurisdictionPacks = [
	defaultPack,
	{
		code: 'US',
		tier: 'standard',
		features: ['salesTax', 'form1099'],
		referenceDate: '2018-06-21', // South Dakota v. Wayfair, decision date
	},
	{
		code: 'EU',
		tier: 'standard',
		features: ['euVat', 'peppol'],
		referenceDate: '2006-11-28', // Council Directive 2006/112/EC, adoption date
	},
] as const;

export type JurisdictionPack = (typeof jurisdictionPacks)[number];

/** Accept only a built-in code. Never take pack data or provenance from the caller. */
export function validateJurisdictionPack(code: unknown): JurisdictionPack | null {
	return jurisdictionPacks.find((pack) => pack.code === code) ?? null;
}
