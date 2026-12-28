// @vitest-environment node
import { describe, expect, it } from 'vitest';
import { defaultPack, jurisdictionPacks, validateJurisdictionPack } from './jurisdictionPacks';

describe('validateJurisdictionPack', () => {
	it('defaults to the enhanced CN pack with all four VAT rates including zero', () => {
		expect(validateJurisdictionPack('CN')).toBe(defaultPack);
		expect(defaultPack).toMatchObject({
			code: 'CN',
			tier: 'enhanced',
			vatRates: [13, 9, 6, 0],
			features: ['cas', 'redStorno', 'eInvoiceSlot', 'extensions'],
		});
	});

	it('keeps the standard baselines separate from CN rates and extensions', () => {
		expect(jurisdictionPacks.map((pack) => pack.code)).toEqual(['CN', 'US', 'EU']);
		expect(validateJurisdictionPack('US')).toMatchObject({
			tier: 'standard',
			features: ['salesTax', 'form1099'],
		});
		expect(validateJurisdictionPack('EU')).toMatchObject({
			tier: 'standard',
			features: ['euVat', 'peppol'],
		});
		for (const code of ['US', 'EU']) {
			expect(validateJurisdictionPack(code)).not.toHaveProperty('vatRates');
		}
	});

	it('rejects unknown codes, coercion and caller-supplied pack data without falling back to CN', () => {
		const invalid: unknown[] = [
			undefined, null, false, 0, '', 'cn', ' CN', 'US ', 'EU\n', 'GB', 'constructor',
			['CN'], { code: 'CN', vatRates: [99] }, { toString: () => 'US' },
		];
		for (const value of invalid) {
			expect(validateJurisdictionPack(value)).toBeNull();
		}
	});
});
