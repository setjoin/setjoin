// @vitest-environment node
import { describe, expect, it } from 'vitest';
import { copy as viewerCopy } from '../jurisdiction-us-eu/copy';
import { baselinePacks, validatePack } from '../jurisdiction-us-eu/packs';
import { packCopy } from './copy';
import { jurisdictionPacks, validateJurisdictionPack } from './jurisdictionPacks';

const modulePrefix = 'l10' + 'n_';
const excludedMarkers = new RegExp(['LG' + 'PL', 'Od' + 'oo', modulePrefix].join('|'), 'i');

describe('US and EU clean-room jurisdiction packs (#1961, #1962)', () => {
	it.each([
		{
			code: 'US' as const,
			features: ['salesTax', 'form1099'],
			tax: 'salesTax',
			workflow: '1099',
			referenceDate: '2018-06-21', // South Dakota v. Wayfair decision
		},
		{
			code: 'EU' as const,
			features: ['euVat', 'peppol'],
			tax: 'vat',
			workflow: 'peppol',
			referenceDate: '2006-11-28', // Council Directive 2006/112/EC adoption
		},
	])('pairs the $code selector features with the baseline tax and workflow', (baseline) => {
		const { code, features, tax, workflow, referenceDate } = baseline;
		const selected = validateJurisdictionPack(code);
		expect(selected).toStrictEqual({ code, tier: 'standard', features, referenceDate });
		expect(selected).toBe(jurisdictionPacks.find((pack) => pack.code === code));

		// The viewer dates its sample revision independently of the cited law or ruling.
		const sample = baselinePacks[code];
		expect(validatePack(code, sample)).toStrictEqual({
			jurisdiction: code,
			tax,
			workflow,
			revisionDate: sample.revisionDate,
		});
	});

	it.each(['US', 'EU'] as const)('rejects external identifiers and supplied provenance for %s', (code) => {
		const source = modulePrefix + code.toLowerCase();
		expect(validateJurisdictionPack(source)).toBeNull();
		expect(validateJurisdictionPack({ code, provenance: source })).toBeNull();
		expect(validatePack(code, { ...baselinePacks[code], provenance: source })).toBeNull();
	});

	it.each([
		{
			locale: 'en',
			salesTax: 'State and local sales tax',
			reverseCharge: 'reverse charge',
			notice: 'Clean-room implementation based on public standards and tax law. No ',
		},
		{
			locale: 'zh',
			salesTax: '州及地方销售税',
			reverseCharge: '反向征税',
			notice: '依据公开会计准则和税法独立开发，未使用',
		},
		{
			locale: 'de',
			salesTax: 'Bundesstaaten und Gemeinden',
			reverseCharge: 'Umkehr der Steuerschuld',
			notice: 'unabhängig nach öffentlichen Standards und Steuergesetzen entwickelt. Sie enthalten weder',
		},
	] as const)('cites public tax and invoicing standards in $locale', (expected) => {
		const { locale, salesTax, reverseCharge, notice } = expected;
		const { provenance, ...selector } = packCopy[locale];
		const { details, references } = selector;
		const { topics } = viewerCopy[locale];

		expect(details.salesTax[1]).toContain(salesTax);
		expect(details.form1099[1]).toContain('1099');
		expect(references.US).toMatch(/1099-MISC.*1099-NEC.*Wayfair/);
		expect(topics.salesTax.reference).toContain('310');
		expect(topics['1099'].reference).toMatch(/1099-MISC.*1099-NEC/);

		expect(details.euVat[1]).toContain(reverseCharge);
		expect(details.peppol[1]).toBe('Peppol BIS Billing 3.0');
		expect(references.EU).toMatch(/OpenPeppol BIS Billing 3\.0.*2006\/112\/E[CG]/);
		expect(topics.vat.reference).toMatch(/2006\/112\/E[CG].*226/);
		expect(topics.peppol.reference).toMatch(/Peppol BIS Billing 3\.0.*EN 16931/);

		// Only the disclosure names excluded sources, never the pack data or citations.
		expect(provenance).toContain(notice);
		expect(JSON.stringify([selector, viewerCopy[locale], jurisdictionPacks, baselinePacks]))
			.not.toMatch(excludedMarkers);
	});
});
