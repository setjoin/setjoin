import { SvelteDate } from 'svelte/reactivity';

// ARCH-049, ERP-28. Public reference metadata only. The single-database CompanyTx
// and its authenticated company scope belong exclusively to the server.
export type JurisdictionPack = Readonly<
	{ revisionDate: string } & (
		| { jurisdiction: 'US'; tax: 'salesTax'; workflow: '1099' }
		| { jurisdiction: 'EU'; tax: 'vat'; workflow: 'peppol' }
	)
>;

export type Jurisdiction = JurisdictionPack['jurisdiction'];

// Synthetic revision dates refer to this preview, never to the effective date of a law.
export const baselinePacks = {
	US: { jurisdiction: 'US', revisionDate: '2026-12-28', tax: 'salesTax', workflow: '1099' },
	EU: { jurisdiction: 'EU', revisionDate: '2026-12-28', tax: 'vat', workflow: 'peppol' }
} as const satisfies Record<Jurisdiction, JurisdictionPack>;

function isCalendarDay(value: unknown): value is string {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value) || value.startsWith('0000')) {
		return false;
	}
	const day = new SvelteDate(value + 'T00:00:00Z');
	return Number.isFinite(day.getTime()) && day.toISOString().slice(0, 10) === value;
}

/** Accept only the selected baseline's public fields. Never echo rejected input. */
export function validatePack(expected: Jurisdiction, input: unknown): JurisdictionPack | null {
	if (typeof input !== 'object' || input === null) return null;
	let jurisdiction: unknown, revisionDate: unknown, tax: unknown, workflow: unknown;
	try {
		if (Array.isArray(input)) return null;
		const fields = ['jurisdiction', 'revisionDate', 'tax', 'workflow'];
		const keys = Reflect.ownKeys(input);
		if (keys.length !== fields.length || !fields.every((field) => keys.includes(field))) return null;

		({ jurisdiction, revisionDate, tax, workflow } = input as Record<string, unknown>);
	} catch {
		return null;
	}
	if (jurisdiction !== expected || !isCalendarDay(revisionDate)) return null;
	if (jurisdiction === 'US' && tax === 'salesTax' && workflow === '1099') {
		return { jurisdiction, revisionDate, tax, workflow };
	}
	if (jurisdiction === 'EU' && tax === 'vat' && workflow === 'peppol') {
		return { jurisdiction, revisionDate, tax, workflow };
	}
	return null;
}
