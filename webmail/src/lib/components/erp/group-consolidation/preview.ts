import { SvelteDate, SvelteSet } from 'svelte/reactivity';

/** The server binds scopeKey to the viewer, group and current grant revision. */
interface CompanyTxScope {
	readonly scopeKey: string;
	readonly tenantId: string;
	readonly activeCompanyId: string;
}

/** Current session projection, supplied independently of the report. */
export interface ConsolidationScope extends CompanyTxScope {
	readonly role: string;
	readonly readOnly: boolean;
	readonly companyIds: readonly string[];
}

/** One reconciled reference from the audited read-only reducer, in reporting currency. */
export interface IntercompanyBalance {
	readonly reference: string;
	readonly tenantId: string;
	readonly creditorId: string;
	readonly debtorId: string;
	readonly currency: string;
	readonly receivableMinor: number;
	readonly payableMinor: number;
}

export interface ConsolidationSnapshot extends CompanyTxScope {
	readonly asOf: string;
	readonly currency: string;
	readonly balances: readonly IntercompanyBalance[];
}

type PreviewRow = Pick<IntercompanyBalance,
	'reference' | 'creditorId' | 'debtorId' | 'receivableMinor' | 'payableMinor'
> & { eliminationMinor: number | null };

export type ConsolidationPreview =
	| { status: 'off' | 'unavailable' }
	| {
		status: 'empty' | 'matched' | 'review';
		asOf: string;
		currency: string;
		rows: PreviewRow[];
		reviewCount: number;
		totalMinor: bigint;
	};

function validId(value: string): boolean {
	return typeof value === 'string' && value.length > 0 && value === value.trim() &&
		!/[\u2800\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/u.test(value);
}

function displayKey(value: string): string {
	return value.normalize('NFC').replace(/\s+/g, ' ');
}

function validDay(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value) || value.startsWith('0000')) {
		return false;
	}
	const date = new SvelteDate(value);
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

// ISO 4217 codes without a defined minor unit cannot scale integer balances.
const noMinorUnit = ['XAG', 'XAU', 'XBA', 'XBB', 'XBC', 'XBD', 'XDR', 'XPD', 'XPT', 'XSU', 'XTS', 'XUA', 'XXX'];

function validAmount(value: number): boolean {
	return Number.isSafeInteger(value) && value >= 0;
}

// A getter can change an already checked balance even on the final reread.
function hasOwnData<T extends object>(record: T, ...keys: (keyof T)[]): boolean {
	return keys.every(key => {
		const descriptor = Object.getOwnPropertyDescriptor(record, key);
		return descriptor !== undefined && Object.hasOwn(descriptor, 'value');
	});
}

function copyOwnSlots<T>(source: readonly T[]): T[] | null {
	if (!Array.isArray(source)) return null;
	const values: T[] = [];
	const length = source.length;
	for (let i = 0; i < length; i++) {
		if (!hasOwnData(source, i)) return null;
		values.push(source[i]);
	}
	return values;
}

function unchangedSlots<T>(source: readonly T[], values: readonly T[]): boolean {
	return source.length === values.length &&
		values.every((value, i) => hasOwnData(source, i) && source[i] === value);
}

/**
 * Presentation check only. CompanyTx, role enforcement and auditing stay on the server.
 * Withdraw scope on revocation. Never disclose partial results for an invalid snapshot.
 */
export function validateConsolidationPreview(
	enabled: boolean,
	scope: ConsolidationScope | null,
	snapshot: ConsolidationSnapshot | null
): ConsolidationPreview {
	if (enabled !== true) return { status: 'off' };
	if (!scope || !hasOwnData(scope, 'role', 'readOnly', 'scopeKey', 'tenantId', 'activeCompanyId', 'companyIds') ||
		scope.role !== 'group_consolidation' || scope.readOnly !== true) {
		return { status: 'unavailable' };
	}
	const { scopeKey, tenantId, activeCompanyId, companyIds } = scope;
	if (!validId(scopeKey) || !validId(tenantId) || !validId(activeCompanyId)) {
		return { status: 'unavailable' };
	}

	const ids = copyOwnSlots(companyIds);
	if (!ids || ids.length < 2 || !ids.every(validId)) return { status: 'unavailable' };
	const companyKeys = new SvelteSet(ids.map(displayKey));
	if (companyKeys.size !== ids.length) return { status: 'unavailable' };
	const companies = new SvelteSet<string>(ids);
	if (!companies.has(activeCompanyId) || !snapshot ||
		!hasOwnData(snapshot, 'scopeKey', 'tenantId', 'activeCompanyId', 'asOf', 'currency', 'balances') ||
		snapshot.scopeKey !== scopeKey || snapshot.tenantId !== tenantId || snapshot.activeCompanyId !== activeCompanyId) {
		return { status: 'unavailable' };
	}
	const { asOf, currency, balances } = snapshot;
	if (!validDay(asOf) || !Intl.supportedValuesOf?.('currency').includes(currency) ||
		noMinorUnit.includes(currency)) {
		return { status: 'unavailable' };
	}

	const entries = copyOwnSlots(balances);
	if (!entries) return { status: 'unavailable' };
	const rows: PreviewRow[] = [];
	let reviewCount = 0;
	let totalMinor = BigInt(0);
	for (const balance of entries) {
		if (!balance || !hasOwnData(balance, 'tenantId', 'currency', 'reference', 'creditorId', 'debtorId',
			'receivableMinor', 'payableMinor') || balance.tenantId !== tenantId || balance.currency !== currency) {
			return { status: 'unavailable' };
		}
		const { reference, creditorId, debtorId, receivableMinor, payableMinor } = balance;
		if (!validId(reference) || creditorId === debtorId ||
			!companies.has(creditorId) || !companies.has(debtorId) ||
			!validAmount(receivableMinor) || !validAmount(payableMinor) ||
			(receivableMinor === 0 && payableMinor === 0)) {
			return { status: 'unavailable' };
		}

		// Preview exact matches once. Unequal balances remain open for review.
		const eliminationMinor = receivableMinor === payableMinor ? receivableMinor : null;
		if (eliminationMinor === null) reviewCount++;
		else totalMinor += BigInt(eliminationMinor);
		rows.push({ reference, creditorId, debtorId, receivableMinor, payableMinor, eliminationMinor });
	}
	// Check before rereading row fields so a second getter call cannot undo a change.
	const bindingChanged = () => !unchangedSlots(companyIds, ids) || !unchangedSlots(balances, entries) ||
		snapshot.balances !== balances || snapshot.asOf !== asOf || snapshot.currency !== currency ||
		snapshot.scopeKey !== scopeKey || snapshot.tenantId !== tenantId || snapshot.activeCompanyId !== activeCompanyId ||
		scope.companyIds !== companyIds || scope.scopeKey !== scopeKey || scope.tenantId !== tenantId ||
		scope.activeCompanyId !== activeCompanyId || scope.role !== 'group_consolidation' || scope.readOnly !== true;
	if (bindingChanged()) return { status: 'unavailable' };
	for (let i = 0; i < entries.length; i++) {
		const entry = entries[i];
		const row = rows[i];
		if (entry.tenantId !== tenantId || entry.currency !== currency || entry.reference !== row.reference ||
			entry.creditorId !== row.creditorId || entry.debtorId !== row.debtorId ||
			entry.receivableMinor !== row.receivableMinor || entry.payableMinor !== row.payableMinor) {
			return { status: 'unavailable' };
		}
	}
	if (bindingChanged()) return { status: 'unavailable' };
	const references = new SvelteSet(rows.map(row => displayKey(row.reference)));
	if (references.size !== rows.length) return { status: 'unavailable' };
	return {
		status: rows.length === 0 ? 'empty' : reviewCount > 0 ? 'review' : 'matched',
		asOf,
		currency,
		rows,
		reviewCount,
		totalMinor
	};
}
