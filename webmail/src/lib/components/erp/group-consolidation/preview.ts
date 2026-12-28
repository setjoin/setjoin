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
		totalMinor: number;
	};

function validId(value: string): boolean {
	return typeof value === 'string' && value.length > 0 && value === value.trim() &&
		!/[\p{Cc}\p{Cf}]/u.test(value);
}

function validDay(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value) || value.startsWith('0000')) {
		return false;
	}
	const time = Date.parse(value);
	return Number.isFinite(time) && new Date(time).toISOString().slice(0, 10) === value;
}

function validAmount(value: number): boolean {
	return Number.isSafeInteger(value) && value >= 0;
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
	if (scope?.role !== 'group_consolidation' || scope.readOnly !== true ||
		!validId(scope.scopeKey) || !validId(scope.tenantId) || !validId(scope.activeCompanyId) ||
		!Array.isArray(scope.companyIds) || scope.companyIds.length < 2) {
		return { status: 'unavailable' };
	}

	const companies = new Set<string>();
	for (const id of scope.companyIds) {
		if (!validId(id) || companies.has(id)) return { status: 'unavailable' };
		companies.add(id);
	}
	if (!companies.has(scope.activeCompanyId) || !snapshot || snapshot.scopeKey !== scope.scopeKey ||
		snapshot.tenantId !== scope.tenantId || snapshot.activeCompanyId !== scope.activeCompanyId ||
		!validDay(snapshot.asOf) || !Intl.supportedValuesOf?.('currency').includes(snapshot.currency) ||
		!Array.isArray(snapshot.balances)) {
		return { status: 'unavailable' };
	}

	const references = new Set<string>();
	const rows: PreviewRow[] = [];
	let reviewCount = 0;
	let totalMinor = 0;
	for (const balance of snapshot.balances) {
		if (!balance || balance.tenantId !== scope.tenantId || balance.currency !== snapshot.currency) {
			return { status: 'unavailable' };
		}
		const { reference, creditorId, debtorId, receivableMinor, payableMinor } = balance;
		if (!validId(reference) || references.has(reference) || creditorId === debtorId ||
			!companies.has(creditorId) || !companies.has(debtorId) ||
			!validAmount(receivableMinor) || !validAmount(payableMinor) ||
			(receivableMinor === 0 && payableMinor === 0)) {
			return { status: 'unavailable' };
		}
		references.add(reference);

		// Preview exact matches once. Unequal balances remain open for review.
		const eliminationMinor = receivableMinor === payableMinor ? receivableMinor : null;
		if (eliminationMinor === null) reviewCount++;
		else totalMinor += eliminationMinor;
		if (!Number.isSafeInteger(totalMinor)) return { status: 'unavailable' };
		rows.push({ reference, creditorId, debtorId, receivableMinor, payableMinor, eliminationMinor });
	}
	return {
		status: rows.length === 0 ? 'empty' : reviewCount > 0 ? 'review' : 'matched',
		asOf: snapshot.asOf,
		currency: snapshot.currency,
		rows,
		reviewCount,
		totalMinor
	};
}
