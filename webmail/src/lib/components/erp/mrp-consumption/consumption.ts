import { SvelteDate, SvelteSet } from 'svelte/reactivity';

/** Display context supplied by the host. Only server-side CompanyTx can authorize access. */
export interface CompanyScope {
	readonly tenantId: number;
	readonly companyId: number;
}

export interface Material extends CompanyScope {
	readonly materialId: string;
	readonly unit: string;
	readonly available: bigint;
	readonly unitCostMinor: bigint;
	readonly currency: string;
}

export interface ManufacturingOrder extends CompanyScope {
	readonly orderId: string;
	readonly state: 'released' | 'completed' | 'cancelled';
	/** UTC inventory date, YYYY-MM-DD. */
	readonly asOf: string;
	readonly currency: string;
	readonly materials: readonly Material[];
}

export interface ConsumptionDraft {
	readonly materialId: string;
	/** Gross stock issue, including scrap, in whole base units. */
	readonly consumed: string;
	readonly scrap: string;
	readonly reason: string;
}

interface Costs {
	readonly productionMinor: bigint;
	readonly scrapMinor: bigint;
	readonly totalMinor: bigint;
}

export interface ConsumptionLine extends Costs {
	readonly materialId: string;
	readonly consumed: bigint;
	readonly scrap: bigint;
	readonly productive: bigint;
	readonly reason: string | null;
}

/** Local calculation only. Never use these amounts or this preview as posting authority. */
export interface ConsumptionPreview extends Costs {
	readonly orderId: string;
	readonly asOf: string;
	readonly currency: string;
	readonly lines: readonly ConsumptionLine[];
}

type FieldError = 'quantity' | 'stock' | 'scrapQuantity' | 'excessScrap' | 'missingReason';
export type ConsumptionResult =
	| { ok: false; error: 'unavailable' | 'empty' }
	| { ok: false; error: FieldError; index: number }
	| { ok: true; preview: ConsumptionPreview };

function sameCompany(scope: CompanyScope, record: CompanyScope): boolean {
	return record?.tenantId === scope.tenantId && record.companyId === scope.companyId;
}

function validText(value: string): boolean {
	return typeof value === 'string' && value.length > 0 && value === value.trim();
}

function validDay(day: string): boolean {
	if (typeof day !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(day)) return false;
	const date = new SvelteDate(day + 'T00:00:00Z');
	return date.getUTCFullYear() > 0 && date.toISOString().slice(0, 10) === day;
}

/** Reject the entire snapshot before exposing even an order or material label. */
export function canPreview(
	scope: CompanyScope | null, order: ManufacturingOrder | null
): order is ManufacturingOrder {
	if (!scope || !Number.isSafeInteger(scope.tenantId) || scope.tenantId <= 0 ||
		!Number.isSafeInteger(scope.companyId) || scope.companyId <= 0 ||
		!order || !sameCompany(scope, order) || order.state !== 'released' ||
		!validText(order.orderId) || !validDay(order.asOf) ||
		typeof order.currency !== 'string' || !/^[A-Z]{3}$/.test(order.currency) ||
		!Array.isArray(order.materials) || !order.materials.length) return false;

	const materials: readonly Material[] = order.materials;
	for (const item of materials) {
		if (!sameCompany(scope, item) || item.currency !== order.currency ||
			!validText(item.materialId) || !validText(item.unit) ||
			typeof item.available !== 'bigint' || item.available < 0n ||
			typeof item.unitCostMinor !== 'bigint' || item.unitCostMinor < 0n) return false;
	}
	return new SvelteSet(materials.map(item => item.materialId)).size === materials.length;
}

function isWholeUnits(value: string): boolean {
	return typeof value === 'string' && /^(0|[1-9]\d*)$/.test(value);
}

// Compare canonical decimal strings before parsing so pasted input cannot force a huge BigInt.
function exceeds(value: string, limit: string): boolean {
	return value.length > limit.length || (value.length === limit.length && value > limit);
}

export function validateConsumption(
	scope: CompanyScope | null, order: ManufacturingOrder | null, drafts: readonly ConsumptionDraft[]
): ConsumptionResult {
	if (!canPreview(scope, order) || !Array.isArray(drafts) || drafts.length !== order.materials.length) {
		return { ok: false, error: 'unavailable' };
	}

	const lines: ConsumptionLine[] = [];
	let productionMinor = 0n;
	let scrapMinor = 0n;
	for (const [index, material] of order.materials.entries()) {
		const draft: ConsumptionDraft = drafts[index];
		if (draft?.materialId !== material.materialId) return { ok: false, error: 'unavailable' };
		if (!isWholeUnits(draft.consumed)) return { ok: false, error: 'quantity', index };
		if (exceeds(draft.consumed, material.available.toString())) return { ok: false, error: 'stock', index };
		if (!isWholeUnits(draft.scrap)) return { ok: false, error: 'scrapQuantity', index };
		if (exceeds(draft.scrap, draft.consumed)) return { ok: false, error: 'excessScrap', index };
		if (draft.consumed === '0') continue;

		const consumed = BigInt(draft.consumed);
		const scrap = BigInt(draft.scrap);
		const reason = scrap > 0n && typeof draft.reason === 'string' ? draft.reason.trim() : null;
		if (scrap > 0n && !reason) return { ok: false, error: 'missingReason', index };

		const productive = consumed - scrap;
		const line: ConsumptionLine = {
			materialId: material.materialId, consumed, scrap, productive, reason,
			productionMinor: productive * material.unitCostMinor,
			scrapMinor: scrap * material.unitCostMinor,
			totalMinor: consumed * material.unitCostMinor
		};
		lines.push(line);
		productionMinor += line.productionMinor;
		scrapMinor += line.scrapMinor;
	}

	if (!lines.length) return { ok: false, error: 'empty' };
	return {
		ok: true,
		preview: {
			orderId: order.orderId, asOf: order.asOf, currency: order.currency, lines,
			productionMinor, scrapMinor, totalMinor: productionMinor + scrapMinor
		}
	};
}
