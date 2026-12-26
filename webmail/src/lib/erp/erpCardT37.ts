/** Stage-0 pure synthetic TypeScript ERP boundary model. No live execution. */
export const erpCardT37 = Object.freeze({
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending'
} as const);

type Currency = 'CNY' | 'EUR' | 'USD';
type Window = Readonly<{ validFrom: string; validThrough: string }>;
type Scope = Readonly<{ companyId: number; productId: number }>;

/** T04 and T05 are independent synthetic observations supplied for each operation. */
export type T37Access = Scope & Readonly<{
	actorId: number;
	today: string;
	grant: (Scope & Window & Readonly<{
		receiptId: string;
		actorId: number;
		role: 'product-admin' | 'sales';
		status: 'active' | 'revoked';
		canReadCost: boolean;
		currentRevision: number;
		generation: number;
	}>) | null;
	entry: Readonly<{
		receiptId: string;
		companyId: number;
		status: 'enabled' | 'disabled';
		generation: number;
	}> | null;
}>;

type Unit = Readonly<{
	code: string;
	category: 'count' | 'time';
	/** One of these units equals numerator / denominator base units. */
	numerator: number;
	denominator: number;
}>;

type Price = Window & Readonly<{
	currency: Currency;
	priceMinor: number;
	costMinor: number;
}>;

export type T37Revision = Scope & Readonly<{
	receiptId: string;
	revision: number;
	code: string;
	name: string;
	kind: 'goods' | 'service';
	baseUnit: string;
	units: readonly Unit[];
	prices: readonly Price[];
}>;

type Master = T37Revision & Readonly<{ generation: number; changedOn: string }>;

export type T37Selection = Scope & Readonly<{
	receiptId: string;
	partnerId: number;
	revision: number;
	generation: number;
	unitCode: string;
	currency: Currency;
}>;

export type T37Basis = T37Selection & Window & Readonly<{
	revisionReceiptId: string;
	capturedOn: string;
	code: string;
	name: string;
	kind: T37Revision['kind'];
	baseUnit: string;
	unit: Unit;
	basePriceMinor: number;
	unitPriceMinor: number;
}>;

type Denial = 'access' | 'cost' | 'revision' | 'receipt' | 'product' | 'unit' | 'price';
type Result<T> = Readonly<{ ok: false; reason: Denial }> | Readonly<{ ok: true; value: T }>;

/** Each successful change returns a new catalog. Only authorized projections leave it. */
export type T37Catalog = Readonly<{
	revise: (access: T37Access, next: T37Revision) => Result<T37Catalog>;
	capture: (access: T37Access, selection: T37Selection) =>
		Result<Readonly<{ catalog: T37Catalog; basis: T37Basis }>>;
	history: (access: T37Access, partnerId: number, receiptId: string) => Result<T37Basis>;
	cost: (access: T37Access, currency: Currency) => Result<number>;
}>;

function deny(reason: Denial) {
	return Object.freeze({ ok: false, reason } as const);
}

function accept<T>(value: T): Result<T> {
	return Object.freeze({ ok: true, value } as const);
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function validCode(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(value);
}

function validDay(day: string): boolean {
	if (typeof day !== 'string' || !/^[1-9]\d{3}-\d{2}-\d{2}$/.test(day)) return false;
	const date = new Date(day);
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === day;
}

function validWindow(window: Window): boolean {
	return validDay(window.validFrom) && validDay(window.validThrough) &&
		window.validFrom <= window.validThrough;
}

function covers(window: Window, day: string): boolean {
	return window.validFrom <= day && day <= window.validThrough;
}

function sameProduct(a: Scope, b: Scope): boolean {
	return a.companyId === b.companyId && a.productId === b.productId;
}

function authorized(access: T37Access, master: Master | undefined): access is T37Access & {
	readonly grant: NonNullable<T37Access['grant']>;
} {
	const grant = access?.grant;
	const entry = access?.entry;
	return grant?.status === 'active' && entry?.status === 'enabled' &&
		positive(access.actorId) && positive(access.companyId) && positive(access.productId) &&
		grant.actorId === access.actorId && sameProduct(grant, access) &&
		entry.companyId === access.companyId && positive(entry.generation) &&
		grant.generation === entry.generation && grant.currentRevision === (master?.revision ?? 0) &&
		(grant.role === 'product-admin' || grant.role === 'sales') &&
		typeof grant.canReadCost === 'boolean' && validCode(grant.receiptId) &&
		validCode(entry.receiptId) && grant.receiptId !== entry.receiptId &&
		validDay(access.today) && validWindow(grant) && covers(grant, access.today) &&
		(!master || (master.changedOn <= access.today && master.generation <= entry.generation));
}

function validUnits(product: T37Revision): boolean {
	if (!Array.isArray(product.units) || !validCode(product.baseUnit)) return false;
	const category = product.kind === 'goods' ? 'count' : 'time';
	const codes = new Set<string>();
	for (const unit of product.units) {
		if (!unit || !validCode(unit.code) || codes.has(unit.code) || unit.category !== category ||
			!positive(unit.numerator) || !positive(unit.denominator)) return false;
		if (unit.code === product.baseUnit && (unit.numerator !== 1 || unit.denominator !== 1)) return false;
		codes.add(unit.code);
	}
	return codes.has(product.baseUnit);
}

function validPrices(prices: readonly Price[]): boolean {
	if (!Array.isArray(prices) || prices.length === 0) return false;
	const seen: Price[] = [];
	for (const price of prices) {
		if (!price || !validWindow(price) ||
			(price.currency !== 'USD' && price.currency !== 'EUR' && price.currency !== 'CNY') ||
			!Number.isSafeInteger(price.priceMinor) || price.priceMinor < 0 ||
			!Number.isSafeInteger(price.costMinor) || price.costMinor < 0) return false;
		if (seen.some((other) => other.currency === price.currency &&
			other.validFrom <= price.validThrough && price.validFrom <= other.validThrough)) return false;
		seen.push(price);
	}
	return true;
}

function snapshot(next: T37Revision, generation: number, changedOn: string): Master {
	const units = next.units.map(({ code, category, numerator, denominator }) =>
		Object.freeze({ code, category, numerator, denominator }));
	const prices = next.prices.map(({ currency, validFrom, validThrough, priceMinor, costMinor }) =>
		Object.freeze({ currency, validFrom, validThrough, priceMinor, costMinor }));
	return Object.freeze({
		companyId: next.companyId, productId: next.productId, receiptId: next.receiptId,
		revision: next.revision, code: next.code, name: next.name, kind: next.kind,
		baseUnit: next.baseUnit, units: Object.freeze(units), prices: Object.freeze(prices),
		generation, changedOn
	});
}

function effectivePrice(master: Master, currency: Currency, day: string): Price | undefined {
	return master.prices.find((price) => price.currency === currency && covers(price, day));
}

/** Round once, half up, without an intermediate floating-point amount. */
function convertedPrice(minor: number, unit: Unit): number {
	const divisor = BigInt(unit.denominator);
	return Number((BigInt(minor) * BigInt(unit.numerator) + divisor / BigInt(2)) / divisor);
}

export function createT37Catalog(): T37Catalog {
	return catalog([], [], new Set());
}

function catalog(
	masters: readonly Master[],
	history: readonly T37Basis[],
	receipts: ReadonlySet<string>
): T37Catalog {
	const current = (access: T37Access) => masters.find((master) => access && sameProduct(master, access));
	const fresh = (id: string) => validCode(id) && !receipts.has(id);

	const revise: T37Catalog['revise'] = (access, next) => {
		const previous = current(access);
		if (!authorized(access, previous)) return deny('access');
		if (access.grant.role !== 'product-admin' || !access.grant.canReadCost) return deny('cost');
		if (!next || !sameProduct(next, access)) return deny('access');
		if (!fresh(next.receiptId)) return deny('receipt');
		if (!positive(next.revision) || next.revision !== access.grant.currentRevision + 1) {
			return deny('revision');
		}
		if (!validCode(next.code) || typeof next.name !== 'string' || !next.name.trim() ||
			(next.kind !== 'goods' && next.kind !== 'service') || (previous && previous.kind !== next.kind) ||
			masters.some((item) => item !== previous && item.companyId === next.companyId &&
				item.code === next.code)) return deny('product');
		if (!validUnits(next)) return deny('unit');
		if (!validPrices(next.prices)) return deny('price');
		const updated = snapshot(next, access.grant.generation, access.today);
		return accept(catalog(
			[...masters.filter((item) => item !== previous), updated],
			history, new Set(receipts).add(next.receiptId)
		));
	};

	const capture: T37Catalog['capture'] = (access, selection) => {
		const master = current(access);
		if (!master || !authorized(access, master) || !positive(selection?.partnerId) ||
			!sameProduct(selection, access)) return deny('access');
		if (!fresh(selection.receiptId)) return deny('receipt');
		if (selection.revision !== master.revision || selection.generation !== master.generation ||
			master.generation !== access.grant.generation) return deny('revision');
		const unit = master.units.find((item) => item.code === selection.unitCode);
		if (!unit) return deny('unit');
		const price = effectivePrice(master, selection.currency, access.today);
		if (!price) return deny('price');
		const unitPriceMinor = convertedPrice(price.priceMinor, unit);
		if (!Number.isSafeInteger(unitPriceMinor)) return deny('price');
		const basis: T37Basis = Object.freeze({
			companyId: master.companyId, productId: master.productId, code: master.code,
			name: master.name, kind: master.kind, revision: master.revision, generation: master.generation,
			revisionReceiptId: master.receiptId, receiptId: selection.receiptId,
			partnerId: selection.partnerId, capturedOn: access.today,
			baseUnit: master.baseUnit, unitCode: unit.code, unit,
			currency: price.currency, validFrom: price.validFrom, validThrough: price.validThrough,
			basePriceMinor: price.priceMinor, unitPriceMinor
		});
		return accept(Object.freeze({
			basis, catalog: catalog(masters, [...history, basis], new Set(receipts).add(basis.receiptId))
		}));
	};

	const read: T37Catalog['history'] = (access, partnerId, receiptId) => {
		const master = current(access);
		if (!master || !authorized(access, master) || !positive(partnerId)) return deny('access');
		const basis = history.find((item) => sameProduct(item, access) && item.capturedOn <= access.today &&
			item.partnerId === partnerId && item.receiptId === receiptId);
		return basis ? accept(basis) : deny('receipt');
	};

	const cost: T37Catalog['cost'] = (access, currency) => {
		const master = current(access);
		if (!master || !authorized(access, master) || master.generation !== access.grant.generation ||
			access.grant.role !== 'product-admin' || !access.grant.canReadCost) return deny('cost');
		const price = effectivePrice(master, currency, access.today);
		return price ? accept(price.costMinor) : deny('price');
	};

	return Object.freeze({
		revise: Object.freeze(revise), capture: Object.freeze(capture),
		history: Object.freeze(read), cost: Object.freeze(cost)
	});
}
